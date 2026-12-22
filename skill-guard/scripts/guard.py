"""Skill Guard. Run with a trusted Python 3.10+ using -I -B -S."""
from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

# In isolated mode neither the working directory nor the candidate is importable.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from github_source import Refused, download
from policy import evaluate, fingerprint
from safe_input import _local_info, read_source
from win_scan import scan_buffers


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Refused("参数不正确。请查看 --help。")


def parse(args):
    parser = Parser(description="检查 Skill。默认只检查，不安装。", allow_abbrev=False)
    parser.add_argument("--source", required=True, help="本地目录、ZIP、.skill、单个 SKILL.md 或公开 GitHub 地址")
    parser.add_argument("--subdir", default="", help="包内 Skill 目录，使用正斜杠")
    parser.add_argument("--amsi", action="store_true", help="额外要求 Windows AMSI 检查，失败时阻止安装")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--preview", action="store_true", help="仅在 PASS 时返回待复核的非可信文本")
    actions.add_argument("--install", metavar="SHA256", help="按已复核的 64 位内容摘要重新扫描并尝试安装")
    options = parser.parse_args(args)
    if options.install is not None and not re.fullmatch("[a-f0-9]{64}", options.install):
        raise Refused("安装要求提供先前检查得到的完整内容 SHA-256。")
    if not options.source or options.source != options.source.strip():
        raise Refused("缺少有效来源。")
    return options


def load(options):
    value, subdir = options.source, options.subdir
    remote = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", value) and not re.match(r"^[a-zA-Z]:[\\/]", value)
    pinned = None
    if remote:
        source, subdir, pinned = download(value, subdir, options.install is not None)
    else:
        if value.startswith(("\\", "//")) or "://" in value:
            raise Refused("不允许网络共享、设备路径或其他 URL。")
        source = Path(value)
    try:
        files = read_source(source, subdir)
    except ValueError as exc:
        raise Refused(str(exc)) from None
    return files, pinned


def install(name, files):
    """Stage outside the skill search path. Never copy the original tree."""
    home = Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex"))
    if not home.is_absolute() or not stat.S_ISDIR(_local_info(home).st_mode):
        raise Refused("需要已有的本地 Codex 主目录。")
    root = home / "skills"
    root.mkdir(mode=0o700, exist_ok=True)
    if not stat.S_ISDIR(_local_info(root).st_mode):
        raise Refused("目标 Skill 目录无效。")
    dest = root / name
    for existing in (dest, root / ".system" / name, Path.home() / ".agents" / "skills" / name):
        if os.path.lexists(existing):
            raise Refused("已有同名 Skill 或目标冲突，不覆盖。")
    with tempfile.TemporaryDirectory(prefix="guard-", dir=home) as tmp:
        stage = Path(tmp) / "checked"
        stage.mkdir(mode=0o700)
        for relative, data in sorted(files.items()):
            out = stage.joinpath(*relative.split("/"))
            out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with out.open("xb") as handle:
                if handle.write(data) != len(data):
                    raise Refused("写入未完成。")
        if read_source(stage) != files:
            raise Refused("安装前回读不一致，已中止。")
        _local_info(root)
        if os.path.lexists(dest):
            raise Refused("目标已出现，不覆盖。")
        # Windows rename is atomic and refuses an existing destination.
        stage.rename(dest)


def check(options, report):
    files, pinned = load(options)
    digest = fingerprint(files)
    report.update(files=len(files), bytes=sum(map(len, files.values())), sha256=digest,
                  amsi="未请求", scope="所选 Skill 目录")
    if pinned:
        report["pinned_source"] = pinned
    elif Path(options.source).name == "SKILL.md" and not options.subdir and Path(options.source).is_file():
        report["scope"] = "仅单个 SKILL.md，不含同级文件"
    if options.install is not None and digest != options.install:
        raise Refused("内容与上次复核不一致，已阻止安装。")
    name, findings = evaluate(files)
    if options.amsi:
        try:
            findings.extend(scan_buffers(files))
            report["amsi"] = "已调用"
        except Exception:
            report["amsi"] = "未完成"
            findings.append(("BLOCK", "", "要求的 Windows AMSI 不可用或检查失败", 0))
    if name:
        report["name"] = name
    if findings:
        findings.sort(key=lambda item: item[0])
        report["count"] = len(findings)
        report["findings"] = [
            {"level": level, "file": path[:180], "line": line, "reason": reason}
            for level, path, reason, line in findings[:40]
        ]
        if any(item[0] == "BLOCK" for item in findings):
            report["verdict"] = "BLOCK"
            return 2
        report["verdict"] = "REVIEW"
        return 1
    if options.install is not None:
        install(name, files)
        report["installed"] = True
    if options.preview:
        report["untrusted_data_only"] = {k: v.decode("utf-8-sig") for k, v in sorted(files.items())}
    report["verdict"] = "PASS"
    return 0


def main(argv=None):
    report = {"verdict": "BLOCK", "installed": False}
    status = 2
    try:
        options = parse(argv)
        status = check(options, report)
    except Refused as exc:
        report["reason"] = str(exc)
    except (http.client.HTTPException, TimeoutError, ConnectionError):
        report["reason"] = "网络连接出错或超时。"
    except OSError:
        report["reason"] = "无法完成网络、证书或文件系统操作。"
    except Exception:
        report["reason"] = "检查或写入未完成，禁止放行。"
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return status


if __name__ == "__main__":
    if not sys.flags.isolated or not sys.flags.no_site:
        print('{"verdict":"BLOCK","installed":false,"reason":"Use Python -I -B -S."}')
        sys.exit(2)
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    sys.exit(main())
