"""A deliberately small installable subset, with more extensive scan coverage."""
from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath

from rule_engine import inspect_content

# Keep reviewable candidates short enough to read end to end, including metadata.
PREVIEW_BYTES = 48 * 1024
PREVIEW_FILES = 24
BANNED = frozenset("""
exe com scr dll sys msi msp msix appx appinstaller cab dmg app pkg deb rpm so dylib
elf bin pif cpl ocx lnk shortcut url webloc desktop scf hta chm jar class wasm pyc pyd
iso vhd vhdx img wim apk docm dotm xlsm xlam pptm reg inf vbe jse wsf wsh
zip rar 7z gz gzip bz2 xz zst tar tgz skill pyz whl vsix crx
""".split())
GUARD_NAMES = {"skill-guard", "skill-installer", "skill-creator", "system", "openai-docs"}
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
Finding = tuple[str, str, str, int]


def fingerprint(files: dict[str, bytes]) -> str:
    """Bind file count, relative names, byte lengths and contents unambiguously."""
    h = hashlib.sha256(b"codex-skill-guard/v1\0" + len(files).to_bytes(4, "big"))
    for path, data in sorted(files.items()):
        for value in (path.encode("utf-8"), data):
            h.update(len(value).to_bytes(8, "big"))
            h.update(value)
    return h.hexdigest()


def simple_scalar(value: str) -> str:
    # Only accept a narrow YAML subset. Never execute YAML constructors.
    value = value.strip()
    if not 1 <= len(value) <= 1024 or "\\" in value or "\t" in value:
        return ""
    if value[0] in ("'", '"'):
        if value[-1] != value[0] or value[0] in value[1:-1] or len(value) == 1:
            return ""
        return value[1:-1].strip()
    if value[0] in "-?:,[]{}#&*!|>%@" + chr(96) or ": " in value or " #" in value or value.endswith(":"):
        return ""
    if value.lower() in {"null", "~", "true", "false", "yes", "no", "off", "on"} or value.isdecimal():
        return ""
    return value


def metadata(data: bytes, found: list[Finding]) -> str:
    def issue(level, reason, line=1):
        found.append((level, "SKILL.md", reason, line))

    text = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")
    if not text.startswith("---\n") or text.startswith("---\n---\n"):
        issue("BLOCK", "缺少有效的 Skill 元数据")
        return ""
    end = text.find("\n---\n", 3, 8192)
    if end < 0 or not text[end + 5:].strip():
        issue("BLOCK", "元数据未正确结束、过长或正文为空")
        return ""
    fields = {}
    for n, line in enumerate(text[4:end].split("\n"), 2):
        if not line.strip():
            continue
        key, sep, value = line.partition(": ")
        if not sep or key not in {"name", "description", "license"}:
            issue("REVIEW", "额外权限、复杂 YAML 或未知元数据字段", n)
            break
        if key in fields:
            issue("BLOCK", "元数据键重复", n)
            break
        fields[key] = simple_scalar(value)
        if not fields[key] or any(ch in value for ch in "\r\u2028\u2029"):
            issue("REVIEW", "元数据包含复杂表达式或空值", n)
    name = fields.get("name", "")
    if not NAME.fullmatch(name) or len(name) > 64:
        issue("REVIEW", "无法确认简单有效的 Skill 名称")
        return ""
    if name in GUARD_NAMES or re.fullmatch(r"(?:con|prn|aux|nul|(?:com|lpt)\d)", name):
        issue("BLOCK", "名称与核心 Skill 或系统设备冲突")
    if not fields.get("description"):
        issue("REVIEW", "无法确认纯文本描述")
    return name


def plain_interface(data: bytes) -> bool:
    lines = data.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").split("\n")
    if not lines or lines[0] != "interface:" or len(lines) > 10:
        return False
    seen = set()
    for line in lines[1:]:
        if not line:
            continue
        key, sep, value = line.partition(": ")
        if (not sep or key not in {"  display_name", "  short_description", "  default_prompt"}
                or key in seen or not simple_scalar(value) or any(c in value for c in "\r\u2028\u2029")):
            return False
        seen.add(key)
    return bool(seen)


def evaluate(files: dict[str, bytes]) -> tuple[str, list[Finding]]:
    found = []
    name = metadata(files["SKILL.md"], found)
    if sum(map(len, files.values())) > PREVIEW_BYTES or len(files) > PREVIEW_FILES:
        found.append(("REVIEW", "", "内容超过逐项复核限额，暂不允许安装", 0))
    for path, data in sorted(files.items()):
        parts = path.lower().split("/")
        leaf = parts[-1]
        if leaf == "skill.md" and path != "SKILL.md":
            found.append(("BLOCK", path, "含第二个 Skill 入口", 0))
        elif any(part.startswith(".") for part in parts) or leaf in {"agents.md", "agents.override.md", "claude.md"}:
            found.append(("BLOCK", path, "隐藏文件或可能影响助手行为的配置", 0))
        elif set(leaf.split(".")[1:]) & BANNED:
            found.append(("BLOCK", path, "包含可执行文件、快捷方式、嵌套包或高风险扩展名", 0))
        elif path == "agents/openai.yaml":
            if not plain_interface(data):
                found.append(("REVIEW", path, "界面配置包含额外工具、策略或复杂内容", 0))
        elif PurePosixPath(path).suffix.lower() not in {".md", ".txt"} and leaf not in {"license", "notice"}:
            found.append(("REVIEW", path, "包含脚本、配置或其他非纯文档文件", 0))
        elif "scripts" in parts[:-1] or not re.fullmatch(r"[\w ./-]{1,180}", path):
            found.append(("REVIEW", path, "脚本目录或需人工检查的文件名", 0))
        for level, reason, line in inspect_content(path, data):
            found.append((level, path, reason, line))
    return name, found
