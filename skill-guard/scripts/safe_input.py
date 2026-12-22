"""Read a bounded snapshot of one Skill. No extraction or execution."""

from __future__ import annotations

import io
import os
from pathlib import Path
import re
import stat
import struct
import unicodedata
import zipfile


MAX_ARCHIVE = 32 * 1024 * 1024
MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 12 * 1024 * 1024
MAX_FILES = 256
MAX_MEMBERS = 16384
MAX_RATIO = 200


class _Rejected(ValueError):
    """Only constant, non-sensitive error messages are safe to display."""


def _component(name: str) -> None:
    if not name or len(name) > 255 or len(name.encode("utf-8")) > 255:
        raise _Rejected("路径分量过长或为空")
    norm = unicodedata.normalize("NFKC", name)
    stem = norm.split(".", 1)[0].rstrip().upper()
    if (norm in (".", "..") or norm != norm.strip() or norm.endswith(".")
            or any(c in '<>:"/\\|?*' or unicodedata.category(c).startswith("C") for c in norm)
            or re.fullmatch(r"CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|(?:COM|LPT)\d", stem)
            or re.fullmatch(r".{1,6}~\d+", stem)):
        raise _Rejected("路径含不安全字符、设备名或路径跳转")


def _parts(name: str) -> tuple[str, ...]:
    parts = tuple(name.split("/"))
    if len(parts) > 32 or len(name.encode("utf-8")) > 1024:
        raise _Rejected("路径过深或过长")
    for part in parts:
        _component(part)
    return parts


class _Index:
    """Reject duplicate, aliased, or file-vs-directory paths before selection."""

    def __init__(self):
        self.paths = {}
        self.explicit = set()

    def add(self, name, directory):
        if name in self.explicit:
            raise _Rejected("存在重复路径")
        self.explicit.add(name)
        prefix = ""
        for part in _parts(name):
            prefix = f"{prefix}/{part}" if prefix else part
            key = unicodedata.normalize("NFKC", prefix).upper().casefold()
            record = (prefix, directory or prefix != name)
            if self.paths.setdefault(key, record) != record:
                raise _Rejected("存在大小写、Unicode 或文件与目录冲突")
            if len(self.paths) > 32768:
                raise _Rejected("路径数量超限")


def _check_file(size, results, total):
    if len(results) >= MAX_FILES or size > MAX_FILE or total + size > MAX_TOTAL:
        raise _Rejected("所选文件数量、单文件大小或总大小超限")


def _plain(info):
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise _Rejected("拒绝链接和重解析点")
    if stat.S_ISDIR(info.st_mode):
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _Rejected("拒绝特殊文件和硬链接")


def _local_info(path: Path):
    # Validate before the first filesystem call, especially for UNC and devices.
    if str(path).startswith(("//", "\\")) or (path.drive and not re.fullmatch("[A-Za-z]:", path.drive)):
        raise _Rejected("拒绝网络路径和设备路径")
    if path.drive and not path.is_absolute():
        raise _Rejected("拒绝驱动器相对路径")
    absolute = path if path.is_absolute() else Path.cwd() / path
    if str(absolute).startswith(("//", "\\")) or len(absolute.parts) > 96:
        raise _Rejected("本地路径无效或层级过深")
    current = Path(absolute.anchor)
    info = current.lstat()
    _plain(info)
    for part in absolute.parts[1:]:
        _component(part)
        current /= part
        info = current.lstat()
        _plain(info)
    return info


def _read(path, info, limit):
    if info.st_size > limit:
        raise _Rejected("本地文件大小超限")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        opened = os.fstat(handle.fileno())
        _plain(opened)
        if not os.path.samestat(info, opened):
            raise _Rejected("读取期间文件发生变化")
        data = handle.read(info.st_size + 1)
        after = os.fstat(handle.fileno())
        if (len(data) != info.st_size or after.st_mtime_ns != info.st_mtime_ns
                or not os.path.samestat(info, _local_info(path))):
            raise _Rejected("读取期间文件发生变化")
        return data


def _directory(root):
    results, index, total = {}, _Index(), 0
    pending = [root]
    while pending:
        current = pending.pop()
        if not stat.S_ISDIR(_local_info(current).st_mode):
            raise _Rejected("所选目录无效")
        with os.scandir(current) as entries:
            for entry in entries:
                if len(index.explicit) >= 1024:
                    raise _Rejected("本地目录条目过多")
                path = Path(entry.path)
                name = path.relative_to(root).as_posix()
                info = _local_info(path)
                directory = stat.S_ISDIR(info.st_mode)
                index.add(name, directory)
                if directory:
                    pending.append(path)
                else:
                    _check_file(info.st_size, results, total)
                    results[name] = _read(path, info, MAX_FILE)
                    total += len(results[name])
    return results


def _check_central_directory(raw):
    # zipfile allocates one ZipInfo per actual record, even if the count lies.
    if len(raw) > MAX_ARCHIVE or not raw.startswith(b"PK\x03\x04"):
        raise _Rejected("压缩包过大或不是标准 ZIP")
    end = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557))
    if end < 0 or end + 22 > len(raw) or raw[end - 20:end - 16] == b"PK\x06\x07":
        raise _Rejected("不支持损坏或 ZIP64 压缩包")
    disk, start, entries, count, size, pos, comment = struct.unpack_from("<4H2IH", raw, end + 4)
    if (disk or start or entries != count or not 0 < count <= MAX_MEMBERS
            or end + 22 + comment != len(raw) or size + pos != end or size > 8 * 1024 * 1024):
        raise _Rejected("ZIP 目录超限或结构异常")
    for _ in range(count):
        if pos + 46 > end or raw[pos:pos + 4] != b"PK\x01\x02":
            raise _Rejected("ZIP 目录损坏")
        lengths = struct.unpack_from("<3H", raw, pos + 28)
        if lengths[0] > 1025:
            raise _Rejected("ZIP 路径过长")
        pos += 46 + sum(lengths)
    if pos != end:
        raise _Rejected("ZIP 目录数量不符")


def _archive(raw, selected):
    _check_central_directory(raw)
    index, files, roots = _Index(), {}, set()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for item in archive.infolist():
            name = item.orig_filename
            directory = name.endswith("/")
            name = name[:-1] if directory else name
            index.add(name, directory)
            roots.add(name.split("/", 1)[0])
            if not directory:
                files[name] = item
            kind = stat.S_IFMT(item.external_attr >> 16)
            if (kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or item.external_attr & 0x400 or (not directory and item.external_attr & 0x10)
                    or (directory and item.file_size)):
                raise _Rejected("ZIP 含链接、特殊文件或异常目录")
            if item.flag_bits & 0x41 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise _Rejected("拒绝加密压缩包或不支持的压缩方式")

        prefix = "/".join(selected) + "/" if selected else ""
        options = [prefix]
        if len(roots) == 1:
            options.append(next(iter(roots)) + "/" + prefix)
        matches = [p for p in options if p + "SKILL.md" in files]
        if len(matches) != 1:
            raise _Rejected("指定位置缺少 SKILL.md 或匹配到多个目录")
        prefix = matches[0]
        results, total, compressed = {}, 0, 0
        for name, item in files.items():
            if not name.startswith(prefix):
                continue
            _check_file(item.file_size, results, total)
            compressed += item.compress_size
            if compressed > len(raw) or item.file_size > item.compress_size * MAX_RATIO:
                raise _Rejected("ZIP 压缩比或数据范围异常")
            with archive.open(item) as handle:
                data = handle.read(item.file_size + 1)
            if len(data) != item.file_size:
                raise _Rejected("ZIP 文件长度不符")
            results[name[len(prefix):]] = data
            total += len(data)
    return results


def read_source(path: Path | bytes, subdir: str = "") -> dict[str, bytes]:
    """Load a directory, standalone SKILL.md, or ZIP/.skill file or ZIP bytes."""
    try:
        selected = _parts(subdir) if subdir else ()
        if isinstance(path, bytes):
            return _archive(path, selected)
        path = Path(path)
        info = _local_info(path)
        if stat.S_ISDIR(info.st_mode):
            results = _directory(path.joinpath(*selected))
            if "SKILL.md" not in results:
                raise _Rejected("所选目录缺少 SKILL.md")
            return results
        if path.name == "SKILL.md" and not selected:
            return {"SKILL.md": _read(path, info, MAX_FILE)}
        if path.suffix.lower() in (".zip", ".skill"):
            return _archive(_read(path, info, MAX_ARCHIVE), selected)
        raise _Rejected("仅接受目录、单独的 SKILL.md 或 ZIP 和 .skill 压缩包")
    except _Rejected:
        raise
    except Exception:
        raise ValueError("来源不可读、格式损坏或不受支持") from None
