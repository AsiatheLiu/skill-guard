"""Strict remote input. No git, credentials, shell, redirects or alternate mirrors."""
from __future__ import annotations

import http.client
import re
import ssl
import time

from safe_input import MAX_ARCHIVE


class Refused(Exception):
    """A fixed, user-safe reason, never an error supplied by a remote server."""


def parse_github(url: str, subdir: str) -> tuple[str, str, str]:
    if len(url) > 600 or not re.fullmatch(r"https://github\.com/[A-Za-z0-9._/-]+", url):
        raise Refused("远程来源仅允许标准公开 GitHub HTTPS 仓库或目录地址，禁止认证信息、参数和转义。")
    segments = url.removeprefix("https://github.com/").removesuffix("/").split("/")
    if len(segments) < 2 or any(s in ("", ".", "..") for s in segments):
        raise Refused("GitHub 仓库地址格式不正确。")
    owner, repo, *extra = segments
    if (not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9-]{0,38}", owner)
            or len(repo) > 100 or repo.endswith((".", ".git"))):
        raise Refused("仓库名称不符合要求，请用原始仓库网页地址。")
    ref = "HEAD"
    if extra:
        if len(extra) < 2 or extra[0] not in ("tree", "blob"):
            raise Refused("仅支持仓库、tree 目录或 blob 下的 SKILL.md。")
        kind, ref, *inner = extra
        if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,126}", ref):
            raise Refused("版本格式不支持，请使用完整提交 ID。")
        if kind == "blob":
            if not inner or inner.pop() != "SKILL.md" or subdir:
                raise Refused("仅允许定位到 SKILL.md 所在目录。")
        if inner:
            if subdir:
                raise Refused("目录参数重复，已停止。")
            subdir = "/".join(inner)
    if subdir and (len(subdir) > 240 or not re.fullmatch(r"[a-zA-Z0-9_./-]+", subdir)
                   or any(s in ("", ".", "..") or s.endswith(".") for s in subdir.split("/"))):
        raise Refused("仓库内路径格式不支持。")
    return f"{owner}/{repo}", ref, subdir


def _fetch(host: str, path: str, accept: str, limit: int) -> bytes:
    if host not in ("api.github.com", "codeload.github.com"):
        raise Refused("拦截未获准的主机。")
    tls = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, timeout=12, context=tls)
    deadline = time.monotonic() + 45
    try:
        conn.request("GET", path, headers={"Accept": accept, "User-Agent": "Codex-Skill-Guard"})
        with conn.getresponse() as response:
            if response.status != 200:
                raise Refused(f"GitHub 返回 HTTP {response.status}，不跟随重定向或改用其他来源。")
            if response.getheader("Content-Encoding", "identity") != "identity":
                raise Refused("不接受额外传输编码。")
            if response.length is not None and response.length > limit:
                raise Refused("远程文件超过大小限制。")
            buf = bytearray()
            while True:
                if time.monotonic() > deadline:
                    raise Refused("下载超时。")
                chunk = response.read1(min(65536, limit + 1 - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > limit:
                    raise Refused("下载超过大小限制。")
            if response.length not in (None, 0) or not buf:
                raise Refused("远程响应为空或不完整。")
            return bytes(buf)
    finally:
        conn.close()


def download(url: str, subdir: str, installing: bool) -> tuple[bytes, str, str]:
    repo, ref, subdir = parse_github(url, subdir)
    if not re.fullmatch("[0-9a-fA-F]{40}", ref):
        if installing:
            raise Refused("安装时须使用扫描报告中的完整提交 ID 地址。")
        sha = _fetch("api.github.com", f"/repos/{repo}/commits/{ref}",
                     "application/vnd.github.sha", 128).strip()
        if not re.fullmatch(rb"[0-9a-fA-F]{40}", sha):
            raise Refused("无法确定提交 ID。")
        ref = sha.decode("ascii")
    ref = ref.lower()
    payload = _fetch("codeload.github.com", f"/{repo}/zip/{ref}", "application/zip", MAX_ARCHIVE)
    pinned = f"https://github.com/{repo}/tree/{ref}" + ("/" + subdir if subdir else "")
    return payload, subdir, pinned
