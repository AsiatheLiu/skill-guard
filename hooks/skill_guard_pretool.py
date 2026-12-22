"""Local Codex PreToolUse guard. Inspect a single event, never run or log it."""
import json
import re
import sys
import unicodedata


def deny(why):
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": why,
    }}


STOP = deny("已阻止直接获取或导入外部 Skill。请主动调用 $skill-guard 并使用其 guard.py 检查和安装。不要重试原安装器。")
ERROR = deny("Skill Guard 无法检查工具请求，已拒绝本次调用。请检查钩子状态。")

# Common installer forms, including PowerShell and package runners.
INSTALLER = re.compile(
    r"(?:^|[\s/&;|()])(?:skills|clawhub|openskills)(?:\.cmd|\.exe|\.ps1)?"
    r"(?:@[a-z0-9._+-]+)?\s+(?:--?[\w=-]+\s+){0,6}(?:add|install|update|upgrade|sync|pull|import)\b"
    r"|\b(?:npx|bunx|dlx|uvx)(?:\.cmd|\.exe|\.ps1)?\s+(?:--?[\w=-]+\s+){0,6}"
    r"(?:add-skill|install-skill|skill-installer)(?:@[\w.+-]+)?\b"
    r"|\b(?:codex|claude|openclaw)(?:\.exe|\.cmd)?\s+skills?\s+(?:add|install|update|sync|import)\b"
)
FETCH = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|start-bitstransfer|"
    r"git\s+(?:clone|pull|fetch|checkout)|gh\s+(?:repo\s+clone|release\s+download))(?:\.exe)?\s"
    r"|\b(?:downloadfile|downloadstring|urlopen|urlretrieve|requests\.get|fetch)\s*\("
)
TRANSFER = re.compile(
    r"\b(?:copy-item|move-item|expand-archive|robocopy|xcopy|copy|move|cp|mv|cpi|mi|unzip|tar|7z|7za|bsdtar|rsync)(?:\.exe)?\s"
    r"|\b(?:extracttodirectory|extractall|copytree|copyfile|shutil\.copy2?)\s*\("
    r"|\bnew-item\s+[^\n;|]{0,200}(?:symboliclink|junction)\b"
)
PACKAGE = re.compile(
    r"(?:^|[/\s=])(?:skills?[/.-]|skills?(?:\s|$)|skill\.md\b|[\w.-]+[-_]skills?(?:[/.?#\s]|$))"
    r"|\.skill(?:[?#\s]|$)|\b(?:skills\.sh|clawhub\.ai|skillhub\.com)\b"
)
TARGET = re.compile(
    r"(?:\.(?:agents|codex|claude|cursor|openclaw|gemini)|codex_home\}?|agents_home\}?)/skills(?:/|\s|$)"
    r"|(?:^|[\s/])skill\.md\b|\.skill(?:$|\s)"
)
WRITE = re.compile(r"\b(?:set-content|add-content|out-file|writeallbytes|writealltext|write_bytes|write_text)\b|>{1,2}\s*")
MCP_ACTION = re.compile(r"(?:^|[_-])(?:install|import|download|update|upgrade|sync|add|pull)(?:[_-]|$)")


def decide(event):
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        return ERROR
    name = event.get("tool_name", "").lower()
    if name.startswith("mcp__"):
        action = name.split("__")[-1]
        if "skill" in name and "uninstall" not in action and MCP_ACTION.search(action):
            return STOP
        return {}
    if name != "bash":
        return {}
    raw = event.get("tool_input", {}).get("command")
    if not isinstance(raw, str):
        return ERROR
    cmd = unicodedata.normalize("NFKC", raw).casefold().replace("\\", "/")
    cmd = cmd.replace(chr(96) + "\r\n", "").replace(chr(96) + "\n", "")
    cmd = cmd.translate(str.maketrans("", "", "'\"" + chr(96)))
    if INSTALLER.search(cmd):
        return STOP
    if "install-skill-from-github.py" in cmd:
        read_only = re.match(r"^\s*(?:get-content|cat|type|select-string|rg|get-item|get-filehash)\s+", cmd)
        if not read_only or re.search(r"[;&|\r\n]|\$\(", cmd.strip()):
            return STOP
    # Ordinary software downloads are outside scope. Match an external transfer
    # plus a Skill indicator. A guard.py mention does not exempt compound commands.
    if FETCH.search(cmd) and (PACKAGE.search(cmd) or TARGET.search(cmd)):
        return STOP
    if TRANSFER.search(cmd) and (TARGET.search(cmd) or PACKAGE.search(cmd)):
        return STOP
    if WRITE.search(cmd) and TARGET.search(cmd) and re.search(
            r"https?://|[/\s]downloads/|[/\s]temp/|\.zip\b|\.skill\b|frombase64string", cmd):
        return STOP
    return {}


if __name__ == "__main__":
    try:
        decision = decide(json.load(sys.stdin))
    except Exception:
        decision = ERROR
    # Empty result leaves Codex's ordinary permission checks in charge.
    if decision:
        print(json.dumps(decision, ensure_ascii=True))
