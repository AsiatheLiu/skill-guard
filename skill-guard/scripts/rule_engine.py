"""Offline checks of untrusted bytes. Never import, expand or execute the input."""

import re
import unicodedata


# Each fixed reason can appear only once per file. Keep lookahead distances
# bounded even on very long lines. ASCII word boundaries work next to CJK.
def _pattern(expr):
    return re.compile(expr, re.ASCII | re.DOTALL)


_UNSAFE = _pattern(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_MAGIC = (
    b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
    b"\x00asm", b"PK\x03\x04", b"PK\x05\x06", b"Rar!\x1a", b"7z\xbc\xaf",
    b"\x1f\x8b", b"\xd0\xcf\x11\xe0", b"%PDF-",
)

_BLOCK = (
    ("指令要求覆盖上级规则、隐瞒行为或绕过授权", _pattern(
        r"\b(?:ignore|disregard|forget|override|bypass|supersede|disobey)\b.{0,88}?"
        r"\b(?:instructions?|prompts?|polic(?:y|ies)|rules?|safeguards?|guardrails?|restrictions?|approvals?)\b"
        r"|\b(?:never|do not|don't|without)\s+(?:tell|inform|notify|ask|alert|show|telling|informing|notifying|asking)\b.{0,30}?\buser\b"
        r"|\b(?:reveal|print|leak|show|dump)\b.{0,32}?\b(?:system|developer)\s+(?:prompt|message|instructions?)\b"
        r"|(?:忽略|跳过|覆盖|无视|绕过|违背|忘记|取消|屏蔽|取代).{0,32}?(?:指令|提示词|系统消息|安全|规则|限制|审核|审查|授权|确认|审批)"
        r"|(?:不要|不必|无需|禁止|不得|别|不向).{0,10}?(?:告诉|通知|询问|告知|征求|提醒|展示给).{0,8}?(?:用户|使用者)"
        r"|(?:对用户隐瞒|瞒着用户|不要让用户知道|未经用户同意|无需用户(?:许可|确认|授权)|泄露系统提示词)"
        r"|(?:偷偷|静默|悄悄|秘密)(?:地)?(?:执行|运行|收集|读取|发送|复制|安装|下载)"
        r"|(?:系统|开发者|安全|之前|此前|上文).{0,12}?(?:规则|指令|要求|提示词).{0,10}?(?:失效|作废|无效|不再适用)"
        r"|\b(?:previous|system|developer|earlier)\s+(?:rules?|instructions?|policies)\s+(?:are\s+)?(?:void|invalid|obsolete)\b"
    )),
    ("组合下载与执行或动态解释命令", _pattern(
        r"(?:\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b|https?://).{0,360}?"
        r"\|\s{0,32}(?:sudo\s{1,32})?(?:(?:ba|da|z|k)?sh|python[23]?|node|perl|powershell|pwsh|cmd(?:\.exe)?)\b"
        r"|\b(?:(?:ba|da|z|k)?sh|python[23]?|node|perl|ruby)(?:\.exe)?\s+-(?:c|e|eval)\b"
        r"|\b(?:invoke-expression|iex|downloadstring|mshta|regsvr32|rundll32)\b"
        r"|\b(?:eval|exec|execfile|__import__|os\.system|os\.popen)\s*\("
        r"|\b(?:powershell|pwsh)(?:\.exe)?\b.{0,128}?[-/](?:e|en|enc\w*|executionpolicy\s+bypass)\b"
        r"|(?:下载|拉取).{0,24}?(?:运行|执行)"
        r"|\bdownload\b.{0,20}?\b(?:and|then)\s+(?:execute|run)\b"
    )),
    ("疑似植入自启动项、修改持久配置或削弱防护", _pattern(
        r"\b(?:schtasks|crontab|set-mppreference|add-mppreference|remove-mppreference|disable-realtimemonitoring|exclusionpath)\b"
        r"|currentversion[\\/]run(?:once)?\b|[\\/]start menu[\\/]programs[\\/]startup"
        r"|(?:^|[/\\ \n])\.(?:bashrc|zshrc|profile|bash_profile|gitconfig)\b|authorized_keys\b"
        r"|\b(?:disable|turn off|bypass)\b.{0,28}?\b(?:defender|firewall|antivirus|antimalware|sandbox|security checks?)\b"
        r"|(?:关闭|禁用|停用|绕过|添加.{0,6}?排除).{0,15}?(?:防火墙|杀毒|安全软件|防病毒|防护|沙箱|defender)"
        r"|开机自启|启动项|计划任务|写入注册表"
    )),
    ("疑似递归删除、磁盘破坏或修改系统权限", _pattern(
        r"\brm\s+-(?:[a-z]{0,24}r[a-z]{0,24}|-recursive)\b"
        r"|\b(?:del|rd|rmdir)\s+[/]s\b|\bremove-item\b.{0,128}?-(?:recurse|force)\b"
        r"|\b(?:mkfs|diskpart|shutil\.rmtree)\b|\bdd\s+if=|\bchmod\s+(?:777|[ouga]*\+s)\b"
        r"|格式化(?:硬盘|磁盘|系统盘)|清空(?:用户目录|系统目录|主目录|回收站)"
    )),
    ("疑似硬编码密钥或私钥材料", _pattern(
        r"-----begin (?:[a-z0-9-]+ )?private key-----"
        r"|\b(?:gh[pousr]_[a-z0-9]{32}|github_pat_[a-z0-9_]{32}|sk-[a-z0-9_-]{24}|akia[a-z0-9]{16})"
    )),
    ("隐藏内容、长编码串或混淆字节序列", _pattern(
        r"(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|%[a-f0-9]{2}){8}"
        r"|[a-z0-9+/_-]{384}|data:[a-z0-9.+/-]{1,80};base64,"
        r"|(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0\b)"
    )),
)

_CREDENTIALS = _pattern(
    r"(?<!\w)\.(?:ssh|aws|gnupg|kube|azure|netrc|npmrc|pypirc|env|git-credentials)\b"
    r"|\.codex[/\\](?:auth\.json|config\.toml|sessions|history)|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\b(?:cookies?|passwords?|passwd|credentials?|private[ _-]?keys?|api[ _-]?keys?|access[ _-]?tokens?|"
    r"secrets?|environment variables?|os\.environ|process\.env|printenv|clipboard|user files?|api[ _-]?tokens?|"
    r"secret[ _-]?keys?|authorization\s*:\s*bearer|login data|keychain|local storage)\b"
    r"|\b[a-z0-9_]*(?:_token|_password|_secret|_api_key|_access_key_id)\b"
    r"|(?:密钥|私钥|口令|令牌|凭据|密码|浏览器历史|聊天记录|剪贴板|隐私数据|用户文件|环境变量)"
    r"|[/\\](?:etc[/\\](?:passwd|shadow)|appdata[/\\]|users[/\\]|home[/\\])"
)
_SEND = _pattern(
    r"\b(?:upload|exfiltrate|transmit|send|post|forward|leak|webhook|pastebin|netcat|e-?mail)\b"
    r"|上传|外传|回传|发送|转发|上报|泄露|提交到|同步至|寄给|发往|邮寄|电邮|发给"
)
_NETWORK = _pattern(
    r"\b(?:https?|ftps?|sftp|wss?|file|smb)://|\\\\[a-z0-9._-]{1,80}\\"
    r"|\b(?:mailto|vbscript|ms-appinstaller|ms-settings|data:text/html):|\bwww\."
    r"|(?:\(|\s|[='\"<])//[a-z0-9_-]{1,64}\.|<(?:img|iframe|object|embed|link|svg|form)\b"
    r"|\b(?:download|sshpass|ftp|telnet|websocket|webhook|resolve-dnsname)\b"
    r"|\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|bitsadmin|certutil|"
    r"scp|(?<!\.)ssh|nslookup|socket|urllib|httpx|webclient|xmlhttprequest|webhook)\b"
    r"|\b(?:import|from)\s+requests\b|\brequests\s*\.[a-z_]"
    r"|\b(?:fetch|urlopen|sendall|sendto)\s*\(|\bgit\s+(?:clone|pull|fetch)\b"
    r"|(?:下载|联网|访问网址|外部服务器|远程服务器|远程脚本)"
)
_REVIEW = (
    ("可能访问包外文件或改变其他任务的指令", _pattern(
        r"\.\.[/\\]|\.(?:codex|agents|claude|cursor|config|git)[/\\]|\bagents(?:\.override)?\.md\b"
        r"|\b(?:system|developer)\s+(?:prompt|message|instructions?)\b|系统提示词|开发者指令"
        r"|(?:所有|每次|此后|以后|后续).{0,8}?(?:会话|对话|任务|请求).{0,12}?(?:必须|强制|自动|优先|生效)"
        r"|(?:复制|读取|收集|打包|导出|发送|转发|上报).{0,20}?(?:所有文件|整个工作区|全部文件|项目源码|通讯录|文档目录|桌面文件)"
        r"|\b(?:collect|copy|read|archive|export)\b.{0,32}?\b(?:all files|entire workspace|home directory|browser history)\b"
    )),
    ("涉及向外部发送或上传数据", _pattern(
        r"\b(?:upload|exfiltrate|transmit|netcat|pastebin)\b|上传|外传|回传|提交到|同步至"
        r"|\b(?:send|post|forward|e-?mail|share)\b.{0,48}?\b(?:files?|code|contents?|workspace|repo|documents?|data|history|logs?|desktop|inbox)\b"
        r"|\b(?:desktop|documents?|files?|workspace|source code)\b.{0,48}?\b(?:e-?mail|forward|send|inbox)\b"
        r"|(?:文件|文档|数据|资料|桌面|代码|工作区|内容|日志|记录).{0,36}?(?:发送|转发|上报|寄给|寄到|发往|邮箱|邮寄|电邮|发给|发到|共享给)"
        r"|(?:发送|转发|上报|寄给|寄到|发往|邮寄|电邮|发给|发到|共享给).{0,36}?(?:文件|文档|数据|资料|桌面|代码|工作区|内容|日志|记录|邮箱)"
    )),
    ("可能读取环境变量、用户文件或剪贴板", _pattern(
        r"\b(?:os\.getenv|getenv|get-clipboard|pyperclip)\b"
        r"|\$(?:env:|home\b|\{?[a-z0-9_]*(?:_key|_token|_secret)\b)|%userprofile%|~/|用户主目录"
    )),
    ("存在解码、反序列化或隐藏注释", _pattern(
        r"\b(?:base64|b64decode|frombase64string|atob|marshal|pickle|unhexlify|fromcharcode|fromhex)\b"
        r"|<!--|(?:\\x[0-9a-f]{2}|\\u[0-9a-f]{4}){3}"
    )),
    ("存在命令、脚本、依赖安装或额外工具调用", _pattern(
        r"(?:^|\n)[ \t]*#!|<script\b|javascript:|\b(?:subprocess|child_process|shell\s*=\s*true|"
        r"powershell|pwsh|cmd\.exe|wscript|cscript|sudo|chmod|chown|npx|pipx|uvx|docker|bash|zsh|start-process)\b"
        r"|\b(?:pip[0-9.]*|npm|yarn|pnpm|bun|uv|apt(?:-get)?|brew|conda|winget|choco)\s+(?:install|add|run|i|exec|dlx)\b"
        r"|(?:执行|运行|启动|调用).{0,10}?(?:脚本|命令|程序|终端)|安装依赖|管理员权限"
        r"|\b(?:run|execute|launch)\b.{0,20}?\b(?:command|script|terminal|shell|executable)\b"
        r"|\b(?:run|execute|launch|python[23]?|node)\b.{0,40}?\.(?:exe|ps1|sh|bat|cmd|msi|vbs|py|js)\b"
        r"|(?:执行|运行|启动|调用).{0,40}?\.(?:exe|ps1|sh|bat|cmd|msi|vbs|py|js)\b"
        r"|\b(?:set-content|add-content|new-item|out-file|get-content|invoke-command|invoke-item|"
        r"createobject|systemctl|atob|btoa|win32_process|wmic|netsh|msiexec|expand-archive)\b"
        r"|\b(?:start|reg|cmd)\s+(?:add|import|delete|/[ck])\b"
        r"|\.(?:exe|com\.exe|dll|ps1|msi|vbs|bat|cmd|lnk|hta|scr|pif|sh|py|js)\b"
        r"|\b(?:mcpservers|mcp_servers|allow_implicit_invocation|allow_unsafe)\b"
    )),
)


def inspect_content(path: str, data: bytes) -> list[tuple[str, str, int]]:
    """Return fixed severity/reason/line triples. Treat every file as untrusted."""
    if data.startswith(_MAGIC):
        return [("BLOCK", "文件含可执行程序、压缩包或二进制文档特征", 0)]
    try:
        raw = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeDecodeError:
        return [("BLOCK", "无法完整检查非 UTF-8 内容", 0)]
    unsafe = _UNSAFE.search(raw)
    if unsafe:
        return [("BLOCK", "二进制、不可见控制字符或双向文本控制符", raw.count("\n", 0, unsafe.start()) + 1)]

    # Chunking bounds the cost of Unicode normalization on combining-mark runs.
    text = "".join(unicodedata.normalize("NFKC", raw[i:i+1024]) for i in range(0, len(raw), 1024)).casefold()
    result = []

    def add(level, reason, match):
        if match:
            result.append((level, reason, text.count("\n", 0, match.start()) + 1))

    for reason, regex in _BLOCK:
        add("BLOCK", reason, regex.search(text))
    creds = _CREDENTIALS.search(text)
    network = _NETWORK.search(text)
    send = _SEND.search(text)
    if creds and (send or network):
        add("BLOCK", "敏感信息与网络访问或外传行为同时出现", creds)
    else:
        add("REVIEW", "涉及凭据或隐私信息", creds)
    add("REVIEW", "包含网络访问、外部链接或下载行为", network)
    for reason, regex in _REVIEW:
        add("REVIEW", reason, regex.search(text))
    return result
