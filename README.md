# Skill Guard

为 Codex 检查第三方 Skill。在内存中检查公开 GitHub 仓库、本地目录、ZIP、.skill 或单个 SKILL.md，不运行候选脚本。

## 快速检查

需要 Python 3.10 或更高版本，无第三方依赖。在仓库根目录执行以下只读检查。

~~~sh
python -I -B -S skill-guard/scripts/guard.py --source /path/to/candidate.zip
~~~

PASS 表示未命中当前规则，仍需逐文件复核。REVIEW 和 BLOCK 都会停止安装。用户明确授权且复核通过后，按 [操作说明](skill-guard/SKILL.md) 用同一摘要重扫并安装。远程安装固定提交，不覆盖同名目录。

## 在 Codex 中使用

先独立审阅本仓库源码。将 skill-guard 子目录作为用户 Skill 部署到 ~/.codex/skills/ 下，即可用「请用 $skill-guard 检查这个 Skill」调用。检查器自身包含保留名称和危险行为的规则文本，自检会触发拦截。

如需自动检查，将 [全局指令示例](hooks/AGENTS.example.md) 合并到 ~/.codex/AGENTS.md，保留已有规则。若使用 AGENTS.override.md，请合并到实际生效的文件。

可选的 [PreToolUse 拦截器](hooks/skill_guard_pretool.py) 用于阻止部分直接安装命令。将脚本放到 ~/.codex/hooks/，将 [示例配置](hooks/hooks.example.json) 中两个路径改成可信的绝对路径，再合并到 ~/.codex/hooks.json。重启 Codex，在设置的 Hooks 页面审阅并信任该项。参见 [Codex Hooks 文档](https://learn.chatgpt.com/docs/hooks)。

## 限制与测试

静态规则可能误报或漏报。含脚本、外链或复杂配置的正常包也可能被暂停。仅小型纯文档包可进入安装复核。Windows 可加 --amsi 要求额外扫描，接口不可用时阻止安装。钩子只识别部分命令，无法监控浏览器或其他应用。请保留系统安全防护。

运行离线测试。

~~~sh
python -I -B -S tests/run_tests.py
~~~
