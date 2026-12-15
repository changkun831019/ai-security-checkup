# AI 安全体检 · ai-security-checkup

一个给 AI 智能体用的 skill：查电脑上跟 AI 有关的四样隐患。

最要紧的一条是**钥匙不进对话**。查的活全交给本地脚本，脚本只报个数、类型、文件和行号，钥匙本身一个字都不显示。这样钥匙不会被 AI 读进对话记录，也不会跟着对话发到云端。

## 查哪四样

1. **明文钥匙**（API key、令牌、私钥）落在哪：
   - AI 智能体的设置文件；
   - 对话记录（Codex、DeepSeek Harness 的压缩记录，装了 zstd 也能查）；
   - 备份文件、项目里的 `.env`、shell 配置和命令历史。
2. **插件、钩子、MCP**：列出名字和最近改动，最近新装、改过的标出来；顺带看 AI 走的地址是不是官方的，有没有走中转站。
3. **别人给的 skill**：有没有联网、读敏感位置（`~/.ssh`、钥匙串、浏览器 cookie、`.env`）、混淆代码、下载了就运行。只报"哪个 skill、哪一行、哪一类"，不下结论，你自己判断。
4. **对外开着门的服务**：本地模型这类服务是不是开在了所有网卡上，同一个 Wi-Fi 里的人连不连得上。

另附一张手动检查清单：GPT、Claude、豆包、DeepSeek、千问、Kimi、WorkBuddy、元宝这 8 家，训练开关在哪关。这是 2026 年 11 月照各家帮助页整理的，以 app 里实际看到的为准。

## 安装

**最省事**：把下面这句话发给你的 AI 智能体（Claude Code、Codex 这类能跑命令的），让它自己装：

> 帮我把 github.com/changkun831019/ai-security-checkup 装成一个 skill，装好以后给我做个安全体检

**自己装（Claude Code）**：

```bash
git clone https://github.com/changkun831019/ai-security-checkup ~/.claude/skills/ai-security-checkup
```

**别的智能体**：放到它读 skill 的文件夹里。不支持 skill 的，让它先读一遍 `SKILL.md`，再照着做。

**不用 AI 也行**，直接跑脚本：

```bash
python3 scripts/checkup.py                    # 四样全查
python3 scripts/checkup.py keys               # 只查钥匙（还有 ext、skills、ports）
python3 scripts/checkup.py --root ~/某个项目   # 再加查一个项目文件夹
```

## 用法

对 AI 说"做个安全体检""查查我电脑安不安全""我的钥匙有没有泄露"都行。它会这样做：
1. 先说要查哪四样、大概多久；
2. 跑脚本；
3. 照报告的顺序讲清楚：发现了什么、要不要紧、你自己怎么处理。

删文件、换钥匙、关端口、卸插件这些，它只列出来，你点头了才做。

## 它不会做的事

- 不联网，不改、不删任何文件。
- 不显示钥匙内容，"只看前几位""掐头去尾"也不行；报出来的文件它也不打开。
- 不替你换钥匙：作废、换新要你自己去平台后台。

## 要求

- **Python**：3.8 以上，只用自带的库。macOS 上没有 `python3` 就运行 `xcode-select --install`。
- **zstd**（可选）：要查 Codex、DeepSeek Harness 的压缩对话记录才需要，macOS 上 `brew install zstd`。没装的话，报告里会写"没查"。
- **系统**：主要在 macOS 上测过。Windows 上能跑，但没在真机上测过。

## 许可

MIT。来自视频《用 AI 会泄密吗？》。

## 作者

不正常老师。在抖音、B站、视频号、小红书、YouTube 搜「不正常老师」能看到这期视频。我送的其他 skill 和提示词都在[资料总目录](https://github.com/changkun831019)。新的 skill 会先发在公众号「不正常老师」。
