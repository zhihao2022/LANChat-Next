# LANChat-Next 公开发布 — 剩余人工步骤

> 本文件列出**必须由仓库所有者（你本人）操作**的事项。Agent 已完成所有可本地完成的工作；
> 由于 `docs/LICENSE_STATUS.md` 记录的授权证据不足（上游 `cap153/LANChat` 无 LICENSE 文件、
> GitHub `license=null`、仅 README 一行无版权人的 “MIT License”），按任务约束
> **未创建公开仓库、未推送、未打 tag、未发布 Release**。

---

## 1. 先确认版权与授权（发布硬阻断）

事实（见 `docs/LICENSE_STATUS.md`）：

- 上游 `cap153/LANChat` 没有 LICENSE 文件，GitHub API `license` 字段为 `null`。
- 上游 README 只有孤立一行 `MIT License`，**没有版权人、没有年份、没有许可证正文**。
- 本仓库（下游）同样没有 LICENSE，`Cargo.toml` 无 `license` 字段。
- `git` 提交作者 `captain <cap15369@gmail.com>` / 仓库所有者 `cap153` 只是元数据，**不能据此编造 Copyright 行**。

你需要在以下二选一后，公开发布才具备授权基础：

1. 联系上游作者，取得明确的 MIT（或其他）授权声明与版权人署名；或
2. 若你本人即为版权人，自行决定许可证并补齐含正确 Copyright 行的 `LICENSE` 文件。

**Agent 不会替你填写版权人或年份。** 在此之前不要对外分发安装包。

---

## 2. 授权确认后：一键创建公开仓库 + push + CI + Pre-release

> 下面命令在你确认完第 1 步后，直接在 PowerShell 里**整段复制执行**。
> 前提：本机已安装并登录 GitHub CLI（`gh auth status` 已确认 `zhihao2022`，具备 `repo`/`workflow` 权限）。
> 命令会：改 remote（`origin`→`upstream`）、创建你名下公开仓库 `LANChat-Next` 并设为 `origin`、
> 保留完整提交历史 push、触发 CI、等构建通过后打 tag 触发 Pre-release。
> **不会向上游 `cap153/LANChat` 推送任何内容。**

```powershell
$ErrorActionPreference = 'Stop'
Set-Location 'C:\Users\zhiha\Desktop\workspace\LANChat'

# 0) 再次确认 gh 登录（应显示 zhihao2022）
gh auth status

# 1) 把上游改为 upstream，停止向其 push
git remote rename origin upstream
git remote set-url --push upstream DISABLED   # 物理禁止误推上游

# 2) 在你账号下创建独立公开仓库（不要带 --license，版权未核实前不填）
gh repo create LANChat-Next --public --source=. --remote=origin --push

# 3) 核对远端：origin=你自己，upstream=cap153
git remote -v
git log --oneline -3

# 4) 等待 GitHub Actions 的 Build 工作流完成（双架构 NSIS + cargo audit）
#    在浏览器打开下面地址查看，等两个 job 全绿后再继续：
Write-Host "CI: https://github.com/zhihao2022/LANChat-Next/actions/workflows/build.yml"

# 5) 全部绿了以后，打 tag 触发 Release 工作流（Pre-release）
git tag -a v0.2.0-beta.1 -m "LANChat-Next 0.2.0-beta.1 首个公开预发布"
git push origin v0.2.0-beta.1

# 6) 等待 Release 工作流发布完成，产物地址：
Write-Host "Release: https://github.com/zhihao2022/LANChat-Next/releases/tag/v0.2.0-beta.1"
```

> 若第 2 步提示仓库名已存在，先到 <https://github.com/zhihao2022?tab=repositories> 确认是否是你自己的仓库；
> 不要删上游、不要强推（`-f`），不要向上游发 PR。

---

## 3. 发布后建议手动核验（可选）

- 打开 Release 页面，确认 ARM64 / x64 两个 `.exe` 和 `SHA256SUMS.txt` 齐全。
- 本机校验（把 `<文件名>` 换成实际下载的文件）：

```powershell
Get-FileHash -Algorithm SHA256 .\LANChat-Next_0.2.0-beta.1_arm64-setup.exe
Get-Content .\SHA256SUMS.txt
```

- 另找一台 Windows x64 设备安装 x64 包，一台 ARM64 设备安装 ARM64 包，按
  `docs/RELEASE_VERIFICATION.md` 做两台设备互发现 / 消息 / 文件 / 重连验证。

---

## 4. Agent 已完成、无需你操作的部分

- 代码安全加固 S0–S9、111 项测试通过、fmt/clippy 干净。
- LANChat-Next 品牌统一（版本 0.2.0-beta.1、标识 com.lanchat.next）、README 重写。
- Web 模式不安全/不可用功能禁用并在 README 注明限制。
- CI（`build.yml` / `release.yml`）精简为 Windows x64+ARM64 NSIS + audit + SHA256。
- ARM64 NSIS 本机实测构建成功，产物在：
  `src-tauri/target/aarch64-pc-windows-msvc/release/bundle/nsis/LANChat-Next_0.2.0-beta.1_arm64-setup.exe`
- 双实例隔离端到端实测（发现/配对/文本/断线重连/认证/mTLS 强制）通过，见 `docs/PROGRESS.md`。
- 敏感信息扫描通过（工作区与提交历史无真实密钥/私钥/聊天库）。
