# LANChat-Next

> ⚠️ **安全状态：加固已完成并进入最终验证；正式公开发布仍被 LICENSE 版权人确认阻断。**
> P0-1 ~ P0-7 已修复（路径净化 / 无认证接口 / 存储型 XSS / 明文回退等），并新增 Ed25519 设备身份、TOFU 信任、mTLS + SPKI 指纹 pinning、WS 签名认证与文件传输授权绑定（S0~S7 完成）。S8 可靠性与 S9 发布准备已完成，111 项测试通过，fmt/clippy 干净。**请在隔离网络完成验证后再考虑日常使用**；详见 [docs/PROGRESS.md](docs/PROGRESS.md) 与 [docs/P0_REVIEW.md](docs/P0_REVIEW.md)。

局域网内的即时通信与文件传输工具。**无注册、无中心服务器**：同一网段的设备通过 UDP 广播自动发现彼此，直连收发消息与文件，数据只在设备之间流动。

本仓库是独立的二次开发发行版 **LANChat-Next**（版本 `0.2.0-beta.2`，应用标识 `com.lanchat.next`），基于上游 [cap153/LANChat](https://github.com/cap153/LANChat) 并保留其原始提交历史；**不向上游提交 PR**。

## 下载与安装

从 Pre-release（v0.2.0-beta.2）页面下载对应架构的安装包：

- 仓库：<https://github.com/zhihao2022/LANChat-Next>
- Release：<https://github.com/zhihao2022/LANChat-Next/releases/tag/v0.2.0-beta.2>
- Windows x64：`LANChat-Next_0.2.0-beta.2_x64-setup.exe`
- Windows ARM64：`LANChat-Next_0.2.0-beta.2_arm64-setup.exe`
- Android ARM64 (arm64-v8a): `LANChat-Next_0.2.0-beta.2_arm64.apk`
- 校验：下载后运行 `Get-FileHash -Algorithm SHA256 .\<文件名>.exe`，与 Release 页面的 `SHA256SUMS.txt` 比对。
- 安装包**未做代码签名**，Windows SmartScreen 会提示，需手动选择「仍要运行」。

> **Android APK 说明**：APK 已由项目发布密钥签名，私钥仅存于 GitHub Actions Secrets，不随仓库分发；CI 已用官方 `apksigner verify --verbose --print-certs` 与 `aapt dump badging` 验证通过（包名 `com.lanchat.next`、versionName `0.2.0-beta.2`、native-code `arm64-v8a`）。下载后用 Release 页面的 `SHA256SUMS.txt` 校验，再用 `adb install LANChat-Next_0.2.0-beta.2_arm64.apk` 安装，或复制到手机后点击安装。Android 与 Windows 使用同一套 v2 安全协议（签名 UDP v2 心跳、Ed25519 身份、TOFU、mTLS + SPKI pinning、WS 认证、文件传输 DID 授权），**无明文 legacy 回退**；网络安全配置仅放行 loopback 明文，LAN 明文流量已禁用。
>
> 这是 beta 预发布版本，**不要从第三方渠道下载本项目的安装包**，只从上面的官方 Release 页面获取。尚未完成两台真机 GUI 的完整文件传输验证，建议在隔离网络验证后再日常使用（[docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md)）。
>
> - **已知限制**：Android ↔ Windows 真机互通（OnePlus 13T ↔ Windows）尚待维护者验证，发布时尚未确认；Agent 未做真机验证，需用户自行完成。
>
> LICENSE 版权人仍未确认，`LICENSE` 文件尚未落盘（见 [docs/LICENSE_STATUS.md](docs/LICENSE_STATUS.md)）；发布步骤与授权证据见 [docs/PUBLISH_UNBLOCK.md](docs/PUBLISH_UNBLOCK.md) 与 [docs/LICENSE_EVIDENCE.md](docs/LICENSE_EVIDENCE.md)。

## 特性

- 自动发现同网段设备，无需手动配置地址
- 点对点文字消息、文件传输、剪贴板共享
- 设备身份（Ed25519）+ TOFU 信任 + mTLS/SPKI 指纹 pinning，局域网内对端默认不可信
- 支持主题定制与多语言
- 数据保存在本地 SQLite，无云端依赖

## 支持平台

| 平台 | 形态 | 状态 |
| --- | --- | --- |
| Linux | 桌面应用（Tauri v2） | 构建脚本保留，**不在首版发布门槛内** |
| Windows x64 | 桌面应用 + NSIS 安装包 | CI 构建目标，**构建脚本已就绪** |
| Windows ARM64 | 桌面应用 + NSIS 安装包 | **本机实测通过**；CI 构建目标 |
| Android | Tauri v2 移动端 | 工作流保留（手动触发），暂不发布 |
| 服务器 | 独立 Web 服务端（`lanchat-web`，Axum） | 已加固（mTLS / 认证），浏览器直连对等口受限（见下节） |

## Web 模式限制（mTLS）

S6 起，对等通信改为 HTTPS/WSS + mTLS + SPKI 指纹 pinning。浏览器无法出示客户端证书，**不能直连对端的 mTLS 端口**，因此 Web 模式（浏览器直连）目前有以下限制：

- **发送文件不可用**：浏览器原本把分块直接 POST 到对端 `/api/upload`，现已在 UI 层禁用。需要发文件时请使用桌面端 / Android 版本。
- **作为发送方响应「手动下载」不可用**：浏览器无法把文件字节直传给接收端。
- 历史遗留的明文直连函数（`apiCheckAutoDownload` / `apiRequestFile`）已删除。

Web 模式仍可用：文字消息、文件 offer/request、自动接收文件、图片/文件下载、WebSocket 事件——这些都走同源 `/api/*` 代理，由 Rust 后端代为建立 mTLS 连接。如需完整文件收发，请使用桌面端。

## 从源码构建

前置依赖与全部命令见 **[docs/BUILD.md](docs/BUILD.md)**。最快路径：

```bash
# 桌面端
cd src-tauri && cargo build --release --bin lanchat --features desktop

# Web 服务端
cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features

# Windows ARM64 安装包（NSIS）
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
```

前端无构建步骤：`src/` 目录本身就是产物（`tauri.conf.json` 中 `frontendDist: "../src"`），不需要 Node.js。

CI 配置见 [.github/workflows/build.yml](.github/workflows/build.yml)（构建 + cargo audit）与 [.github/workflows/release.yml](.github/workflows/release.yml)（tag 触发预发布）。Android 构建工作流 [.github/workflows/android.yml](.github/workflows/android.yml) 仅手动触发，**不是发布门槛**。

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [AGENTS.md](AGENTS.md) | 仓库导航、代码规范、安全不变量，**贡献前必读** |
| [docs/PROGRESS.md](docs/PROGRESS.md) | 当前阶段与修复进度 |
| [docs/P0_REVIEW.md](docs/P0_REVIEW.md) | 安全评审报告与全部待修问题 |
| [docs/BUILD.md](docs/BUILD.md) | 构建、打包与验证说明 |
| [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) | 分阶段开发计划与开放决策 |
| [docs/DEVICE_AUTH_DESIGN.md](docs/DEVICE_AUTH_DESIGN.md) | 设备身份与认证模型设计 |
| [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md) | 发布前真机验证清单 |
| [docs/LICENSE_STATUS.md](docs/LICENSE_STATUS.md) | 授权与版权核查状态（公开发布阻断项） |
| [docs/PUBLISH_UNBLOCK.md](docs/PUBLISH_UNBLOCK.md) | 发布前剩余人工步骤（可复制 PowerShell 命令） |

## 许可证与版权

**本仓库目前尚未包含 `LICENSE` 文件，版权归属待确认。** 上游项目 README 声称 MIT，但本仓库的版权人与许可证文本尚未最终确认，因此暂不填写具体版权人，也不提供 `LICENSE` 文件。在其明确之前，本仓库不应被视为可按 MIT 条款使用，也不应公开分发。详见 [docs/LICENSE_STATUS.md](docs/LICENSE_STATUS.md)。

## 来源与致谢

本项目基于 **cap153** 的开源项目 [LANChat](https://github.com/cap153/LANChat) 二次开发：

- 原作者：**cap153**，原仓库：<https://github.com/cap153/LANChat>
- 本仓库是**独立的二次开发发布版本**，保留上游的原始提交历史，但**不向上游提交 PR**；上游的改动、发布、支持均与本仓库无关。

感谢原作者构建了这个项目的基础。
