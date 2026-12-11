# LANChat-Next

LANChat-Next 是一个局域网（LAN）即时通信与文件传输工具，无需注册、无中心服务器：同一网络中的设备会自动发现彼此并直接通信。当前版本为 `0.3.0-beta.1`（应用标识 `com.lanchat.next`），是基于 [cap153/LANChat](https://github.com/cap153/LANChat) 的独立发行版。

> Beta 预发布版本：使用前请先阅读「已知限制」。

## 特性

- 通过 UDP 广播/组播自动发现局域网设备，并在设备列表中显示对端
- 点对点文字消息；文件分块上传/下载传输
- 每个安装实例持有 Ed25519 设备身份，采用首次信任（TOFU）机制，对端连接使用 TLS/mTLS + SPKI 指纹校验
- WebSocket 与 HTTP API 均需认证（未认证的请求会被拒绝）
- 配置与聊天记录保存在本地 SQLite，无云端依赖
- 支持主题与语言切换（中文 / 英文界面）

对端之间的传输加密由 TLS 提供。这不是经过安全审计或保证绝对安全的系统：在确认对端身份之前，请将局域网对端视为不可信。

## 跨网络 P2P（0.3.0 新增）

不同网络的设备（例如两个办公室、各自处于运营商 NAT 之后）可通过 WebRTC DataChannel 直接互通——不设 TURN 中继、不设业务中继：直连建立不了就失败，不绕行第三方。

- P2P **默认关闭**。在「设置 → P2P」中开启，填写信令服务器地址（`wss://…`）与可选 STUN（`stun:…`，TURN 地址会被拒绝）。信令服务使用随发布产物附带的 `lanchat-signaling`（部署见 [docs/P2P_DEPLOYMENT.md](docs/P2P_DEPLOYMENT.md)），也可指向你信任的服务器——信令只负责连接协商（签名保护的 SDP/ICE 交换），从不承载聊天或文件内容。
- 添加跨网络设备：在一台设备打开 P2P 面板生成邀请，复制到另一台设备导入；随后通过独立渠道（如口头核对）比对设备指纹，并在聊天头部确认信任——仅导入邀请不会自动获得文件传输权限。
- 设备列表与聊天头部会显示实际路径（`LAN` / `P2P`），连接失败时显示原因代码。两条路径都可用时优先 LAN。
- 限制：直连-only 意味着某些 NAT 组合（如对称 NAT 对对称 NAT、严格 CGNAT）会连接失败，这是刻意不设 TURN 回退的取舍。Android 上使用 P2P 时请保持应用在前台（系统可能挂起后台网络）。本机双实例测试已验证协议与业务链路；真实双 SIM 运营商 NAT 穿透尚待实测，设计与测试状态见 [docs/P2P_DESIGN.md](docs/P2P_DESIGN.md)。

## 支持平台与下载

请只从官方 GitHub Releases 页面下载：
<https://github.com/zhihao2022/LANChat-Next/releases/tag/v0.3.0-beta.1>

| 平台 | 产物 | 说明 |
| --- | --- | --- |
| Windows x64 | `LANChat-Next_0.3.0-beta.1_x64-setup.exe` | NSIS 安装包，CI 构建，未签名（会出现 SmartScreen 警告） |
| Windows ARM64 | `LANChat-Next_0.3.0-beta.1_arm64-setup.exe` | NSIS 安装包，CI 构建，未签名（会出现 SmartScreen 警告） |
| Android ARM64 | `LANChat-Next_0.3.0-beta.1_arm64.apk` | 使用轮换后的发布密钥签名，包名 `com.lanchat.next`（请先卸载 beta.1–beta.3） |
| 独立 Web 服务端 | `lanchat-web`（Axum） | 可运行于服务器或无图形界面主机，通过浏览器访问；见下方浏览器限制 |
| 信令服务 | `lanchat-signaling`（Axum） | 跨网络 P2P 的可选协调服务，不承载聊天/文件数据；部署见 [docs/P2P_DEPLOYMENT.md](docs/P2P_DEPLOYMENT.md) |
| Linux 桌面 | 保留构建脚本与配置 | 本版本不作为发布目标 |

## 快速开始

1. 从上述官方 Releases 页面下载对应平台的产物，并用 `SHA256SUMS.txt` 校验 SHA-256：

   ```powershell
   Get-FileHash -Algorithm SHA256 .\LANChat-Next_0.3.0-beta.1_x64-setup.exe
   ```

2. 安装。Windows 上运行 NSIS 安装包，SmartScreen 提示时选择「更多信息」→「仍要运行」。Android 上使用以下命令安装 APK：

   ```bash
   adb install LANChat-Next_0.3.0-beta.1_arm64.apk
   ```

   也可以把 APK 复制到手机后点击安装（需允许安装未知来源应用）。

3. 将设备连接到同一局域网（同一网段），应用会自动发现对端并显示在设备列表中。

4. 首次与对端通信时，按首次信任（TOFU）流程确认/信任对端；发现后即可发送文字消息，交换文件前请先确认对端身份。

5. 在设备列表中打开对端即可聊天，或附加文件通过分块传输发送。

若通过浏览器访问 Web 服务端，启动 `lanchat-web` 后在浏览器中打开其地址；请注意下方的文件发送限制。

## 浏览器（Web）模式限制

对端连接使用 mTLS + SPKI 指纹校验。浏览器无法出示所需的客户端证书，因此浏览器会话无法直接向对端发送文件。完整文件传输请使用桌面端或 Android 应用。Web 模式仍可用于文字消息以及接收/下载文件。

## 已知限制

- Beta 预发布版本。Windows ↔ Android 完整通信（发现、文本、文件传输）已由维护者在真机上完成验证。模拟器 CI 只覆盖安装、启动与界面冒烟测试，无法验证 ARM64 原生行为与 ColorOS 特性。
- Android 签名密钥已在 beta.4 轮换，beta.4 无法覆盖安装 beta.1–beta.3：请先卸载旧版再安装（本地身份与聊天记录会丢失），见 [docs/ANDROID_SIGNING.md](docs/ANDROID_SIGNING.md)。
- 文件传输需要显式确认对端：升级后请在聊天头部所示指纹处逐台确认对端后再互传文件；文字消息无需确认即可使用。
- 浏览器 Web 模式下无法直接向对端发送文件：浏览器无法提供 mTLS 客户端证书；请使用桌面端或 Android 进行文件传输。
- Windows 安装包未签名，会触发 SmartScreen 警告（选择「更多信息」→「仍要运行」）。
- 请只从官方 GitHub Releases 页面下载，并用 `Get-FileHash -Algorithm SHA256` 与 `SHA256SUMS.txt` 比对校验。

## 从源码构建

完整的依赖要求与全部命令见 [docs/BUILD.md](docs/BUILD.md)。关键命令：

```bash
cd src-tauri && cargo build --release --bin lanchat --features desktop
cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
```

前端无需 Node.js 构建步骤：`src/` 目录本身就是产物（`tauri.conf.json` 中的 `frontendDist: "../src"`）。

## 项目文档

| 文档 | 内容 |
| --- | --- |
| [AGENTS.md](AGENTS.md) | 仓库导航、代码规范与安全不变量 |
| [docs/BUILD.md](docs/BUILD.md) | 构建、打包与验证说明 |
| [docs/DEVICE_AUTH_DESIGN.md](docs/DEVICE_AUTH_DESIGN.md) | 设备身份与认证模型设计 |
| [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md) | 发布前验证清单 |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | 上游与第三方声明 |

## 许可证与归属

仓库包含 MIT `LICENSE`。LANChat-Next 的修改部分版权声明为 Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)。上游 [cap153/LANChat](https://github.com/cap153/LANChat) 的 README 声明为 MIT，但未注明具体版权人；上游代码仍归 cap153 所有。详情见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

感谢 cap153 创建了 LANChat，LANChat-Next 基于此项目。
