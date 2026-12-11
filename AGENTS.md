# AGENTS.md

本文件面向在本仓库工作的 AI Agent 与人类贡献者。**开始修改前必读**。

## 1. 项目概览

LANChat 是一个局域网即时通信与文件传输应用，无注册、无中心服务器。

- 平台：Linux 桌面、Windows 桌面（x64 / ARM64）、Android、独立 Web 服务端
- 技术栈：Rust 2021 + Axum + SQLx/SQLite + tokio-tungstenite；桌面外壳为 Tauri v2；前端为原生 JS（无构建步骤，`src/` 即产物）
- 版本：`0.2.0-beta.7`（`src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`src-tauri/gen/android/app/tauri.properties` 三处需同步；Android versionCode 为 `6`）
- 独立发行版名称：`LANChat-Next`，应用标识 `com.lanchat.next`（与原版 `com.lanchat.app` 隔离，数据目录独立）。上游为 `cap153/LANChat`，其原始提交历史与版权声明保留。许可证事项已解决（根目录 `LICENSE`，MIT，版权行 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖本项目新增改动），不再是发布阻断项，见 `docs/LICENSE_STATUS.md` 与 `THIRD_PARTY_NOTICES.md`。

**安全模型一句话：局域网内的对端默认不可信。** 一切来自网络的输入（UDP 心跳、WS 消息、HTTP 请求、文件名、peer 名称）都按攻击者可控处理。

> ⚠️ **当前状态：0.2.0-beta.7 预发布。** `docs/P0_REVIEW.md` 记录的 P0-1 ~ P0-7 已由 S1/S2/S5 修复并有回归测试（见 `docs/PROGRESS.md`）；2026-12-11 完成最终独立安全审查（TLS fail-closed、TOFU 文件门禁与确认路径、对等面签名 DID 头等，见 `docs/PROGRESS.md` 最新一节）。Windows ARM64 与 Android ARM64 真机安装/运行正常，**Windows ↔ Android 完整通信已由维护者真机验证通过**，不再是待办；仍为 beta，建议在隔离局域网验证，不要作为正式版对外分发。Android 签名密钥已于 beta.4 轮换（旧钥经公开 Artifact 中转作废，见 `docs/ANDROID_SIGNING.md`），beta.4 起无法覆盖 beta.1–beta.3（beta.5 与 beta.4 同签名可覆盖升级）。beta.5 修复 beta.4 文件发送错误信息显示 undefined、无发送前确认引导的问题；beta.6 修复 beta.4 引入的传输回归：64MiB 请求体上限截断大分块、代理响应头丢失结尾 CRLF 致 keep-alive 死锁、已知设备换址后地址僵局（mTLS 探测采纳），均经本地双实例端到端实测（150MB 多分块 + 换址）验证；beta.7 补齐桌面/移动发送路径的 sha256 声明、尺寸不变量与失败清理、补发路径完整性，并修复文件名百分号编码（见 `docs/PROGRESS.md`）。许可证事项已解决，不再是发布阻断项（见 `docs/LICENSE_STATUS.md`、`THIRD_PARTY_NOTICES.md`）。

## 2. 架构地图

```
src/                      前端（无构建，直接由 Tauri/Web 服务端托管）
  js/                     ui.js、app.js 等
  css/                    含 vscode.css（来源待确认，见 §8）
src-tauri/
  src/main.rs             桌面端入口（required-features = ["desktop"]）
  src/server_main.rs      Web 端入口（required-features = ["web"]）
  src/lib.rs              桌面端装配：启动 HTTP 服务、UDP 发现、Tauri 插件
  src/web_server.rs       Axum 路由与全部 HTTP/WS 处理（最大的文件，改动前先读）
  src/network/discovery.rs  UDP 广播/组播发现（桌面版 + Web 版两套 start_listening）
  src/network/messaging.rs  WS / 裸 TCP 消息发送
  src/peers.rs            PeerManager：内存 peer 表
  src/db.rs               SQLx/SQLite 持久化
  src/commands.rs         Tauri IPC commands（含桌面端通知）
  src/config_file.rs      配置读写
src-tauri/tauri.conf.json 窗口、CSP、assetProtocol、打包目标
```

数据流：**UDP 发现 → PeerManager/DB → WS 发消息 → HTTP 分块上传/下载 → 前端渲染**。

三个入口的差异：桌面端（`desktop` feature）额外启动 Tauri 外壳与单实例插件；Web 端（`web` feature，`--no-default-features`）只有 Axum 服务；Android 走 `tauri android` 并叠加 SAF/Share Intent 双轨文件路径（`android_fd.rs`）。

## 3. 构建与测试

```bash
# 桌面端（本机架构）
cd src-tauri && cargo build --release --bin lanchat --features desktop

# Windows ARM64（本机实测通过，NSIS 与 MSI 两种格式均可产出）
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles msi

# Web 服务端
cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features

# Android
cd src-tauri && cargo tauri android build --target aarch64

# 质量门禁（截至 0.2.0-beta.1 全部为绿，2026-12-09 实测）
cargo fmt --check
cargo clippy --all-targets --features desktop -- -D warnings
cargo test --all-targets --features desktop
```

> ✅ **门禁现状（2026-12-09 实测）**：`fmt` 干净、`clippy --all-targets --features desktop -D warnings` 干净、`cargo test --all-targets --features desktop` **111 passed / 0 failed**。改动前先跑一遍确认基线，别把既有告警算成自己引入的。
> debug 构建在本机会因 `cl` `D8050` 在 `libsqlite3-sys` 处失败，加 `CARGO_PROFILE_DEV_DEBUG=0` 可绕过。

Windows 注意事项：

- `cargo tauri` 需要单独安装 `tauri-cli`（构建工具，不是业务依赖）。
- **NSIS 与 MSI 在本机 ARM64 上均实测通过**（NSIS 2.59 MiB、MSI 3.71 MiB，MSI SummaryInformation `Platform = Arm64`）。CI 默认发 NSIS；MSI 需要 WiX，首次构建会联网下载。
- 打包告警两条，暂不修改：`identifier` 以 `.app` 结尾（与 macOS bundle 后缀冲突）；bin 与 lib 同名 `lanchat` 导致 pdb 输出冲突（未来可能升级为硬错误）。
- 本机若出现 `schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS`，说明进程无网络凭据，联网命令（下载 NSIS 工具链等）需在具备网络凭据的环境执行。
- 运行时数据在 `%APPDATA%\lanchat\`（`config.json`、`*.db`），不在仓库内。

## 4. 代码规范

- Rust 2021，`cargo fmt` 默认风格。
- **请求处理路径禁止 `unwrap()`/`expect()`**：网络输入永远可能畸形。错误要转成合适的 HTTP 状态码或丢弃数据包。
- 日志用既有 `[模块]` 前缀风格，不打印密钥、token、完整路径、消息正文。
- 前端**禁止**把不可信数据拼进 `innerHTML` / `outerHTML` / `insertAdjacentHTML`；用 `textContent` 或 `createElement`。这条是 P0-7 的根因。
- 文件路径一律按 §5 处理，不要直接把用户/对端提供的字符串 `join` 到目录。
- 改动 `Cargo.toml` 依赖后必须重跑 `cargo audit`，并在 PR 里说明新增依赖的必要性。

## 5. 安全不变量（违反即视为回归）

1. **所有网络入口必须认证**：`/api/*`、`/ws`、UDP 心跳、文件请求都要能回答"这个请求是谁发的"。
2. **文件名必须净化**：只取 `Path::new(&name).file_name()`，拒绝绝对路径、`..`、`/`、`\`、NUL、Windows 保留名（`CON`、`NUL`、`COM1`…）。存储名由服务端生成 UUID，显示名单独入库。
3. **落盘路径必须前缀校验**：目标目录与最终路径都 `canonicalize` 后确认 `final_path.starts_with(root)`。
4. **不信任包内声明**：peer 地址以"已认证身份 + 来源地址"为准，不用 UDP 包里的端口做唯一定位。
5. **不启动外部命令处理不可信输入**：禁止 `powershell -ExecutionPolicy Bypass`、`cmd /c`、shell 拼接。
6. **密钥、口令、token 不入库、不入日志、不进版本控制。**
7. **新依赖必须过 `cargo audit`**，且不得引入未审查的第三方二进制。

## 6. 测试要求

修复每个 P0 时必须同时补对应回归用例，至少覆盖：

- 路径穿越：`..\..\x`、`C:\Windows\x`、`\\server\share\x`、`foo/../../x`、NUL 截断
- 伪造 peer：同 ID 不同源地址、同 ID 换公钥
- 未认证请求：所有 `/api/*` 与 `/ws` 无凭证时返回 401/403
- XSS：peer 名称为 `<img src=x onerror=alert(1)>` 时按文本渲染
- 传输：丢包重连、大文件、中断恢复

## 7. 发布

- 目标形态：**独立的 GitHub 公开仓库**，保留上游提交历史；**不向上游发 PR**。
- 构建：GitHub Actions 自动构建 Windows x64/ARM64、Linux、Android。
- 每个产物需附 SHA-256；发布密钥走 CI secret，不入库。

## 8. 禁止事项

- ❌ 提交 `*.db`、keystore、`config.json`、构建产物（`.gitignore` 已覆盖，别绕过）
- ❌ 关闭杀毒/EDR、加排除项、用 Bypass 绕过执行策略
- ❌ 在未完成 P0 修复的版本上做真实网络环境测试或对外分发
- ❌ 未经所有者授权擅自填写/更改 LICENSE 里的 Copyright 行，或把上游 cap153 代码的版权归为本项目所有（上游版权行从未被确认，不得编造；新增改动的署名见 `THIRD_PARTY_NOTICES.md`）
- ❌ `src/css/vscode.css` 的来源未核实前，不扩大其使用范围（见 `docs/P0_REVIEW.md` §6）

## 9. 已知未决问题

见 `docs/DEVELOPMENT_PLAN.md` §8「开放决策」。当前主要两项（许可证事项已于 2026-12-10 解决，不再是开放项）：

1. **是否保留 v1 心跳兼容**——`docs/DEVICE_AUTH_DESIGN.md` §4.4 的设计是"接受但标记 `unverified`、禁用于文件传输"；若可放弃与旧客户端互通，直接拒绝 v1 更简单。
2. **TLS 落地阶段**——现排在 S6（P0 止血之后）；若要求 P0 阶段即加密，S4/S5/S7 需整体后移。

许可证已解决：根目录 `LICENSE`（MIT，版权行 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖本项目新增改动），上游 cap153 代码版权与提交历史保留，见 `docs/LICENSE_STATUS.md` 与 `THIRD_PARTY_NOTICES.md`。

认证模型（每实例 Ed25519 身份 + TOFU + TLS 指纹 pinning）已在 `docs/DEVICE_AUTH_DESIGN.md` 选定，不再是开放项。
