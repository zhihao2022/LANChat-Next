# LANChat 开发进度

> 本文件用于跨会话/跨 Agent 恢复任务。每次完成主要模块后更新。
> 最后更新：2026-12-08（S9 收尾完成，本地可用版本已就绪）。

## 当前阶段

**阶段：S0–S9 全部完成。本地开发/验证版本可用；公开发布仍被 LICENSE 版权人、代码签名、CI 首次联网构建三项人工事项阻断（不影响本地使用）。**

## 计划总览（可自主调整顺序）

| 步骤 | 内容 | 状态 |
|---|---|---|
| S0 | 质量门禁基线（fmt/clippy 清零、测试从 0 补起） | 已完成 |
| S1 | 路径穿越 / 任意文件读写 / 未授权外传 | 已完成（dd4b0ef） |
| S2 | XSS、CSP、Tauri IPC 权限、移除 PowerShell | 已完成（6fb8df1） |
| S3 | Ed25519 身份基础设施 + TOFU 信任表 | 已完成（4dab07e、7dcbae2） |
| S4 | 心跳 v2 验签、防重放、接入真实发现循环、移除明文回退 | 已完成（9cbd2fd、d22ba37） |
| S5 | 控制面与对等面分离 + 认证授权 | 已完成（6c511f4） |
| S6 | TLS（rustls mTLS + 指纹 pinning + HTTPS/WSS） | 已完成（ab15ef6） |
| S7 | 文件传输授权绑定 | 已完成（3bd4918） |
| S8 | 可靠性（发现/心跳/大文件/DB） | 已完成（710b248） |
| S9 | 构建、CI、发布准备 | 已完成（build.yml/release.yml/android.yml 三平台矩阵+SBOM+SHA-256、RELEASE_VERIFICATION.md、登录口令入口修复+回归测试；未发布，待 LICENSE 版权人确认） |

## 已完成

- **S9（收尾，本会话）**：`build.yml` / `release.yml` 三平台矩阵（Win x64+ARM64 NSIS+MSI、Linux deb+rpm）加入 CycloneDX SBOM（`cargo-cyclonedx`）与 SHA-256 校验和；新建 `android.yml`（独立 job、`continue-on-error: true`、keystore 走 secret、sign-apk.sh 从环境变量读口令，已修复 secrets 不能在 step `if` 直接引用的问题）；新建 `docs/RELEASE_VERIFICATION.md`（发布前阻断项 + Windows ARM64 真机 11 项 + x64/Linux/Android 验证 + 产物完整性）。**修复 `/api/login` 口令校验死代码**（`web_server.rs:328` 原 `expected.is_empty() || !constant_time_eq(expected, "")` 恒为真导致口令永不校验），抽出纯函数 `is_password_authorized`（回环免登录、远程须配置非空口令并恒定时间匹配），加回归测试 `login_password_is_enforced_for_remote_access`。测试 **111 passed** / fmt 干净 / clippy 干净（desktop + web 双配置）。ARM64 NSIS 重编通过（2.87 MiB，PE Machine=0xAA64）；x64 目标因本机网络凭据受限无法 rustup 安装，留给 CI；MSI 重建因 Windows Installer 服务不可达失败（此前会话已成功产出，环境性）。
- **S8（710b248，本会话）**：`peers.rs` 新增 3-strike 心跳容错（HEARTBEAT_PERIOD=2s / MISSED_LIMIT=3 / OFFLINE_TIMEOUT=6s，`missed_beats` 不序列化给前端，`mark_heartbeat` 清零，`tick_heartbeats` 每 2s 累加、静默≥6s 才离线）；`network/discovery.rs` 新增 `broadcast_backoff`（0→0/1→250ms/2→500ms/3→1s/≥4→2s）、`announce_delay`（只提前不延后）、按子网定向广播 + 组播 + 热点兜底、首次立即失败退避重试，桌面/Web 已是一套通用 `start_listening`（2s ticker 调 `tick_heartbeats`、离线写 DB 后移除内存 peer），心跳验签 + TOFU + 地址策略 + TLS pin 后再 `mark_heartbeat`（抖动不误判掉线）；`db.rs` 加 WAL + busy_timeout=5000 + `user_version` 版本化迁移（幂等，保留 v0.1.5 历史消息，2 单测）；新建 `file_integrity.rs`（流式 SHA-256 校验 / `cleanup_downloading_files`，5 单测），`web_server.rs` 文件传输原子写（drop writer→校验→Windows 先删旧文件再 rename）、断点续传（服务端回报 received、客户端 seek 重发）、`*.downloading` 启动清理（覆盖桌面/Web 双入口）。测试 **110 passed** / fmt 干净 / clippy 干净（desktop + web 双配置）。
- **S7（3bd4918，本会话）**：`tls_proxy.rs` 在 mTLS 握手后从叶证书派生可信 DID 并以请求头 `x-lanchat-peer-did` 注入（剥掉客户端自带同名头，防伪造）；新增 `file_auth.rs`（`did_from_headers` / `authorize` / `claim_once` / 每 peer 10s/30 次限速 / 幂等去重），`db.rs` 新增 `get_sender_file_by_msg_id_for_peer`（按 receiver_id 过滤）。`start_send_http` 删除 `receiver_addr` 入参，目标地址改从已认证 peer 记录查，文件记录要求 `receiver_id == 已认证 DID`（枚举他人 msg_id → 403），加信任表/限速/幂等门禁；`upload_file_http` 发送者身份改取可信 DID（不再信任 multipart 的 `peer_id`），加撤销/换钥门禁；WS `file_request` 校验 `from_id` 合法格式 + 幂等 + 文件归属 receiver_id。新增 DID 头门禁回归测试（缺失/空/伪造/非法格式拒绝）。测试 **96 passed** / fmt 干净 / clippy 干净（desktop + web 双配置）。
- **S6（ab15ef6，本会话）**：新增 `tls.rs`（rustls 0.23 全平台，SPKI SHA256=base32 指纹 pin 表；自定义 `PeerServerVerifier` 握手期比对 leaf 证书 SPKI 与已学 pin，不符即拒、拒绝中间证书链；`PeerClientVerifier` 强制 mTLS，只接受 SAN 带 `lanchat://` 的 Ed25519 叶证书；握手签名 `verify_strict`；`make_server_config`/`make_client_config` 统一 ALPN `lanchat/2`）；新增 `tls_proxy.rs`（`0.0.0.0:port+1` 终止 mTLS 后转发到内部 `127.0.0.1:port+2` 的对等面 axum）。三入口统一心跳/广播端口为 `port+1`（与 mTLS 入口同号）。`messaging.rs` / `commands.rs` / `web_server.rs` 全部 `ws://`→`wss_connect`、`http://`→`https_client_for/https_url`，删除明文 TCP 回退路径；控制面只绑回环。9 项 tls 单测（含 MITM 证书不一致被拒、非 lanchat 证书被拒、中间证书链被拒）。测试 **89 passed** / fmt 干净 / clippy 干净（desktop + web 双配置）。
- **S5（6c511f4）**：`auth.rs` 新增 WS 签名认证帧（`build_ws_auth` / `verify_ws_auth` / `bind_identity` / 会话令牌 / 常量时间比较，4 单测）；`web_server.rs` 路由拆三段（public / UI / peer），UI 面 middleware 强制「回环或显式开启 LAN Web」+ 会话 Cookie（`HttpOnly; SameSite=Strict`），移除 CORS `Any`，`/api/login` 走口令下发 Cookie；WS 升级校验 `Origin` 必须与 `Host` 同源，首帧必须签名认证帧，业务帧 `from_id` 用已认证身份覆盖（防冒充）；`send_json_via_ws` 先发认证帧再发业务帧（进程级 `identity::global()` 单例，三入口启动注入）；补 3 项 S5 回归测试。测试 80 passed / fmt 干净 / clippy 干净（desktop + web 双配置 check 通过）。
- **S4（d22ba37，本会话）**：`discovery.rs` 合并桌面/Web 两套发现循环为单一 `handle_heartbeat`：验签（`heartbeat::parse_and_verify`）→ TOFU 写表（`trust::observe`，同 id 换钥/撤销直接拒）→ 地址采纳策略（已有连接忽略包内端口，防重放劫持）→ 入库 → 必要时应答（reply 标记被签名覆盖，不会对答风暴）。三入口（main.rs / lib.rs / server_main.rs）统一构造 `Arc<Identity>` 并注入；移除 v1 明文发现路径。修复 web feature 下 `resend_pending_messages` 缺参编译错误。`identity.rs` 抽出 `spki_sha256_of_public_key`；`trust.rs` 新增 `ObserveOutcome::trust_state/allows_connection`。新增 `#[allow(clippy::too_many_arguments)]` 于 `handle_heartbeat`。
- **S4 前置（9cbd2fd）**：UDP 心跳 v2 签名报文与防重放（nonce 缓存、时间窗口、公钥与 device_id 绑定）。
- **S3**：`identity.rs`（4dab07e，Ed25519 身份 + 自签证书 + SPKI 指纹一致性测试）、`trust.rs`（7dcbae2，TOFU 状态机 + 换钥即撤销）。
- **S2**（6fb8df1）：收窄 Tauri 能力面与 CSP，移除 PowerShell 通知。
- **S1**（dd4b0ef）：路径穿越、任意文件读写止血。
- **S0**：`cargo fmt` 全仓格式化（b9d6a17）、`clippy --all-targets -- -D warnings` 清零（d32f4f0）。
- 文档：README.md 重写（安全状态声明 + 来源致谢 + 许可证现状）、`docs/BUILD.md`、`docs/LICENSE_STATUS.md`、`docs/DEVELOPMENT_PLAN.md`（MPL-2.0 表述更正）、`.github/workflows/{build,release}.yml`（含发布阻断声明）。
- Windows ARM64 构建验证通过（NSIS + MSI，早期会话）。

## 关键技术决策

1. **允许与旧版协议不兼容**：不保留不安全接口，不做 v1 心跳兼容，直接拒绝 `LANChat v1`。
2. **device_id = base32(SHA-256(SPKI DER))**，去 padding（52 位大写 base32），与 Syncthing 整证书哈希不同；重签证书不变、换密钥必变。
3. **禁止明文回退**：TLS 是唯一传输方式，不做 `ws://` 回退（S6 落地）。
4. **未知设备不自动信任**：TOFU 记录但需用户确认才能传文件；换公钥即 revoked 永久拒绝。
5. **格式化单独提交**，不与业务改动混合。
6. **认证模型**：每实例 Ed25519 身份 + TOFU + TLS 指纹 pinning（见 docs/DEVICE_AUTH_DESIGN.md），非开放项。
7. **三入口共用发现实现**：桌面（`main.rs`/`lib.rs`）与 Web（`server_main.rs`）通过 feature gate 的 `app` 参数复用 `handle_heartbeat`，避免改一处漏一处。

## 实际测试结果（真实执行）

- `cargo check --all-targets`（desktop）：通过。
- `cargo check --no-default-features --features web --bin lanchat-web`：通过。
- `cargo test --all-targets --features desktop`：**110 passed; 0 failed**（identity / trust / heartbeat / pathsafe / auth / web_server / tls / tls_proxy / file_auth / file_integrity / peers / discovery 等模块回归用例）。
- `cargo fmt --check`：干净。
- `cargo clippy --all-targets -- -D warnings`：干净（desktop + web 双配置，`--no-default-features --features web`）。
- `cargo check --all-targets`（desktop）：通过；`cargo check --all-targets --no-default-features --features web`：通过。

## Git 提交记录（本轮会话之前 + 本轮）

- 710b248 feat(reliability): S8 心跳容错/广播退避/DB WAL 迁移/文件完整性（本会话）
- 8356385 docs: 更新安全状态说明（S0~S7 完成）+ Android 签名口令说明（本会话）
- 3a8512b chore(release): S9 Android 签名口令改环境变量 + 更新发布检查清单（本会话）
- 3bd4918 feat(security): S7 文件传输授权绑定（mTLS DID + 信任门禁 + 幂等/限速）（本会话）
- ab15ef6 feat(security): S6 rustls mTLS + SPKI pinning + HTTPS/WSS（本会话）
- 6c511f4 feat(security): S5 控制面与对等面分离 + WS 签名认证
- d22ba37 feat(security): S4 心跳 v2 接入真实发现循环，移除明文回退（本会话）
- 9cbd2fd feat(heartbeat): UDP 心跳 v2 签名报文与防重放
- 7dcbae2 feat(trust): TOFU 对端身份表与换钥即撤销状态机
- 4dab07e feat(identity): 新增 Ed25519 设备身份与自签证书模块
- 6fb8df1 fix(security): P0-1/P0-7 收窄 Tauri 能力面与 CSP，移除 PowerShell 通知
- dd4b0ef fix(security): P0-2/P0-3 路径穿越与任意文件读写止血
- d32f4f0 fix(clippy): 消除 clippy 19 条告警
- b9d6a17 style: cargo fmt 全仓格式化
- 48934bd chore: 补充 AGENTS.md 与开发文档，修复 ARM64 构建配置
- origin/main = 95a645c（禁止 push）

## 恢复执行所需信息

- 工作目录：`C:\Users\zhiha\Desktop\workspace\LANChat`
- **重要环境坑**：`clang.exe` 在 `C:\Program Files\LLVM\bin\` 但不在 PATH，每条 cargo 命令前须 `$env:PATH = "C:\Program Files\LLVM\bin;$env:PATH"`，否则 libsqlite3-sys 的 cc-rs 报 `failed to find tool "clang"`。
- debug 构建需 `$env:CARGO_PROFILE_DEV_DEBUG = "0"`（否则 `cl` D8050 失败）。
- 构建：`cd src-tauri && cargo build --release --bin lanchat --features desktop`
- Web：`cd src-tauri && cargo build --release --bin lanchat-web --features web --no-default-features`
- ARM64：`cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis`
- 质量门禁现况：fmt 干净 / clippy 干净（desktop + web 双配置）/ test 111 passed（不再是基线 191 diff / 19 告警 / 0 用例）。
- **下一步恢复点**：本地开发已完备，仅剩公开分发前的人工事项（见 docs/RELEASE_VERIFICATION.md 与 release.yml 顶部）：① 确认 LICENSE 版权人并补 LICENSE 文件；② 重跑 `cargo audit`（S6 改了 Cargo.toml：x509-parser 提为正式依赖、reqwest 切 rustls-tls）；③ 配置 CI secret（ANDROID_KEYSTORE_B64/ANDROID_STOREPASS/ANDROID_KEYPASS/ANDROID_KEY_ALIAS）并首次在 GitHub Actions 上跑通 Win x64 / Linux / Android 交叉构建；④ Windows 代码签名证书（SmartScreen）。上述均不影响本地构建与使用。
- **已知限制（web 模式）**：浏览器无法提供 mTLS 客户端证书，`src/js/api.js` 中 `http://` 直连 peer 口（api.js:528/582/998/1011）在 S6 后不可用；桌面端走 Tauri IPC/WS 后端 HTTPS 路径正常。`apiRequestFile`（api.js:1008）当前无调用点。

## 开放决策（来自 AGENTS.md / DEVELOPMENT_PLAN.md）

1. LICENSE 版权人未确认——`docs/LICENSE_STATUS.md` 已核查，**不得**代填 Copyright，公开发布阻断项，不影响本地开发。
2. v1 心跳兼容——已决定不兼容（S4 已落实）。
3. TLS 落地阶段——当前排 S6（P0 止血之后）。

## 变更记录

- 2026-12-07：初始化本文档，开始 S1。
- 2026-12-08：更新至 S4 完成（d22ba37），记录测试 73 passed / fmt+clippy 干净、三入口集成、环境坑与 S5 恢复点。
- 2026-12-08：更新至 S5 完成（6c511f4），记录测试 80 passed / fmt+clippy 干净 / 双配置 check 通过、S6 恢复点。
- 2026-12-08：更新至 S6 完成（本会话），记录测试 89 passed / fmt+clippy 干净（双配置）、S7 恢复点。
- 2026-12-08：更新至 S7 完成（3bd4918），记录测试 96 passed / fmt+clippy 干净（双配置）、S8 恢复点与 web 模式 mTLS 限制。
- 2026-12-08：更新至 S8 完成（710b248），记录测试 110 passed / fmt+clippy 干净（双配置）、S9 恢复点。
- 2026-12-08：更新至 S9 收尾完成（6db3512），记录测试 111 passed / fmt+clippy 干净（双配置）、CI 三平台矩阵 + SBOM + SHA-256、Android 工作流、登录口令入口修复；本地版本可用，公开分发待人工事项。
