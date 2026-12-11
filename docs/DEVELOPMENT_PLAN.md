# LANChat 开发计划

> 依据：`docs/P0_REVIEW.md`（P0 源码审查）。设备认证与传输加密的完整设计见 `docs/DEVICE_AUTH_DESIGN.md`。
>
> **本文档记录的顺序与验收标准是后续所有改动的准绳。** 未完成 S1–S6 之前，不得在真实网络环境分发或运行。

## 1. 目标与非目标

**目标**

1. 让"局域网内任何人/任何浏览器页面都能读写聊天记录、改设置、传任意文件"这件事不再成立。
2. 让消息与文件在传输过程中具备机密性与完整性。
3. 让项目成为可发布的独立 GitHub 公开仓库：有 LICENSE、有 CI、有 ARM64 产物、有依赖审计。

**非目标（本轮及近期）**

- 不做端到端加密（E2EE）与多设备密钥同步。
- 不做账号系统、服务器中转、跨网际互联。
- 不做特征新增（`plan/2026-06-30.md` 的功能项一律延后）。
- 不重写架构：在现有 Axum + Tauri 结构上修补，不引入新的应用框架。

## 2. 威胁模型

| 对手 | 能力 | 主要攻击面 |
|---|---|---|
| 同网段被动嗅探者 | 抓 UDP/HTTP/WS 明文 | P0-6：读取聊天内容、文件名、文件内容 |
| 同网段主动攻击者 | 任意伪造 UDP 包、直连 TCP/HTTP、发 WS | P0-5 身份伪造、P0-1 无认证控制面、P0-4 文件外传 |
| 恶意网页（用户浏览器打开） | 跨站请求、跨站 WS、DNS 重绑定 | P0-1（CORS `Any` + WS 无 Origin 校验）、P0-7 存储型 XSS |
| 被入侵/恶意 peer | 已完成发现与连接 | P0-4 用 `file_request` 拉取受害者文件、P0-3 任意文件读取 |
| 本机低权限进程 | 读应用数据目录 | 明文 DB、日志中的消息正文 |

**资产**：聊天记录（`*.db`）、收发文件、本机任意文件读写能力、Tauri IPC 权限。

**信任边界**：**UDP 包、WS 消息、HTTP 请求体、peer 名称、文件名全部视为攻击者可控。** 唯一可信的是本地密钥材料与本机 UI 的 session token。

## 3. 现状核实（本轮实测，非引用报告）

| 项 | 结论 | 证据 |
|---|---|---|
| 控制面无认证 | **确认** | `web_server.rs:96-99` `CorsLayer` 全 `Any`；`web_server.rs:143` 绑定 `0.0.0.0`；34 条 `.route()` 全部无鉴权中间件 |
| UDP 心跳明文可伪造 | **确认** | `discovery.rs:100-103` 拼 `LANChat\|ONLINE\|{id}\|{name}\|{port}\|{mem}`；`discovery.rs:191-202` 直接 `split('|')` 取值、以"源 IP + 包内端口"组地址 |
| 传输明文 | **确认** | `messaging.rs` 中 `ws://` 出现在 :39、:113、:170、:630、:681；裸 `TcpStream::connect` 在 :68、:145 |
| PowerShell Bypass 通知 | **确认** | `commands.rs:1798-1802` `powershell` + `-ExecutionPolicy Bypass` |
| 未认证 WS 广播 | **确认** | `web_server.rs:137` `/ws` 无前置校验 |
| Tauri 版本受公告影响 | **确认** | 见 §4 |

## 4. 依赖安全公告（OSV 实测，2026-12-07）

对 `src-tauri/Cargo.lock`（726 个包）全量查询 OSV；其中 **348 个包**进入 Windows ARM64 依赖图。下表只列 ARM64 图中实际存在的：

| 包 | 当前 | 修复版本 | 公告 | 处置 |
|---|---|---|---|---|
| `tauri` | 2.10.2 | **≥2.11.1**（建议 2.13.0） | GHSA-7gmj-67g7-phm9 / CVE-2026-42184，远程页面可调用 local-only IPC | **S0 必做** |
| `serde_json` | 1.0.149 | **≥1.0.157** | RUSTSEC-2026-0649（RawValue 跳过校验）、-0650（栈溢出） | S0 必做 |
| `url` | 2.5.8 | **≥2.5.9** | RUSTSEC-2026-0592，嵌套 `blob:` 导致 `Url::origin()` 栈溢出 | S0 必做 |
| `tokio` | 1.49.0 | **≥1.51.6**（或 ≥1.53.3） | RUSTSEC-2026-0386，`AsyncFd::new` 违反 I/O safety | S0 必做 |
| `anyhow` | 1.0.101 | **≥1.0.103** | RUSTSEC-2026-0190，`Error::downcast_mut()` 不健全 | S0 必做 |
| `cookie` | 0.18.1 | **≥0.18.3** | GHSA-8wcq-xq25-7fhm，fork 后 nonce 重复 | S0 必做 |
| `serde_with` | 3.16.1 | **≥3.21.0** | GHSA-7gcf-g7xr-8hxj，空 map/seq 序列化 panic | S0 必做 |
| `rand` | 0.8.5 | **≥0.8.6** | GHSA-cq8v-f236-94qc，自定义 logger 下不健全 | S0 必做 |
| `crossbeam-epoch` | 0.9.18 | **≥0.9.20** | RUSTSEC-2026-0204，无效指针解引用 | S1 顺带 |
| `event-listener` | 5.4.1 | **≥5.4.2** | RUSTSEC-2026-0221，`!Send` tag 跨线程 | S1 顺带 |
| `libsqlite3-sys` | 0.30.1 | **≥0.39.0** | RUSTSEC-2026-0459 / CVE-2026-119375（SQLite CVE） | **S0 必做**，需同步升 `sqlx` |
| `rustls` | 0.23.40 | **≥0.23.48** | RUSTSEC-2026-0285/0346/0348/0349（握手跨层、密钥泄露、解压放大、降级） | **S6 必做**（仅 Android 图，届时全平台切 rustls） |

**无修复版本、仅标记"停止维护"（记录，不再行动）**：`chrono 0.4.43`、`fxhash 0.2.1`、`pin-utils 0.1.0`、`unic-* 0.9.0`。均在间接依赖中，替换需上游动作。

**许可核查**：全图无 GPL/AGPL/SSPL。`r-efi 5.3.0` 为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later` 三选一（按 MIT/Apache 使用）；5 个 MPL-2.0 包（`cssparser`、`cssparser-macros`、`dtoa-short`、`option-ext`、`selectors`）为文件级弱 copyleft，静态链接合法，本项目仅链接使用、未修改其源码，故只需保留其许可证声明。其余为 MIT / Apache-2.0 / BSD / ISC / Zlib / Unicode-3.0。（2026-12-07 更正：MPL-2.0 是文件级弱 copyleft，允许修改并分发，仅要求被修改文件本身继续以 MPL-2.0 公开。原句「不得修改其源文件」有误。）详见 `docs/LICENSE_STATUS.md` §5。

## 5. 修复顺序

排序原则：**先做不依赖协议改动、能立刻止血的项；再做需要新协议与密钥基础设施的项。** 每一步都自带验收，可独立合入、独立回滚。

### S0 — 发布基线（1.5–2 天）

> **本轮实测的基线是三门禁全红**（见下表）。S0 的第一件事不是"加 CI"，而是"把代码改到能过门禁"，否则 CI 从第一天就是永久红色，等于没有门禁。
>
> | 门禁 | 当前状态 | 实测 |
> |---|---|---|
> | `cargo fmt --check` | ❌ 失败 | **191 处 diff 块**分布在 10 个文件：`web_server.rs`(65)、`commands.rs`(37)、`android_fd.rs`(33)、`db.rs`(23)、`messaging.rs`(12)、`main.rs`(9)、`discovery.rs`(5)、`config_file.rs`(4)、`server_main.rs`(2)、`models.rs`(1) |
> | `cargo clippy -- -D warnings` | ❌ 失败 | 19 条告警（`manual_clamp`、`too_many_arguments`×3、`manual_div_ceil`×2、`needless_return`×2、`useless_conversion`×2、`manual_strip`、`derivable_impls`、`new_without_default`、`manual_flatten`×2、`needless_borrows_for_generic_args`、`empty_line_after_outer_attr`、`double_ended_iterator_last`×2） |
> | `cargo test` | ⚠️ 空 | **全仓 0 个测试函数**，`cargo test` 只跑通 0 tests。§6 里"修复每个 P0 必须同时补回归用例"是从零开始。 |
>
> 另注：debug 构建在本机会因 `cl` 的 `D8050`（命令行过长无法写入调试记录）在编译 `libsqlite3-sys` 时失败，`CARGO_PROFILE_DEV_DEBUG=0` 可绕过——CI 也需要这个环境变量，或统一用 `--release` 跑 clippy。

- [ ] 消除 fmt/clippy 基线的红：`cargo fmt` 一次性格式化（纯格式，无逻辑变更，单独一个 commit 便于 review），clippy 告警逐条修或就地 `#[allow(...)]` 并注明理由。
- [ ] 依赖升级：§4 表中标记「S0 必做」的 8 项（`tauri`、`serde_json`、`url`、`tokio`、`anyhow`、`cookie`、`serde_with`、`rand`）+ `libsqlite3-sys`（随 `sqlx` 升级）。`rustls` 留到 S6。
- [ ] 建测试骨架：`src-tauri/tests/` 下至少让 S1 的路径用例有落处；`[dev-dependencies]` 补 `tempfile`。
- [ ] 加 `.github/workflows/ci.yml`：`fmt --check`、`clippy -D warnings`、`test`、`cargo audit`、`cargo deny`（licenses + advisories），env 设 `CARGO_PROFILE_DEV_DEBUG=0`。
- [ ] `Cargo.toml` 补 `license`、`repository`、`description`（`LICENSE` 已落盘，版权行 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，覆盖 LANChat-Next 新增改动；见 `docs/LICENSE_STATUS.md`）。
- [ ] 加 `SECURITY.md`：威胁模型摘要、漏洞报告渠道、支持版本。
- [ ] 加 Dependabot（`cargo` + `github-actions`）。

**验收**：`cargo fmt --check` 退出码 0；`cargo clippy --all-targets -- -D warnings` 退出码 0；`cargo test` 至少跑起 S1 的用例；CI 全绿；`cargo audit` 对 ARM64 图零高危；`cargo deny check licenses` 通过；GitHub 识别出许可证（LICENSE 就绪后）。

### S1 — 路径与文件系统止血（1–1.5 天）｜P0-2、P0-3、P1

不依赖认证，改完即消除"任意文件写/读"。

- [ ] 新增 `src/pathsafe.rs`：`sanitize_filename()` 只保留 `Path::file_name()`，拒绝绝对路径、`..`、`/`、`\`、NUL、`.`/`..`、Windows 保留名与尾随点/空格；`ensure_within(root, path)` 做 `canonicalize` + 前缀校验（root 本身也要 `canonicalize`，且用 `starts_with` 而非字符串比较）。
- [ ] 上传落盘（`web_server.rs:1324-1328`、`:1431-1432`、`:1582`、`:1664-1665`、`:1675-1678`、`:1889-1902`）：存储名改为服务端生成 UUID（`<uuid>.<ext>`，ext 白名单或固定），显示名只进 DB。
- [ ] 下载（`web_server.rs:2083-2113`、`:2117`）：`file_id` 只走 DB 精确匹配，删除"回退到 `download_dir.join(file_id)`"分支；根目录前缀校验；改流式返回（`tokio::fs::File` + `ReaderStream`），不再 `fs::read` 全量入内存。
- [ ] `accept_file`：`file_id` 去掉 LIKE 通配（`db.rs:667-669` 改精确匹配）；移除任意 `save_path`（`web_server.rs:1995-1996`），只允许存进下载目录。
- [ ] 主题 CSS（`web_server.rs:2417-2424`）：`theme_name` 按白名单匹配主题表，不拼路径。
- [ ] 上传体积上限 + 流式落盘（`web_server.rs:139`、`:1357-1363`），单请求上限可配置，默认 2 GiB。

**验收**（`cargo test` 中的回归用例，全部通过）：
- 上传文件名 `..\..\evil.txt`、`C:\Windows\evil.txt`、`\\srv\s\e.txt`、`foo/../../e.txt`、`a\0b`、`CON` → 全部被拒或落为 UUID 名，且最终路径 `starts_with(download_root)`。
- `GET /api/download/..%5C..%5Csecret` → 404，不触达文件系统。
- `file_id=%` → 不匹配任何 pending 文件。
- 1 GiB 上传：进程 RSS 峰值增长 < 64 MiB。

### S2 — 前端注入与控制面收敛（1 天）｜P0-7、P1

- [ ] 全部不可信数据改 `textContent`/`createElement`：`ui.js:113-117`、`app.js:316-318`、`ui.js:3474-3476`、`ui.js:3550-3555`（及全仓 `innerHTML` 审计）。
- [ ] Web 服务为 HTML 响应加 CSP 头（`web_server.rs:630-643`）：`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`。
- [ ] 收紧 Tauri CSP（`tauri.conf.json:21`）去掉 `'unsafe-inline'`；`assetProtocol.scope` 从 `["**"]` 收窄到下载目录。
- [ ] 移除未使用的 `fs`、`shell` 权限与 `fs:allow-write-file`/`fs:allow-remove`（`default.json:12-19`、`:57-62`、`mobile.json:11-18`、`:68-71`）；`withGlobalTauri` 评估关闭。
- [ ] 移除 PowerShell 通知（`commands.rs:1789-1806`），改用 Tauri 原生通知插件。

**验收**：peer 名称设为 `<img src=x onerror=alert(1)>` 时，用户列表/分享框/确认框/用户管理面板均按纯文本显示，无弹窗；浏览器响应头含 CSP 且无 `unsafe-inline` on `script-src`；`commands.rs` 中不再出现 `ExecutionPolicy`；Windows 通知可正常弹出。

### S3 — 身份基础设施（1–1.5 天）｜前置件，不改变现有行为

- [ ] 新增 `src/identity.rs`：首次启动生成 Ed25519 密钥对，落盘到应用数据目录（`identity.key`，权限收窄）；用 `rcgen` 生成自签证书（`identity.crt`，SAN 含本机 UUID）。
- [ ] `device_id` = `base32(SHA256(SubjectPublicKeyInfo DER))`，去 padding、32 字符分组展示（沿用 Syncthing 的可读性做法，但**哈希对象改为 SPKI 而非整张证书**——证书续期/重签不改变 device_id，见 `docs/DEVICE_AUTH_DESIGN.md` §2.1）。
- [ ] DB 迁移（配合 S0 的版本化迁移）：`peer_identity(peer_id PK, pubkey_fp BLOB, first_seen, last_seen, trust_state)`，`trust_state ∈ {tofu, trusted, revoked}`。
- [ ] 本机 UI session token：每次启动随机生成，桌面端经 Tauri command 注入前端，Web 模式走配对码/PIN。

**验收**：删除密钥文件后重启能重新生成且 `device_id` 变化；同密钥重签证书 `device_id` 不变；密钥文件不在仓库与日志中出现；token 不出现在 URL 里。

### S4 — 心跳签名与 TOFU（1.5 天）｜P0-5

依赖 S3。

- [ ] 心跳 v2：`LANChat2|<id>|<name>|<port>|<mem>|<ts>|<nonce>|<sig>`，`sig = Ed25519(id|name|port|mem|ts|nonce)`；本机广播统一用 v2。
- [ ] 接收端：校验签名 → 校验 `ts` 在 ±120 s 内 → nonce 缓存（LRU，10 min）防重放 → 首见 TOFU 固定公钥 → 同 `id` 换钥则标记 `revoked` 并告警，**不更新 peer 地址**。
- [ ] peer 地址只用"已验签的 `id` + 来源 IP + 包内端口"三者一致时才接受；`peers.rs:80-87` 的无条件覆盖改为条件更新。
- [ ] v1 包向后兼容：接受但标记 `unverified`，此类 peer **不得**用于文件传输。

**验收**：重放同一心跳包 → 被拒；伪造 `id` 的心跳 → 被拒且原 peer 地址不变；同 `id` 不同公钥 → 进 `revoked` 并写告警日志；正常 v2 心跳能双向发现。

### S5 — 控制面与对等面分离（1.5 天）｜P0-1 前半

- [ ] 拆两组路由：**UI 面**（`/`、`/api/get_*`、`/api/update_settings`、删除类）只绑 `127.0.0.1`，全部经 session token 校验；**对等面**（`/ws`、`/api/upload`、`/api/download`、`/api/offer_file`、`/api/start_send`、`/api/media`）绑 `0.0.0.0`。
- [ ] 默认只监听回环；"允许局域网 Web 访问"需显式开启，且开启时必须设置访问口令。
- [ ] 移除 CORS `Any`（`web_server.rs:96-99`），UI 面同源即可。
- [ ] WS 升级：校验 `Origin`（仅接受本机/已配对来源），首包必须是认证帧。

**验收**：`curl http://127.0.0.1:PORT/api/chat_history/x` 无 token → 401；`curl http://<LAN-IP>:PORT/api/update_settings` → 连接被拒（未开启 LAN Web）；浏览器从其他源发起的跨站 WS → 拒绝。

### S6 — TLS 与设备认证统一（2–3 天）｜P0-6、P0-1 后半

依赖 S3/S5。完整设计见 `docs/DEVICE_AUTH_DESIGN.md`。

- [ ] 全平台切 `rustls`（≥0.23.48），移除 `native-tls`/schannel 路径，客户端/服务端共用同一自签证书。
- [ ] 双向 TLS + 指纹 pinning：自定义 `ServerCertVerifier`/`ClientCertVerifier`，握手后比对 `SHA256(SPKI)` 是否等于该 `peer_id` 的已固定值；未固定则拒绝（除配对流程）。
- [ ] `ws://` → `wss://`（`messaging.rs:39`、`:113`、`:170`、`:630`、`:681`）；裸 `TcpStream` 回退（:68、:145）包一层 `tokio-rustls`。
- [ ] HTTP 上传/下载走 HTTPS。
- [ ] 配对流程：首次连接的 TOFU 需用户在 UI 确认指纹（显示 6–8 字符短指纹）。

**验收**：用 `openssl s_client` 或自建 MITM 代理替换证书 → 连接被拒并告警；未配对 peer 无法完成文件传输；`tcpdump` 抓包看不到聊天明文与文件名明文。

### S7 — 文件传输授权绑定（1 天）｜P0-4

依赖 S6（需要已认证 peer 身份与可信来源地址）。

- [ ] `start_send`（`web_server.rs:350-419`）删除 `receiver_addr` 入参，目标地址一律取自已认证 peer 记录。
- [ ] `start_send` / `file_request`（`web_server.rs:954-972`、`:1140-1153`）校验：请求者 ∈ 已认证 peer、`sender_msg_id` 属于本机会话、文件在下载根目录内。
- [ ] 加每 peer 速率限制与幂等请求 ID。

**验收**：攻击者指定 `receiver_addr` 指向自己 → 请求被拒；枚举 `sender_msg_id` 拉取他人文件 → 403；同一请求重放 → 幂等不重复上传。

### S8 — 可靠性收尾（2 天）｜P2

- [ ] 心跳：3 次丢失才离线（6–10 s）+ 抖动；`recv_from` 改 `tokio::net::UdpSocket`（`discovery.rs:188-189`、`:294`）。
- [ ] 广播：按网卡发子网定向广播 + 组播，加退避（`discovery.rs:49-68`、`:106-108`）。
- [ ] DB：WAL + `busy_timeout` + `user_version` 版本化迁移（`db.rs:171`、`:174-207`）。
- [ ] 文件：SHA-256 校验、断点续传、原子写、启动清理 `*.downloading`。
- [ ] 合并桌面/Web 两套 `start_listening`（`discovery.rs:166+`）。

**验收**：模拟 30% 丢包 60 s 内不掉线；1 GiB 传输 RSS 有界；从 v0.1.5 的 DB 能迁移且历史消息可读。

### S9 — 发布（1–2 天）

- [ ] GitHub Actions release matrix：Windows x64 + ARM64（NSIS + MSI）、Linux（deb + rpm）、Android（APK）。**不得** `origin` 指向上游，产物只发本仓库 Releases。
- [ ] 产物附 SHA-256、SBOM（`cargo cyclonedx`）；Android 签名密钥改 CI secret（`sign-apk.sh:21-29`、`:62-68` 的固定口令 `android` 必须移除）。
- [ ] ARM64 真机验证清单：启动、WebView2、UDP 发现、文本、文件上传/下载、托盘、通知。

**验收**：tag 触发后三平台产物齐全；每个产物有 SHA-256 与签名状态说明；`grep -r "storepass android" .` 无结果。

## 6. 已完成（本轮）

| 项 | 结果 |
|---|---|
| Windows ARM64 原生编译 | ✅ `cargo build --release --target aarch64-pc-windows-msvc --bin lanchat --features desktop`，2m52s，`lanchat.exe` 7,677,440 B，PE `Machine=0xAA64` |
| Windows ARM64 NSIS 安装包 | ✅ `LANChat_0.1.5_arm64-setup.exe`，2,711,862 B（2.59 MiB） |
| Windows ARM64 MSI 安装包 | ✅ `LANChat_0.1.5_arm64_en-US.msi`，3,895,296 B（3.71 MiB），MSI Summary `Template=Arm64;0` |
| `tauri-cli` | ✅ 官方 `tauri-cli 2.13.0`（`cargo-tauri-aarch64-pc-windows-msvc.zip`） |
| 依赖公告核验 | ✅ OSV 全量 726 包，见 §4 |
| 许可核查 | ✅ 无 GPL/AGPL，见 §4 |
| 质量门禁基线实测 | ⚠️ `fmt`/`clippy` 当前均为红、`cargo test` 0 个用例（详见 §5 S0 表）；本轮**未修改**这些告警，属业务代码格式化，按约束留到 S0 单独 commit 处理 |
| 构建配置修复 | `src-tauri/Cargo.toml` 桌面端 `tauri` features 补 `protocol-asset`（`tauri.conf.json` 开了 `assetProtocol.enable`，前端 `ui.js:1091` 调 `convertFileSrc`；该 feature 在 `tauri-2.10.2` 内 `#[cfg(feature = "protocol-asset")]` 门控 asset 协议实现，缺失时运行时 asset 加载失败） |
| `Makefile` | 新增 `windows-arm64`（NSIS）与 `windows-arm64-msi`（MSI）两个目标；原 `windows-desktop` 仍为 x86_64 `cargo xwin` |

**MSI 结论修正**：`docs/P0_REVIEW.md:291` 建议"先用 `--bundles nsis`，再验证 MSI"。实测 **ARM64 上 MSI 与 NSIS 均可正常构建**，WiX 3.14 工具链自动下载成功。可同时发布两种格式。

## 7. 仍需决策的构建问题

- `bundle.identifier = "com.lanchat.app"` 以 `.app` 结尾，Tauri 会警告与 macOS bundle 扩展名冲突。**暂不修改**：identifier 同时决定应用数据目录，改动会让现有用户的 `config.json` 与 DB 失联。若要改需配套一次性数据迁移。
- `src-tauri/Cargo.lock` 已被 git 跟踪（`.gitignore` 里的 `Cargo.lock` 条目是残留），对应用仓库而言这是正确状态，保持跟踪。

## 8. 开放决策（需项目所有者确认）

1. ~~**LICENSE 版权人**~~（**已解决，2026-12-10**）：上游 README 声明 MIT 但无具体版权行；根目录已新增 `LICENSE`（MIT，版权行 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖 LANChat-Next 新增改动），上游 cap153 代码版权与提交历史保留。详见 `docs/LICENSE_STATUS.md` 与 `THIRD_PARTY_NOTICES.md`。不再是发布阻断项。
2. ~~**认证模型**~~（**已选定并落地**）：采用"每安装实例 Ed25519 身份 + TOFU + TLS pinning"（见 `docs/DEVICE_AUTH_DESIGN.md`），S3–S7 已实现；beta.4 起文件传输要求用户确认（Trusted）后才放行。
3. ~~**TLS 落地阶段**~~（**已落地**）：TLS/mTLS + SPKI pinning 已于 S6 全平台落地，无明文回退。
4. ~~**是否保留 v1 心跳兼容**~~（**已决定不兼容**）：直接拒绝 v1 心跳，只与 v2 客户端互通（S4 落地）。
5. ~~**Android 是否一并修**~~（**已完成**）：Android 与桌面共用同一身份/TLS 层，双轨文件路径（`android_fd.rs` SAF/Share）已修复并经真机 + Windows ↔ Android 完整通信验证（2026-12-11）。

## 9. 风险与回滚

| 风险 | 缓解 |
|---|---|
| TLS 改造导致与旧版本互不通信 | 协议版本协商，v1 明文仅用于发"请升级"提示；分阶段发布 |
| 身份密钥丢失导致 device_id 变更 | 密钥文件备份提示；`revoked` 状态可手工重置 |
| `sqlx` 升级牵连 `libsqlite3-sys` 迁移 | S0 单独一个 PR，先跑通 migrate/回滚脚本再合入 |
| 收紧 CSP 破坏现有前端 | S2 先加 `Content-Security-Policy-Report-Only` 观察一轮 |
| ARM64 只在单机验证 | S9 的中心是 CI 矩阵 + 真机清单，不依赖单机结论 |

**回滚**：每步独立 PR，S3 起的改动全部 feature flag 包裹，默认关闭；flag 名统一 `LANCHAT_SECURE_V2`。
