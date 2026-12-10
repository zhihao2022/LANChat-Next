# LANChat P0 源码审查报告

**审查基线**：`95a645c`（`main`），工作区干净。  
**审查方式**：只读源码 + 依赖/环境核验；**未修改任何文件**，未执行漏洞利用，未做 ARM64 试构建。  
**结论**：当前版本不适合直接对外发布。没有发现后门或恶意代码，但**信任边界设计有系统性缺陷**：所有局域网对端和浏览器页面都被默认信任，HTTP/WS 控制面没有认证，文件名/路径直接落盘，UDP 身份可伪造，传输全程明文。

---

## 1. 架构与数据流

### 目录结构

```text
src/                        原生 HTML/CSS/JS 前端
  js/api.js                 桌面端走 Tauri invoke，Web 端走 HTTP
  js/ui.js / app.js         DOM 渲染、用户列表、聊天、文件 UI
src-tauri/src/
  main.rs                   Tauri 桌面入口
  lib.rs                    初始化 DB/PeerManager，启动 UDP 与 HTTP 服务
  server_main.rs            独立 Web 二进制 lanchat-web
  web_server.rs             Axum REST + WebSocket + 静态资源
  network/discovery.rs      UDP 广播/组播心跳
  network/messaging.rs      WS/TCP 文本消息 + HTTP 分块上传
  peers.rs                  内存 peer 表
  db.rs                     SQLite（sqlx）
  commands.rs               Tauri commands
  config_file.rs            config.json
src-tauri/capabilities/     Tauri 权限
src-tauri/gen/android/      Android 工程
```

### 核心数据流

1. **发现**：每 2 秒向广播/组播地址发送 `LANChat|ONLINE|id|name|port|mem`，接收端直接更新 peer 表（`discovery.rs:100-108`、`:193-208`）。
2. **文本消息**：发送端连接 `ws://peer:port/ws`，失败后回退 TCP 长度前缀 JSON（`messaging.rs:39`、`:68`、`:113`）。
3. **文件**：`file_offer` → `file_accept`/`file_request` → 分块 `POST /api/upload` → 写入下载目录 → 写 DB → WS 广播进度（`web_server.rs:892-946`、`:1291-1915`）。
4. **UI**：桌面端通过 `window.__TAURI__.core.invoke`；Web 端通过同源 HTTP/WS（`api.js:2-11`）。

**技术栈**：Rust 2021、Tauri 2.10.2、Axum 0.7、sqlx 0.8 + SQLite、tokio、tokio-tungstenite 0.24、reqwest 0.12、原生 JS（无打包器）。

---

## 2. P0：确认的高危问题

### P0-1 控制面完全无认证，且绑定 `0.0.0.0`

**证据**

- CORS 允许任意来源：`web_server.rs:95-100`
- 所有路由注册：`web_server.rs:102-140`
- 监听所有网卡：`web_server.rs:143`
- WebSocket 升级不校验 token/Origin：`web_server.rs:803-808`
- 任意 WS 连接都会收到全部广播：`web_server.rs:811-829`
- WS 消息的 `from_id`/`from_name` 直接取自 payload 并入库：`web_server.rs:1222-1234`、`:1277-1288`
- 桌面端也会启动该 HTTP 服务：`lib.rs:151-165`
- 唯一有认证的是 Android 媒体接口 `/api/media`（token + 回环 IP）：`web_server.rs:2609-2627`

**影响**

同一局域网内任何主机，或用户浏览器打开的 HTTP 页面，都可以：

- `GET /api/chat_history/<peer_id>` 读取聊天记录；
- `POST /api/update_settings` 修改下载目录、DB 路径、端口；
- `POST /api/delete_user` / `clear_chat_history` 删除数据；
- 连接 `/ws` 冒充任意 `from_id` 发消息、订阅所有人的消息；
- 触发文件请求/上传流程。

CORS `Any` 让浏览器可以读取响应；WS 没有 Origin 校验，浏览器跨站连接也不受 CORS 限制。**代码层确认；未做浏览器实测，混合内容策略因浏览器而异。**

**修复方向**

- 把“本机 UI 控制面”和“对等节点传输面”拆成两组路由/端口。
- 本机 UI 使用每次启动生成的随机 session token；桌面端通过 Tauri command 注入，Web 模式首次访问需配对码/PIN。
- 对等节点请求使用每安装实例的密钥签名；WS 首包认证并校验 Origin。
- 默认只监听回环，显式开启“允许局域网 Web 访问”后才绑定 `0.0.0.0`。

---

### P0-2 上传文件名路径穿越 → 任意文件写入

**证据**

- `file_name` 直接来自 multipart 文本字段：`web_server.rs:1324-1328`
- 直接拼下载目录：`web_server.rs:1431-1432`
- 冲突重命名时仍以攻击者文件名为基础：`web_server.rs:1582`
- 最终临时/目标路径：`web_server.rs:1664-1665`
- 以追加模式创建文件：`web_server.rs:1675-1678`
- 完成后 rename：`web_server.rs:1889-1902`

**关键点**：`PathBuf::join()` 遇到绝对路径会替换基路径；`..\` 可向上穿越。代码没有 `Path::file_name()`、没有拒绝路径分隔符、没有 canonicalize 后做前缀校验。

**影响**

未认证攻击者可写入任意“应用用户可写”的路径，内容完全可控。典型目标：

- Windows 启动目录、用户配置、IDE/终端配置；
- 覆盖应用自身配置/数据库；
- 写入 `.bat`/`.ps1`/`.lnk` 等，等待用户触发。

`file_offer` 的 `file_name` 也可被攻击者控制；若受害者开启自动下载，会走同一落盘路径（`web_server.rs:892-946`）。

**状态**：代码确认；建议在隔离环境用 `..\`、`C:\...`、UNC 路径做运行时验证。

**修复方向**

- 只取 `Path::new(&file_name).file_name()`，拒绝绝对路径、`..`、`/`、`\`、NUL、Windows 保留名。
- 存储名由服务端生成 UUID，显示名单独存 DB。
- canonicalize 下载根目录和最终路径，确认 `final_path.starts_with(root)`。
- 移除 `accept_file` 的任意 `save_path`，或限制在允许根目录内。

---

### P0-3 `/api/download/:file_id` 任意文件读取

**证据**

- 先按 DB 路径模糊匹配，失败后直接 `download_dir.join(&file_id)`：`web_server.rs:2083-2113`
- `fs::read` 整个文件并返回：`web_server.rs:2117`、`:2134-2140`

**影响**

未认证攻击者可读取应用用户可读的任意文件；也可读取 DB 中记录的所有已发送/已接收文件。`file_id` 是路径段，Windows 下 `\`、盘符、`..` 都可能参与路径拼接。

**状态**：代码确认；具体 URL 编码需运行时验证。

**修复方向**

- 文件 ID 改为不可猜测的 UUID，只通过 DB 映射到固定存储路径。
- 下载根目录 canonicalize + 前缀校验。
- 流式返回，不要 `fs::read` 全量入内存。
- 增加 Range、Content-Disposition 文件名转义。

---

### P0-4 未认证的 `start_send` / `file_request` 可外传本机文件

**证据**

- `POST /api/start_send` 接收任意 `sender_msg_id` + `receiver_addr`：`web_server.rs:350-419`
- 查询发送端记录：`db.rs:1244-1256`（`sender_id='me'`）
- 打开本地文件并上传到 `receiver_addr`：`web_server.rs:413-457`
- WS `file_request` 用 payload 里的 `from_id` 查 peer 地址并上传：`web_server.rs:954-972`、`:1140-1153`

**影响**

攻击者只需知道/枚举本机已发送文件的 `sender_msg_id`，把 `receiver_addr` 指向自己，就能让 LANChat 主动把文件 POST 过来。`file_request` 还可配合 UDP 伪造 peer 身份完成同样操作。

**状态**：代码确认；未做端到端利用。

**修复方向**

- `start_send`/`file_request` 必须绑定已认证 peer，校验文件所有权和会话。
- 不允许客户端指定 `receiver_addr`，只使用已认证连接的来源地址。
- 增加速率限制和请求幂等 ID。

---

### P0-5 UDP 心跳无签名 → peer 身份伪造/劫持

**证据**

- 心跳包字段直接解析：`discovery.rs:193-208`
- 用“源 IP + 包内声明端口”作为 peer 地址：`discovery.rs:202`
- 已存在 peer 直接覆盖 name/addr：`peers.rs:80-87`
- 同时写回 DB：`db.rs:751-777`

**影响**

任何 LAN 主机都可以发送 `LANChat|ONLINE|<victim_id>|...`，把 victim 的地址改成自己的地址，或抢注一个尚未上线的 ID。后果包括：

- 拦截发给 victim 的消息/文件；
- 冒充 victim 发消息；
- 让 `file_request` 把文件传到攻击者地址；
- 污染历史用户表。

**修复方向**

- 每安装实例生成 Ed25519 密钥；心跳包含公钥和对 `id|name|port|timestamp` 的签名。
- 首次见到 peer 时 TOFU 固定公钥；同 ID 换钥必须显式告警/拒绝。
- 校验时间戳窗口，缓存 nonce 防重放。
- 不要信任包内端口作为唯一定位依据；结合签名和来源地址。

---

### P0-6 传输全程明文

**证据**

- 文本 WS 使用 `ws://`：`messaging.rs:39`、`:113`
- TCP 回退无 TLS：`messaging.rs:68`
- UDP 心跳明文：`discovery.rs:100-108`
- HTTP 上传/下载明文：`web_server.rs:143`

**影响**

同网段被动嗅探即可读取聊天内容、文件名和文件内容；主动中间人可篡改消息/文件。结合无认证，攻击面进一步放大。

**修复方向**

- 用 rustls 做 TLS：每实例自签证书，发现包携带证书指纹，首次 TOFU 固定；客户端自定义证书校验器只接受已固定指纹。
- WS 改 `wss://`；文件上传/下载走 HTTPS。
- 或者采用 Noise 协议，但 TLS + pinning 更标准、易审计。

---

### P0-7 存储型 XSS（Web 模式可直接执行；桌面端为 HTML 注入）

**证据**

- 用户列表把 peer `name`/`addr` 插入 `innerHTML`：`ui.js:113-117`
- 分享对话框把 `name` 插入 `innerHTML`：`app.js:316-318`
- 二次确认弹窗把 `message` 插入 `innerHTML`：`ui.js:3474-3476`
- 用户管理面板把 `userName` 插入 `innerHTML`：`ui.js:3550-3555`
- Web 静态资源响应没有 CSP 头：`web_server.rs:630-643`
- 桌面 CSP 存在但未限制 `script-src 'unsafe-inline'`：`tauri.conf.json:21`

**影响**

peer 名称来自 UDP，攻击者可任意设置。Web 模式下没有 CSP，存储型 XSS 可直接执行；桌面端 CSP 会阻止内联事件处理器，但 HTML 注入仍可造成 UI 欺骗/钓鱼。结合 `withGlobalTauri: true`（`tauri.conf.json:9`）和过宽权限，XSS 可进一步调用 Tauri IPC。

**修复方向**

- 所有不可信数据改用 `textContent`/`createElement`，禁止模板字符串拼 `innerHTML`。
- Web 服务器为 HTML 响应加 CSP：`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws://...`。
- 收紧 Tauri CSP 和 asset protocol scope。
- 移除未使用的 `fs`/`shell` 权限。

---

## 3. P1：发布阻断/高风险问题

| 问题 | 证据 | 说明 |
|---|---|---|
| Windows 通知使用 PowerShell `-ExecutionPolicy Bypass` | `commands.rs:1789-1806` | 常见 AV/EDR 触发点；标题/正文虽做了单引号转义，但仍建议改用原生 Toast/通知插件。**不能假定 Defender 告警是误报**。 |
| Tauri 2.10.2 受 CVE-2026-42184 影响 | `Cargo.lock:5366` | GHSA-7gmj-67g7-phm9，影响 `>=2.0.0, <=2.11.0`，修复于 `2.11.1`；当前最新 `2.13.0`。 |
| rustls 0.23.40 受多个公告影响 | `Cargo.lock:4406` | 修复版本 `0.23.45`/`0.23.46`；当前最新 `0.23.48`。 |
| Tauri 权限过宽 | `default.json:12-19`、`:57-62`；`mobile.json:11-18`、`:68-71` | `fs:default` 本身只覆盖应用目录，但显式 `fs:allow-write-file`/`fs:allow-remove` + `fs:scope **` 组合后接近任意文件写/删。`shell:default` 实际只允许 `open` http(s)/tel/mailto，不是任意命令执行，但前端并未使用 fs/shell，建议全部移除。 |
| asset protocol 全盘可读 | `tauri.conf.json:20-25` | `assetProtocol.scope ["**"]` 允许 WebView 通过 asset 协议访问任意文件；应限制到下载目录。 |
| Android release key 硬编码密码 | `sign-apk.sh:21-29`、`:62-68` | `storepass android`/`keypass android`；虽然 keystore 未被 git 跟踪，但发布签名应使用 CI secret 和独立密钥。 |
| 无 LICENSE 文件 | 根目录无 `LICENSE`；`README.md:301-303`、`README_CN.md:303` 声称 MIT；`Cargo.toml:1-5` 无 license 字段 | 法律状态不明确；GitHub 也无法识别许可证。需补 MIT LICENSE、Cargo metadata、README 链接。 |
| 无 GitHub Actions | `.github/` 仅有 `FUNDING.yml`、`SPONSOR.md`、图片 | 没有 CI、依赖审计、构建/签名/发布流水线。 |
| 上传 body 无限制 + 分块全量入内存 | `web_server.rs:139`、`:1357-1363` | 未认证攻击者可发超大 body/分块造成内存/磁盘 DoS；应设上限并流式落盘。 |
| 下载全量读入内存 | `web_server.rs:2117` | 大文件 OOM；应流式返回。 |
| WS 广播泄露全部消息 | `web_server.rs:817-829` | 任何 WS 客户端都能收到所有会话消息，没有按用户隔离。 |
| `accept_file` 的 LIKE 通配 + 任意 `save_path` | `web_server.rs:1944`、`:1995-1996`；`db.rs:667-669` | `file_id=%` 可匹配任意 pending 文件；`save_path` 可把文件移动到任意目录。 |
| 主题 CSS 路径穿越 | `web_server.rs:2417-2424` | `theme_name` 拼进 `~/.config/lanchat/{name}.css`，可读任意 `.css` 文件；结合任意写可做 CSS 注入。 |
| 设置接口无校验 | `web_server.rs:219-253` | 可改下载目录、DB 路径、端口；DB 路径可指向攻击者可控文件。 |

**已确认的正面项**

- 未发现 SQL 注入：动态 `IN ({})` 使用生成的占位符（`db.rs:731-732`、`:838-841`）。
- Android `FdContentProvider`/FileProvider 均为 `exported="false"`（`AndroidManifest.xml:69`、`:80`）。
- 仓库未跟踪 keystore、数据库、APK 等敏感产物。
- 没有发现第三方二进制 blob 或远程安装脚本。
- 桌面端有 CSP（虽需收紧），文件传输有分块/流式设计（但接收端仍全量缓冲）。

---

## 4. P2：可靠性与维护性

| 问题 | 证据 | 建议 |
|---|---|---|
| 5 秒未收到心跳即离线，心跳间隔 2 秒 | `peers.rs:139-148`；`discovery.rs:162` | 丢 2 个包就离线，Wi-Fi 省电/组播丢失会频繁闪烁；改为 3 次未收到（6-10 秒）+ 抖动。 |
| 阻塞式 `recv_from` 跑在 async task 里 | `discovery.rs:188-189` | 用 `tokio::net::UdpSocket`，避免阻塞 runtime worker。 |
| 每 2 秒广播 260+ 地址 | `discovery.rs:49-68`、`:106-108` | 枚举网卡发子网定向广播，保留有限广播 + 组播；加随机抖动和退避。 |
| DB 无 WAL/busy_timeout/版本化迁移 | `db.rs:171`、`:174-207` | 并发读写易锁；`ALTER TABLE` 忽略错误不是可靠迁移；引入 `user_version` 迁移和 WAL。 |
| 桌面/Web 两套 `start_listening` | `discovery.rs:166+` 及 Web 版本 | 逻辑重复，容易行为漂移；抽公共实现。 |
| 无文件校验/断点续传 | 上传流程仅按 chunk 拼接 | 增加 SHA-256、大小校验、断点续传、启动清理 `.downloading`。 |
| README 配置路径描述不一致 | `README.md:133` 与 `:159` | Windows 实际是 `%APPDATA%\lanchat\config.json`；统一文档。 |
| 无速率/连接限制 | 全局 | 加每 IP/每 peer 限制，防 DoS。 |

---

## 5. Windows ARM64 可行性

**已核验的环境**

- Windows 11 ARM64，build 28000；
- `rustc 1.99.1`，host/target 均为 `aarch64-pc-windows-msvc`；
- VS 2026 Build Tools，MSVC 14.51 ARM64 host/target `cl.exe`/`link.exe`；
- Windows SDK 10.0.26100 ARM64 libs；
- WebView2 Runtime 158.0.4370.61 ARM64；
- Node v26.13.0 / npm 12.2.2。

**结论：环境层面可行，但尚未试构建，不能给 100% 结论。**（→ 已由 2026-12-07 实测取代，见本节末尾的「后续验证结果」。）

依据与风险：

- Tauri v2 官方文档支持 `cargo tauri build --target aarch64-pc-windows-msvc`。
- 当前 `Makefile` 只构建 x86_64：`Makefile:18-19`、`:26-27`；没有 ARM64 target。
- `bundle.targets: "all"`（`tauri.conf.json:28-30`）可能在 ARM64 上尝试 MSI。Tauri v1 文档明确“只有 NSIS 支持 ARM64”；v2 文档只给了 target 命令，没有承诺 MSI。建议先用 `--bundles nsis`，再验证 MSI。
- `cargo tauri` CLI 当前不在 PATH；需要安装 `tauri-cli`（构建工具，不是业务依赖）。
- 主要依赖风险：`libsqlite3-sys`（C 编译）、`clipboard-rs`（Windows API）、`native-tls`/schannel；需实际编译确认。
- 未执行 trial build，因此“可发布 ARM64 安装包”仍是**待验证**。

**建议的验证步骤**

1. 安装 `tauri-cli`（版本与 Tauri 2.x 匹配）。
2. `cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis`。
3. 在 ARM64 机器安装，验证：启动、WebView2、UDP 发现、文本、文件上传/下载、托盘/通知。
4. 若 MSI 失败，明确只发 NSIS；若依赖编译失败，记录具体 crate。

> **后续验证结果（2026-12-07，已实测）**：本节的"待验证"已全部落实。
> - `tauri-cli 2.13.0` 已安装；`cargo build --release --target aarch64-pc-windows-msvc --bin lanchat --features desktop` 通过（2m52s），`lanchat.exe` 7,677,440 B，PE `Machine=0xAA64`。
> - `--bundles nsis` 与 `--bundles msi` **均成功**：`LANChat_0.1.5_arm64-setup.exe`（2,711,862 B）、`LANChat_0.1.5_arm64_en-US.msi`（3,895,296 B，SummaryInformation 属性 7 = `Arm64;0`）。因此本节"v1 只有 NSIS 支持 ARM64"的顾虑在 v2 上不成立，WiX 3.14 工具链自动下载正常。
> - 构建过程中唯一的配置缺失是桌面端 `tauri` crate 缺 `protocol-asset` feature（`tauri.conf.json` 已开 `assetProtocol.enable`，前端 `ui.js:1091` 用了 `convertFileSrc`）；已在 `src-tauri/Cargo.toml` 补齐，属构建配置修复，未改业务逻辑。
> - 安装后的运行验证（启动、WebView2、UDP 发现、文本、文件收发、托盘/通知）**未执行**——按项目约束，P0 修复完成前不在真实网络环境中运行本应用。

---

## 6. License / CI / 供应链

**License**

- ~~根目录没有 `LICENSE`；README 声称 MIT。~~（**已解决 2026-12-10**：根目录 `LICENSE` 已落盘，MIT 正文 + `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖本项目新增改动；上游 cap153 代码版权与提交历史保留。详见 `docs/LICENSE_STATUS.md`、`THIRD_PARTY_NOTICES.md`。）
- ~~`Cargo.toml:1-5` 没有 `license`/`repository`。~~（已解决：`Cargo.toml` 已加 `license = "MIT"`。）
- ~~建议：补 MIT LICENSE（需确认版权人名称和年份）……~~（已解决，不再需要确认版权年份；上游版权行从未被确认，不得编造。）
- 潜在资产合规：`src/css/vscode.css` 看起来是 VS Code Dark+ 配色；如果复制自 VS Code，需保留 MIT 版权声明。图标看起来是 Tauri 默认图标，发布前确认来源。**未验证，仅提示。**

**CI**

- `.github/` 只有 FUNDING/SPONSOR，没有 workflows。
- 建议最小 CI：
  - PR：`cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test`、`cargo audit`、`cargo deny`（license/advisory）。
  - Release：tag 触发，Windows x64 + ARM64、Linux、Android；产物签名、SHA-256、SBOM。
  - Dependabot/Renovate 自动更新依赖。
  - Actions 固定 SHA、最小 `permissions`、PR 工作流不接触发布密钥。

**Android 签名**

- `sign-apk.sh` 自动生成 release keystore 并使用固定密码 `android`；这会让任何拿到 keystore 的人都能签恶意更新。
- 改为环境变量/CI secret；缺失时失败而不是自动生成；发布密钥离线保存并文档化轮换流程。

**Defender**

- 仓库中没有具体检测记录/样本，无法判断某次告警是否误报。
- 可确认的风险点：`powershell -ExecutionPolicy Bypass`、未签名 exe、NSIS 打包、自动生成的 Android release key。
- 建议：原生通知替代 PowerShell、代码签名（OV/EV）、向 Microsoft 提交样本、提供 SHA-256 与可复现构建说明。**不要在没有样本分析前假定是误报。**

---

## 7. 建议的分阶段计划（精简版）

### Phase 0 — 基线与护栏（0.5–1 天）

- 补 LICENSE、Cargo metadata、README 链接。
- 加 CI：fmt/clippy/test/audit/deny；Dependabot。
- 升级 `tauri >= 2.11.1`（建议 2.13.0）、`rustls >= 0.23.46`（建议 0.23.48）。
- 加 `SECURITY.md`：威胁模型、报告方式、支持版本。

**验收**：CI 绿；`cargo audit` 无已知高危；GitHub 识别 MIT。

### Phase 1 — P0 止血（3–5 天）

- **认证**：每安装实例 Ed25519 身份；UDP 心跳签名 + TOFU；HTTP/WS 请求签名；本机 UI session token；Web 模式配对码/PIN。
- **路径安全**：文件名净化、服务端生成存储名、canonicalize + 根目录前缀校验；移除任意 `save_path`；文件 ID 改 UUID。
- **关闭外传链**：`start_send`/`file_request` 绑定认证 peer 和文件所有权；禁止客户端指定 `receiver_addr`。
- **XSS/CSP**：全部改 `textContent`；Web 响应加 CSP；收紧 Tauri CSP/asset scope；移除未使用 `fs`/`shell` 权限。
- **通知**：移除 PowerShell Bypass，改原生通知。

**验收**：所有 `/api/*`、`/ws` 未认证返回 401/403；路径穿越测试全部拒绝；伪造 UDP peer 被拒绝；XSS payload 按文本渲染；`cargo audit` 干净。

### Phase 2 — 传输安全与可靠性（3–5 天）

- TLS/WSS：自签证书 + 指纹 pinning；文件传输 HTTPS。
- 心跳：3 次丢失才离线、抖动、异步 UDP、按网卡广播。
- 文件：SHA-256、断点续传、原子写、启动清理、幂等。
- DB：WAL、busy_timeout、版本化迁移。
- 限流/限 body/限连接。

**验收**：MITM 测试失败；模拟 30% 丢包不闪断；1 GiB 传输内存有界；从 v0.1.5 DB 可迁移。

### Phase 3 — 发布与 ARM64（1–2 天）

- GitHub Actions release matrix；Windows x64/ARM64、Linux、Android。
- 代码签名、校验和、SBOM；Android 密钥入 CI secret。
- ARM64 NSIS 构建与真机验证；决定是否支持 MSI。

### Phase 4 — 功能补齐（可选）

`plan/2026-06-30` 的未完成项：接收文件数量限制、多选转发、用户列表搜索、分享/转发用户搜索。安全项完成前不建议做。

---

## 8. `AGENTS.md` 草案目录

```markdown
# AGENTS.md

## 1. 项目概览
- LANChat 是什么、支持平台、核心能力
- 安全模型一句话：局域网对端默认不可信

## 2. 架构地图
- 目录树与模块职责
- 桌面端 / Web 端 / Android 的入口差异
- 数据流：发现 → 消息 → 文件 → UI

## 3. 构建与测试
- 桌面端、Web、Android、Windows x64/ARM64 命令
- 格式化、clippy、测试、audit
- 本地运行与端口/DB 路径

## 4. 代码规范
- Rust 2021、错误处理、禁止在请求路径 unwrap
- 日志格式与敏感信息
- 前端 DOM 安全（禁止 innerHTML 拼不可信数据）
- 文件路径处理规范

## 5. 安全不变量
- 所有网络入口必须认证/授权
- 文件名必须净化，最终路径必须前缀校验
- 不启动 PowerShell/外部命令处理不可信输入
- 密钥/密码不得入库
- 新依赖必须过 audit/deny

## 6. 测试要求
- 安全回归：路径穿越、伪造 peer、未认证请求、XSS
- 传输：丢包、重连、大文件、断点续传
- 平台：Windows x64/ARM64、Linux、Android

## 7. 发布
- CI、签名、校验和、SBOM
- 版本号与协议版本

## 8. 禁止事项
- 不提交 keystore/db/config/构建产物
- 不关闭安全软件/不加 Bypass
- 不引入未审查的第三方二进制
```

## 9. `docs/DEVELOPMENT_PLAN.md` 草案目录

```markdown
# Development Plan

## 1. 目标与非目标
## 2. 威胁模型
- 对手：同网段攻击者、恶意浏览器页面、被入侵 peer
- 资产：聊天记录、文件、本机路径、Tauri IPC
## 3. 里程碑
### P0 止血
- 认证、路径安全、外传链、XSS/CSP、通知
- 验收标准
### P1 传输安全
- TLS/pinning、心跳、文件完整性、DB
### P2 发布
- CI、签名、ARM64、SBOM
## 4. 协议变更
- 心跳 v2、HTTP 签名头、WS 首包认证
- 向后兼容策略
## 5. 测试计划
## 6. 风险与回滚
## 7. 开放决策
```

---

## 10. 需要你确认的 4 件事

1. **LICENSE 版权人/年份**：用 `MIT`，版权人写谁？（例如 `Copyright (c) 2026 cap153`）
2. **认证模型**：是否采用“Ed25519 身份 + TOFU + HTTP/WS 签名”（推荐，改动约 500 行）？还是先用“局域网共享口令”这种更轻但更弱的方案？
3. **加密放在哪一期**：P0 止血阶段就上 TLS/pinning，还是 Phase 2 再做？（我建议 Phase 2，但 P0 阶段必须明确“明文仅限可信 LAN”的警告。）
4. **是否现在写文件/做 ARM64 试构建**：当前是 Plan 模式，我不会改文件。你确认后切到 build mode，我可以：
   - 写 `docs/REVIEW-2026-12-07.md`、`AGENTS.md`、`docs/DEVELOPMENT_PLAN.md`；
   - 先做只读的 ARM64 试构建（安装 `tauri-cli`，不改业务源码）。

**当前状态**：未修改任何文件；工作区仍为 `95a645c` 干净状态。