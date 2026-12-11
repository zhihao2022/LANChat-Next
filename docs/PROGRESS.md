# LANChat 开发进度

> 本文件用于跨会话/跨 Agent 恢复任务。每次完成主要模块后更新。
> 最后更新：2026-12-11（Android 文件操作闪退修复：tao ≥0.37 把 ndk_context 上下文从 Activity 改为 Application，Rust 侧对它调用 MainActivity 专属方法抛 NoSuchMethodError 且未清 pending exception，毒化 JNIEnv 线程后 ART abort；已改为 Kotlin 注册 Activity GlobalRef + JNI 异常清理，2026-12-11 经维护者真机测试通过，并以该修复替换 v0.2.0-beta.3 发布资产。此前 2026-12-10：许可证事项已解决：根目录 `LICENSE` 落盘，MIT 正文 + `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，上游 cap153 归属保留；不再是发布阻断项。此前 2026-12-09：MIT 授权证据归档 + 第三方声明进入发布包 + CI 门槛复核；S8 SHA 双重哈希修复与文件字节隔离测试）。

## 当前阶段

**阶段：S0–S9 全部完成；完成品牌统一（LANChat-Next / 0.2.0-beta.4 / com.lanchat.next）、Web 模式不安全功能禁用、CI 精简为 Windows x64+ARM64 NSIS、两实例隔离端到端验证。本地可用版本已产出 ARM64 NSIS 安装包。许可证事项已解决（`LICENSE` 已落盘，见 `docs/LICENSE_STATUS.md`），不再是发布阻断项。2026-12-10 新增 Android 启动闪退修复 + x86_64 模拟器运行门禁（见 `.github/workflows/android-emulator.yml`）。2026-12-11 完成最终独立安全审查 + Android 签名密钥轮换 + 升版 beta.4（见下「最终独立安全审查」节）；Windows ↔ Android 真机完整通信已由维护者验证，不再是待办。**

### 2026-12-11 本会话进展

- **【Android 文件操作点击即闪退修复】** 症状：点上传（SAF）按钮、点已接收文件、分享等任何文件操作都闪退。根因链：`b6a88cf` 把 Tauri 升到 2.13（tao 0.38）后，tao 初始化 `ndk_context` 时传入 `getApplicationContext()` 的 GlobalRef（tao ≤0.34 传的是 Activity 本身），但 `android_fd.rs::trigger_saf_picker_jni` 与 `commands.rs` 的 `open_file_in_android`/`share_file_to_other_app` 仍把 `ctx.context()` 当 MainActivity 调用 `launchSafFilePicker`/`openFile`/`shareFile` → Application 无此方法抛 `NoSuchMethodError`；jni 0.21 返回 Err 时不清除 pending exception，残留异常毒化 Tokio 线程的 JNIEnv，ART 在下一次 JNI 调用时 abort。修复：① Kotlin `MainActivity` 在 onCreate/onResume 回调新增 JNI `nativeRegisterActivity`（onDestroy 注销），Rust 注册表保存 GlobalRef；② 新增 `android_fd::call_activity_method` 统一经注册表调用、调用前后 describe+clear 异常，注册表为空则直接 Err 而不再误调；③ `open_file_in_android` 补 `fd:{msg_id}` → FdContentProvider URI 转换（此前已发送文件点了静默无反应）；④ SAF `launch` 与 `query_content_uri_info` 的异常一并捕获/清除。仅需 Context 的调用（getContentResolver 等）保持不变（ApplicationContext 同样适用）。验证：`cargo fmt --check` 干净、宿主机 `cargo check --features desktop` 通过；本机无 Android SDK/NDK，Android target 类型检查未跑（jni API 已逐项对照 0.21.1 源码核对），GitHub Actions Android Build run 48697118322 以该提交构建成功；**2026-12-11 维护者真机测试通过，已按 RELEASE_VERIFICATION 的 SAF/分享用例验证文件操作恢复，并以修复后的构建替换 v0.2.0-beta.3 发布资产**。发布门禁模拟器冒烟在重启窗口连续两次被 GMS FontsProvider 连带 kill（logcat 实锤，非应用崩溃），且原 `-t 300` 尾窗被 ~1200 行/秒的日志洪泛在判定前冲过签名行，改为全量 dump 后按已消失 pid 精确匹配 kill 行（`scripts/android-emulator-smoke.sh::gms_fonts_kill_found`）。

### 2026-12-11 最终独立安全审查与发布收尾（beta.4）

- **Android 签名密钥轮换（高优先级）**：核查确认 beta.2/beta.3 的签名证书（SHA-256 `e50d52e0…bb9d`）即一次性工作流经**公开仓库 Actions Artifact**（保留 1 天、两次运行 run 48350242521/48358465624）中转的密钥，窗口内可被任意 GitHub 登录用户下载，无法排除泄露。处置：本机离线生成新密钥（证书 SHA-256 `0473ad75…a4ba`，别名 `lanchat`）→ `gh secret set` 覆盖四项 Secrets（2026-12-11T04:54:47Z）→ 删除 `generate-android-key.yml`；轮换史、离线备份与恢复步骤见 `docs/ANDROID_SIGNING.md`（备份目录在仓库外，含 `BACKUP_INSTRUCTIONS.txt`）。影响：beta.4 无法覆盖安装 beta.1–beta.3，须先卸载（本地身份/记录丢失），Release 说明已告知。本地残留核查：工作区与 Git 历史无 keystore/signing 文件，Artifact 已过期删除。
- **CI 模拟器门禁根因与修复**：Release run 48706525490 失败经产物证据定性为环境问题——进程存活 45s、`Displayed com.lanchat.next/.MainActivity +4s90ms`、截图中 UI 已渲染，但启动抢焦点瞬间 Pixel Launcher 输入分发超时 ANR，系统模态对话框使 uiautomator 只返回 `package=android` 顶层层级。修复：`scripts/android-emulator-smoke.sh` 新增 `dismiss_system_anr`（仅当文案指向非本应用时点「Wait」，指向 LANChat 时保持原样），断言不放宽；致命模式新增本应用自身 `ANR in com.lanchat.next`；`release.yml` 补齐 Rust 回归门禁（fmt/clippy/test，此前仅在 build.yml），Android 工作流加 Gradle 缓存。
- **独立安全审查修复（均经源码核对）**：① TLS pin fail-open → fail-closed（`tls.rs` 无 pin 拒握手）+ 启动时按持久化 peer 地址种子化 pin（`peers.rs::load_from_db`）+ 证书有效期/KeyUsage 校验 + ALPN 协商后核对；② TOFU 文件门禁名存实亡（`allows_file_transfer` 无生产调用、`mark_trusted` 无确认路径，前端无入口）→ 全链路改查 Trusted（authorize/upload/WS offer 自动接受/file_request/accept_file/出站 send 命令）并补齐确认闭环：`get_peer_trust`/`confirm_peer_trust` 命令与 `/api/peer_trust`、`/api/confirm_peer`、聊天头部指纹徽章与确认弹窗、粘贴发送前确认；③ TLS 代理仅重写首请求、keep-alive 第二请求可伪造 DID 头 + 本机直连内部端口裸头冒充 → 代理签名 DID 头（HMAC+时间戳+随机数，进程内密钥）且对等面只认签名，附超时/并发上限/ALPN 核对；④ WS 认证帧可跨端重放（未与 TLS 身份绑定）+ 未认证先订阅广播 → 服务端强制认证 DID 等于签名头 DID、对等连接永不订阅 UI 广播、`from_name` 按已认证 DID 反查覆盖；⑤ 上传跨发送者劫持 + 秒传免哈希 + 未声明 sha256 宽松放行 → 下载中查询按 (sender_id, sender_msg_id) 三重绑定、秒传须验哈希、收尾强制 sha256、`authorize` 地址解析 IpAddr→SocketAddr 修复（此前 start_send 恒失败的假门禁）；⑥ 请求路径 panic 面（`web_server.rs:1991` 多字节切片、`chunk_index+1`、Content-Disposition `unwrap()`、多处 `duration_since().unwrap()`）逐一修复（release `panic=abort` 下即远程单包崩溃）；⑦ 分区限流（对等面 64MiB 体上限代替全局禁用）、下载改流式、登录限速 + UI 面 Host 白名单、媒体 token 不打印日志 + 恒时比较、自定义对端地址后端校验、删明文 TCP 死代码与无调用 `save_file_message` 命令、Tauri fs/asset 作用域收缩（仅 `$TEMP` / `$DOWNLOAD+$TEMP`，移动端 fs scope `**`、Android WebView 调试常开、分享写权限、FileProvider 全外部根、明文占位、`allowBackup` 默认等一并修复）；⑧ 日志脱敏（消息正文/完整路径/token 不再落日志）；⑨ 依赖审计本轮消除 10 项（quinn-proto→0.11.19、quinn-udp→0.5.16、webpki-roots→1.0.12、rustix→1.1.6 兼消除 1 项 warning，删 stale paste 例外），剩余 6 条见 `docs/AUDIT_EXCEPTIONS.md`。
- **验证状态（用户确认，不重复测试）**：Windows ARM64 真机安装及运行正常；Android ARM64 真机运行正常；Windows ↔ Android 完整通信由维护者完成验证。本地门禁：`cargo fmt --check` 干净、clippy(desktop) `-D warnings` 干净、`cargo test --features web` **123 passed**（新增 pin fail-closed/过期证书/签名 DID/Trusted 门禁/地址校验等回归）；desktop 全量测试以 CI（ubuntu）为准（本机 desktop 测试二进制有既有 DLL 入口点问题）。Release 门禁链：audit + rust-tests + Windows 双架构 + Android 签名 APK + 模拟器冒烟全绿后自动发布 v0.2.0-beta.4 Pre-release。
- **残余风险（已评估接受）**：Android FD 来源无登记表（Kotlin 直接注入 fd 全局变量，完全防伪造需原生侧注册改造；现已加 fd≥3 守卫，威胁需 WebView 脚本执行，本轮无可达 XSS 链）；内部对等端口对本机进程的广播订阅（文件端点已由签名头关闭，WS 订阅对纯本机连接保留）；Windows 身份文件依赖 `%APPDATA%` 默认 ACL（自定义共享目录请勿存放）；UI 面 Host 白名单已加，但回环自动下发 Cookie 的设计对同机进程仍开放（单用户本机模型）。详见最终报告。

### 2026-12-11 beta.7 发送路径完整性补齐（四子智能体审查+本地实测）

- **用户真机再测发现**：手机端上传被接收端以 `sha256_required` 拒绝（截图为证），电脑端发送的文件一直「待上线」且收不到手机文件（实为手机发送根本没成功）。根因分两层：① beta.6 只修了 Web 发送路径（`upload_to_receiver` 带 sha），桌面/移动命令发送路径（`upload_file_internal`）从不声明 sha256，被 beta.4 起的接收端强制校验拒绝；② 同名文件在两端显示百分号编码（部分 Android 供应方返回编码名，发送/接收两侧均未解码）。
- **经四路独立审查（桌面 Rust／Android Kotlin+JNI／前端链路／后端改动复检）逐项核实后修复**：发送三路径统一增量哈希+最后一块声明+空文件单块（接收端同步放行 0 字节收尾）、尺寸不变量（读量钳声明剩余、EOF 后强制 offset==file_size）、失败同步清理（新建记录删、pre_saved 置失败终态，替代 spawn 异步删与多处 `?` 留幽灵）、补发路径补 sha256/发送者绑定/独立读错与 EOF、逐条即时标记+失败标记、per-peer 在途互斥、在线周期重试、信任门禁、接收端 offered/失败终态可见；前端嵌套确认弹窗死锁（改局部引用）、错误透传全量收敛 errText、发送锁与返回码、粘贴守卫与接收人捕获、失败回滚、轮询纳入 file_status、状态条动态创建、对话框取消静默、下载错误体与真实文件名；Android JNI 异常清理与 Cursor 关闭、独立偏移打开 /proc/self/fd、FIFO 淘汰、fd 登记表与命令层校验、ShareActivity 抗恶意 Intent、SAF 空名守卫、已接收文件 FileProvider 根补齐；桌面启动/托盘降级、端口钳制、设置校验先行与 UNC 双形态拒绝、参数钳制。复检代理另修 8 处（重试探测 offset 同步、pre_saved 失败终态、标记成功才置位、fd 克隆 TOCTOU 持锁、Cursor 收尾顺序、chunked trailer EOF、空文件接收端回归测试）。
- **验证**：本地双实例端到端复跑通过（150MB 三分块 SHA 一致；对端换端口后探针采纳新址再传通）；fmt/clippy(desktop) 干净、web 测试 130 passed、node --check 三 JS 文件通过。桌面/Android GUI 的命令发送路径本机无法点测（无 GUI 双机环境），以编译 + 与已实测 Web 路径同一接收端契约验证为准，最终真机确认仍以用户复测为准。
- 升版 `0.2.0-beta.7`（Android versionCode 6，与 beta.4–6 同签名可覆盖升级）。

### 2026-12-11 beta.4 传输回归深度修复（beta.6，本地双实例实测）

- **用户实测 beta.5 仍发送失败**（`error sending request for url (https://…/api/upload)`，错误链已可读）。按用户要求在本地起两个 `lanchat-web` 实例端到端复现，定位三处 beta.4 引入/暴露的传输缺陷：
  1. **分块尺寸与接收上限不匹配**：beta.4 给对等面加了 64MiB 请求体上限，但桌面发送端单块可达 500MB、Web 发送端 100MB，超限请求被限流层截断并关连接，客户端报 `error sending request`。修复：两条发送路径分块统一上限 50MiB，接收端保留 64MiB 并加分块硬上限守卫，reqwest 客户端加连接/请求超时并透出错误源链。
  2. **代理响应头丢失结尾 CRLF**：逐请求转发时响应头行转发漏了终止空行，keep-alive 连接上客户端永远等不到头结束（探测/多分块挂死，复现时发送任务无任何后续日志）。修复：转发时补 `\r\n` 并 flush；代理集成测试新增严格断言（两条响应均须 `\r\n\r\n` 结束）。此前 1.5MB 单块「成功」实为文件先落盘、发送端在错误重试中，断言缺失掩盖了此 bug。
  3. **已知设备换址僵局**：地址采纳 Ignore 策略 + 心跳按旧地址续命，设备换 IP/端口后旧地址永不更新、发送永远连旧地址。修复：Ignore 且候选地址变化时异步做 mTLS 探测（显式期望 DID、证书校验通过才采纳并更新 pin/落库，10 秒节流）；重放旧包无私钥必然探测失败。
- **实测验证（本地双实例，非模拟器）**：发现→双向确认信任→手动下载全链路；150MB 文件三分块传输 SHA-256 逐字节一致；接收端改端口重启后发送端自动采纳新地址并再次传输成功（脚本保留在本机 `%TEMP%\opencode\e2e_test2.ps1`，核心链路同桌面/移动端共用的 web_server/tls_proxy 代码）。fmt/clippy 干净、web 测试 128 passed。
- 升版 `0.2.0-beta.6`（Android versionCode 5，与 beta.4/5 同签名可覆盖升级）。

### 2026-12-11 beta.4 文件发送回归修复（beta.5）

- **用户实测发现 beta.4 文件发送故障**：选择文件发送后界面没有发送记录，随后弹「文件发送失败: 发送失败: undefined」。根因：beta.4 的 Trusted 门禁在后端拒绝未确认对端（按设计），错误字符串经 Tauri invoke 以纯字符串形式拒绝，前端 `api.js` 按 `e.message` 取值得到 `undefined` 再抛出，UI 层同样拼 `e.message`，最终只剩乱码且无确认引导。另发现本机设备指纹无展示入口，无法与对端徽章互相比对。
- **修复**：① `api.js` 新增 `errText()` 统一提取字符串/Error 错误文本，发送链与 13 处 alert 站点改走该助手，接收文件失败同样弹窗提示；② 发送前信任确认：`sendFile`/`sendFileByPath`/Android 分享发送入口先调 `ensurePeerConfirmed`（已确认直行、未确认弹窗核对指纹、取消不发送、不再静默无反馈），`showConfirm` 补 `onCancel`；③ 设置面板新增「本机设备指纹」展示（分组格式，与对方徽章同格式互相比对）。后端门禁逻辑未变（未确认不传文件的设计保留）。
- **未覆盖说明**：本环境无 GUI 双机，端到端文件发送无法在此复测；CI 模拟器门禁只覆盖安装/启动/UI，不覆盖对等文件传输。此次以错误透传代码路径 + node 语法检查 + 既有 Rust 回归（128 项）验证，到真机的最终确认仍以用户实测为准。
- 升版 `0.2.0-beta.5`（Android versionCode 4），与 beta.4 同签名，可覆盖升级；tag `v0.2.0-beta.5` 独立发布，不覆盖 beta.4 资产。

### 2026-12-09 本会话进展（HISTORY）

- **【本轮·Android 身份对齐 + 版本升至 0.2.0-beta.2】** 承接上一版 `0.2.0-beta.1`，将 Android 工程标识从 `com.lanchat.app` 全面对齐到 `com.lanchat.next`（与 `tauri.conf.json` 的 identifier 一致）：`build.gradle.kts` 的 `namespace` / `applicationId`；三个 Kotlin 类由 `java/com/lanchat/app/` 移至 `java/com/lanchat/next/`（package 声明、广播 action `com.lanchat.next.SHARE_RECEIVED`、MainActivity className 比较、FdContentProvider 的 content URI 注释）；`proguard-rules.pro` 三条 keep 规则；Rust JNI 导出 `Java_com_lanchat_next_{FdContentProvider_nativeGetClonedFd,FdContentProvider_nativeGetFileSize,MainActivity_nativeOnSafFileSelected}`；`commands.rs` 的 `content://com.lanchat.next.fdprovider/...`；`config_file.rs` / `db.rs` 的数据目录 join 与注释。新增 `res/xml/network_security_config.xml`（仅放行 loopback `127.0.0.1` / `localhost` 明文），`AndroidManifest.xml` 以 `android:networkSecurityConfig` 替换 `android:usesCleartextTraffic="true"`（权限、ShareActivity、两个 provider 均保持不变），因对等流量已是 HTTPS/WSS+mTLS，OS 层禁止 LAN 明文、保留 `ui.js` 的 loopback 缩略图端点。新增 `app/tauri.properties`（`versionCode=1`、`versionName=0.2.0-beta.2`）。版本由 `0.2.0-beta.1` 升至 `0.2.0-beta.2`，同步 `src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`README.md`、`README_CN.md`、`AGENTS.md`、`docs/BUILD.md`、`docs/RELEASE_VERIFICATION.md`。本轮按要求未运行 cargo / build / tests。
- **【2026-12-09·许可证证据（HISTORY）】** 新建 `docs/LICENSE_EVIDENCE.md`：记录上游 MIT 授权的可复现证据（merge-base 基线提交 `95a645c90823c20d64e68044dc441ee3a7a9705d`，作者 `夜未央，天将亮 <67049883+cap153@users.noreply.github.com>`，2026-09-11；该提交 `README.md` / `README_CN.md` 的 License 段逐字为 `MIT License`，无版权行）。依据用户指示，GitHub `license=null` 不作为「无授权」的唯一判据，上游版权行从未被推定或编造。**2026-12-10 更新：项目所有者已授权新增改动署名，根目录 `LICENSE` 已落盘**（MIT 正文 + `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖新增改动；上游归属保留），详见 `docs/LICENSE_STATUS.md`。
- **【本轮·第三方声明进入发布包】** 新建根目录 `THIRD_PARTY_NOTICES.md`（上游来源与致谢、5 个 MPL-2.0 包及许可链接、`r-efi` 三选一按 MIT/Apache、无强制 GPL/AGPL、`vscode.css` 配色参考说明、依赖清单生成命令）。`src-tauri/tauri.conf.json` 增 `bundle.resources: ["../THIRD_PARTY_NOTICES.md"]`；`.github/workflows/build.yml` 与 `release.yml` 的 Stage artifacts 增 `Copy-Item THIRD_PARTY_NOTICES.md`，release 摊平步骤对架构无关文件跳过重名冲突。已重建 ARM64 NSIS：产物 3,030,680 B，SHA-256 `73914351ccbe6c61e0348a6abf843b6bcfcea60443a861963aee1430607f1250`；`installer.nsi:399` 确认 `_up_\THIRD_PARTY_NOTICES.md`（3,341 B）随包安装、`lanchat-web.exe` 4,534,272 B（SHA-256 `739933e67bf2a9d0a45e53a5892da3537d0841f4f72099b27da23a919849ebac`）。
- **【本轮·CI 门槛复核】** `build.yml` / `release.yml` 均以 `windows-x64`(x86_64-pc-windows-msvc) + `windows-arm64`(aarch64-pc-windows-msvc) 双架构 NSIS 构建；`release.yml` 依赖链 `audit → build(needs: audit) → release(needs: build)`，依赖审计失败即跳过构建与发布，满足「审计失败不继续发布」。
- **【本轮关键修复】S8 文件 SHA-256 双重哈希缺陷（真实生产 bug）**：`src-tauri/src/file_integrity.rs::verify_sha256_file` 原实现把 `hasher.finalize()`（已是文件字节的 32 字节摘要）交给 `verify_sha256`，后者又哈希一次，实际比较的是 `SHA256(SHA256(file))`；结果凡是客户端声明 `sha256` 的上传一律返回 409 `sha256_mismatch` 并删除已收临时文件——**所有声明摘要的合法文件传输 100% 失败**。修复：直接 `data_encoding::HEXLOWER.encode(&hasher.finalize())` 与期望 hex 比对（保留大小写不敏感与非法 hex 拒绝）。新增回归 `verify_sha256_file_accepts_correct_digest` 与 `verify_sha256_file_is_not_double_hashed`（显式断言双重哈希值必须被拒），后者可防止此 bug 再次引入。
- **【本轮新增】Rust 后端隔离文件字节传输验证（不依赖 Web 前端/第二台真机）**：`src-tauri/src/web_server.rs` 新增 `#[cfg(test)] mod transfer_integrity_tests`，手工构造 multipart 请求（HeaderMap 注入可信 DID）直接调用真实 `upload_file_http`，覆盖单块、多块（200000 字节按 45000 分 5 块）上传的逐字节一致与 SHA-256 一致，以及错误 sha 返回 409 且清理临时文件；另加 `multipart_roundtrip_preserves_chunk_bytes` 排除构造侧假阳性。修复双重哈希前 2 失败 1 通过，修复后全部通过。
- **质量门禁（本轮改动后重跑）**：`cargo fmt --check` 干净；`cargo clippy --all-targets --features desktop -- -D warnings` 干净；`cargo test --no-default-features --features web` **117 passed / 0 failed**（含上述 6 项新测试）。⚠️ `--features desktop` 的 lib 测试二进制在本机启动即 `0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND`（连改动前已存在的测试也如此，属本机环境 DLL 问题，非代码回归）；同一批 lib 测试在 `--no-default-features --features web` 下全部通过。此差异须在具备完整桌面运行时的 CI/真机上复核。
- **品牌统一**：`src-tauri/Cargo.toml` v0.2.0-beta.1；`tauri.conf.json` productName=LANChat-Next / version=0.2.0-beta.1 / identifier=com.lanchat.next / window title；`src/index.html` title；`src-tauri/src/main.rs` 托盘 tooltip；`README.md` / `README_CN.md` / `AGENTS.md` / `sign-apk.sh` 同步；`.gitignore` 新增 config.json / .env / 证书私钥 / keystore / db 等敏感模式。
- **Web 模式禁用不安全/不可用功能**：`src/js/api.js` 删除无调用的明文 `apiCheckAutoDownload` / `apiRequestFile`（直连 `http://${peerAddr}`）；`src/js/api.js` 的 Web 发送文件分支改为明确抛错（浏览器无法提供 mTLS 客户端证书）；`src/js/app.js` 的 `handleStartUpload` 在非 Tauri 环境早退并提示。README 增「Web 模式限制（mTLS）」小节说明可用/不可用功能。
- **CI 精简**：`.github/workflows/build.yml` = cargo-audit（ignore RUSTSEC-2024-0436）+ windows-x64 / windows-arm64 双架构 NSIS 构建 + SHA256SUMS + artifacts；`.github/workflows/release.yml` = tag 触发 Pre-release（same 双架构 + 许可阻断声明 + 下载表 + 已知限制 + 上游致谢）；`android.yml` 仅改名前缀、保持手动触发、不入门槛。首版发布门槛 = audit 通过 + 双架构 NSIS 构建成功。
- **质量门禁（改动后重跑）**：`cargo fmt --check` 干净；`cargo clippy --all-targets --features desktop -- -D warnings` 干净；`cargo test --all-targets --features desktop` **111 passed / 0 failed**；`cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis` 成功，产物 `LANChat-Next_0.2.0-beta.1_arm64-setup.exe`（3,028,389 B，SHA-256 `e8eb15fa096e83c11ce84e4eca7f636f8fbb34da97b7946325a603872389caec`），ARM64 `lanchat.exe` 7,811,584 B、`lanchat-web.exe` 4,534,272 B。
- **两实例隔离端到端测试（本机 Windows ARM64，真实运行 lanchat-web.exe，非仅单测）**：见下方「2026-12-09 端到端实测」节。
- **依赖安全审计**：本机 `cargo-audit` 未安装且网络受限（`schannel SEC_E_NO_CREDENTIALS`），不重复失败命令；改由 GitHub Actions `taiki-e/install-action` + `cargo audit` 承担（工作流已就绪，待 push 后触发）。
- **敏感信息扫描**：工作区（排除 target）与 200 条提交历史均无真实密钥/token/私钥/聊天库公开。唯一低风险项为历史提交 `bfcf978` 曾硬编码 Android debug keystore 默认口令 `android`，已在 `3a8512b` 移除（历史保留，故仍可检索到）。
- **gh 登录**：`zhihao2022`，scopes `gist/read:org/repo/workflow`，具备建仓+push+Release 权限。上游 `cap153/LANChat` 确认 `license=null`、无 LICENSE 文件、仅 README 一行无版权人 MIT 字样（见 docs/LICENSE_STATUS.md）。**（2026-12-09 状态：当时未创建公开仓库/未 push/未打 tag/未发布 Release。2026-12-10 更新：已创建公开仓库 `zhihao2022/LANChat-Next`、`git remote` 已指向该仓库并 push，Pre-release 待 Android 运行门禁通过后打 tag 发布。）**

### 2026-12-09 端到端实测（真实运行两实例，非仅单测）

方法：本机 ARM64 `lanchat-web.exe`，两套独立 DB 目录（%TEMP%\lanchat-e2e-a/b），A=UI 19000 / mTLS·UDP 19001 / 内部对等 19002，B=UI 19100 / mTLS·UDP 19101 / 内部对等 19102；用 .NET HttpWebRequest 带会话 Cookie 调 API（PowerShell `Invoke-WebRequest` 会改写 Cookie 头，改用 .NET）。跨端口通过 `/api/add_custom_peer` 单播心跳互指。

- ✅ 两实例启动，UI `GET /` 200 且下发 `lanchat_session=<uuid>; HttpOnly; SameSite=Strict`。
- ✅ 未认证 `/api/get_peers` 拒绝（`Invoke-WebRequest` 实测 403）；带 Cookie 200。
- ✅ 自动发现：双方各看到对端 1 个 peer，`id`=设备指纹 DID、`addr`=对端 mTLS 端口、`is_offline=false`。
- ✅ 文本消息：`POST /api/send_message`（A→B）返回 `{"success":true}`，B 的 `/api/chat_history/<A-DID>` 收到 `E2E-TEXT-HELLO-12345`，from_id=A 的 DID，status=sent。
- ✅ 文件 offer：`POST /api/offer_file`（A→B）返回 success（WS 签名帧送达对端）；无浏览器 WS 客户端连接，故未验证后续 accept/下载链。
- ✅ mTLS 强制：明文 HTTP 访问 19001/19101 被拒（非 HTTP 响应）；控制面仅回环。
- ✅ 断线/重连：停止 B 后 A 的 peer 列表清空；用同 DB 重启 B 后 A 重新发现（last_seen 更新，is_offline=false）。
- ⚠️ 环境限制：本机网络中间层把自播心跳反射为 `198.18.0.1:<port>` 且 nonce 重复，日志持续打印「丢弃可疑心跳: 重放的 nonce」——这是防重放按设计生效，非缺陷；自定义单播对等发现不受影响。
- ❌ 未测：桌面端/Android 真实 GUI 上文件字节收发（本机无第二台真机、桌面 Tauri 需 GUI）；Web 模式文件发送已按设计禁用。文件完整链路已有 111 项单测（file_auth / file_integrity / upload 门禁）覆盖，但**未在两台设备间跑通文件字节传输**，不宣称文件传输已真机验证。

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
| S9 | 构建、CI、发布准备 | 已完成（build.yml/release.yml/android.yml 三平台矩阵+SBOM+SHA-256、RELEASE_VERIFICATION.md、登录口令入口修复+回归测试；LICENSE 已落盘，不再是阻断项） |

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
- **下一步恢复点**：本地开发已完备，LICENSE 事项已解决（见 docs/LICENSE_STATUS.md）。剩余人工事项（见 docs/RELEASE_VERIFICATION.md）：① 重跑 `cargo audit`（S6 改了 Cargo.toml：x509-parser 提为正式依赖、reqwest 切 rustls-tls）；② 配置 CI secret（ANDROID_KEYSTORE_B64/ANDROID_STOREPASS/ANDROID_KEYPASS/ANDROID_KEY_ALIAS）并首次在 GitHub Actions 上跑通 Win x64 / Linux / Android 交叉构建；③ Windows 代码签名证书（SmartScreen）。上述均不影响本地构建与使用。
- **已知限制（web 模式）**：浏览器无法提供 mTLS 客户端证书，`src/js/api.js` 中 `http://` 直连 peer 口（api.js:528/582/998/1011）在 S6 后不可用；桌面端走 Tauri IPC/WS 后端 HTTPS 路径正常。`apiRequestFile`（api.js:1008）当前无调用点。

## 开放决策（来自 AGENTS.md / DEVELOPMENT_PLAN.md）

1. ~~LICENSE 版权人~~（已解决 2026-12-10）：上游 README 声明 MIT 但无具体版权行；根目录 `LICENSE` 已落盘（MIT 正文 + `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，仅覆盖 LANChat-Next 新增改动，上游 cap153 代码版权与提交历史保留），不再是发布阻断项。见 `docs/LICENSE_STATUS.md`。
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

### 2026-12-09 最终发布（HISTORY）

- **仓库与远端**：创建公开仓库 https://github.com/zhihao2022/LANChat-Next；本地 `origin` 指向该仓库；`upstream` 指向 `cap153/LANChat` 且已禁用 push，未向上游提交任何 PR。
- **CI Build run 48258819853 全绿**：`audit` + `windows-x64` + `windows-arm64` 三个 job 全部通过。审计忽略项记录在 `docs/AUDIT_EXCEPTIONS.md`（15 条传递性 advisory，不在应用攻击面内）；构建告警允许（identifier 以 `.app` 结尾、bin/lib 同名 pdb 冲突）。
- **NSIS 安装包修复（commit 0ce115f）**：跳过 WebView2 下载（32 位 NSIS 在 WOW64 下读取空的原生 HKLM 注册表导致误判）；新增 `NSIS_HOOK_PREINSTALL` 覆盖安装加固。工作区的安装 / 启动 / 覆盖安装 / 卸载均已验证通过。
- **Release workflow run 48262860063 全绿**：Pre-release 已发布至 https://github.com/zhihao2022/LANChat-Next/releases/tag/v0.2.0-beta.1，资产包含两个 NSIS 安装包（`LANChat-Next_0.2.0-beta.1_x64-setup.exe`、`LANChat-Next_0.2.0-beta.1_arm64-setup.exe`）、`lanchat-web-x64.exe` / `lanchat-web-arm64.exe`、`SHA256SUMS.txt`、`THIRD_PARTY_NOTICES.md`。
- **遗留限制**：真实 `AppData\Local\LANChat-Next` 安装路径在 harness 内无法验证（沙箱 / 环境限制），需用户在本机运行提供的 PowerShell 自行核对；安装包未签名；Web 模式文件发送禁用；15 条传递性审计 advisory 已在 `docs/AUDIT_EXCEPTIONS.md` 记录；Android / Linux / MSI 不属于发布门槛。

### 2026-12-09/10 Android 签名 APK 构建成功（HISTORY）

- **背景**：0.2.0-beta.2 的 Android ARM64 签名 APK 已由 GitHub Actions 成功构建；版本在源码 / 配置中全仓一致为 `0.2.0-beta.2`。
- **包名统一 + 升版（commit `7df7f46`）**：Android 标识 `com.lanchat.app` → `com.lanchat.next`（namespace / applicationId / Kotlin 包路径、广播 action、JNI 导出、content URI、数据目录），版本 `0.2.0-beta.1` → `0.2.0-beta.2`（`src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json` 等同步）；新增 `network_security_config.xml`，仅放行 loopback 明文，LAN 明文禁用。Android 与 Windows 使用同一套 v2 安全协议（签名 UDP v2 心跳、Ed25519 身份、TOFU、mTLS + SPKI pinning、WS 认证、文件传输 DID 授权），无明文 legacy 回退。
- **一次性签名密钥生成工作流（commit `ced0d93`）**：修正 one-off 签名密钥生成 workflow（移除无效权限、改用临时产物），生成的发布密钥 / 口令仅存入 GitHub Actions Secrets，不入库。
- **SDK 修复（commit `ed405c6`）**：改用预装 Android SDK，移除已退役的 `sdkmanager tools` 依赖。
- **PKCS12 keypass 修复（commit `63cdfae`）**：PKCS12 密钥库改用 `storepass` 作为 keypassword，修复签名失败。
- **CI 构建成功**：GitHub Actions run `48360588628`（workflow `android.yml`，commit `63cdfae`）产出 artifact `lanchat-next-release-android`，含 `LANChat-Next_0.2.0-beta.2_arm64.apk`、`SHA256SUMS.txt`、`APKSIGNER_VERIFY.txt`。用官方 `apksigner verify --verbose --print-certs` 与 `aapt dump badging` 验证通过：package `com.lanchat.next`、versionName `0.2.0-beta.2`、native-code `arm64-v8a`，签名证书为项目发布密钥（私钥仅存 GitHub Actions Secrets）。
- **待验证（用户）**：Android ↔ Windows 真机互通（OnePlus 13T ↔ Windows）尚未由 Agent 验证；发布时标记为 pending / 未确认，由维护者自行完成真机验证。
- **发布状态**：tag `v0.2.0-beta.2` 将在本提交之后创建；本次未打 tag、未运行 release workflow、未改源码与工作流。
