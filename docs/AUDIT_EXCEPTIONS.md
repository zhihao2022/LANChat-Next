# cargo audit 例外清单（LANChat-Next 0.2.0-beta.1）

`cargo audit` 会扫描 `Cargo.lock` 中的**全部** crate（当前 730 个），其中包括 Tauri 为所有平台（Linux/DBus、Android、Windows）和所有 feature 引入的传递依赖，
而本项目实际只构建 Windows 桌面端（`desktop` feature）与独立 Web 服务端（`web` feature）。
下表列出 CI 审计报出的 15 个**漏洞类**公告（另有 19 个 unmaintained/unsound/yanked 警告类公告，cargo-audit 默认不因警告失败）。
每条都给出「为何不在本项目攻击面内」的判断，作为在工作流里 `--ignore` 的依据。

> 原则：不隐藏真实缺陷。本文件与工作流中的 `--ignore` 一一对应，任何后续版本若把相关依赖引入实际运行时路径，必须重新评估并移除对应例外。

| ID | Crate | 版本 | 处置理由 |
|---|---|---|---|
| RUSTSEC-2026-0620 | curve25519-dalek | 4.1.3 | AVX-512 后端标量乘法算术错误。本项目通过 ed25519-dalek 2.x 使用 curve25519-dalek 4.x 的默认 u64 后端；AVX-512 后端为 5.x 新特性且需显式启用。ARM64 目标无 AVX-512；x64 默认后端不触发。修复需 ed25519-dalek 3.x / curve25519-dalek 5.x，属 major bump。 |
| RUSTSEC-2026-0459 | libsqlite3-sys | 0.30.1 | 上游 C SQLite CVE-2026-119375。本项目仅用参数化 SQL 访问本地 DB，不接受外部 DB 文件；攻击者需先获得本地写权限。修复需 sqlx 升级到使用 libsqlite3-sys >=0.39，属 major bump，留待后续版本。 |
| RUSTSEC-2026-0195 | quick-xml | 0.37.5/0.38.4/0.39.2 | `NsReader` 命名空间声明无界分配 DoS。本项目运行时不解析不可信 XML；quick-xml 为传递依赖（构建期/平台适配）。修复需 >=0.41，major bump。 |
| RUSTSEC-2026-0194 | quick-xml | 同上 | 重复属性名校验二次时间复杂度。同上，运行时不解析不可信 XML。 |
| RUSTSEC-2026-0339 | quinn-proto | 0.11.14 | QUIC 连接 ID 退休队列无界增长。本项目 HTTP 客户端 reqwest 走 HTTP/1.1 over TCP + rustls，未启用 HTTP/3/QUIC。 |
| RUSTSEC-2026-0524 | quinn-proto | 0.11.14 | QUIC Long Retry token 可致 panic/OOM。同上，未启用 QUIC。 |
| RUSTSEC-2026-0185 | quinn-proto | 0.11.14 | QUIC 乱序流重组内存耗尽。同上，未启用 QUIC。 |
| RUSTSEC-2026-0340 | quinn-proto | 0.11.14 | ACK_FREQUENCY 下 peer ACK 延迟致 panic。同上，未启用 QUIC。 |
| RUSTSEC-2026-0523 | quinn-proto | 0.11.14 | MAX_STREAM_DATA 可越过流限制。同上，未启用 QUIC。 |
| RUSTSEC-2026-0342 | quinn-proto | 0.11.14 | 零长度 DATAGRAM 绕过接收缓冲限制。同上，未启用 QUIC。 |
| RUSTSEC-2026-0338 | quinn-proto | 0.11.14 | 零长度 STREAM 帧在无序读取时致 panic。同上，未启用 QUIC。 |
| RUSTSEC-2026-0538 | quinn-udp | 0.5.14 | 截断数据报后接收循环自旋。同上，未启用 QUIC/UDP 传输层。 |
| RUSTSEC-2026-0235 | rkyv | 0.7.46 | 含 Rc/Arc 归档校验不足致越界读。rkyv 为 Tauri IPC 序列化依赖，仅处理本机可信 UI 的 IPC 载荷，不接收局域网对端的 rkyv 归档。 |
| RUSTSEC-2023-0071 | rsa | 0.9.10 | Marvin 时序侧信道。rsa 为 Tauri updater/签名传递依赖，本项目未启用 updater，不执行 RSA 解密/签名。 |
| RUSTSEC-2026-0381 | webpki-roots | 1.0.7 | 内置根证书信任 emSign 中间证书。本项目 TLS 使用自定义 SPKI 指纹 pinning verifier，不走 webpki 根证书链校验。 |

## 复查触发条件

出现以下任一情况时，必须重新评估并移除相应 `--ignore`：

- 项目启用 HTTP/3（quinn）、Tauri updater（rsa）、webpki 根证书校验或 rkyv 处理网络输入；
- sqlx / ed25519-dalek / quick-xml 升级到含修复的版本；
- 任何被忽略 crate 进入 `cargo tree -e normal --target x86_64-pc-windows-msvc` 的本项目直接运行时路径并被不可信输入触达。

## 一致的 CI 配置

`build.yml` 与 `release.yml` 的审计步骤使用完全相同的 `--ignore` 列表（见文件中的 `Audit dependencies` 步骤）。
`release` job 依赖 `build`，`build` 依赖 `audit`，因此审计失败会阻断发布。

## Android 依赖图重新评估（2026-12-09）

随着 Android ARM64 签名 APK 进入发布门槛，对上表 15 个 `--ignore` 逐条重新核对 Android 目标是否触达。

**方法**：`cargo tree --target aarch64-linux-android -i <crate>`（按 crate 反向查依赖链），
对照 `Cargo.lock` 中的版本与工作流审计步骤的 `--ignore` 列表。
`cargo audit` 在本地未安装，未在本地运行；验证只在 CI（`build.yml` / `release.yml` 的
`Audit dependencies` 步骤）进行。

**确实进入 Android 依赖图的 crate**（仍是本项目的运行时依赖，但上表理由对 Android 同样成立）：

- `curve25519-dalek` 4.1.3（经 `ed25519-dalek`）：Android 为 ARM64，无 AVX-512 后端，默认 u64 后端不触发公告。
- `libsqlite3-sys` 0.30.1（经 `sqlx`）：仅参数化访问本地 SQLite，不接受外部 DB 文件。
- `webpki-roots` 1.0.7（经 `reqwest` / `hyper-rustls`）：TLS 使用自定义 SPKI 指纹 pinning verifier，不走 webpki 根证书链校验。
- `ring` / `rustls` / `tokio-rustls` / `rcgen`：确在 Android 图中，但 15 个 `--ignore` 目标中没有任何一条公告针对这些 crate（公告指向的是 curve25519-dalek、libsqlite3-sys、quick-xml、quinn、rkyv、rsa、webpki-roots），因此无需新增或移除例外。

**在 `Cargo.lock` 中但不在 Android 依赖图中的 crate**（Android 侧不存在对应攻击面）：

- `quinn-proto` / `quinn-udp`：HTTP/3（QUIC）未启用，reqwest 走 HTTP/1.1 over TCP + rustls。
- `rkyv`、`rsa`（updater 未启用）：Android 构建不触达相关代码路径。
- `quick-xml` 0.37.5：仅来自 Windows 专用的 `tauri-winrt-notification`；0.38.4：非 Android 的 plist 路径；0.39.2：Linux `wayland-scanner`。三个版本均不在 Android 图中。

**结论**：

- 原 15 条 Windows 处置理由在 Android 目标上全部继续成立，无需修改表格。
- 不新增专门的 Android `cargo audit` 步骤：`cargo audit` 扫描的是同一个 `Cargo.lock`，Android 步骤只会重复完全相同的锁文件范围 finding，不提供额外信息。
- `build.yml` 与 `release.yml` 继续使用相同的 16 个 `--ignore` 标志（含 `RUSTSEC-2024-0436` / `paste`，该条已 stale / 仅为 INFO，但为一致性保留）。
- Android 构建工作流只负责签名与产物校验；依赖审计仍由上述两个 CI 步骤覆盖，审计失败会阻断发布。
