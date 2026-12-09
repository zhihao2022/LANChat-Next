# LANChat 发布前功能验证清单

> 本清单用于 **tag 发布前** 的真机/实机人工验证。CI 只能证明"能编过、产物齐全"，
> 不能替代真实网络与交互验证。请在隔离局域网内（两台以上设备）完成。
> 最后更新：2026-12-08（S8 完成后建立）。

## 0. 发布阻断项（先于功能验证）

- [ ] LICENSE 版权人/年份已确认，`LICENSE` 文件已补齐，`Cargo.toml` 补 `license` / `repository`，README 链接生效（见 `docs/LICENSE_STATUS.md`）。**未满足不得创建正式 tag。**
- [ ] `cargo audit` 无高危告警（S6 改了 `Cargo.toml`：x509-parser 提为正式依赖、reqwest 切 rustls-tls；CI 或本地安装 `cargo-audit` 后执行）。
- [ ] `src-tauri/Cargo.toml` 与 `src-tauri/tauri.conf.json` 的 `version` 一致（当前 `0.2.0-beta.2`），与拟发布 tag（如 `v0.2.0-beta.2`）一致。
- [ ] `docs/PROGRESS.md` 状态与实际一致；工作流中的维护者备忘已核对。

## 1. Windows ARM64 真机验证（本机为 Windows on ARM64，可原生验证）

安装包：`src-tauri/target/aarch64-pc-windows-msvc/release/bundle/nsis/LANChat-Next_0.2.0-beta.2_arm64-setup.exe`
与 `.../msi/LANChat-Next_0.2.0-beta.2_arm64_en-US.msi`。安装后在隔离局域网用两台设备验证：

| # | 项目 | 验证点 | 结果 |
|---|---|---|---|
| 1 | 启动 | NSIS 与 MSI 各自安装、首次启动成功、无"Windows 已保护你的电脑"之外的崩溃；版本显示 `0.2.0-beta.2` | ☐ |
| 2 | WebView2 | 界面完整渲染、无白屏、字体/图标正常（ARM64 WebView2 需为 ARM64 版本） | ☐ |
| 3 | UDP 发现 | 同一 /24 子网的两台设备互相发现；跨网段/热点网段兜底；关防火墙后仍可发现；30% 模拟丢包下 60s 内不掉线 | ☐ |
| 4 | 心跳容错 | 单包丢失/乱序不误判离线；连续静默 ≥6s 才置灰；重启对端后自动恢复在线 | ☐ |
| 5 | 文本消息 | 双向文本、中文/emoji、离线期间消息持久化到 `%APPDATA%\lanchat\*.db`；重连后历史可见 | ☐ |
| 6 | 文件上传 | 小文件（<1 MiB）与大文件（≥1 GiB）上传成功；进度显示；中途取消/断网后残留 `.downloading` 在下次启动被清理 | ☐ |
| 7 | 文件下载 | 下载完成 SHA-256 与源文件一致；断点续传（中断后重发）文件完整；接收方只能下载授权给自己的文件（S7 授权绑定） | ☐ |
| 8 | 托盘 | 最小化到托盘、双击恢复、右键菜单退出；托盘图标在 ARM64 正常显示 | ☐ |
| 9 | 通知 | 收到消息的系统通知正常（注意：S1 已移除 PowerShell 通知实现，验证走原生通知路径） | ☐ |
| 10 | 认证/加密 | 抓包确认 UDP 心跳为 v2 签名报文（非明文）；WSS/HTTPS 握手使用 `lanchat/2` ALPN；伪造 peer / 换公钥设备被拒 | ☐ |
| 11 | mTLS 限制 | 桌面端走 Tauri IPC/后端 HTTPS 路径正常；若从浏览器直连 peer 口（无客户端证书）应被拒（已知限制，见 PROGRESS.md） | ☐ |

## 2. Windows x64 验证

- [ ] 在 x64 机器或 CI（windows-latest）完成 `cargo tauri build --target x86_64-pc-windows-msvc --bundles nsis,msi`。
- [ ] 安装包可启动，完成上表 1–11 的关键项（至少启动/发现/文本/文件四项）。
- [ ] 校验 `SHA256SUMS.txt` 与产物一致。

## 3. Linux 验证

- [ ] `cargo tauri build --target x86_64-unknown-linux-gnu --bundles deb,rpm` 产出 `.deb` 与 `.rpm`。
- [ ] 在 Ubuntu/Debian 与 Fedora/RHEL 系各装一种，启动并完成发现/文本/文件关键项。
- [ ] headless Web 服务端 `cargo build --release --bin lanchat-web --features web --no-default-features` 可独立运行并托管前端（注意 Web 模式的 mTLS 限制）。

## 4. Android 验证（可选，独立于主矩阵）

- [ ] CI `android.yml` 在配置 secret 后产出签名 APK，SHA-256 齐全。
- [ ] 真机安装、SAF/Share Intent 两条文件路径（`android_fd.rs`）分别验证文件选取与收发。

## 5. 产物完整性（每个 Release 都要做）

- [ ] `dist/` 下每个产物都有对应 `SHA256SUMS.txt` 条目，且 `sha256sum -c SHA256SUMS.txt` 通过。
- [ ] `bom-*.json`（CycloneDX SBOM）齐全，随 Release 一并上传。
- [ ] Release 草稿正文贴出校验和清单与校验方法；确认 `draft: true`，人工核对后再点发布。
- [ ] 代码签名状态说明：本工作流产物**未做代码签名**，Windows SmartScreen 会提示，Release 正文已注明。

## 6. 发布后

- [ ] 不向上游（`https://github.com/cap153/LANChat`）发 PR，不 push 到上游；产物只发本仓库 Releases。
- [ ] 保留本地 Git 历史；tag 与 version 同步记录到 `docs/PROGRESS.md`。
