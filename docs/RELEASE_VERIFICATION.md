# LANChat 发布前功能验证清单

> 本清单用于 **tag 发布前** 的真机/实机人工验证。CI 只能证明"能编过、产物齐全"，
> 不能替代真实网络与交互验证。请在隔离局域网内（两台以上设备）完成。
> 最后更新：2026-12-08（S8 完成后建立）。

## 0. 发布前检查（先于功能验证）

- [x] LICENSE 事项已解决：根目录 `LICENSE`（MIT，版权行 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`）已落盘，上游归属与第三方声明见 `THIRD_PARTY_NOTICES.md`（见 `docs/LICENSE_STATUS.md`）。**不再是发布阻断项。**
- [x] `cargo audit` 通过（beta.4 复核：quinn/webpki-roots/rustix 已兼容升级消除，剩余 6 条例外见 `docs/AUDIT_EXCEPTIONS.md`；`build.yml`/`release.yml` 同口径）。
- [ ] `src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json`、`src-tauri/gen/android/app/tauri.properties` 三处版本一致（当前 `0.2.0-beta.6`，Android `versionCode=5`），与拟发布 tag（如 `v0.2.0-beta.6`）一致。
- [ ] `docs/PROGRESS.md` 状态与实际一致；工作流中的维护者备忘已核对。

## 1. Windows ARM64 真机验证（本机为 Windows on ARM64，可原生验证）

安装包：`src-tauri/target/aarch64-pc-windows-msvc/release/bundle/nsis/LANChat-Next_0.2.0-beta.6_arm64-setup.exe`（beta.4 发布门槛为 NSIS；MSI 不在门槛内）。安装后在隔离局域网用两台设备验证：

| # | 项目 | 验证点 | 结果 |
|---|---|---|---|
| 1 | 启动 | NSIS 安装、首次启动成功、无"Windows 已保护你的电脑"之外的崩溃；版本显示 `0.2.0-beta.6` | ☐ |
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

### 4.1 Android 运行时门禁（CI 模拟器，release 阻断项）

`release.yml` 的 `android-runtime-test` job（调用 `.github/workflows/android-emulator.yml`）
在免费 `ubuntu-latest` 上用 `reactivecircus/android-emulator-runner@v2` 启动
**x86_64 / API 34 / pixel_6** 模拟器（KVM 硬件加速），构建并用 CI 现场生成的
debug keystore 签名一个 x86_64 测试 APK（**绝不使用 release 签名 secret**），
再执行 `scripts/android-emulator-smoke.sh`。任一断言失败即阻断发布（无
`continue-on-error`、无 skip）。

**CI 门禁覆盖（自动）：**

- `adb install -r` 安装成功；
- `monkey` 拉起 LAUNCHER，进程出现并在 45s 窗口内持续存活（闪退即失败）；
- `am force-stop` 后重新拉起，进程再次存活（退出/重启测试）；
- `uiautomator dump` 断言主界面渲染：UI hierarchy 含本应用包名、足够节点数、
  且含 WebView 或已验证的稳定文字（`设置/Settings`、`添加/Add`、`主题/Theme`，
  中英双语兼容，来自 `src/index.html` 与 `src/js/ui.js` i18n）；
- 通过顶部"设置/Settings"按钮的 uiautomator bounds 点击尝试打开设置面板，
  断言"保存/Save"与端口/下载路径/自动下载字段出现；若辅助功能未暴露该控件，
  明确打印 `SMOKE MANUAL` 并转人工，不伪造通过；
- 抓启动阶段与最终 `logcat -d`，按大小写不敏感扫描高置信度致命模式清单
  （`FATAL EXCEPTION`、`E AndroidRuntime:`、`UnsatisfiedLinkError`、
  `panicked at`/`thread 'main' panicked`/`Rust panic`、`F DEBUG`、
  `libc: Fatal signal`/`SIGSEGV`/`SIGABRT`/`abort()`，以及本应用自身
  `ANR in com.lanchat.next`），命中即失败；dump 前若出现指向启动器/System UI
  （非本应用）的系统 ANR 对话框，脚本点「Wait」关闭后继续断言——本应用
  自身 ANR 绝不关闭，仍由断言失败阻断（Release run 48706525490 实测根因）；
- 失败时保存 logcat、uiautomator dump 与 `screencap` 截图，全部作为
  `android-runtime-smoke` CI artifact（`if: always()`）上传。

**CI 门禁不能覆盖（必须真机人工验证，见本节其余条目）：**

- **ARM64 原生行为**：CI 跑的是 x86_64 模拟器，不能证明 arm64-v8a 原生库在
  真机上的加载/兼容性（beta.2 的 OnePlus 13T 启动闪退正是真机 ARM64 问题）；
- **ColorOS / OEM 定制行为**：厂商 WebView、权限弹窗、后台保活、电池优化差异；
- **真实 LAN 点到点发现与传输**：UDP 发现、心跳、WS 认证、大文件/断点续传
  需要两台以上真实设备在同一局域网内验证；
- **SAF / Share Intent**：文件选择器与系统分享走真实存储权限，模拟器不能替代；
- 维护者已于 2026-12-11 确认 Windows ARM64 真机安装/运行正常、Android ARM64
  真机运行正常、Windows ↔ Android 完整通信测试通过；本节条目自 beta.4 起
  转为历史记录，不再重复要求验证。后续版本如改动传输/身份层，按本节逐项复测。

### 4.2 一加 13T 真机操作（可复制的 PowerShell 命令）

维护者本机没有连接手机，以下步骤须在有手机的机器上运行。把下面整段复制到
PowerShell（管理员非必需），按顺序执行；`adb` 若不在 PATH，先把
`<Android SDK>\platform-tools` 加入 PATH 或改用全路径。

```powershell
# 0) 环境确认（若提示 adb 不存在，先装 platform-tools 并加入 PATH）
adb version
adb devices -l          # 应看到设备 serial；若显示 unauthorized，在手机上允许 USB 调试授权

# 1) 复现旧版闪退并抓 Logcat（beta.2 已装在手机上时做，用于对照根因）
adb logcat -c
adb shell am force-stop com.lanchat.next
adb shell monkey -p com.lanchat.next -c android.intent.category.LAUNCHER 1
Start-Sleep -Seconds 8
adb logcat -d -v threadtime | Select-String -Pattern 'lanchat|AndroidRuntime|FATAL|panic|PANIC|SIGSEGV|SIGABRT|F DEBUG' | Select-Object -Last 120

# 2) 安装 beta.4（签名密钥已轮换：不可覆盖 beta.1-beta.3，须先卸载旧版；
#    下方命令适用于 beta.4 之后的同签名覆盖升级）
adb install -r LANChat-Next_0.2.0-beta.6_arm64.apk

# 3) 启动 + 进程存活 + 界面状态
adb logcat -c
adb shell am force-stop com.lanchat.next
adb shell monkey -p com.lanchat.next -c android.intent.category.LAUNCHER 1
Start-Sleep -Seconds 12
adb shell pidof com.lanchat.next            # 有 PID 即进程存活；空输出即闪退
adb shell uiautomator dump /sdcard/lanchat-ui.xml > $null
adb pull /sdcard/lanchat-ui.xml .\lanchat-ui.xml
Select-String -Path .\lanchat-ui.xml -Pattern 'com.lanchat.next|WebView|Settings|设置' | Select-Object -First 20

# 4) 退出重启（验证第二次启动也存活）
adb shell am force-stop com.lanchat.next
Start-Sleep -Seconds 2
adb shell monkey -p com.lanchat.next -c android.intent.category.LAUNCHER 1
Start-Sleep -Seconds 10
adb shell pidof com.lanchat.next

# 5) 致命日志扫描（无任何输出才算通过）
adb logcat -d -v threadtime | Select-String -Pattern 'FATAL EXCEPTION|AndroidRuntime|java\.lang\.|kotlin\.|UnsatisfiedLinkError|panicked at|Rust panic|PANIC|F DEBUG|signal 11|SIGSEGV|SIGABRT|libc: Fatal signal|abort\(\)'

# 6) 失败时保存现场（发回给维护者分析）
adb logcat -d -v threadtime > .\lanchat-logcat.txt
adb shell screencap -p /sdcard/lanchat-fail.png > $null
adb pull /sdcard/lanchat-fail.png .\lanchat-fail.png

# 7) 无线调试（可选，手机与电脑同一局域网时）
# adb tcpip 5555                 # 需先用 USB 连接一次
# adb connect 192.168.1.XXX:5555 # XXX 换成手机 IP
```

判定：第 3/4 步 `pidof` 均有 PID、第 5 步无致命模式输出、界面 dump 含本应用
包名与 WebView/设置文字，即视为真机启动闪退已修复。再见 `docs/RELEASE_VERIFICATION.md`
§4.1 中模拟器不能覆盖的 ARM64/ColorOS/LAN 真机项，仍需人工逐条确认。

## 5. 产物完整性（每个 Release 都要做）

- [ ] `dist/` 下每个产物都有对应 `SHA256SUMS.txt` 条目，且 `sha256sum -c SHA256SUMS.txt` 通过。
- [ ] Android 产物的 `APKSIGNER_VERIFY.txt` 证书 SHA-256 与 `docs/ANDROID_SIGNING.md` 当前指纹一致（beta.4 起 `0473ad75…a4ba`）；不一致即签名异常，阻断分发。
- [ ] Release 正文由 `release.yml` 自动生成（非草稿）：校验和清单、签名状态、真机验证结论与已知限制均已按当前版本核对。
- [ ] 代码签名状态说明：Windows 安装包**未做代码签名**，SmartScreen 会提示，Release 正文已注明；Android APK 使用发布密钥签名。

## 6. 发布后

- [ ] 不向上游（`https://github.com/cap153/LANChat`）发 PR，不 push 到上游；产物只发本仓库 Releases。
- [ ] 保留本地 Git 历史；tag 与 version 同步记录到 `docs/PROGRESS.md`。
