# 构建与验证

本文档说明如何从源码构建 LANChat 的三种形态，以及哪些结论来自本机实测、哪些仍需 CI 验证。

> ⚠️ **构建产物暂不建议日常使用。** P0-1 ~ P0-7 与 S0~S7 安全加固已完成，S8 可靠性改造与 S9 发布准备已完成；LICENSE 事项已解决（见 [LICENSE_STATUS.md](LICENSE_STATUS.md)），不再是发布阻断项。由于尚未完成两台真机 GUI 的完整文件传输验证，产物请仅在隔离网络做功能验证，不要作为正式版对外分发。见 [PROGRESS.md](PROGRESS.md)、[P0_REVIEW.md](P0_REVIEW.md)。

## 1. 构建目标

仓库有四个构建入口，由 Cargo feature 区分：

| 入口 | 命令 | 产物 |
| --- | --- | --- |
| 桌面端 | `--bin lanchat --features desktop` | `lanchat` / `lanchat.exe`（Tauri v2 外壳 + Axum 服务） |
| Web 服务端 | `--bin lanchat-web --features web --no-default-features` | `lanchat-web`（纯 Axum，无 GUI 依赖） |
| 桌面安装包 | `cargo tauri build` | `.exe`(NSIS) / `.msi`(WiX) / `.deb` / `.rpm` / `.AppImage` |
| Android | `cargo tauri android build --target aarch64` | `.apk` / `.aab` |

`Cargo.toml` 中 `default = ["desktop"]`，所以构建 Web 端必须显式加 `--no-default-features`，否则会连带编译 Tauri 外壳并失败（无 GUI 依赖的环境）。

**前端无构建步骤。** `src-tauri/tauri.conf.json` 配置 `"frontendDist": "../src"`，`src/` 目录即最终产物（原生 JS + CSS）。不需要 Node.js、npm 或任何打包器——这一点对 CI 很关键，流水线里没有 Node 步骤。

## 2. 前置依赖

### 通用

- **Rust stable**（2021 edition）。`rustup toolchain install stable`
- **tauri-cli v2**（只需要打包时用，不是运行时依赖）：
  ```bash
  cargo install tauri-cli --version "^2" --locked
  ```

### Windows

- **MSVC Build Tools**：需勾选 "Desktop development with C++"（含 MSVC v143、Windows 10/11 SDK）。纯 GNU 工具链不受支持。
- **WebView2**：Windows 10/11 已内置；旧系统需安装 Evergreen Runtime。
- 交叉编译 ARM64 需要额外目标：
  ```bash
  rustup target add aarch64-pc-windows-msvc
  ```
  在 x64 机器上编译 ARM64 时，MSVC 链接器需要 ARM64 组件（Build Tools 安装时勾选或补装）。

### Linux

Tauri v2 的 Debian/Ubuntu 依赖，外加本项目自身需要（剪贴板与 TLS）：

```bash
sudo apt-get install -y --no-install-recommends \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libxdo-dev libssl-dev libwayland-dev \
  pkg-config build-essential curl wget file
```

- `libssl-dev`：非 Android 平台用 `reqwest` 的 `native-tls`（`requires` OpenSSL 头文件）。
- `libwayland-dev`：`wl-clipboard-rs` 依赖 Wayland 头文件。
- 打包 `.deb` 额外需要 `libfuse2`（AppImage 时）。

### Android

- **Android SDK** + **NDK**（NDK 版本需与 `ndk-context` / `jni` 依赖匹配）
- **JDK 17+**
- Rust 目标：`rustup target add aarch64-linux-android`（及 `armv7-linux-androideabi` / `x86_64-linux-android` 按需）
- 签名用 keystore：仓库内 `sign-apk.sh` 从本地文件读取密钥，**密钥不得入库**，签名口令只从环境变量 `LANCHAT_STOREPASS` / `LANCHAT_KEYPASS` 读取（CI 走 secret），已无硬编码口令。

## 3. 构建命令

### 3.1 桌面端（本机架构）

```bash
cd src-tauri
cargo build --release --bin lanchat --features desktop
```

产物：`src-tauri/target/release/lanchat`（Windows 为 `lanchat.exe`）。

### 3.2 Web 服务端

```bash
cd src-tauri
cargo build --release --bin lanchat-web --features web --no-default-features
```

产物：`src-tauri/target/release/lanchat-web`。单文件，无需 Tauri 运行时；前端页面由该进程直接托管。

> 加了 `--target` 时产物会落到 `src-tauri/target/<triple>/release/`，而不是 `target/release/`。CI 里所有命令都显式带 `--target`，路径才能统一。

### 3.3 Windows ARM64 安装包

```bash
cd src-tauri
# NSIS（单个 .exe 安装程序，体积小）
cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis
# MSI（企业分发用，需要 WiX）
cargo tauri build --target aarch64-pc-windows-msvc --bundles msi
```

产物：
- `src-tauri/target/aarch64-pc-windows-msvc/release/bundle/nsis/*.exe`
- `src-tauri/target/aarch64-pc-windows-msvc/release/bundle/msi/*.msi`

第一次构建 MSI 会联网下载 WiX 3.14 工具链。若终端报 `schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS`，说明当前进程没有网络凭据，需换到能联网的环境执行。

### 3.4 Windows x64 安装包

```bash
rustup target add x86_64-pc-windows-msvc
cd src-tauri
cargo tauri build --target x86_64-pc-windows-msvc --bundles nsis,msi
```

### 3.5 Linux 安装包

```bash
cd src-tauri
cargo tauri build --bundles deb          # 或 rpm / appimage
```

### 3.6 Android

```bash
cd src-tauri
cargo tauri android build --target aarch64
```

Android 端叠加了 SAF（Storage Access Framework）与 Share Intent 两条文件路径（`android_fd.rs`），与桌面端的路径模型不同，需要单独验证。

## 4. 本机验证状态

本机环境：**Windows on ARM64**，Rust 1.99.1，`tauri-cli 2.13.0`。

### 已实测通过

| 项目 | 结果 |
| --- | --- |
| Windows ARM64 release 编译 | 通过，耗时约 2m52s |
| `lanchat.exe`（ARM64） | 7,677,440 B，PE `Machine = 0xAA64` |
| NSIS 打包 | 通过，`LANChat_0.1.5_arm64-setup.exe` **2.59 MiB** |
| MSI 打包 | 通过，`LANChat_0.1.5_arm64_en-US.msi` **3.71 MiB**，SummaryInformation `Template = Arm64;0` |
| 两个安装包的文件哈希 | 已计算，`Get-FileHash -Algorithm SHA256` 与复算一致 |

### 未在本机验证（需要 CI 或其他机器确认）

| 项目 | 说明 |
| --- | --- |
| Windows x64 构建与打包 | 本机是 ARM64，未实测 x64 目标 |
| Linux 全部构建 | 未在任何 Linux 环境执行；上面的 apt 依赖清单来自 Tauri v2 官方文档与本项目依赖推断 |
| `.deb` / `.rpm` / `.AppImage` 打包 | 未实测 |
| Android 构建 | 未实测，需 SDK + NDK + JDK + keystore |
| GitHub Actions 流水线 | 未实际运行过；YAML 只做过解析校验与 shell 片段本地模拟 |
| 安装包在目标机器上的安装/卸载 | 未实测 |
| 运行时功能（发现、收发、传文件） | 未实测，且当前版本**不应**在真实网络测试 |

## 5. 已知构建告警

- `bundle.identifier` 为 `com.lanchat.app`，以 `.app` 结尾会与 macOS bundle 后缀冲突，Tauri 会告警。暂不修改（改动会影响数据目录）。
- bin 与 lib 同名 `lanchat`，导致 `.pdb` 输出冲突告警。未来 Rust 版本可能将其升级为硬错误。

### debug 构建的特殊情况

本机 `cargo build`（debug）会在 `libsqlite3-sys` 处因 `cl` 报 **D8050** 失败。绕过方式：

```powershell
$env:CARGO_PROFILE_DEV_DEBUG=0
cargo build --bin lanchat --features desktop
```

这是因为 debug 信息超出 MSVC 的 PDB 限制。**release 构建不受影响**，CI 全部走 release，无需该变量。

## 6. 数据与身份文件位置

运行时数据在用户配置目录，不在仓库内：

| 内容 | Windows | Linux |
| --- | --- | --- |
| 配置文件 | `%APPDATA%\lanchat\config.json` | `~/.config/lanchat/` |
| 数据库 | `%APPDATA%\lanchat\*.db` | `~/.local/share/com.lanchat.app/lanchat.db` |
| **设备身份（计划中）** | `%APPDATA%\lanchat\identity\` | 待定 |

关于 `identity/` 目录：这是设备身份与密钥的**计划存放位置**，对应 [DEVICE_AUTH_DESIGN.md](DEVICE_AUTH_DESIGN.md) 中的 Ed25519 身份 + TOFU 模型。

> **当前源码中尚无该目录的实现**（未搜到任何相关代码），不要假设运行时会在该路径生成文件。该目录落地时应当：
> - 私钥文件权限在 Linux/macOS 上为 `0600`；
> - 私钥不出现在日志、数据库和版本控制中；
> - 文件格式与迁移策略在 [DEVICE_AUTH_DESIGN.md](DEVICE_AUTH_DESIGN.md) 中定义。

## 7. 质量门禁

```bash
cd src-tauri
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

> 当前基线（见 [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md) §5 S0）：`fmt` 有 191 处 diff（10 个文件）、`clippy` 19 条告警、`cargo test` **0 个用例**。
> 这三项在 S0 阶段被刻意冻结为已知状态；改动前先跑一遍留存基线，避免把他人的既有问题算成自己引入的。

## 8. CI

- `.github/workflows/build.yml`：`push` / `pull_request` 到 `main` 时构建 Windows x64、Windows ARM64、Linux x64，上传安装包与 `SHA256SUMS.txt`。
- `.github/workflows/release.yml`：推送 `v*` tag 时构建并创建 **draft** Release。

校验下载产物：

```powershell
# Windows
Get-FileHash -Algorithm SHA256 .\LANChat-Next_0.2.0-beta.7_arm64-setup.exe
```

```bash
# Linux / macOS
sha256sum -c SHA256SUMS.txt
```

LICENSE 事项已解决（见 [LICENSE_STATUS.md](LICENSE_STATUS.md)、[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)），不再是发布阻断项。
