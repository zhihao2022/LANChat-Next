# LANChat-Next 第三方声明 / THIRD-PARTY NOTICES

本文件随源码与发布产物一同分发。它记录上游来源、本项目改动的版权署名，以及需要保留声明的第三方依赖与素材。

本项目自身许可见根目录 `LICENSE`（MIT）。

---

## 1. 上游项目与版权归属

- 本项目 **LANChat-Next** 是 **cap153 / LANChat** 的二次开发发行版。
- 上游仓库：<https://github.com/cap153/LANChat>
- 上游基线提交：`95a645c90823c20d64e68044dc441ee3a7a9705d`（与 `origin/main` 的 merge-base）。
- 上游 `README.md` / `README_CN.md` 的 License 段落逐字写明 `MIT License`，但**没有提供具体的版权行（版权人 / 年份）**；上游树与提交历史中也不存在可引用的 `Copyright (c) <年份> <版权人>` 原文。证据见 `docs/LICENSE_EVIDENCE.md`。
- **上游代码及其版权始终归上游作者 cap153 及其他贡献者所有。** 本仓库不主张、也不宣称上游代码版权属于 LANChat-Next 或 zhihao2022。
- 本仓库**保留上游原始提交历史**与全部既有版权声明，是独立发行版，**不向上游提交 PR**；上游的改动、发布与支持与本仓库无关。

## 2. LANChat-Next 新增改动的版权署名

- 本项目自身的**新增代码与改动**（安全加固 S0–S9、LANChat-Next 品牌统一、CI / 发布工程、配套文档等）版权署名：

  `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`

- 该署名**只覆盖二次开发新增部分**，不代替、不覆盖、也不改变上游代码的版权归属；上游代码仍为 cap153 所有（见第 1 节）。
- 根目录 `LICENSE` 中的 MIT 授权同样仅针对上述 LANChat-Next 新增改动；上游代码按其 README 声明的 MIT 条款由上游作者授权。

---

## 3. 第三方依赖许可概览

依赖由 Cargo 管理，绝大多数为 MIT / Apache-2.0 及其组合。下表列出随产物分发、值得单独提示的 crate（版本取自 `src-tauri/Cargo.lock`）。完整字段可用以下命令生成；若本表未列出或许可证有疑问，以各 crate 的 `Cargo.toml` / `LICENSE` 清单（crate manifest）为准：

```powershell
cd src-tauri
cargo metadata --format-version 1 | ConvertFrom-Json | ForEach-Object { $_.packages } |
  Select-Object name, version, license | Sort-Object name |
  Export-Csv -Path ..\dependency-licenses.csv -Encoding UTF8
```

### 3.1 主要 crate

| Crate | 版本（Cargo.lock） | 许可证 |
|---|---|---|
| `tauri` | 2.10.2 | Apache-2.0 OR MIT |
| `tokio` | 1.53.3 | MIT |
| `axum` | 0.7.9 | MIT |
| `sqlx` | 0.8.6 | MIT OR Apache-2.0 |
| `rustls` | 0.23.48 | MIT OR Apache-2.0 OR ISC |
| `ed25519-dalek` | 2.2.0 | MIT OR Apache-2.0 |
| `reqwest` | 0.12.28 / 0.13.2 | MIT OR Apache-2.0 |
| `jni` | 0.21.1 | Apache-2.0 OR MIT |

> 注：上表为本项目直接依赖的许可声明摘要，非全量合规扫描。未列出的依赖请查阅其 crate manifest。

### 3.2 MPL-2.0 依赖（文件级弱 copyleft，需保留许可证声明）

本项目**只链接使用、不修改其源码**，因此仅需保留其许可证声明；未修改文件可与其它许可代码组合为 Larger Work。若将来修改其中任一文件，须按 MPL-2.0 §3.1 公开该文件的源码。

| Crate | 版本（Cargo.lock） | 许可证 |
|---|---|---|
| `cssparser` | 0.29.6 | MPL-2.0 |
| `cssparser-macros` | 0.6.1 | MPL-2.0 |
| `dtoa-short` | 0.3.5 | MPL-2.0 |
| `option-ext` | 0.2.0 | MPL-2.0 |
| `selectors` | 0.24.0 | MPL-2.0 |

许可正文：<https://www.mozilla.org/en-US/MPL/2.0/>

### 3.3 其它说明

- `r-efi` 5.3.0 声明为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，本项目按 MIT / Apache-2.0 使用，不触发 LGPL 义务。
- 依赖图中不存在以 GPL / AGPL / SSPL 为唯一或强制许可的包。

> 说明：`cargo-deny` / `cargo-license` 尚未安装，完整的 `cargo deny check licenses` 合规扫描尚未执行；以上基于 `cargo metadata` 声明字段与 `Cargo.lock` 的聚合，详见 `docs/LICENSE_STATUS.md`。

---

## 4. 素材来源说明

- `src/css/vscode.css`：上游原样引入、与上游逐字节相同。文件无版权头，选择器均为本项目业务类名，无 `--vscode-*` 变量或 VS Code 结构类；**推断**为本项目自写样式，仅配色参考 VS Code Dark+ 默认色值。为消除歧义，在此记录该配色参考；若日后核实存在代码复制，须按 VS Code 的 MIT 许可补其版权声明（见 `docs/LICENSE_STATUS.md`）。此结论为推断，非事实认定。

---

## 5. 随发布产物分发

- Windows NSIS 安装包通过 `bundle.resources` 内嵌本文件；实际安装目录的 `resources/` 下可查看。
- CI 发布资产（Release assets）附本文件与 `SHA256SUMS.txt`。
- 独立 Web 服务端二进制随 Release 一并分发，本文件同样适用。
