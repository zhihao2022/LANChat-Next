# LANChat-Next 第三方声明 / THIRD-PARTY NOTICES

本文件随源码与发布产物一同分发。它记录上游来源、需要保留声明的第三方依赖，以及需要说明的素材来源。
本项目自身许可见根目录 `LICENSE`（**在版权人确认前尚未提供，公开分发维持阻断**）。

---

## 0. 版权署名

- **上游代码**：版权归上游作者 **cap153** 及其他贡献者所有；上游 `README.md` / `README_CN.md` 的 License 段声明 `MIT License`。上游树与提交历史中不含可引用的 `Copyright (c) <年份> <版权人>` 原文，故此处不代为填写（核实记录见 `docs/LICENSE_EVIDENCE.md` §5）。
- **本项目新增代码**（安全加固、LANChat-Next 品牌、CI/发布工程等，2026 年）：署名 **LANChat-Next contributors**。该署名只覆盖二次开发新增部分，不代替、不覆盖上游版权行。
- 上游原始提交历史、作者署名与 README 中的 MIT 授权声明全部保留（见 `README.md`「来源与致谢」）。

---

## 1. 上游项目

- 项目：**LANChat-Next**，基于 **cap153 / LANChat** 二次开发。
- 上游仓库：https://github.com/cap153/LANChat
- 上游基线提交：`95a645c90823c20d64e68044dc441ee3a7a9705d`（与 `origin/main` 的 merge-base）。
- 上游授权声明：上游 `README.md` / `README_CN.md` 的 License 段落逐字写明 `MIT License`（无版权人、无年份；证据见 `docs/LICENSE_EVIDENCE.md`）。
- 本仓库保留上游原始提交历史，是独立发行版，**不向上游提交 PR**；上游的改动、发布与支持与本仓库无关。

上游致谢条目（随 README 保留）：Tauri、Axum、SQLx。

---

## 2. 第三方依赖许可概览

依赖图由 Cargo 管理，绝大多数依赖采用 MIT / Apache-2.0 及其组合。可用以下命令生成完整依赖清单与许可字段：

```powershell
cd src-tauri
cargo metadata --format-version 1 | ConvertFrom-Json | ForEach-Object { $_.packages } |
  Select-Object name, version, license | Sort-Object name |
  Export-Csv -Path ..\dependency-licenses.csv -Encoding UTF8
```

> 注：`cargo-deny` / `cargo-license` 尚未安装，完整的 `cargo deny check licenses` 合规扫描**尚未执行**；本节基于 `cargo metadata` 声明字段聚合，详见 `docs/LICENSE_STATUS.md` §5。

### 2.1 MPL-2.0 依赖（文件级弱 copyleft，需保留许可证声明）

本项目**只链接使用、不修改其源码**，因此仅需保留其许可证声明；未修改文件可与其它许可代码组合为 Larger Work。若将来修改其中任一文件，须按 MPL-2.0 §3.1 公开该文件的源码。

| 包 | 版本 | 许可 |
|---|---|---|
| `cssparser` | 0.29.6 | MPL-2.0 |
| `cssparser-macros` | 0.6.1 | MPL-2.0 |
| `dtoa-short` | 0.3.5 | MPL-2.0 |
| `option-ext` | 0.2.0 | MPL-2.0 |
| `selectors` | 0.24.0 | MPL-2.0 |

许可正文：https://www.mozilla.org/en-US/MPL/2.0/

### 2.2 可选择 MIT/Apache 的依赖

- `r-efi` 5.3.0 声明为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，本项目按 MIT/Apache-2.0 使用，不触发 LGPL 义务。

### 2.3 无强制 copyleft

依赖图中不存在以 GPL / AGPL / SSPL 为唯一或强制许可的包（详见 `docs/LICENSE_STATUS.md` §5）。

---

## 3. 素材来源说明

- `src/css/vscode.css`：上游原样引入、与上游逐字节相同。文件无版权头，选择器均为本项目业务类名，无 `--vscode-*` 变量或 VS Code 结构类；**推断**为本项目自写样式，仅配色参考 VS Code Dark+ 默认色值。为消除歧义，在此记录该配色参考；若日后核实存在代码复制，须按 VS Code 的 MIT 许可补其版权声明（见 `docs/LICENSE_STATUS.md` §6）。此结论为推断，非事实认定。

---

## 4. 随发布产物分发

- Windows NSIS 安装包通过 `bundle.resources` 内嵌本文件；实际安装目录的 `resources/` 下可查看。
- CI 发布资产（Release assets）附本文件与 `SHA256SUMS.txt`。
- 独立 Web 服务端二进制随 Release 一并分发，本文件同样适用。
