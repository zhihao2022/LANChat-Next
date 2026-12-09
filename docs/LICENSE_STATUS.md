# LANChat 许可证现状核查报告

> 2026-12-09 增补（不改动下方 2026-12-07 原始核查记录）：按项目所有者指示复核了上游全历史、源码版权头与可获取的公开信息，**未发现上游版权人/年份的可引用原文**（详见 `docs/LICENSE_EVIDENCE.md` §5）。新增代码按所有者授权单独署名 `LANChat-Next contributors`（写入 `THIRD_PARTY_NOTICES.md` §0），**上游版权行仍为待确认事项，公开发布继续暂缓**。该结论不阻塞本地安装修复、功能测试与构建。

> 核查日期：2026-12-07
> 核查对象：本仓库（下游 fork，远程 `origin` = `https://github.com/cap153/LANChat.git`）与上游 `cap153/LANChat`
> 核查方法：本地文件读取 + `git` 历史 + GitHub REST API + `raw.githubusercontent.com` 直取 + `cargo metadata`
> **本报告只记录可复现的事实，并给出每条的来源。凡属判断而非事实的，一律标注「推断」。**

---

## 1. 结论摘要

**一句话结论：许可证尚未确认——上游 `cap153/LANChat` 没有 `LICENSE` 文件、GitHub API 的 `license` 字段为 `null`，仅在 README 中有一行无版权人的「MIT License」字样；本仓库同样没有 `LICENSE`，`Cargo.toml` 也没有 `license` 字段。因此这构成发布阻断项。**

补充事实：

- 上游、下游**都不存在任何 `Copyright (c) <year> <holder>` 版权行**。本报告因此**无法、也不会**给出版权人名称或年份——那属于编造。
- 本仓库 README 的「MIT License」是一行孤立文本，**不是许可证文本**，也没有版权归属声明。
- 依赖图整体为宽松许可（MIT / Apache-2.0 为主），存在 5 个 MPL-2.0 包与 1 个可选 LGPL-2.1-or-later 包；这两个类别**允许**静态链接与分发，但需履行相应义务（见 §5）。
- `src/css/vscode.css` **没有版权头**，其配色与 VS Code Dark+ 默认色板一致，但样式规则本身是本项目自写的（见 §6，结论为「推断」）。

---

## 2. 证据表

| # | 核查项 | 结果 | 来源 |
|---|---|---|---|
| 1 | 本仓库是否有 `LICENSE` / `LICENSE.md` / `COPYING` | **没有**。根目录仅 `.git`、`.github`、`docs`、`plan`、`src`、`src-tauri`、`.gitignore`、`AGENTS.md`、`config.example.json`、`Makefile`、`README.md`、`README_CN.md`、`sign-apk.sh` | `glob **/{LICENSE,LICENSE.*,LICENCE,LICENCE.*,COPYING,COPYING.*}` → `No files found`；`git ls-files \| grep -i "licen\|copying\|notice"` → 空；根目录 `Get-ChildItem -Force` |
| 1b | 历史上是否出现过 LICENSE | **从未出现**。全部分支、全部提交的路径清单里都没有许可证类路径 | `git log --all --name-only --pretty=format: \| sort -u \| grep -i "^licen\|copying\|^notice"` → 空 |
| 2 | `README_CN.md` 许可证表述原文 | 第 301–303 行：`## 许可证` / 空行 / `MIT License` | `README_CN.md:301-303` |
| 2b | `README.md` 许可证表述原文 | **核查当日原文**为第 301–303 行：`## License` / 空行 / `MIT License`（无版权人、无年份、无正文）。该文件在本次核查期间被并行改动整体重写（323 行 → 56 行），原 301–303 行已不存在；**当前**该段为 `README.md:56` `## 许可证与版权`、`:58` 「本仓库目前尚未包含 `LICENSE` 文件，版权归属待确认。」、`:60` 说明上游声明 MIT 但本仓库版权人与文本未确认、暂不提供 `LICENSE`，并链接本报告 | 核查时：`README.md:301-303`（`git show HEAD:README.md` 可复现）；当前：`README.md:56`、`:58`、`:60` |
| 3 | `src-tauri/Cargo.toml` 的 `[package]` 是否含 `license` / `license-file` | **都没有**。`[package]` 段只有 `name`、`version`、`edition`、`default-run`（第 1–5 行）；全文件 `^\s*license` 匹配 0 条 | `src-tauri/Cargo.toml:1-5`；`cargo metadata` → `license='' license_file='' repository=''` |
| 3b | `repository` / `description` 字段 | 同样缺失（`cargo metadata` 中均为空） | `cargo metadata --no-deps --format-version 1` |
| 4 | 上游 `GET /repos/cap153/LANChat/license` | **HTTP 404**（未找到） | `https://api.github.com/repos/cap153/LANChat/license` |
| 5a | 上游仓库元数据 `license` 字段 | **`null`**（`$null -eq $r.license` → `True`，序列化为空串） | `https://api.github.com/repos/cap153/LANChat` |
| 5b | 上游 raw 许可证文件 | 全部 **404**：`/main/LICENSE`、`/main/LICENSE.md`、`/master/LICENSE`、`/main/COPYING` | `https://raw.githubusercontent.com/cap153/LANChat/main/LICENSE` 等 4 个 URL |
| 5c | 上游全树许可证类路径 | **0 条**（递归树 152 个文件，`truncated: false`） | `https://api.github.com/repos/cap153/LANChat/git/trees/main?recursive=1` |
| 5d | 上游 README 许可证表述 | 与下游一致，仅 `## License` / `MIT License` 两行（第 301、303 行），**无版权行** | `https://raw.githubusercontent.com/cap153/LANChat/main/README.md:301-303` |
| 5e | 上游 README_CN 许可证表述 | `## 许可证` / `MIT License`（第 301、303 行） | `https://raw.githubusercontent.com/cap153/LANChat/main/README_CN.md:301-303` |
| 6 | `cargo-license` / `cargo-deny` 可用性 | **均未安装**（`Get-Command` → NOT FOUND）。故**未做依赖许可证全量扫描**，只做了声明字段聚合 | `Get-Command cargo-license` / `cargo-deny`；`cargo 1.99.1` |
| 6b | 顶层依赖数 | `cargo tree --depth 0` → 1 个包（`lanchat v0.1.5`）；`--depth 1` → **35 个直接依赖**（34 个 runtime + build-dependency `tauri-build`）；`Cargo.toml` 的 `[dependencies]` 段共 **29** 条声明（部分 `optional`、部分只在特定 feature/target 下生效，故与 tree 数不同）。注：本仓库在核查期间新增了 `ed25519-dalek`、`rcgen`、`rustls`、`tokio-rustls` 四个依赖，核查初期为 31 / 25 | 实测 `cargo tree --depth 1 --prefix none`（2026-12-07 21:16）；当日稍早为 31 / 25 |
| 6c | 依赖图规模（声明层面） | `cargo metadata` 共 **741** 个 package；其中 740 个有 `license` 字段，唯一没有的是 `lanchat 0.1.5` 自身（核查初期为 721 / 720） | `cargo metadata --format-version 1` |
| 7 | `src/css/vscode.css` 版权头 | **无**。文件首行为 `:root {`，全文无 `Copyright`/`License`/`Microsoft`/`MIT` 字样 | `src/css/vscode.css:1`；全文正则匹配 0 条 |
| 7b | `src/css/vscode.css` 是否使用 VS Code 专属变量 | **0 处 `--vscode-` 前缀**；用的是自定义变量 `--bg`、`--sidebar`、`--statusbar`、`--keyword`、`--string`、`--macro`、`--comment`、`--class`、`--method`、`--number`、`--border` | `src/css/vscode.css:1-21`（grep `--vscode-` → `No matches found`） |
| 7c | `src/css/vscode.css` 的选择器归属 | 全部是本项目自己的类名（`.container`、`.user-list-container`、`.chat-header`、`.chat-messages`、`.message-text`、`.message-file` 等），**无** `monaco-*`、`codicon*`、`.activitybar`、`.titlebar` 等 VS Code 结构类 | `src/css/vscode.css`（选择器抽样）；`src/css/style.css` 同风格 |
| 7d | 该文件是否为上游原样文件 | **是**，与上游逐字节相同（blob `6552d0a2fb6e86b48568b3dd6e6106de186d27fe`） | `git diff origin/main -- src/css/vscode.css` → 空；`git hash-object` vs `git rev-parse origin/main:src/css/vscode.css` |
| 7e | 该文件的引入者与时间 | 上游作者 `captain <cap15369@gmail.com>`，首次提交 `cf707bb`（2026-02-17，「添加编辑器主题」），后续 `615f4b7`/`e057374`/`6ee9dc7`/`c9564b9`/`b4eeebd` 均为「主题/伪装主题/微调ui」 | `git log --follow --diff-filter=A -- src/css/vscode.css`；`git log --oneline --follow -- src/css/vscode.css` |
| 7f | 该文件在运行期如何被使用 | 作为内置主题 `vscode`（显示名 `VSCode`）随二进制嵌入，经 HTTP `/api/theme/{name}/css` 提供；`/` 与 `index.html` **不**静态引用它 | `src-tauri/src/web_server.rs:2690-2694`（主题列表）、`:2804-2806`（`Asset::get("css/vscode.css")`）；`src/index.html:6` 仅引 `css/style.css` |
| 8 | CI 是否已有发布阻断声明 | **有**：`release.yml` 开头即写明「本仓库尚未确认 LICENSE……不得创建正式 tag、不得对外分发产物」，维护者备忘第 a 项同 | `.github/workflows/release.yml:3-6`、`:244` |
| 8b | 该工作流是否已被 git 跟踪 | **没有**（`git status --short` 显示 `.github/workflows/` 为未跟踪） | `git status --short` → `?? .github/workflows/` |

---

## 3. 上游许可证原文与版权行

### 3.1 API 返回

| 字段 | 值 |
|---|---|
| `license.spdx_id` | **不存在**（`/license` 端点 404，仓库对象 `license` 为 `null`） |
| `license.name` | 不存在（同上） |
| `html_url` | 不存在（同上） |
| `content`（base64） | 不存在（无 license 端点可返回内容） |

### 3.2 版权行原文

**不存在任何版权行。**

上游仓库的全部 152 个文件（`git/trees/main?recursive=1`，`truncated: false`）中没有任何许可证文件，因此没有任何 `Copyright (c) <year> <holder>` 形式的原文可供逐字引用。README 的许可证段落只有一行裸文本 `MIT License`，其前后（`README.md:299-305`、`README_CN.md:298-305`）均为产品特性列表与致谢，**不含版权人、不含年份、不含许可证正文**。

> 结论按任务要求写明：**上游未声明许可证**（GitHub 无法识别，`license` 字段为 `null`；仅在 README 中自称 MIT）。

### 3.3 关于「可观察到的作者信息」的界线

`git` 历史中的提交作者为 `captain <cap15369@gmail.com>`（例如 `cf707bb`、`615f4b7`），仓库所有者为 GitHub 用户 `cap153`。

**这属于提交元数据，不是版权声明，不能据此推导或填写 `Copyright` 行。** 本报告不据此给出任何版权人署名。

---

## 4. 本项目现状与缺口

**已有：**

- **核查当日**：`README.md:303`、`README_CN.md:303` 两处均声称 `MIT License`（与上游一致）。
- **当前**：`README_CN.md:301-303` 仍为 `## 许可证` / `MIT License`；`README.md` 已在核查期间被并行改动重写为 `README.md:56` 「## 许可证与版权」、`:58` 「本仓库目前尚未包含 `LICENSE` 文件，版权归属待确认。」、`:60` 上游声明 MIT 但版权人与文本未确认、暂不提供 `LICENSE`，并链接本报告。
- `.github/workflows/release.yml:3-6` 已把 LICENSE 未确认列为发布阻断项，`:244` 在发布检查清单第 a 项再次要求补齐。
- 依赖侧没有任何包强制 GPL/AGPL/SSPL（见 §5）。

**缺口（按影响排序）：**

1. **无 `LICENSE` 文件** —— GitHub 不识别许可证；对外分发时接收方拿不到授权文本。
2. **无 `Cargo.toml` 的 `license` / `license-file`** —— `cargo metadata`、`cargo deny`、下游打包器都无法判定本包许可。
3. **README 的「MIT License」是无主声明** —— 没有版权人、没有年份、没有正文，不构成有效的授权表示。**当前** `README.md:56-60` 已改为如实说明「尚未包含 `LICENSE` 文件、版权归属待确认」，而 `README_CN.md:301-303` 仍是孤立的 `MIT License` 一行，两份 README 表述不一致。
4. **无 `repository` / `description` 字段** —— 与 §3.2 无关，但同属包元数据缺失。
5. **未做依赖许可证全量扫描** —— `cargo-license` 与 `cargo-deny` 均未安装，仓库也无 `deny.toml`；§5 只是 `cargo metadata` 的声明字段聚合，**不等于合规扫描**。
6. **`src/css/vscode.css` 无来源声明** —— 见 §6，即便结论倾向于「自写」，也建议在 `NOTICE` 中记录配色参考来源以消除歧义。
7. **`.github/workflows/` 尚未纳入 git** —— 阻断声明写在未跟踪文件里，clone 下来的人看不到。

---

## 5. 依赖许可证概览

> **方法说明：`cargo-license` 与 `cargo-deny` 在本机均未安装，因此没有做依赖许可证全量扫描（工具缺失）。** 下表是 `cargo metadata --format-version 1` 对 **741 个第三方包 `license` 声明字段**的聚合结果，属于「声明层面」概览；它不能替代 `cargo deny check licenses`，也未校验各包实际附带的 LICENSE 文件。

| 声明 | 包数 |
|---|---|
| `MIT OR Apache-2.0` | 336 |
| `MIT` | 183 |
| `Apache-2.0 OR MIT` | 60 |
| `MIT/Apache-2.0` | 43 |
| `Zlib OR Apache-2.0 OR MIT` | 20 |
| `Unicode-3.0` | 18 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 15 |
| `MIT OR Apache-2.0 OR Zlib` | 7 |
| `BSD-3-Clause` | 5 |
| `Unlicense OR MIT` | 5 |
| **`MPL-2.0`** | **5** |
| `Apache-2.0` | 5 |
| `BSL-1.0` | 3 |
| `Apache-2.0/MIT` | 3 |
| `ISC` | 3 |
| 其余 30 个包分布在 24 种组合上（各 1–2 个），含 `BSD-2/3`、`0BSD`、`CC0-1.0`、`CDLA-Permissive-2.0`、`Zlib` 等 | 共 30 |
| **`MIT OR Apache-2.0 OR LGPL-2.1-or-later`** | **1**（`r-efi 5.3.0`） |
| （无 `license` 字段） | 1（即 `lanchat 0.1.5` 自身） |

> 上表合计 **741** 个有声明字段的包；`cargo metadata` 共计 **742** 个 package（含本仓库自身 `lanchat 0.1.5`）。核查初期为 721/720，因本仓库期间新增了 `ed25519-dalek`、`rcgen`、`rustls`、`tokio-rustls` 四个依赖而上涨，MPL-2.0 包名单与版本未变。

**MPL-2.0 的 5 个包**（与 `docs/DEVELOPMENT_PLAN.md:68` 的名单一致，已用 `cargo metadata` 复核）：

| 包 | 版本 |
|---|---|
| `cssparser` | 0.29.6 |
| `cssparser-macros` | 0.6.1 |
| `dtoa-short` | 0.3.5 |
| `option-ext` | 0.2.0 |
| `selectors` | 0.24.0 |

**MPL-2.0 义务的正确表述**（依据 https://www.mozilla.org/en-US/MPL/2.0/ 原文）：

- MPL-2.0 是**文件级弱 copyleft**。§2.1 明确授予修改权（"to use, reproduce, make available, **modify**, display, perform, **distribute**, and otherwise exploit its Contributions, either on an unmodified basis, **with Modifications**, or as part of a Larger Work"）。因此**允许修改源文件并分发修改后的版本**。
- 义务在于：§3.1 要求以源码形式分发（含修改）时**继续适用 MPL-2.0** 并告知获取方式；即**被修改的文件本身**须以 MPL-2.0（或兼容许可）公开。
- §3.3 允许把 Covered Software 与其它代码组成 "Larger Work"，按自选许可分发 —— 即**未修改的文件可与其它许可证代码组合**。
- §3.4 规定**不得移除或实质变更许可证声明**（含版权声明、专利声明、免责声明）。
- 本项目对这 5 个包**只做链接使用、不修改其源码**，因此仅需保留其许可证声明即可。若将来修改其中任一文件，需按 §3.1 公开该文件的源码。

**`r-efi 5.3.0`** 为三选一（`MIT OR Apache-2.0 OR LGPL-2.1-or-later`），可按 MIT/Apache 使用，从而避免 LGPL 义务。

**没有任何包以 GPL / AGPL / SSPL 为唯一或强制许可**：`cargo metadata` 全图对 `GPL|SSPL|CPAL|EUPL|OSL|RPL` 的匹配仅命中 1 个包，即 `r-efi 5.3.0`，且其 LGPL-2.1-or-later 只是三选一中的一项，可按 MIT/Apache-2.0 使用。

---

## 6. `src/css/vscode.css` 来源判断（**推断**）

> 本节结论为**推断**，依据是文件头、变量命名、选择器归属与 git 历史。**没有发现任何版权头或来源声明**，因此不存在可引用的授权证据。

**观察到的事实：**

1. **无版权头**：文件第 1 行即 `:root {`，全文无 `Copyright` / `License` / `Microsoft` / `MIT` 字样（`src/css/vscode.css:1`，全文正则 0 命中）。
2. **无 VS Code 专属命名空间**：`--vscode-` 前缀 **0 处**（VS Code WebView / vscode-webview-ui-toolkit 的典型特征是大量 `--vscode-*` 变量）。本项目用的是自定义短变量名 `--bg`、`--sidebar`、`--keyword`、`--string`、`--macro`、`--comment`、`--class`、`--method`、`--number`、`--border`、`--statusbar`（`src/css/vscode.css:1-21`）。
3. **无 VS Code 结构类**：选择器为 `.container`、`.user-list-container`、`.user-name`、`.chat-header`、`.chat-messages`、`.message-*`、`.message-file`、`.file-info`、`.file-icon` 等本项目业务类名；无 `monaco-*`、`codicon*`、`.activitybar`、`.titlebar`、`.breadcrumb`。
4. **配色与 VS Code Dark+ 默认色板逐一吻合**：`#1e1e1e`（编辑器背景）、`#252526`（侧栏）、`#d4d4d4`（正文）、`#569cd6`（关键字）、`#ce9178`（字符串）、`#dcdcaa`（函数/宏）、`#6a9955`（注释）、`#4ec9b0`（类型）、`#b5cea8`（数字）、`#007acc`（状态栏）。
5. **与上游逐字节相同**，由上游作者 `captain` 于 `cf707bb`（2026-02-17，「添加编辑器主题」）引入，后续提交说明为「调整主题 / 伪装主题 / 微调ui」（`git log --follow -- src/css/vscode.css`）。
6. **运行期定位**：内置主题 `vscode`（显示名 `VSCode`），由 `Asset::get("css/vscode.css")` 嵌入后经 HTTP 提供（`src-tauri/src/web_server.rs:2690-2694`、`:2804-2806`）；`src/index.html:6` 不直接链接它。

**推断：**

- 该文件是**本项目为实现「伪装成编辑器」主题而自写的样式表**，**不是**从 VS Code 或 `vscode-webview-ui-toolkit` 复制的源码 —— 判断依据是第 2、3 条（无 `--vscode-*` 变量、无 VS Code 结构类、选择器全是本项目业务类）。
- 其**配色取自 VS Code Dark+ 的默认主题色值**（第 4 条）。这些是十六进制颜色数值，`vscode.css` 未包含任何来自 VS Code 的代码片段、类名或注释。
- 因此：**推断**为「配色致敬 VS Code Dark+，代码本体重写」，据此**不建议**认定存在需要保留的第三方版权声明；但若后续核实确有代码复制，则须按 VS Code 的 MIT 许可保留其版权声明（`docs/P0_REVIEW.md:318` 已提出同一提示）。
- 满足 `AGENTS.md:120` 的要求：来源未核实前不扩大其使用范围。

> **推断，非事实认定。** 若要排除歧义，可在 `NOTICE` 中记录「配色参考 VS Code Dark+ 默认主题色值」并按 MIT 附上 VS Code 的版权声明，代价极低。

---

## 7. MPL-2.0 表述更正记录

`docs/DEVELOPMENT_PLAN.md:68` 原文存在一处错误表述：把 5 个 MPL-2.0 包描述为「为文件级 copyleft，静态链接合法，**但不得修改其源文件**」。

**该说法错误。** MPL-2.0 是文件级弱 copyleft：**允许修改源文件并分发修改后的版本**，义务仅在于被修改的**文件本身**须继续以 MPL-2.0（或兼容许可）公开源码，未修改的文件可与其它许可证代码组合，且不得移除许可证声明（见 §5 引用的 MPL-2.0 §2.1 / §3.1 / §3.3 / §3.4 原文）。

已在该句末就地更正，并保留更正痕迹：

> （2026-12-07 更正：MPL-2.0 是文件级弱 copyleft，允许修改并分发，仅要求被修改文件本身继续以 MPL-2.0 公开。）

`docs/P0_REVIEW.md` 经 `grep "MPL\|Mozilla"` 全文件检索**无匹配**，因此该文件中没有需要更正的 MPL-2.0 表述，未作改动。

---

## 8. 发布前必须完成的事项

- [ ] **确认版权人与年份**（须由项目所有者提供；**不得**由文档或 Agent 代为推定）。
- [ ] 依据上述信息新建 `LICENSE`（若确认沿用 MIT，则写入完整 MIT 正文与准确的 `Copyright (c) <year> <holder>`）。
- [ ] `src-tauri/Cargo.toml` 的 `[package]` 段补 `license`、`repository`、`description`。
- [ ] `README.md` 与 `README_CN.md` 的许可证段落改为链接到 `LICENSE` 文件（当前 `README.md:56-60` 已如实说明缺失，`README_CN.md:301-303` 仍是一行裸文本 `MIT License`，两者需统一）。
- [ ] 补 `NOTICE`：记录 5 个 MPL-2.0 依赖（不修改其源码，保留其许可证声明）、`r-efi` 的三选一选择，以及 `src/css/vscode.css` 配色参考说明。
- [ ] 安装 `cargo-deny`，加 `deny.toml` 并跑通 `cargo deny check licenses` —— **当前该扫描完全未做**。
- [ ] 把 `.github/workflows/` 纳入 git（当前未跟踪），确保阻断声明随仓库分发。
- [ ] 确认上游 fork 的署名方式：保留上游提交历史，并在 README 标明上游来源与 fork 关系（`AGENTS.md` §7 已定「不向上游发 PR」）。
- [ ] 上述全部完成前，维持 `release.yml:3-6` 的阻断：不建正式 tag、不对外分发产物。

---

## 9. 声明

**本报告不构成法律意见，也不替代律师或合规审查。** 它只汇编了可复现的来源（URL 与本地文件行号）与由此得出的直接结论。

**本报告不认定、不推定、也不编造任何版权人姓名或年份。** 在上游与下游均不存在版权行的前提下，任何 `Copyright` 行都必须由项目所有者提供，不得由本文档、注释或工具生成。凡属判断的条目已逐处标注「推断」。
