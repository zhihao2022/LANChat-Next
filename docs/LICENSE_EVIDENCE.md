# MIT 授权声明证据（供版权人确认后完成 LICENSE）

> 整理日期：2026-12-09
> 用途：记录「上游明确声明 MIT」的可复现证据，并预备完整 MIT 许可文本与上游致谢。
> **本文件不认定版权人，不编造 `Copyright` 行。** 版权人/年份须由项目所有者确认后方可写入根目录 `LICENSE` 并解除公开发布阻断。

---

## 1. 结论与边界

**已确认的事实（用户与本地证据一致）：**

- 上游基线提交 `95a645c90823c20d64e68044dc441ee3a7a9705d`（`git merge-base HEAD origin/main`，提交者 `夜未央，天将亮 <67049883+cap153@users.noreply.github.com>`，2026-09-11）的 `README.md` 与 `README_CN.md` 均明确写有 `MIT License` 段落。
- 当前 `README_CN.md:317-319` 仍逐字保留 `## 许可证` / `MIT License`；当前 `README.md:87-92` 保留「来源与致谢」与上游仓库链接。
- 用户明确指示：**不能仅凭 GitHub API `license=null` 判断没有授权**（该字段只表示 GitHub 未识别到 `LICENSE` 文件，不等于上游放弃 MIT 声明），**同时不得编造版权声明**。

**仍未确认、必须由人提供：**

- `Copyright (c) <年份> <版权人>` 中的**年份与版权人姓名/主体**。
- 上游树与全历史中都不存在任何 `Copyright (c) …` 原文；git 提交者邮箱、GitHub 用户名均属提交元数据，**不能据此推导或填写版权行**。

**因此：** 本节证据足以支持「上游以 MIT 条款发布」的判断，但不足以生成一份带准确版权行的有效 `LICENSE`。根目录 `LICENSE`、tag、公开发布在此项确认前维持阻断。

---

## 2. 证据表（全部可本地复现）

| # | 事实 | 复现命令 / 位置 |
|---|---|---|
| 1 | 上游基线提交 = 与 `origin/main` 的 merge-base | `git merge-base HEAD origin/main` → `95a645c90823c20d64e68044dc441ee3a7a9705d` |
| 2 | 基线提交元数据（作者/日期/说明） | `git show -s --format='%H%n%an <%ae>%n%ad%n%s' 95a645c…` → `Update sponsorship information in SPONSOR.md` |
| 3 | 基线 `README.md` 的 MIT 原文 | `git show 95a645c…:README.md` → `## License` 段后紧接 `MIT License` |
| 4 | 基线 `README_CN.md` 的 MIT 原文 | `git show 95a645c…:README_CN.md` → `## 许可证` 段后紧接 `MIT License` |
| 5 | 当前 README_CN 仍保留 MIT | `README_CN.md:317-319`（`## 许可证` / 空行 / `MIT License`） |
| 6 | 当前 README 的上游致谢 | `README.md:8`、`:87-92`（`cap153/LANChat`、保留提交历史、不发 PR） |
| 7 | 上游树无 LICENSE / COPYING / NOTICE | `git ls-tree -r --name-only 95a645c… \| Select-String 'licen\|copying\|notice'` → 空 |
| 8 | GitHub API `license=null` 不等于无授权 | 见 §1 用户指示；`docs/LICENSE_STATUS.md:34-37` 记录该字段与 raw 404，故应结合 README 声明判断，而非单一字段 |
| 9 | 上游 README 致谢条目 | 基线 README `## Acknowledgements` 含 Tauri / Axum / SQLx 等；见 §4「上游致谢」 |

> 证据的逐项死结果亦见 `docs/LICENSE_STATUS.md`（2026-12-07）：API `/license` 404、raw LICENSE 全 404、树内 0 条许可证路径——这些事实与「README 声明 MIT」并不冲突，前者只说明没有独立的 LICENSE 文件。

---

## 3. 预备的完整 MIT 许可文本（`LICENSE` 草稿）

> **不要直接把本段拷成根目录 `LICENSE`**：先把下面唯一的占位行替换为经确认的版权行。除该行外，正文为 MIT 标准文本，可原样使用。

```text
MIT License

Copyright (c) <YEAR> <COPYRIGHT HOLDER — 待项目所有者确认，禁止推定或编造>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

**填表清单（缺一不可）：**

- [ ] 版权年份（例如 `2026`，或区间如 `2026-2027`）——由项目所有者确认。
- [ ] 版权人主体——由项目所有者确认；不得用提交者邮箱、GitHub 昵称或 Agent 推断值代替。
- [ ] 填入后删除本节的 `<YEAR> …` 占位与上述警告段，再落盘为根目录 `LICENSE`。
- [ ] 同步 `src-tauri/Cargo.toml` `[package]`：`license = "MIT"`、`repository = "<公开仓库 URL>"`、`description = "..."`。
- [ ] 统一 `README.md:83-85` 与 `README_CN.md:317-319` 的许可证段落为「见根目录 [LICENSE]」。

---

## 4. 上游致谢（可直接写入 NOTICE / README）

```text
本项目 LANChat-Next 基于 cap153 的 LANChat 二次开发，保留上游原始提交历史。
上游项目：https://github.com/cap153/LANChat
上游基线提交：95a645c90823c20d64e68044dc441ee3a7a9705d
上游 README 授权声明：MIT License（见基线 README.md / README_CN.md 的 License 段）
本仓库为独立发行版，不向上游提交 PR；上游的改动、发布与支持与本仓库无关。
```

第三方致谢（沿用上游与本机依赖审计）：Tauri、Axum、SQLx；MPL-2.0 依赖 5 项与 `r-efi` 三选一的处理见 `THIRD_PARTY_NOTICES.md`。

---

## 5. 上游版权声明复核（2026-12-09，按项目所有者指示执行）

按所有者要求，自行复核了上游 Git 历史、源码版权声明与可获取的公开信息；**未发现任何可据以填写版权行的上游原文**：

| 检查 | 结果 |
|---|---|
| `git log --all --reverse`（上游起点 `cb46007`, 2026-02-15） | 提交者 `captain <cap15369@gmail.com>`（另有拼写 `caprain`）；2026-09-11 起出现 `夜未央，天将亮 <67049883+cap153@users.noreply.github.com>`；均属提交元数据，不是版权声明 |
| `git log --all -p` 检索 `Copyright (c)` / `©` / `SPDX-License-Identifier` / `Licensed under` | 仅命中本项目新建的 `LICENSE_STATUS.md`、`LICENSE_EVIDENCE.md`、`PROGRESS.md` 与一条历史问题记录；**上游代码无版权头** |
| 基线提交 `95a645c` 全树 `git grep -i copyright` | 仅 2 条第三方生成脚本头：`src-tauri/gen/android/gradlew` 与 `gradlew.bat` 的 `# Copyright 2015 the original author or authors.`（Apache-2.0，Gradle 生成文件，与项目代码无关） |
| 上游 README / README_CN | License 段仅裸文本 `MIT License`，无版权人、无年份、无正文 |
| `.github/SPONSOR.md` | 只有「作者」「感谢名单」，无真实姓名/版权主体 |
| 作者公开信息 | 本机网络出口无凭据（`schannel SEC_E_NO_CREDENTIALS` / SSRF 拦截），无法访问 GitHub API 与 raw 文件；且提交者昵称、GitHub 用户名即便可见也**不是版权声明**，不得据此填行 |

**结论：**

- **上游版权人/年份仍无法确认**，维持 `docs/LICENSE_STATUS.md` §8 的待确认项；根目录 `LICENSE` 保持缺失，**暂缓公开发布**。
- 依所有者授权，**本项目新增代码单独署名 `LANChat-Next contributors`**（写入 `THIRD_PARTY_NOTICES.md`，年份 2026 为新增代码的客观年份）；该署名只覆盖二次开发新增部分，**不代替、不覆盖上游版权行**。
- 上游 `cap153` 及其他贡献者的署名、原始提交历史与 README 中的 MIT 授权声明全部保留，见 `README.md:87-92` 与 `THIRD_PARTY_NOTICES.md` §1。
- 本项待确认**不阻塞**本地安装修复、功能测试与构建工作。

---

## 6. 解除发布阻断的人工步骤（版权人确认后）

1. 用 §3 草稿生成根目录 `LICENSE`，删去占位与警告。
2. `src-tauri/Cargo.toml` 补 §3 清单中的三个字段。
3. 统一两份 README 的许可证段落。
4. 将 `docs/LICENSE_EVIDENCE.md`、`docs/LICENSE_STATUS.md`、`THIRD_PARTY_NOTICES.md`、`.github/workflows/` 一并纳入 git（当前工作流未跟踪）。
5. 安装 `cargo-deny` 并新增 `deny.toml`，跑通 `cargo deny check licenses`（当前未做全量依赖许可证扫描）。
6. 新建公开仓库 → push → 观察 CI → 修构建问题 → 打 `v0.2.0-beta.1` tag 触发 Release。

> 第 1–2 步在版权人信息到位前不得由 Agent 代为执行；其余步骤可在确认后立即自动化。
