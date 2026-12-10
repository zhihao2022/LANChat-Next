# MIT 授权证据归档（已解决 / RESOLVED）

> 整理日期：2026-12-09；状态更新：2026-12-10。
> 用途：归档「上游 README 声明 MIT、但无具体版权行」的可复现证据，以及项目所有者据此作出的决策。
> **本项已解决，不再是发布阻断项。** 当前许可文本见根目录 `LICENSE`，声明与依赖见 `THIRD_PARTY_NOTICES.md`。

## 1. 结论与边界

**已确认的事实：**

- 上游基线提交 `95a645c90823c20d64e68044dc441ee3a7a9705d`（`git merge-base HEAD origin/main`，提交者 `夜未央，天将亮 <67049883+cap153@users.noreply.github.com>`，2026-09-11）的 `README.md` 与 `README_CN.md` 均明确写有 `MIT License` 段落。
- 上游 README 的 License 段只有 `MIT License` 一行文字，**没有版权人、没有年份、没有许可证正文**；上游树与全历史中不存在任何 `Copyright (c) ...` 原文。
- GitHub API `license=null`、`/license` 端点 404、raw LICENSE 全部 404，只说明 GitHub 未识别到独立 LICENSE 文件，不等于上游放弃 MIT 声明（按项目所有者指示，不作为「无授权」的唯一判据）。
- git 提交者邮箱、GitHub 用户名均属提交元数据，不是版权声明，**未据此推导或编造上游版权行**。

**决策（项目所有者授权）：**

- 上游代码版权始终归 cap153 及其他贡献者所有；原始提交历史与既有版权声明全部保留。
- LANChat-Next 自身的新增改动/修改单独署名：`Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，写入根目录 `LICENSE` 与 `THIRD_PARTY_NOTICES.md`。该署名只覆盖新增部分，不代替、不覆盖上游版权行。
- 根目录 `LICENSE` 采用 MIT 标准正文（逐字保留），附上游衍生说明，明确只覆盖 LANChat-Next 修改部分。

## 2. 证据表（全部可本地复现）

| # | 事实 | 复现命令 / 位置 |
|---|---|---|
| 1 | 上游基线提交 = 与 `origin/main` 的 merge-base | `git merge-base HEAD origin/main` → `95a645c90823c20d64e68044dc441ee3a7a9705d` |
| 2 | 基线提交元数据（作者/日期/说明） | `git show -s --format='%H%n%an <%ae>%n%ad%n%s' 95a645c…` → `Update sponsorship information in SPONSOR.md` |
| 3 | 基线 `README.md` 的 MIT 原文 | `git show 95a645c…:README.md` → `## License` 段后紧接 `MIT License` |
| 4 | 基线 `README_CN.md` 的 MIT 原文 | `git show 95a645c…:README_CN.md` → `## 许可证` 段后紧接 `MIT License` |
| 5 | 上游树无 LICENSE / COPYING / NOTICE | `git ls-tree -r --name-only 95a645c… \| Select-String 'licen\|copying\|notice'` → 空 |
| 6 | GitHub API `license=null` / raw 404 | 见 `docs/LICENSE_STATUS.md` 历史归档：API `/license` 404、raw LICENSE 全 404、树内 0 条许可证路径；与「README 声明 MIT」并不冲突 |
| 7 | 上游 README 致谢条目 | 基线 README `## Acknowledgements` 含 Tauri / Axum / SQLx 等 |
| 8 | 全历史检索版权行 | `git log --all -p` 检索 `Copyright (c)` / `©` / `SPDX-License-Identifier` / `Licensed under` 仅命中本项目新建文档与一条历史问题记录；上游代码无版权头 |

## 3. 上游版权声明复核（2026-12-09）

按所有者要求复核上游 Git 历史、源码版权声明与可获取的公开信息；未发现任何可据以填写上游版权行的原文：

| 检查 | 结果 |
|---|---|
| `git log --all --reverse`（上游起点 `cb46007`, 2026-02-15） | 提交者 `captain <cap15369@gmail.com>`（另有拼写 `caprain`）；2026-09-11 起出现 `夜未央，天将亮 <67049883+cap153@users.noreply.github.com>`；均属提交元数据，不是版权声明 |
| 基线提交全树 `git grep -i copyright` | 仅 2 条第三方生成脚本头（`gradlew` / `gradlew.bat`，Apache-2.0，Gradle 生成文件，与项目代码无关） |
| 上游 README / README_CN | License 段仅裸文本 `MIT License`，无版权人、无年份、无正文 |
| `.github/SPONSOR.md` | 只有「作者」「感谢名单」，无真实姓名/版权主体 |

**结论：** 上游版权人/年份无法从仓库材料确认，因此**未代为填写上游版权行**；上游代码版权仍归其作者所有。

## 4. 决议落点

- 根目录 `LICENSE`：标准 MIT 正文 + `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)` + 上游衍生说明。
- `THIRD_PARTY_NOTICES.md`：上游归属、LANChat-Next 改动署名、第三方依赖许可、素材来源。
- `docs/LICENSE_STATUS.md`：RESOLVED 状态摘要。
- 本文件：证据归档。

> 本文件记录可复现事实与项目决策，不构成法律意见，也不替代律师或合规审查。凡属判断的条目已逐处标注「推断」；上游版权人/年份从未被推定或编造。
