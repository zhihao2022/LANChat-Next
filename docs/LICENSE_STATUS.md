# LANChat 许可证现状（已解决 / RESOLVED）

> 状态：**已解决，不再是发布阻断项。** 更新：2026-12-10。
> 历史核查记录（2026-12-07 / 12-09）已归档到 `docs/LICENSE_EVIDENCE.md`；本文件只保留结论与决策。

## 1. 结论

本项目 LANChat-Next 的许可证事项已按项目所有者指示解决：

- 根目录新增标准 MIT `LICENSE` 文件，版权行为 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)`，覆盖 **LANChat-Next 自身的修改与新增代码**。
- 上游作者 **cap153**、上游仓库 <https://github.com/cap153/LANChat>、原始提交历史与既有版权声明全部保留；**不主张上游代码版权属于 zhihao2022**。
- 授权说明、上游致谢与第三方依赖声明见根目录 `THIRD_PARTY_NOTICES.md`；证据归档见 `docs/LICENSE_EVIDENCE.md`。
- **本项不再构成发布阻断。**

## 2. 依据（可复现事实）

| 事实 | 来源 |
|---|---|
| 上游 README / README_CN 的 License 段逐字写明 `MIT License`，但**无具体版权行 / 年份** | 上游基线提交 `95a645c90823c20d64e68044dc441ee3a7a9705d` 的 `README.md` / `README_CN.md`；证据见 `docs/LICENSE_EVIDENCE.md` |
| 上游树与全历史不存在 `Copyright (c) <年份> <版权人>` 原文；GitHub API `license` 字段为 `null`、无独立 LICENSE 文件 | `docs/LICENSE_EVIDENCE.md` §2、§5 |
| 本仓库保留上游原始提交历史，未删除任何上游署名 | `git log` / README「来源与致谢」 |
| 项目所有者授权：新增改动使用 `Copyright (c) 2026 zhihao2022 (LANChat-Next modifications)` | 本次任务指示 |

## 3. 决策与边界

- `LICENSE` 采用 MIT 标准正文（逐字保留），因此是有效的 MIT 许可；末尾附上游衍生说明，明确 `LICENSE` 只覆盖 LANChat-Next 修改部分。
- 上游代码仍按其 README 声明的 MIT 条款由上游作者授权；上游无版权行的事实如实记录，**未代为编造上游版权人 / 年份**。
- 依赖侧许可（含 5 个 MPL-2.0 文件级弱 copyleft 包、`r-efi` 的 MIT/Apache/LGPL 三选一、无强制 GPL/AGPL/SSPL）见 `THIRD_PARTY_NOTICES.md` §3 与 `docs/DEVELOPMENT_PLAN.md` §4。

## 4. 声明

本文件记录项目决策与可复现事实，不构成法律意见，也不替代律师或合规审查。
