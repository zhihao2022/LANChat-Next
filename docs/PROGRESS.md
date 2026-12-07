# LANChat 开发进度

> 本文件用于跨会话/跨 Agent 恢复任务。每次完成主要模块后更新。
> 最后更新：见文件末尾「变更记录」。

## 当前阶段

**阶段：S1 路径与文件系统止血（进行中）**

## 计划总览（可自主调整顺序）

| 步骤 | 内容 | 状态 |
|---|---|---|
| S1 | 路径穿越 / 任意文件读写 / 未授权外传 | 进行中 |
| S2 | XSS、CSP、Tauri IPC 权限、移除 PowerShell | 待开始 |
| S3 | Ed25519 身份基础设施 + 配对/撤销 | 待开始 |
| S4 | 心跳验签、防重放、身份伪造防护 | 待开始 |
| S5 | 控制面与对等面分离 + 认证 | 待开始 |
| S6 | TLS（rustls mTLS + 指纹 pinning） | 待开始 |
| S7 | 文件传输授权绑定 | 待开始 |
| S8 | 可靠性（发现/心跳/大文件/DB） | 待开始 |
| S9 | 构建、CI、发布准备 | 待开始 |

## 已完成

- 继承上一轮成果：`docs/P0_REVIEW.md`、`docs/DEVELOPMENT_PLAN.md`、`docs/DEVICE_AUTH_DESIGN.md`、`AGENTS.md`。
- Windows ARM64 构建验证通过（NSIS + MSI）。
- `src-tauri/Cargo.toml` 补 `protocol-asset` feature。
- `Makefile` 新增 `windows-arm64` / `windows-arm64-msi` 目标。
- 依赖公告全量核查（OSV，726 包 / ARM64 图 348 包）。

## 关键技术决策

1. **允许与旧版协议不兼容**：不保留不安全接口，不做 v1 心跳兼容。
2. **device_id = base32(SHA-256(SPKI DER))**，而非 Syncthing 的整张证书哈希。
3. **禁止明文回退**：TLS 是唯一传输方式，不做 `ws://` 回退。
4. **未知设备不自动信任**：TOFU 记录但需用户确认才能传文件。
5. **格式化单独提交**，不与业务改动混合。

## 实际测试结果

（本节只记录真实执行过的结果，不推测）

## Git 提交记录

（待记录）

## 恢复执行所需信息

- 工作目录：`C:\Users\zhiha\Desktop\workspace\LANChat`
- 构建：`cd src-tauri && cargo build --release --bin lanchat --features desktop`
- ARM64：`cd src-tauri && cargo tauri build --target aarch64-pc-windows-msvc --bundles nsis`
- 本机 debug 构建需 `CARGO_PROFILE_DEV_DEBUG=0`（否则 `cl` D8050 失败）
- 质量门禁基线：fmt 191 处 diff / clippy 19 告警 / test 0 用例

## 变更记录

- 2026-12-07：初始化本文档，开始 S1。
