# LANChat-Next 0.3.0 P2P 开发进度与恢复点

> 基线：v0.2.0-beta.7（29fd251，远程 main 无更新，已核）。分支：`feature/p2p`。
> 目标版本：`0.3.0-beta.1`（Android versionCode 7）。

## 已完成

- [x] 远程核查（origin/main == 29fd251）、建分支 feature/p2p。
- [x] 四路子智能体前置调研：A（DSH Remote + webrtc-rs 选型）、架构探索、安全静态批判（条件性 NO-GO，给出 5 项 P0 + 模型，整改项逐条写入设计）、前端/Android/CI 探索。
- [x] webrtc 0.21.3 双 PC 回环原型验证：连通后新建 DC 无需重协商、选中候选对可读、1MiB 双向完整。
- [x] 实现（按模块）：
  - `signaling_proto.rs`：签名信封（域分离、全 SDP 哈希绑定、answer-bind offer）、挑战响应、邀请、SDP/候选校验器、seq 防重放。
  - `signaling_main.rs`：独立信令服务（auth、签名复验、会话表/​TTL、令牌桶、逐字转发），子智能体 C 实现并冒烟 9/9。
  - `transport.rs` / `transport_disabled.rs`：TransportManager（状态机、邀请/设备表、回环桥、直连确认、mTLS 探针、保活、有限重试）、`p2p.rs`（DcStream 适配 + PcHandler）、`signaling.rs`（客户端重连退避）。
  - 接线：web_server（AppState.transport、P2P HTTP 路由、地址解析边界）、commands（8 命令 + 地址/离线判定 + request_file sender_id）、peers 富化、file_auth P2P-only 容忍、trust 撤销关会话、tls expected_for_addr、tls_proxy 泛化（期望 DID）。
  - 前端（子智能体 E）：P2P 面板、设备/聊天头徽章、用户对话框动作、api 垫片（含 request_file senderId）。
  - CI（子智能体 G）：双工作流信令产物（含 release 重命名规则）+ Linux 信令任务 + `docs/P2P_DEPLOYMENT.md`。
  - 版本三处同步 0.3.0-beta.1 / versionCode 7，工作流与 README 硬编码版本同步。
- [x] 质量门禁（本机）：fmt 干净、clippy（web lib / desktop all-targets / signaling bin）`-D warnings` 干净、web 测试 141 passed（含新增 11 项协议/传输单测）、`cargo audit` 与 CI 忽略口径一致通过（10 项既有漏洞全在 CI 忽略名单，含基线既有的 rkyv 0.7/quick-xml；新增 rkyv 0.8 副本同 ID 覆盖）。
- [x] 本地双实例动态测试 `scripts/p2p_e2e_test.py` **21/21 PASS**：信令就绪、邀请生成/导入、篡改邀请被拒、双侧信任确认、双侧 Connected、ICE 选中对为 host/prflx 非 relay（同机回环暂存为 host 候选）、双向文本、150MiB 三分块文件 SHA256 一致、空文件、断开后离线文本经重连补发、关 P2P 后 LAN 回归。

## 动态测试中发现并修复的问题

1. PC 瞬态 `disconnected` 误杀健康会话（10s 后循环 failed）→ 删除该看门狗，路径丢失由选中候选对复查监控负责。
2. glare：invite 到达时对 initiator 协商中会话按 DID 字典序让行。
3. mTLS 探针竞态：客户端 Finished 飞行滞留 rustls 缓冲 → 探针显式 flush + shutdown + 700ms 排空宽限。
4. DcStream 写泵：`send()` 仅入队不等送达，EOF 立即 close 丢弃在途小帧（WS 认证/文本首当其冲）→ close 前等 `outstanding_bytes` 归零（上限 3s）；同时去掉可能误报错的 `writable()` 预检。

## 进行中

- [ ] 实现后四路静态审查（网络协议与身份认证 / Rust 并发与资源 / 业务兼容性 / 前端及 Android）。
- [ ] 审查修复 + 交叉复核 + 动态复测（正常/安全负例/异常恢复/性能）。
- [ ] push、`feature/p2p` CI（Windows x64/ARM64 + Android + Linux 信令）、合并 main、tag `v0.3.0-beta.1` 发布 Pre-release。

## 待决/风险

- Android 含 webrtc（ring + NDK clang）以 CI 的 `tauri android build` 为准（本机无 NDK 无法交叉编译验证；与基线 rustls/ring 同工具链）。
- 真实双 SIM 运营商 CGNAT 穿透未验证（发布后用户实测，不作发布门槛）；本地同机测试为 host 候选对，不代表广域网 srflx 已验证。
- Android 后台：无前台服务，P2P 需前台运行（UI 已明示）。

## 恢复点

设计全文见 docs/P2P_DESIGN.md；部署见 docs/P2P_DEPLOYMENT.md；动态测试见 scripts/p2p_e2e_test.py。
