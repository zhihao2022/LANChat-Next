# LANChat-Next 0.3.0 P2P 开发进度与恢复点

> 基线：v0.2.0-beta.7（29fd251，远程 main 无更新，已核）。分支：`feature/p2p`。

## 已完成

- [x] 远程核查（origin/main == 29fd251）、建分支 feature/p2p。
- [x] 子智能体 A（DSH Remote + webrtc-rs 调研）：选定 webrtc 0.21.3（ring 默认后端、精确 pin），直连分类与 trickle 缓冲要点已纳入设计。
- [x] 架构探索：现有三端口/tls_proxy 泛化点/地址解析边界/file_auth 兼容点全部定位（见 docs/P2P_DESIGN.md）。
- [x] 安全静态审查（条件性 NO-GO，给出 5 项 P0 + 模型）：整改项已逐条写入设计 §2/3/4/8。
- [x] 前端/Android/CI 探索：设置三层选型（SQLite KV 独立命令对）、5 处命令注册清单、Android 前台限制、CSP 约束、信令 CI 产物命名冲突点已定位。
- [x] webrtc 0.21.3 本机编译验证（需 LLVM clang 在 PATH，ring 构建要求；CI runner 需确认）。
- [x] 双 PC 回环原型（临时 crate）：无 MediaEngine 可建数据 PC；连接后新建 DC 无需重协商；`get_selected_candidate_pair` 可读且 typ 可判定；max_message_size=65536（实现取 16KiB 分帧）；1MiB 双向完整。

## 实施顺序

1. signaling_proto（信封/签名/邀请/SDP 与候选校验）+ 单测 → tls_proxy 泛化（expected DID）→ transport/p2p/signaling 客户端 → 边界接线（web_server/peers/tls/commands/lib/main）→ 信令服务二进制 → 前端 → CI/版本 → 双实例动态测试 → 多路审查与修复。

## 待决/风险

- Android 构建含 webrtc（ring + NDK clang）须以 CI 实证；Windows ARM64 本机已证 ring 需 clang 在 PATH。
- 同机双实例测试需 `p2p_allow_loopback` 与 `force_p2p` 强制路径，并以选中候选对记录防 LAN 误判。
- 真实双 SIM CGNAT 穿透未验证（发布后用户测试，不作发布门槛）。

## 恢复点

设计全文见 docs/P2P_DESIGN.md。本文件随每模块完成更新。
