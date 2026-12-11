# LANChat-Next 0.3.0 跨网络 P2P 设计（WebRTC direct-only）

> 状态：实施中（feature/p2p，基线 v0.2.0-beta.7 / 29fd251）。
> 目标：两个办公室经独立 SIM + 中兴路由器跨 NAT 点对点聊天与文件传输；仅 STUN、无 TURN、无业务中继，直连失败即失败。LAN 路径优先，P2P 默认关、用户主动开启。浏览器 Web 模式不扩展 P2P（无头 web 二进制内的 Rust 传输层随桌面/移动端一致，仅测试与 API 驱动）。

## 1. 分层与复用

```
现有 UI / 聊天 / 文件传输 / 数据库
            pipeline/
       TransportManager (transport.rs)
        /                \
 LanTransport(现状)    P2pTransport (p2p.rs)
 TCP/mTLS+HTTP/WS      WebRTC DataChannel 字节流
                            |
                     ICE/STUN + 信令服务 (signaling_proto/signaling/signaling_main)
```

复用不变量：WebRTC 只是**不受信的下层传输**。其上继续跑现有 rustls mTLS + HTTP/WS + 50MiB 业务分块/SHA256/尺寸不变量/空文件/失败清理/离线补发（beta.7 原路径不变）。身份仍来自 Ed25519 设备证书指纹 pinning 与 TOFU 信任表，无第二套业务协议。

依赖：`webrtc =0.21.3`（默认 runtime-tokio + crypto-ring，与现有 rustls/ring 工具链一致；精确 pin 至 1.0）、`bytes`、`async-trait`，feature `p2p`（desktop/web 启用，signaling 二进制不启用）。原型已验证（双 PC 回环、连通后新建 DC 无需重协商、选中候选对可读、1MiB 双向回显）。

## 2. 传输适配：每逻辑连接一个 DataChannel + 回环桥

- 每条逻辑 TCP 连接（每个 reqwest 连接、每个 WSS 连接）对应**一个可靠有序 DataChannel**（label `lanchat-<n>`），不做自研多路复用。连通后任意一方均可新建 DC（SCTP/DCEP），无需重新协商。
- `DcStream`（p2p.rs）：`tokio::io::duplex` + 双向泵任务把 DC (`poll()`/`send`) 适配为 `AsyncRead+AsyncWrite`。底层分帧 ≤16KiB（≤协商 max_message_size 与 16KiB 的较小者），PC 构建时设置发送缓冲上限，duplex 缓冲有界（256KiB）。
- 入站：DC → DcStream → `tls_proxy::handle_p2p_stream`（泛化后的既有 mTLS 代理）→ 内部对等面 `127.0.0.1:port+2`。\*\*证书 DID 必须等于当前 P2P 会话 DID\*\*（期望 DID 显式校验），否则在代理层拒绝，不进 handler。签名 DID 头、keep-alive 逐请求重写、WS 裸转发等 beta.4 行为原样复用。
- 出站：每 DID 一个**回环桥监听** `127.0.0.1:0`（OS 分配临时端口），绑定 `(DID, generation)`。桥只做 TCP↔DC 字节泵，**不铸造身份、不终止 TLS**（拓扑 1）：reqwest/WSS 照常对桥地址发起 mTLS，桥把 TLS 字节经 DC 送对端。可信目标固定（本机该 PC 的新 DC），无任意地址转发；桥并发上限 8。
  - 残余风险（已评估）：同机其他进程若猜中桥端口可借桥向固定对端发起连接，但对端按其**自身证书 DID** 识别（pin/TOFU/Trusted 门禁不变），无法冒充桥所属设备身份；代价仅为资源占用（并发上限约束）。
  - 桥地址登记在本进程注册表 `addr→DID`（`tls::expected_for_addr` 优先于全局 pin 表），`set_pin` 同步写入兼容现有 dial 路径；会话结束 `remove_pin` 并注销。桥地址**永不**写入持久化 peer 地址（users 表）、不覆盖 LAN 地址与 pin 记录。
- 路由（`transport::effective_addr`）：LAN 在线地址优先（`mode=auto`）；`mode=force_p2p`（测试）优先桥地址。业务入参仍为 addr 字符串，全部既有发送路径（commands/web_server/messaging/start_send/WS file_request/补发）只在**地址解析边界**改走该辅助函数，下游字节路径零改动。
- P2P-only peer 在 PeerManager 内存中以 `addr=""` 在线呈现（不落库地址；users 行同样存空地址+离线位，重启种子化跳过 pin）。传输层每 2s `mark_heartbeat` 续活，`peers.rs` 的离线扫描对已连通 P2P 会话跳过误判；会话断开后恢复正常心跳离线语义。

## 3. Direct-only

- ICE 服务器只接受 `stun:`/`stuns:`（配置校验拒绝 `turn:`/`turns:` 进入设置）；不配置 TURN，不设 relay 策略。
- 入站候选校验（在交给协议栈之前，signaling_proto）：仅 udp、typ ∈ {host,srflx,prflx}、component 1；拒绝 relay/tcp/mDNS `.local`；IP 拒绝环回（同机测试模式 `LANCHAT_P2P_ALLOW_LOOPBACK=1` 或设置 `p2p_allow_loopback` 除外）、组播、广播、未指定、文档段。公网单播允许（跨运营商 NAT 的 srflx 即此形态）。每会话候选上限 64，去重。
- SDP 校验：≤32KiB；恰一个 `m=application`、无 audio/video、无 `a=ice-lite`、无 relay 候选行；恰一个 `a=fingerprint:sha-256` 且格式严格；role 与 offer/answer 相符。
- 选中路径确认：`pc.sctp().transport().ice_transport().get_selected_candidate_pair()`。连通必须同时满足：选中候选对存在且两端 typ 非 relay、DC 可用、mTLS 探针成功（`Authenticating→Connected`）。无法确认 → 不进入 Connected。连通后每 5s 复查；变 relay 或持续无选中对 → 关闭会话（Failed/Disconnected），不静默降级。
- 连接成功三条件与本节一致；失败有限重试（信令重连退避 + 会话重建次数上限），从不使用业务中继。

## 4. 信令协议（signaling_proto.rs，独立轻量服务 lanchat-signaling）

信令只协调连接：auth、invite/accept、offer/answer/candidate、cancel/bye、在线路由。不处理聊天/文件/RPC，无业务载荷字段。

### 4.1 认证（挑战响应）

WS 连上后：client 发 `hello{did,pub}` → server 发 `auth_challenge{nonce,exp}` → client 发签名 `auth_response`（域 `LANCHAT-P2P-AUTH-v1`，绑定 nonce+exp）→ server 校验 pub↔DID 双绑定 + 验签 + nonce 一次性 → `auth_ok`。未认证连接只允许 hello/auth 两条消息，10s 超时。

### 4.2 签名信封

```json
{"v":1,"type":"offer|answer|candidate|invite|accept|cancel|bye",
 "session_id":"<uuid>","from_did":"..","to_did":"..","from_pub":"<b64url 32B>",
 "seq":1,"exp":1730000000,"payload":{...},"bind":"<b64url sha256>","sig":"<b64url 64B>"}
```

- 签名域 `LANCHAT-P2P-SIG-v1`：长度前缀二进制规范输入绑定 v/type/session/双方 DID/from_pub/seq/exp/payload_sha256/bind。
- `payload_sha256 = SHA256(canonical_json(payload))`；offer/answer 的 payload 含**整段 SDP 原文**（`{sdp, invite_id_sha256?}`），即全 SDP 受签名保护（含 DTLS fingerprint、ufrag、候选），非仅指纹值。
- `bind`：answer/candidate 绑定 offer 签名哈希（`SHA256(offer_sig)`），防 answer 拼接与跨会话 splicing；协商前为 32B 零。
- 接收管线（顺序固定）：大小上限（信令帧 64KiB）→ 严格解析 → exp 窗口（签发寿命上限 300s，拒绝远未来）→ DID/pub 双绑定、`to==本机`、`from!=本机`（防反射）→ 重算 payload_sha256 → `verify_strict` → seq 严格递增（回放缓存于验签后插入）→ trust observe（revoked 拒绝；已建立连接的对端须在 p2p_peers 中）→ 状态机 → SDP/候选校验 → 才触碰 WebRTC 栈。
- 服务端：按已认证连接的 pubkey 同样验签后才路由；校验会话参与方（sessions 表）、每连接限速（令牌桶）、最大候选 64/会话、会话 TTL 180s、连接数上限 256、单 DID 单连接。
- Glare（两边同时发起）：无在途会话时以邀请导入方为发起方；已有出站 offer 时按 DID 字典序小者胜（大者 abort 自方并发 bye），收到 invite 时若自方仅处于 InviteSent 则让行于来方。auto 重连仅字典序小 DID 发起。

### 4.3 邀请

邀请串 `LANCHAT-P2P-INVITE:<b64url(json)>`，inviter 签名域 `LANCHAT-P2P-INVITE-v1`，字段：v、inviter_did、inviter_pub、intended_did（可空）、invite_id（32B 随机）、exp（≤600s）、signaling_url。导入方验签+双绑定+exp 后仅 `observe` 为 tofu（\*\*绝不自动 trusted\*\*），用户经现有指纹确认路径（独立渠道比对设备 DID 分组展示）晋升 trusted 后才可传文件。邀请方在内存保存 `SHA256(invite_id)→exp`（不落盘明文邀请），一次性：有效 offer 验签通过时原子消耗。已知残余风险：邀请字符串被第三方先行使用者可烧毁一次性 id 或以其自身 DID 抢连——须由用户在独立渠道核对指纹（既有确认流程），UI 文案明示。

## 5. 连接状态机与生命周期

```
Disabled → Signaling → IceNegotiating → DirectVerified → Authenticating → Connected
                                                              ↘ Failed / Closing
Connected → Disconnected（PC 断开/路径变 relay/信令会话取消）
```

- 每 DID 至多一个当前会话（generation 单调递增）；新一代建立先终止旧一代全部 DC/桥监听。pending 全局上限 4。
- 同步发起、迟到信令（已连通后非 cancel 一律忽略）、candidate 早到（remote desc 前缓冲，缓冲上限 64）、网络路径变化（复查选中对）、有限重连（信令退避 + 会话重建退避，上限后 Failed 待手动/下轮信令重连）、资源释放（PC close、桥注销、pin 移除、seq 状态清理）。
- 连接建立成功触发离线补发（`resend_pending_messages` 以桥地址），与 LAN 重连边沿同一互斥；路径切换只在新路径 Connected 后发生，不盲目重放业务操作（既有 pending 队列语义）。
- 设备撤销（trust revoked / 删除用户）时关闭会话；每条入站新 DC 先查 DB 信任（revoked 立即拒），桥出站连接同样检查。
- P2P 关闭或信令不可达：LAN 功能完全不变（TransportManager 为空操作回退）。

## 6. 设置与前端

- 设置存 SQLite KV：`p2p_enabled`、`p2p_signaling_url`、`p2p_stun_urls`、`p2p_mode(auto|force_p2p)`、`p2p_allow_loopback`；可经 `LANCHAT_P2P_*` 环境变量覆盖（测试与无 GUI 部署）。信令 URL 校验：`wss://` 通用；`ws://` 仅环回。STUN 仅 `stun:/stuns:`。
- 跨网络设备表 `p2p_peers(did,pubkey,signaling_url,display_name,created_at)`（模块自建表，同 trust.rs 模式）。
- Tauri 命令 + Web HTTP 双实现（注册点：commands.rs、lib.rs、main.rs、capabilities 双份、api.js、web_server UI 路由）：`get_p2p_settings/update_p2p_settings`（即时生效）、`create_p2p_invite`、`import_p2p_invite`、`connect_p2p_peer`、`disconnect_p2p_peer`、`remove_p2p_peer`、`get_p2p_statuses`。前端只经 IPC/同源 HTTP（CSP 不放宽），状态以 1s 轮询 `get_peers` 的新增 `transport_type/p2p_state/p2p_reason` 字段为真值，Tauri 事件仅加速。
- 界面：设置面板 P2P 开关/信令/STUN；添加设备面板生成/复制/导入邀请；设备列表与聊天头部徽章显示 LAN 直连/P2P 直连及失败原因；失败时可重连/断开/移除。全部文本渲染（`textContent/createElement`），原因用后端稳定代码枚举。

## 7. 信令服务部署

`lanchat-signaling`（Axum+WS，同仓二进制，`--features signaling`，不含 WebRTC）。公网 WSS（Caddy/Nginx 反向代理示例见 P2P_DEPLOYMENT.md），本地测试回环 `ws://127.0.0.1:19090`。无状态（重启丢 presence/会话，客户端重连重鉴权），内存有界。

## 8. 与审查结论的对应（实现前静态批判）

采纳：全 SDP 签名 + SDP/候选校验器（§3/4.2）、域分离签名、答案-邀请绑定与消耗语义、回放/反射/glare 策略、桥不铸造身份+显式期望 DID、每连接独立 DC（原型证伪了「需重协商」担忧）、pending 上限与 pre-auth 资源上限、邀请不自动 trusted。调整：trickle 保留（任务书明确要求）但置于同一签名信封与校验器后；公网候选单播允许（实验室跨 NAT 目标本身）；DC-hello 由更强的逐连接 mTLS 证书 DID 校验证明取代；桥 token 前导受 reqwest/tungstenite 拨号模型限制，以「桥不铸造身份」论证替代并在 §2 记录残余风险。
