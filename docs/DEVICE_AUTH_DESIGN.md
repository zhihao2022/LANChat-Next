# 设备认证与传输加密统一设计

> 状态：**设计稿，未实施**。对应 `docs/DEVELOPMENT_PLAN.md` 的 S3、S4、S6、S7。
>
> 目标：把"身份"和"加密"做成**同一个东西的两个侧面**，而不是两套并存机制。身份标识就是密钥，密钥就是证书，证书就是 TLS 握手的凭证——不再额外引入签名协议。

## 1. 为什么统一

当前代码有三种互不相干的对端识别方式：

| 位置 | 对端怎么被识别 | 问题 |
|---|---|---|
| `discovery.rs:191-202` | UDP 包里的 `id` 字符串 + 源 IP | 任何人可伪造 |
| `web_server.rs` `/ws` | 连接本身不带身份，消息体里自称 `from_id` | 任何连接可冒充任何人 |
| `peer_manager` | 上述两者写入的 `id` → `name/addr` 映射 | 映射被无认证数据覆盖 |

要修的是**同一个缺陷**：身份没有密码学凭证。因此不设计"心跳签名协议"+"HTTP 签名协议"+"WS 认证协议"三套东西，而是：

> **每个安装实例持有一把长期 Ed25519 私钥；公钥自签成 X.509 证书；该证书同时用于 (a) TLS 握手身份、 (b) 心跳签名、 (c) 文件传输授权。对端身份 = 公钥指纹。**

TLS 握手本身完成了认证，其余场景只是复用同一把密钥。

## 2. 身份层

### 2.1 密钥与标识

首次启动生成：

```
identity/
  identity.key      Ed25519 私钥（PKCS#8 DER，文件权限 0600 / Windows 仅当前用户 ACL）
  identity.crt      自签 X.509 v3（SAN: URI:lanchat://<uuid>，有效期 10 年）
```

**device_id 的定义**：

```
device_id = base32( SHA-256( SubjectPublicKeyInfo DER ) )   // 去 padding，32 字符
```

⚠️ **与 Syncthing 的差异（有意为之）**：Syncthing 取的是**整张证书 DER** 的 SHA-256（`docs.syncthing.net/dev/device-ids.html`）。这样做的后果是**重新签发证书（哪怕公钥不变）就会改变 device ID**，因为序列号、有效期、签名都变了。LANChat 的自签证书需要在有效期满后重签，我们不希望用户因此被所有对端视为新设备。因此改为**只对公钥（SPKI）做哈希**：

- 重签证书、改有效期、改 SAN → `device_id` 不变；
- 换密钥 → `device_id` 必然变化（这正是我们要的语义）；
- 哈希对象仍是 DER 编码的定长结构，无歧义。

其余沿用 Syncthing 的做法：base32 编码、去 padding、分组显示，便于人工比对。

### 2.2 展示格式

32 字符，分 4 组 8 字符：

```
MFZWI3DB-ONSGYYLT-MRWGC43E-NRQXGZDM
```

UI 里另显示**短指纹**（前 8 字符 + `…`），配对确认时用。

### 2.3 信任状态（TOFU）

DB 表（配合 S0 的版本化迁移）：

```sql
CREATE TABLE peer_identity (
    peer_id        TEXT PRIMARY KEY,      -- 即 device_id
    spki_sha256    BLOB NOT NULL,         -- 32 B，冗余存储便于快速比对
    display_name   TEXT,
    trust_state    TEXT NOT NULL,         -- 'tofu' | 'trusted' | 'revoked'
    first_seen     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    revoked_reason TEXT
);
```

状态机：

```
首次见到 ──> tofu ──用户确认──> trusted
              │                    │
              │同 id 换公钥        │同 id 换公钥
              ▼                    ▼
           revoked <───────────────┘
```

- `tofu`：已记录指纹但用户未确认。可用于文本消息，**不可**用于文件传输。
- `trusted`：用户确认过短指纹。完整功能。
- `revoked`：同 `peer_id` 出现不同 `spki_sha256`。**永久拒绝**，直到用户手工重置。写 WARN 级日志并在 UI 弹出告警。

**换钥即撤销**是这套设计的核心不变量：`peer_id` 与公钥绑定，绑不上了就说明要么对端重装、要么有人在冒充。

## 3. 传输层

### 3.1 TLS 配置

- 库：`rustls`（≥0.23.48，修复 RUSTSEC-2026-0285/0346/0348/0349），全平台统一，移除 `native-tls`/schannel 分支。
- 服务端：`tokio-rustls`，`ServerConfig` 携带 `identity.crt` + `identity.key`，**要求客户端证书**（mTLS）。
- 客户端：`ClientConfig` 携带同一套证书，`ServerName` 用固定占位名（如 `lanchat`），因为校验收到的不是域名匹配而是指纹。
- 协议版本：TLS 1.3 only（局域网内无历史包袱）。
- ALPN：`lanchat/2`，用于协议版本协商与后续演进。

### 3.2 证书校验：指纹 pinning

自定义 `ServerCertVerifier` / `ClientCertVerifier`。握手期间**不做** CA 链校验（自签证书没有可信 CA），改由握手后回调完成：

```
1. 取对端 leaf 证书，算 spki_sha256
2. 查 peer_identity：
   - 命中且指纹一致 → 通过，按 trust_state 决定权限
   - 命中但指纹不一致 → 拒绝，置 revoked，告警
   - 未命中 → 通过握手但标记 tofu，进入配对流程
3. 校验 leaf 的 SAN URI 与 peer_id 一致（防证书复用）
```

这一步等价于 Syncthing 的"握手完成后计算远端 device ID 并与配置比对"（`docs.syncthing.net/dev/device-ids.html` 的连接建立四步），只是把配置列表换成了 DB 表。

**必须避免的常见错误**：不要在校验器里"先接受再异步检查"。`rustls` 的 `ServerCertVerifier::verify_server_cert` 是同步的，指纹比对必须在那里同步完成，否则会出现"连接已建立但后续被拒"的窗口。

### 3.3 应用到各条链路

| 链路 | 现状 | 目标 |
|---|---|---|
| 文本 WS | `ws://{addr}/ws`（`messaging.rs:39,113,170,630,681`） | `wss://{addr}/ws`，证书来自 `identity` |
| 裸 TCP 回退 | `TcpStream::connect`（`messaging.rs:68,145`） | `tokio_rustls::TlsConnector` 包裹后同协议 |
| 文件上传/下载 | HTTP 明文（`web_server.rs:143`） | HTTPS，同一 `ServerConfig` |
| UDP 心跳 | 明文 `LANChat\|...`（`discovery.rs:100-103`） | 见 §4（UDP 本身不加密，只签名） |
| Android 媒体 | `/api/media` 已有 token + 回环 IP | 沿用，加 mTLS 可选 |

## 4. UDP 心跳：只签名，不加密

UDP 广播需要让同网段所有设备看到，天然无法做 TLS。设计取舍：

- **不加密**：心跳里只有 `id`、`name`、`port`、内存、时间戳，这些信息在 LAN 上本来就通过 mDNS/DHCP 之类泄露，加密收益低。
- **签名**：签名解决的是"能不能冒用身份"，这才是 P0-5 的问题。

### 4.1 报文格式 v2

```
LANChat2|<device_id>|<name>|<port>|<mem_mb>|<unix_ts>|<nonce>|<sig_b64>
```

签名载荷（`|` 分隔，UTF-8，不含 `sig` 字段本身）：

```
v2|device_id|name|port|mem_mb|unix_ts|nonce
```

- `name` 中的 `|` 必须转义或拒绝（否则字段注入）。建议**拒绝**含 `|` 与换行的名字，在设置名字时校验。
- `nonce`：16 字节随机数，base64。接收端 LRU 缓存 10 分钟。
- `unix_ts`：接收端允许 ±120 s 偏差。

### 4.2 接收端流程

```
1. 解析字段；字段数不足 8 或前缀不是 LANChat2 → 按 v1 处理（见 §4.4）
2. 校验 device_id 格式、name 不含控制字符
3. 用 device_id 对应的已固定公钥验签；本地无该公钥 → TOFU 记录（不更新已有 peer 的地址）
4. 校验 unix_ts 在 ±120 s 内
5. nonce 是否已见 → 是则丢弃
6. 通过 → 更新 peer（此时才允许覆盖 name/addr）
```

**关键改动**：`peers.rs:80-87` 现在的无条件覆盖必须改为"验签通过才覆盖"。现在这段代码让任何人一条 UDP 包就能改掉任意 peer 的地址。

### 4.3 地址判定

Syncthing 的教训是"不要相信包内自报的地址"（`docs.syncthing.net/dev/device-ids.html` 用 discovery 只取 device ID 与端口，地址仍以实际来源为准）。LANChat 采用：

- `peer_addr = 源 IP : 包内 port`，但仅在验签通过后采用；
- 若与该 `peer_id` 已有活跃 TCP 连接，**忽略**新心跳里的地址变更（防连接劫持）；
- 地址变更超过阈值时记 WARN。

### 4.4 v1 兼容

接受 `LANChat|...` 旧格式，但：

- 标记 `unverified`，DB 里 `trust_state` 不入表，只进内存并标注；
- **禁止**用于文件传输与 `start_send`；
- 不覆盖已存在的 v2 peer 记录；
- 保留一个版本周期后（建议 v0.3.0）删除。若所有者决定不做兼容（`docs/DEVELOPMENT_PLAN.md` §8 决策 4），直接拒绝更简单。

## 5. 本机 UI 控制面

对等面与 UI 面必须分开，两者信任模型不同：

| 面 | 监听 | 认证 | 用途 |
|---|---|---|---|
| UI 面 | `127.0.0.1` | 每次启动随机 session token（HTTP `Authorization: Bearer` 或 `Sec-WebSocket-Protocol`） | 桌面 WebView / 本机浏览器 |
| 对等面 | `0.0.0.0` | mTLS + 指纹 pinning | 其他 LANChat 实例 |

- 桌面端由 Tauri command 把 token 注入前端（不经 URL、不经 localStorage）。
- Web 模式（无 Tauri）首次访问需配对码：控制台打印一次性 PIN，输入后发 token。
- "允许局域网 Web 访问"是显式开关，默认关闭；开启时必须同时设置访问口令。
- 移除 `CorsLayer::Any`（`web_server.rs:96-99`），UI 面同源无需 CORS。

## 6. 文件传输授权（P0-4）

认证解决"你是谁"，不解决"你能要什么"。文件链路必须额外绑定：

1. `start_send` 不接受 `receiver_addr`，目标取自已认证 peer 的 `peer_addr`。
2. `file_request` 的 `from_id` 必须与当前 mTLS 连接的对端 `device_id` 一致，否则 403。
3. `sender_msg_id` 必须属于本机会话，且对应文件在下载根目录内（`ensure_within`）。
4. 每 peer 速率限制 + 幂等请求 ID。

这正是 Syncthing 的对应做法：文件数据请求除了认证，还要校验"所请求文件名存在于本地索引与全局模型"（`docs.syncthing.net/users/security.html`，"Incoming requests for file data are verified to the extent that the requested file name must exist in the local index and the global model"）。

## 7. 密钥生命周期

| 场景 | 处理 |
|---|---|
| 正常使用 | 密钥永不变更，`device_id` 稳定 |
| 证书到期（10 年） | 用同一私钥重签 → `device_id` 不变（§2.1 的设计收益） |
| 用户主动"重置身份" | 生成新密钥对 → `device_id` 变化，需重新配对，UI 明确警告 |
| 私钥泄露 | 重置身份 + 通知所有已配对 peer 撤销旧 `device_id` |
| 私钥文件丢失 | 重新生成，等同重置 |

**密钥不得进入**：日志、DB、`config.json`、任何 HTTP 响应、崩溃报告。只存 `identity/` 目录。

## 8. 与成熟实现的对照

| 机制 | Syncthing | LANChat 采用 | 差异理由 |
|---|---|---|---|
| 身份 | Ed25519 密钥对 + 自签证书 | 同 | — |
| device ID | SHA-256(证书 DER) base32 | SHA-256(**SPKI**) base32 | 重签证书不应改变身份 |
| 展示 | 分组 + 校验位 | 分组（暂不加校验位） | 简化；如需要可后补 |
| 发现 | local/global discovery | 仅 LAN UDP 广播/组播 | 无中心服务器 |
| 握手认证 | TLS 握手后比对 device ID 白名单 | mTLS + 指纹 pinning（握手内同步完成） | 避免"先接受后检查"窗口 |
| 心跳 | 发现协议本身带 device ID | 签名心跳 v2 | UDP 无 TLS，需显式签名 |
| 文件授权 | 校验文件名在本地索引与全局模型 | 校验 peer 身份 + 消息归属 + 根目录 | 结构不同，语义等价 |

## 9. 实施顺序与验收对照

| 步骤 | 内容 | 对应 `DEVELOPMENT_PLAN.md` | 验收 |
|---|---|---|---|
| 1 | `identity.rs`：密钥生成、device_id、证书 | S3 | 重签证书 device_id 不变；换钥必变 |
| 2 | `peer_identity` 表 + TOFU 状态机 | S3 | 状态转换正确，revoked 拒绝连接 |
| 3 | 心跳 v2 签名与校验 | S4 | 重放/伪造/换钥三类攻击全部拒绝 |
| 4 | 控制面拆分 + session token | S5 | 未认证 `/api/*` 401 |
| 5 | rustls + mTLS + pinning | S6 | MITM 证书替换被拒 |
| 6 | 文件授权绑定 | S7 | 任意 `receiver_addr`/`sender_msg_id` 无效 |

**整体验收门槛**（全部满足才可对外分发）：

1. `tcpdump` 抓包无法看到聊天正文、文件名明文。
2. 用自建 MITM 代理替换证书 → 连接被拒。
3. 重放任意历史 UDP 心跳包 → 被拒。
4. 同 `device_id` 换公钥 → `revoked` 且不更新地址。
5. 所有 `/api/*` 与 `/ws` 无凭证 → 401/403。
6. 路径穿越用例全拒（见 `DEVELOPMENT_PLAN.md` S1 验收）。
7. `cargo audit` 对全部目标平台零高危。
