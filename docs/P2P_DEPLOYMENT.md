# LANChat-Next 跨网络 P2P 信令服务部署

> 适用：0.3.0 起的跨网络直连（direct-only P2P）。设计背景见 `docs/P2P_DESIGN.md`，本文件只讲部署与配置。

## 1. 架构速览

- 信令服务（`lanchat-signaling`）只协调连接：设备认证、邀请、offer/answer/candidate 交换、在线状态与会话路由。
- 聊天消息与文件数据**不经过**信令服务：连通后由两个客户端经 WebRTC DataChannel 端到端直连，通道里照常跑既有的 mTLS + 业务协议，身份仍是 Ed25519 设备证书与 TOFU 信任表。
- 只使用 STUN 收集候选地址，**没有 TURN、没有业务中继**：直连失败即失败，不会改走服务器转发。
- 局域网路径优先：同网段直连成功时不走 P2P；P2P 默认关闭，由用户主动开启。
- 信令服务无状态（不保存密钥、不落业务数据），重启只丢失在线状态与进行中的协商，客户端会自动重连并重新认证。

## 2. 构建与获取二进制

本地构建（Linux / Windows 同一条命令，产物分别为 `lanchat-signaling` 与 `lanchat-signaling.exe`）：

```bash
cd src-tauri
cargo build --release --bin lanchat-signaling --features signaling --no-default-features
```

也可以直接取 CI 产物，无需自备构建环境：

| 来源 | 产物 |
| --- | --- |
| `build.yml` 的 `signaling-linux` job | artifact `lanchat-signaling-linux-x64`（内含 Linux x64 二进制与 `SHA256SUMS.txt`） |
| `build.yml` 的 Windows job | `lanchat-next-windows-x64` / `lanchat-next-windows-arm64` 中含 `lanchat-signaling.exe` |
| Release 资产 | `lanchat-signaling-x64.exe` / `lanchat-signaling-arm64.exe`（已加架构后缀，与 `lanchat-web` 同规则） |

下载后先验校验和再运行，例如 Linux：

```bash
sha256sum -c SHA256SUMS.txt
```

注：信令二进制不含 WebRTC 客户端栈，构建**不需要** clang/ring 工具链，也不需要 Tauri 系统依赖，这是它可以单独在普通 Linux 机器上构建与运行的原因。

## 3. 运行信令服务

```bash
lanchat-signaling --bind 0.0.0.0:19090
```

也可通过环境变量传入同样的监听地址（二选一）：

```bash
SIGNALING_BIND=0.0.0.0:19090 lanchat-signaling
```

服务在该地址上提供两个端点：

| 端点 | 用途 |
| --- | --- |
| `ws://<bind>/ws` | 客户端信令 WebSocket（认证、邀请、SDP/ICE 交换） |
| `http://<bind>/healthz` | 健康检查（HTTP 200 表示存活） |

服务本身只跑明文 HTTP/WS。公网部署时应把它绑在本机回环、只经反向代理对外提供 `wss://`（见下一节）：

```bash
lanchat-signaling --bind 127.0.0.1:19090
```

## 4. 公网部署（必须使用 WSS）

信令的认证挑战、签名信封与邀请交换走 WebSocket。公网不允许裸 `ws://` 或明文 HTTP（中间人可篡改协商、嗅探 DID 与候选地址）：客户端只接受 `wss://` 信令地址，`ws://` 仅允许回环地址用于本地测试（见 §5）。因此公网拓扑固定为：

```text
客户端 --wss (443, TLS)--> Caddy/Nginx --ws (127.0.0.1:19090)--> lanchat-signaling
```

反向代理必须正确转发 WebSocket Upgrade 头，否则信令连接建不起来。

### 4.1 Caddy（推荐，自动 HTTPS）

域名解析到本机后，Caddy 自动申请并续期证书。`/etc/caddy/Caddyfile`：

```caddyfile
sig.example.com {
	reverse_proxy 127.0.0.1:19090
}
```

重载后客户端即可使用 `wss://sig.example.com/ws`。无需手写 Upgrade 头：Caddy 默认处理 WebSocket 升级。

### 4.2 Nginx

`/etc/nginx/conf.d/signaling.conf`

```nginx
# map 必须放在 http 上下文（不要写进 server 块），供 Upgrade 头透传
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name sig.example.com;

    ssl_certificate     /etc/letsencrypt/live/sig.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sig.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:19090;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_read_timeout 86400;
    }
}
```

并加一个仅允许本机的 80 → 443 跳转（略，常用写法）。改完 `nginx -t && systemctl reload nginx`；证书可用 `certbot --nginx` 或 `certbot certonly` 获取。

安全底线（两种方案通用）：

- 信令进程绑 `127.0.0.1:19090`，公网入口只有代理的 443；直接把 19090 明文暴露公网等于放弃 TLS，必须避免。
- 防火墙只放行 443（及证书续期所需的 80）；19090 不对公网开放。

## 5. 客户端配置

在 LANChat「设置」中开启 P2P 并填入：

| 项 | 示例 | 说明 |
| --- | --- | --- |
| P2P 开关 | 开启 | 默认关闭；关闭时 LAN 功能完全不受影响 |
| 信令地址 | `wss://sig.example.com/ws` | 公网必须 `wss://`；`ws://` 只允许 `127.0.0.1` 本地测试 |
| STUN 服务器 | `stun:stun.l.google.com:19302` | 可填多个（逗号分隔），只接受 `stun:`/`stuns:`，`turn:` 会被配置校验拒绝 |

没有 GUI 的部署可用 `LANCHAT_P2P_*` 环境变量覆盖同样的设置项（测试与无界面场景），具体以设置项为准。

## 6. 邀请流程

1. A 在「添加设备」生成邀请串 `LANCHAT-P2P-INVITE:<...>`，经独立渠道（面对面、电话、另一个可信 IM）发给 B——不要指望靠信令服务器转发邀请，因为 B 还没通过信令认识 A。
2. B 在「添加设备」导入邀请串。导入只把 A 记为 `tofu` 观察状态，**绝不自动信任**，且邀请有效期很短（≤600 秒）并只能成功使用一次。
3. 双方在独立渠道核对设备指纹（DID 分组展示），一致后由一方在聊天里确认，A 晋升为 trusted；这是唯一可信的核对方式，不要跳过。
4. 任一方点击连接：双方经信令完成挑战响应认证后交换 SDP/ICE 候选，经 STUN 发现彼此的公网映射地址并尝试直连；连通后在通道上跑既有 mTLS，证书 DID 必须与 P2P 会话 DID 一致。
5. 连通后即可像 LAN 模式一样收发消息与文件；断开后可用「重连」，新一轮协商不需要重新导入邀请（身份已在信任表中）。

## 7. 已知限制（direct-only 的代价）

- **对称 NAT / CGNAT 下直连可能失败。** 运营商 CGNAT、对称型 NAT 没有可预测的公网映射，STUN 给出的地址对端打不进来。本设计明确不提供 TURN 中继兜底，这是取舍而非 bug；两个办公室各一条独立 SIM + 路由器的场景能不能通，取决于两端 NAT 类型与运营商策略。
- 失败时界面会显示后端给出的稳定失败原因代码（如 NAT 不可达、协商超时、验证未通过等），而不是笼统的「连接失败」。排障先看原因代码，再区分是候选可达性问题还是认证/信任问题。
- 路径选择：LAN 在线时优先走 LAN；P2P 只在 LAN 不可达（或测试强制）时建立。浏览器本身不参与 WebRTC 协商（无 mTLS 客户端证书），但无界面的 `lanchat-web` 二进制内的 Rust 传输层随桌面/移动端一致（含 P2P），可经其 HTTP API 驱动（无 GUI 部署/测试场景）。
- **Android 后台限制**：当前没有前台服务实现，信令与 WebRTC 活在应用进程内；退到后台被系统挂起或杀进程后 P2P 将断开。邀请方设备需在前台等待导入方连接；恢复前台后客户端按退避自动重连（操作员主动断开的除外）。

## 8. 安全说明

运营者与用户对这个服务的信任边界要分清：

- **服务器看不见消息和文件内容。** 聊天/文件走端到端 mTLS 直连通道，信令只经手协商 metadata；服务器不持有任何设备密钥，也没有解密能力。
- **服务器看得见 metadata。** 设备 DID、连接时间、会话双方配对关系，以及 SDP 中的 ICE 候选（包含运营商 NAT 分配的公网 IP、DTLS 指纹等）都会经过信令。这属于「连接协调必需的可见性」，不适合在不可信网络里裸跑明文——这也是公网必须 WSS 的原因。
- **邀请串是一次性 bearer 凭据。** 任何拿到邀请串的人都可以抢先烧掉它一次或冒名抢连；防线是「导入不自动信任 + 独立渠道核对指纹后才晋升 trusted」。生成后只经独立渠道发送、用完即弃，过期会自动失效。
- 信令消息本身带签名与防重放绑定（每帧签名、序号严格递增、过期拒绝），服务器按已认证连接验签后才路由；未认证连接只有极短的握手窗口。

## 9. 运维

健康检查（部署完成后先跑这一条）：

```bash
curl -i https://sig.example.com/healthz
# 期望 HTTP 200；404/连接拒绝多半是反代路径或 bind 地址配错
```

- **资源占用极小**：单进程、内存有界（连接数与会话数都有上限），不需要数据库、不需要持久化目录；普通小规格云主机即可。
- **重启无痛**：无状态设计，重启只丢失在线状态与未完成的协商；客户端会退避重连并重新走挑战响应认证。直接 `systemctl restart` 或杀进程重启都不会损坏任何一方数据。
- **日志**：启动与连接事件走标准输出/系统日志（systemd journal），不要把令牌、完整邀请串打进日志。
- **升级**：替换二进制并重启即可，无迁移步骤；客户端与信令协议版本不一致时表现为协商失败原因代码，升级时先保证两端客户端在同一版本。
- **systemd 示例**（可选）：

```ini
[Unit]
Description=LANChat signaling server
After=network.target

[Service]
ExecStart=/usr/local/bin/lanchat-signaling --bind 127.0.0.1:19090
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

排障速查：客户端连不上先 `curl` 上面那条 `/healthz`；能通但协商失败，看客户端界面的失败原因代码并确认两端填了同一个 `wss://` 信令地址、同一 STUN 可达（STUN 走 UDP，注意运营商/防火墙对 UDP 的放行）；直连超时且双方都在 CGNAT 后面，则属于 §7 已知限制，本设计不提供中继兜底。
