#!/usr/bin/env python3
"""LANChat-Next 0.3.0 P2P 双实例端到端测试（本地，无需第二台设备）。

启动 1 个信令服务 + 2 个独立 lanchat-web 实例（独立数据目录/身份/端口），
强制 P2P 路径（force_p2p + allow_loopback），验证：
  邀请→信令协商→ICE 直连（选中候选对非 relay）→mTLS→双向文本→
  150MiB 多分块文件+空文件（SHA256）→离线补发→负例→LAN 回归。

前置：已构建 src-tauri/target/debug/{lanchat-web,lanchat-signaling}.exe
用法：python scripts/p2p_e2e_test.py [--keep]
"""

import hashlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEBUG_DIR = os.path.join(ROOT, "src-tauri", "target", "debug")
WEB_BIN = os.environ.get("LANCHAT_WEB_BIN", os.path.join(DEBUG_DIR, "lanchat-web.exe"))
SIG_BIN = os.environ.get("SIGNALING_BIN", os.path.join(DEBUG_DIR, "lanchat-signaling.exe"))

SIG_PORT = 19090
A_PORT = 21000
B_PORT = 21100

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


class Instance:
    def __init__(self, name, port, data_dir, logpath):
        self.name = name
        self.port = port
        self.data_dir = data_dir
        self.cookie = None
        self.proc = None
        self.logpath = logpath

    def start(self):
        # 重启后会话令牌轮换，旧 Cookie 必然失效。
        self.cookie = None
        env = dict(os.environ)
        env["LANCHAT_P2P_ENABLED"] = "1"
        env["LANCHAT_P2P_SIGNALING_URL"] = f"ws://127.0.0.1:{SIG_PORT}"
        env["LANCHAT_P2P_MODE"] = "force_p2p"
        env["LANCHAT_P2P_ALLOW_LOOPBACK"] = "1"
        os.makedirs(self.data_dir, exist_ok=True)
        self._log = open(self.logpath, "ab")
        self.proc = subprocess.Popen(
            [WEB_BIN, "--port", str(self.port), "--db-path", self.data_dir],
            stdout=self._log, stderr=subprocess.STDOUT, env=env,
        )
        return self

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if self.cookie is None:
            for h, v in resp.getheaders():
                if h.lower() == "set-cookie":
                    self.cookie = v.split(";")[0]
        conn.close()
        text = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text else None
        except Exception:
            parsed = text
        return resp.status, parsed

    def wait_ready(self, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                status, _ = self.request("GET", "/")
                if status == 200 and self.cookie:
                    return True
            except Exception:
                pass
            time.sleep(0.5)
        return False

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, body):
        return self.request("POST", path, body)


def wait_connected(inst, peer_did, timeout=40):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            _, statuses = inst.get("/api/p2p_statuses")
            if isinstance(statuses, list):
                for s in statuses:
                    if s.get("did") == peer_did:
                        last = s
                        if s.get("state") == "connected":
                            return s
        except Exception:
            pass
        time.sleep(1.0)
    return last


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main():
    keep = "--keep" in sys.argv
    # 默认放进 target/（本机 %TEMP% ACL 限制 SQLite 建文件，与仓库测试惯例一致）。
    workdir = os.environ.get(
        "P2P_E2E_DIR",
        os.path.join(ROOT, "src-tauri", "target", f"p2p-e2e-{os.getpid()}"),
    )
    os.makedirs(workdir, exist_ok=True)
    print(f"workdir: {workdir}")
    for b in (WEB_BIN, SIG_BIN):
        if not os.path.exists(b):
            print(f"缺少二进制: {b}")
            return 2

    sig_log = open(os.path.join(workdir, "signaling.log"), "ab")
    sig = subprocess.Popen(
        [SIG_BIN, "--bind", f"127.0.0.1:{SIG_PORT}"],
        stdout=sig_log, stderr=subprocess.STDOUT,
    )
    a = Instance("A", A_PORT, os.path.join(workdir, "a-data"), os.path.join(workdir, "a.log")).start()
    b = Instance("B", B_PORT, os.path.join(workdir, "b-data"), os.path.join(workdir, "b.log")).start()
    try:
        # 健康检查
        ok = False
        for _ in range(30):
            try:
                c = http.client.HTTPConnection("127.0.0.1", SIG_PORT, timeout=3)
                c.request("GET", "/healthz")
                r = c.getresponse(); r.read(); c.close()
                ok = r.status == 200
                if ok:
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check("信令服务就绪", ok)
        check("实例 A 就绪", a.wait_ready())
        check("实例 B 就绪", b.wait_ready())

        # 邀请与导入
        st, inv_resp = a.post("/api/p2p_create_invite", {})
        invite = inv_resp.get("invite") if isinstance(inv_resp, dict) else None
        check("A 生成邀请", st == 200 and bool(invite), f"status={st}")
        st, info = b.post("/api/p2p_import_invite", {"invite": invite})
        a_did = info.get("peer_did") if isinstance(info, dict) else None
        check("B 导入邀请", st == 200 and bool(a_did), f"status={st} info={str(info)[:120]}")

        # 篡改邀请负例
        bad = invite[:40] + ("A" if invite[40] != "A" else "B") + invite[41:]
        st_bad, _ = b.post("/api/p2p_import_invite", {"invite": bad})
        check("篡改邀请被拒", st_bad >= 400, f"status={st_bad}")

        # B 确认 A 指纹（独立渠道核对的等价路径）
        st, _ = b.post("/api/confirm_peer", {"peer_id": a_did})
        check("B 确认 A 信任", st == 200, f"status={st}")

        # 等 A 侧看到 B 并确认
        b_did = None
        deadline = time.time() + 20
        while time.time() < deadline and not b_did:
            _, peers = a.get("/api/get_peers")
            if isinstance(peers, list):
                for p in peers:
                    if p.get("id") != a_did:
                        b_did = p.get("id")
                        break
            time.sleep(1.0)
        check("A 发现 B", bool(b_did), f"b_did={b_did}")
        if b_did:
            st, _ = a.post("/api/confirm_peer", {"peer_id": b_did})
            check("A 确认 B 信任", st == 200, f"status={st}")

        sa = wait_connected(a, b_did) if b_did else None
        sb = wait_connected(b, a_did) if a_did else None
        check("A 侧 P2P 已连接", bool(sa and sa.get("state") == "connected"), str(sa)[:200])
        check("B 侧 P2P 已连接", bool(sb and sb.get("state") == "connected"), str(sb)[:200])
        pair_a = (sa or {}).get("ice_pair") or ""
        pair_b = (sb or {}).get("ice_pair") or ""
        print(f"  ICE pair A: {pair_a}")
        print(f"  ICE pair B: {pair_b}")
        check("ICE 直连非 relay", bool(pair_a) and "relay" not in pair_a and "relay" not in pair_b,
              pair_a or pair_b)

        # 文本双向
        tag = uuid.uuid4().hex[:8]
        st, _ = a.post("/api/send_message", {"peer_id": b_did, "peer_addr": "", "content": f"P2P-TEXT-A-{tag}"})
        time.sleep(1.5)
        _, hist = b.get(f"/api/chat_history/{a_did}")
        check("文本 A→B", f"P2P-TEXT-A-{tag}" in json.dumps(hist), f"send status={st}")
        st, _ = b.post("/api/send_message", {"peer_id": a_did, "peer_addr": "", "content": f"P2P-TEXT-B-{tag}"})
        time.sleep(1.5)
        _, hist = a.get(f"/api/chat_history/{b_did}")
        check("文本 B→A", f"P2P-TEXT-B-{tag}" in json.dumps(hist), f"send status={st}")

        # 文件：停 A、离线种入 pending 文件行、重启 A（补发路径走 P2P）
        big_path = os.path.join(workdir, "big150.bin")
        size150 = 150 * 1024 * 1024
        if not (os.path.exists(big_path) and os.path.getsize(big_path) == size150):
            with open(big_path, "wb") as f:
                remaining = size150
                while remaining > 0:
                    n = min(remaining, 1024 * 1024)
                    f.write(os.urandom(n))
                    remaining -= n
        empty_path = os.path.join(workdir, "empty.bin")
        open(empty_path, "wb").close()
        big_sha = sha256_of(big_path)
        print(f"  big150 sha256={big_sha}")

        # 用隔离下载目录（避开系统 Downloads 的安全软件拦截），预创建避免首块落盘失败。
        dl_dir = os.path.join(workdir, "b-downloads")
        os.makedirs(dl_dir, exist_ok=True)
        b.post("/api/update_settings", {"download_path": dl_dir})
        _, settings_b = b.get("/api/get_settings")
        if isinstance(settings_b, dict) and settings_b.get("download_path"):
            dl_dir = settings_b["download_path"]
        print(f"  B download_path={dl_dir}")

        a.stop()
        time.sleep(1)
        db_file = os.path.join(a.data_dir, "lanchat.db")
        if not os.path.exists(db_file):
            cands = [os.path.join(a.data_dir, f) for f in os.listdir(a.data_dir) if f.endswith(".db")]
            db_file = cands[0] if cands else db_file
        now_ts = int(time.time())
        con = sqlite3.connect(db_file)
        for fname, fpath, fsize in [("big150.bin", big_path, size150), ("empty.bin", empty_path, 0)]:
            cur = con.execute(
                "INSERT INTO messages (sender_id, receiver_id, content, msg_type, timestamp, file_path, file_status, file_size, sender_msg_id, status) "
                "VALUES ('me', ?, ?, 'file', ?, ?, 'pending', ?, '0', 'pending')",
                (b_did, fname, now_ts, fpath, fsize),
            )
            con.execute("UPDATE messages SET sender_msg_id = ? WHERE id = ?", (str(cur.lastrowid), cur.lastrowid))
        con.commit()
        con.close()
        a.start()
        check("A 重启就绪", a.wait_ready())
        # B 手动重连确保会话（A 可能为响应方）
        b.post("/api/p2p_connect", {"peer_id": a_did})
        sa = wait_connected(a, b_did, timeout=40)
        check("文件补发前 P2P 已连接", bool(sa and sa.get("state") == "connected"), str(sa)[:160])

        received = os.path.join(dl_dir, "big150.bin") if dl_dir else None
        ok = False
        deadline = time.time() + 180
        while time.time() < deadline:
            if received and os.path.exists(received) and os.path.getsize(received) == size150:
                if sha256_of(received) == big_sha:
                    ok = True
                    break
            time.sleep(2.0)
        check("150MiB 文件经 P2P 送达且 SHA256 一致", ok, f"path={received}")
        empty_received = os.path.join(dl_dir, "empty.bin") if dl_dir else None
        ok_empty = bool(empty_received and os.path.exists(empty_received) and os.path.getsize(empty_received) == 0)
        deadline = time.time() + 30
        while not ok_empty and time.time() < deadline:
            time.sleep(1.0)
            ok_empty = bool(empty_received and os.path.exists(empty_received) and os.path.getsize(empty_received) == 0)
        check("空文件经 P2P 送达", ok_empty, f"path={empty_received}")

        # 离线补发：断开后 A 发文本（pending），B 重连后送达
        st_disc, _ = a.post("/api/p2p_disconnect", {"peer_id": b_did})
        check("A 断开 P2P", st_disc == 200, f"status={st_disc}")
        # 等心跳离线判定（>6s）使发送走 pending 而非直发，避免 LAN 路径假阳性。
        time.sleep(7)
        a.post("/api/send_message", {"peer_id": b_did, "peer_addr": "", "content": f"P2P-OFFLINE-{tag}"})
        b.post("/api/p2p_connect", {"peer_id": a_did})
        ok_off = False
        deadline = time.time() + 40
        while time.time() < deadline:
            _, hist = b.get(f"/api/chat_history/{a_did}")
            if f"P2P-OFFLINE-{tag}" in json.dumps(hist):
                ok_off = True
                break
            time.sleep(1.5)
        check("离线文本经重连补发", ok_off)

        # LAN 回归：关 P2P 后经自定义单播地址走 LAN 文本
        for inst in (a, b):
            inst.post("/api/p2p_settings", {
                "enabled": False, "signaling_url": f"ws://127.0.0.1:{SIG_PORT}",
                "stun_urls": "", "mode": "auto", "allow_loopback": True,
            })
        a.post("/api/add_custom_peer", {"peer": f"127.0.0.1:{B_PORT + 1}"})
        b.post("/api/add_custom_peer", {"peer": f"127.0.0.1:{A_PORT + 1}"})
        lan_ok = False
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                a.post("/api/send_message", {"peer_id": b_did, "peer_addr": f"127.0.0.1:{B_PORT + 1}",
                                              "content": f"LAN-REGRESSION-{tag}"})
            except Exception as e:
                print(f"  LAN send 瞬态错误（继续重试）: {e}")
            time.sleep(2)
            try:
                _, hist = b.get(f"/api/chat_history/{a_did}")
            except Exception:
                continue
            if f"LAN-REGRESSION-{tag}" in json.dumps(hist):
                lan_ok = True
                break
        check("LAN 回归（关 P2P）", lan_ok)
    finally:
        try:
            a.stop()
        except Exception:
            pass
        try:
            b.stop()
        except Exception:
            pass
        sig.terminate()
        try:
            sig.wait(timeout=5)
        except Exception:
            sig.kill()

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n=== {len(RESULTS) - len(failed)}/{len(RESULTS)} passed ===")
    if not keep:
        print(f"日志保留于: {workdir}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
