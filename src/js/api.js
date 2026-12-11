// 防御性获取 Tauri 接口
const getTauri = () => window.__TAURI__;

// CSS 选择器标识转义：对端标识（peer.id / stream_id 等）进入属性选择器前
// 必须转义，否则含引号/方括号的畸形标识可令 querySelector 抛错或误选元素。
function cssEscape(value) {
  const s = String(value ?? "");
  return window.CSS && CSS.escape ? CSS.escape(s) : s;
}

// Tauri invoke 的拒绝值是后端 Err(String) 本身（纯字符串，没有 .message）。
// 历史代码对字符串取 e.message 得到 "undefined"，吞掉了后端真实错误
// （如「请先确认对方设备…」）。统一走 errText 提取可读错误文本。
function errText(e) {
  if (!e) return "未知错误";
  if (typeof e === "string") return e;
  if (e.message) return e.message;
  if (e.error) return typeof e.error === "string" ? e.error : JSON.stringify(e.error);
  try {
    const s = JSON.stringify(e);
    if (s && s !== "{}") return s;
  } catch (_) {
    // 循环引用等不可序列化对象走 String 兜底
  }
  return String(e);
}

async function apiGetMyName() {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端环境
    try {
      console.log("[JS-API] 正在通过 Tauri 调用 get_my_name");
      return await tauri.core.invoke("get_my_name");
    } catch (e) {
      console.error("[JS-API] Tauri 调用失败:", e);
      return "Tauri错误";
    }
  } else {
    // Web 端环境
    try {
      console.log("[JS-API] 正在通过 HTTP 调用 get_my_name");
      const resp = await fetch("/api/get_my_name");
      const data = await resp.json();
      return data.name;
    } catch (e) {
      console.error("[JS-API] Web 请求失败:", e);
      return "Web未连接";
    }
  }
}

async function apiGetMyId() {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端环境
    try {
      console.log("[JS-API] 正在通过 Tauri 调用 get_my_id");
      return await tauri.core.invoke("get_my_id");
    } catch (e) {
      console.error("[JS-API] Tauri 调用失败:", e);
      throw new Error("获取 ID 失败: " + e);
    }
  } else {
    // Web 端环境
    try {
      console.log("[JS-API] 正在通过 HTTP 调用 get_my_id");
      const resp = await fetch("/api/get_my_id");
      const data = await resp.json();
      return data.id;
    } catch (e) {
      console.error("[JS-API] Web 请求失败:", e);
      throw new Error("获取 ID 失败: " + e);
    }
  }
}

// 查询对端信任状态（文件传输门禁）：{state: trusted|tofu|revoked|unknown, short_fingerprint}
async function apiGetPeerTrust(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("get_peer_trust", { peerId });
  }
  const resp = await fetch("/api/peer_trust", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ peer_id: peerId }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `查询设备信任状态失败: HTTP ${resp.status}`);
  }
  return data;
}

// 用户比对指纹后确认信任该设备（tofu/revoked → trusted）
async function apiConfirmPeer(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("confirm_peer_trust", { peerId });
  }
  const resp = await fetch("/api/confirm_peer", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ peer_id: peerId }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "确认设备失败");
  }
  return data;
}

// P2P 设置：{enabled, signaling_url, stun_urls[], mode, allow_loopback}
async function apiGetP2pSettings() {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("get_p2p_settings");
  }
  const resp = await fetch("/api/p2p_settings");
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `获取 P2P 设置失败: HTTP ${resp.status}`);
  }
  return data;
}

// 更新 P2P 设置并立即生效；stunUrls 为逗号拼接字符串，错误为纯字符串走 errText()
async function apiUpdateP2pSettings(enabled, signalingUrl, stunUrls, mode, allowLoopback) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("update_p2p_settings", {
      enabled,
      signalingUrl,
      stunUrls,
      mode,
      allowLoopback,
    });
  }
  const resp = await fetch("/api/p2p_settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      enabled,
      signaling_url: signalingUrl,
      stun_urls: stunUrls,
      mode,
      allow_loopback: allowLoopback,
    }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "保存 P2P 设置失败");
  }
  return data;
}

// 生成邀请字符串（intendedDid 可选，未指定时邀请对端不限定）
async function apiCreateP2pInvite(intendedDid) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("create_p2p_invite", {
      intendedDid: intendedDid || null,
    });
  }
  const resp = await fetch("/api/p2p_create_invite", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ intended_did: intendedDid || null }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "生成邀请失败");
  }
  if (typeof data === "string") return data;
  return data.invite || data;
}

// 导入邀请：返回 {peer_did, fingerprint, signaling_url, expires_at}
async function apiImportP2pInvite(invite) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("import_p2p_invite", { invite });
  }
  const resp = await fetch("/api/p2p_import_invite", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ invite }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "导入邀请失败");
  }
  return data;
}

async function apiConnectP2pPeer(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("connect_p2p_peer", { peerId });
  }
  const resp = await fetch("/api/p2p_connect", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ peer_id: peerId }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "连接 P2P 失败");
  }
  return data;
}

async function apiDisconnectP2pPeer(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("disconnect_p2p_peer", { peerId });
  }
  const resp = await fetch("/api/p2p_disconnect", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ peer_id: peerId }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "断开 P2P 失败");
  }
  return data;
}

async function apiRemoveP2pPeer(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("remove_p2p_peer", { peerId });
  }
  const resp = await fetch("/api/p2p_remove", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ peer_id: peerId }),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok || data.success === false) {
    throw new Error(data.error || "移除跨网络设备失败");
  }
  return data;
}

// P2P 连接状态列表：[{did, state, reason, transport, ice_pair, bridge_addr}]
async function apiGetP2pStatuses() {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("get_p2p_statuses");
  }
  const resp = await fetch("/api/p2p_statuses");
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `获取 P2P 状态失败: HTTP ${resp.status}`);
  }
  if (Array.isArray(data)) return data;
  if (Array.isArray(data.statuses)) return data.statuses;
  if (Array.isArray(data.peers)) return data.peers;
  return [];
}

// 获取设置
async function apiGetSettings() {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端
    try {
      console.log("[JS-API] 通过 Tauri 获取设置");
      return await tauri.core.invoke("get_settings");
    } catch (e) {
      console.error("[JS-API] 获取设置失败:", e);
      throw new Error("获取设置失败: " + e);
    }
  } else {
    // Web 端
    try {
      console.log("[JS-API] 通过 HTTP 获取设置");
      const resp = await fetch("/api/get_settings");
      const data = await resp.json();
      return data;
    } catch (e) {
      console.error("[JS-API] 获取设置失败:", e);
      throw new Error("获取设置失败: " + e);
    }
  }
}

// 更新设置
async function apiUpdateSettings(downloadPath, port, dbPath, autoDownload) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端
    try {
      console.log("[JS-API] 通过 Tauri 更新设置");
      return await tauri.core.invoke("update_settings", {
        downloadPath,
        port,
        dbPath,
        autoDownload,
      });
    } catch (e) {
      console.error("[JS-API] Failed to update settings:", e);
      throw new Error("Failed to update settings: " + e);
    }
  } else {
    // Web 端
    try {
      console.log("[JS-API] 通过 HTTP 更新设置");
      const resp = await fetch("/api/update_settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          download_path: downloadPath,
          port: port,
          db_path: dbPath,
          auto_download: autoDownload,
        }),
      });
      const data = await resp.json();
      if (data.error) {
        throw new Error(data.error);
      }
      return data;
    } catch (e) {
      console.error("[JS-API] Failed to update settings:", e);
      throw new Error("Failed to update settings: " + e);
    }
  }
}

// 获取默认下载路径
async function apiGetDefaultDownloadPath() {
  const tauri = getTauri();

  if (tauri) {
    try {
      return await tauri.core.invoke("get_default_download_path");
    } catch (e) {
      console.error("[JS-API] 获取默认路径失败:", e);
      return "/storage/emulated/0/Download/LANChat";
    }
  } else {
    return "/tmp/lanchat";
  }
}

async function apiUpdateMyName(newName) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端环境
    try {
      console.log("[JS-API] 正在通过 Tauri 调用 update_my_name");
      return await tauri.core.invoke("update_my_name", { newName });
    } catch (e) {
      console.error("[JS-API] Tauri 调用失败:", e);
      throw new Error("更新失败: " + e);
    }
  } else {
    // Web 端环境
    try {
      console.log("[JS-API] 正在通过 HTTP 调用 update_my_name");
      const resp = await fetch("/api/update_my_name", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: newName }),
      });
      const data = await resp.json();
      if (data.error) {
        throw new Error(data.error);
      }
      return data.name;
    } catch (e) {
      console.error("[JS-API] Web 请求失败:", e);
      throw new Error("更新失败: " + e);
    }
  }
}

// 导出监听函数，同样要做环境判断
async function apiListen(eventName, callback) {
  console.log("[JS-API] 尝试监听事件:", eventName);
  const tauri = getTauri();
  if (tauri) {
    console.log("[JS-API] ✓ Tauri 环境，注册事件监听器:", eventName);
    const unlisten = await tauri.event.listen(eventName, callback);
    console.log("[JS-API] ✓ 事件监听器注册成功:", eventName);
    return unlisten;
  } else {
    console.warn(`[JS-API] ✗ 当前环境不支持监听事件: ${eventName}`);
    return () => {}; // 返回空函数
  }
}

// 获取在线用户列表（仅 Web 端使用）
async function apiGetPeers() {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端通过 Tauri 命令获取
    try {
      return await tauri.core.invoke("get_peers");
    } catch (e) {
      console.error("[JS-API] 桌面端获取用户列表失败:", e);
      return [];
    }
  } else {
    // Web 端通过 HTTP 轮询
    try {
      const resp = await fetch("/api/get_peers");

      if (!resp.ok) {
        console.error("[JS-API] HTTP 错误:", resp.status, resp.statusText);
        return [];
      }

      const text = await resp.text();

      if (!text) {
        console.warn("[JS-API] 响应为空");
        return [];
      }

      const peers = JSON.parse(text);
      return peers;
    } catch (e) {
      console.error("[JS-API] 获取用户列表失败:", e);
      return [];
    }
  }
}

// 发送文本消息
async function apiSendMessage(peerId, peerAddr, content) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端
    try {
      console.log("[JS-API] 通过 Tauri 发送消息");
      return await tauri.core.invoke("send_message", {
        peerId,
        peerAddr,
        content,
      });
    } catch (e) {
      console.error("[JS-API] 发送消息失败:", e);
      throw new Error("发送失败: " + e);
    }
  } else {
    // Web 端
    try {
      console.log("[JS-API] 通过 HTTP 发送消息");
      const resp = await fetch("/api/send_message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          peer_id: peerId, // 添加接收者ID
          peer_addr: peerAddr,
          content,
        }),
      });
      const data = await resp.json();
      if (data.error) {
        throw new Error(data.error);
      }
      return data;
    } catch (e) {
      console.error("[JS-API] 发送消息失败:", e);
      throw new Error("发送失败: " + e);
    }
  }
}

// 获取聊天历史（支持分页）
async function apiGetChatHistory(peerId, limit = 10, offset = 0) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端
    try {
      if (offset > 0) {
        // 使用带偏移量的版本
        return await tauri.core.invoke("get_chat_history_with_offset", {
          peerId,
          limit,
          offset,
        });
      } else {
        // 使用默认版本
        return await tauri.core.invoke("get_chat_history", { peerId });
      }
    } catch (e) {
      // 失败必须抛出：返回 [] 会被 loadChatHistory 当成「无消息」清屏（误导为记录丢失）
      console.error("[JS-API] 获取历史消息失败:", e);
      throw new Error("获取历史消息失败: " + errText(e));
    }
  } else {
    // Web 端
    try {
      // 始终传递 limit 和 offset 参数
      const url = `/api/chat_history/${encodeURIComponent(peerId)}?limit=${limit}&offset=${offset}`;

      const resp = await fetch(url);

      if (!resp.ok) {
        throw new Error(`获取历史消息失败: HTTP ${resp.status}`);
      }

      const text = await resp.text();

      if (!text) {
        throw new Error("获取历史消息失败: 响应为空");
      }

      const data = JSON.parse(text);
      return data.messages || [];
    } catch (e) {
      console.error("[JS-API] 获取历史消息失败:", e);
      throw new Error("获取历史消息失败: " + errText(e));
    }
  }
}

// 发送文件
// 获取设备可用内存（估算）
function getAvailableMemory() {
  if (navigator.deviceMemory) {
    // 使用 Device Memory API（如果可用）
    return navigator.deviceMemory * 1024 * 1024 * 1024; // 转换为字节
  }
  // 默认估算：假设设备有 2GB 内存
  return 2 * 1024 * 1024 * 1024;
}

// 根据设备内存和文件大小计算最优分块大小
function calculateOptimalChunkSize(fileSize) {
  const availableMemory = getAvailableMemory();
  // 使用可用内存的 80%（大胆使用内存以获得更快的速度）
  const maxChunkMemory = availableMemory * 0.8;

  // 根据文件大小选择分块策略，基础大小调大
  let baseChunkSize;
  if (fileSize < 100 * 1024 * 1024) {
    // < 100MB：100MB 分块
    baseChunkSize = 100 * 1024 * 1024;
  } else if (fileSize < 500 * 1024 * 1024) {
    // 100-500MB：200MB 分块
    baseChunkSize = 200 * 1024 * 1024;
  } else if (fileSize < 1024 * 1024 * 1024) {
    // 500MB-1GB：300MB 分块
    baseChunkSize = 300 * 1024 * 1024;
  } else if (fileSize < 5 * 1024 * 1024 * 1024) {
    // 1-5GB：400MB 分块
    baseChunkSize = 400 * 1024 * 1024;
  } else {
    // > 5GB：500MB 分块
    baseChunkSize = 500 * 1024 * 1024;
  }

  // 根据可用内存调整分块大小（不超过可用内存的 80%）
  const chunkSize = Math.min(baseChunkSize, Math.floor(maxChunkMemory));

  console.log(
    "[JS-API] 设备内存:",
    Math.round(availableMemory / (1024 * 1024 * 1024)),
    "GB",
  );
  console.log(
    "[JS-API] 可用内存预算:",
    Math.round(maxChunkMemory / (1024 * 1024)),
    "MB",
  );
  console.log(
    "[JS-API] 计算的分块大小:",
    Math.round(chunkSize / (1024 * 1024)),
    "MB",
  );

  return chunkSize;
}

async function apiSendFile(peerId, peerAddr, file, filePath) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端/移动端 - 使用 Tauri 对话框选择文件或使用提供的路径
    try {
      console.log("[JS-API] Tauri 环境发送文件");

      let selectedPath = filePath;

      // 如果没有提供文件路径，使用对话框选择
      if (!selectedPath) {
        const selected = await tauri.dialog.open({
          multiple: false,
          title: "选择要发送的文件",
        });

        if (!selected) {
          return { cancelled: true };
        }

        selectedPath = Array.isArray(selected) ? selected[0] : selected;
      }

      console.log("[JS-API] 文件路径:", selectedPath);

      // 监听后端传来的进度事件
      let unlistenProgress;
      if (tauri.event) {
        unlistenProgress = await tauri.event.listen(
          "upload_progress",
          (event) => {
            const speed = event.payload.speed_mb_s;
            const senderMsgId = event.payload.sender_msg_id;
            if (!senderMsgId) return;
            const msgEl = document.querySelector(`[data-sender-msg-id="${cssEscape(senderMsgId)}"]`);
            const statusDiv = msgEl?.querySelector(".file-uploading");
            if (statusDiv) {
              statusDiv.textContent = Math.round(speed) + " MB/s";
            }
          },
        );
      }

      try {
        // 直接调用后端统一命令，后端会自动处理 content URI 和普通路径
        const result = await tauri.core.invoke("send_file", {
          peerId,
          peerAddr,
          filePath: selectedPath,
        });
        console.log("[JS-API] 文件发送成功:", result);

        return result;
      } finally {
        // 取消事件监听
        if (unlistenProgress) {
          unlistenProgress();
        }
      }
    } catch (e) {
      console.error("[JS-API] 文件发送失败:", e);
      throw new Error("发送失败: " + errText(e));
    }
  } else {
    // Web 模式（浏览器）无法出示 mTLS 客户端证书，不能直连对端的 mTLS 端口。
    // 浏览器直传 /api/upload 在 S6 之后已不可用，统一在入口禁用（桌面端走上面的 Tauri IPC 分支）。
    throw new Error("Web 模式暂不支持发送文件：浏览器无法建立 mTLS 对等连接，请使用桌面端 / Android 版本");
    // 以下代码为历史遗留的明文直连路径，保留仅为参考，运行时不会执行：
    const fileName = file.name;
    const fileSize = file.size;

    // 统一创建上传记录，后端返回 is_online 和 file_status
    const createResp = await fetch("/api/create_upload_record", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        file_name: fileName,
        file_size: fileSize,
        timestamp: Math.floor(Date.now() / 1000),
        receiver_id: peerId,
      }),
    });
    const createData = await createResp.json();
    if (!createData.success) throw new Error("创建记录失败");

    const msgId = createData.msg_id;

    // 保存 File 引用（供重试 / 离线补发 / 手动下载）
    if (!window.__pendingUploads) window.__pendingUploads = {};
    window.__pendingUploads[msgId] = {
      file,
      peerId,
      peerAddr,
      fileName,
      fileSize,
    };

    // 后端根据 peer_manager 判断在线状态，返回 is_online 和对应的 file_status
    if (!createData.is_online) {
      // 离线：记录已保存为 pending，等待上线后 resend_pending_messages 补发
      return {
        success: true,
        status: "pending",
        msg_id: msgId,
        file_name: fileName,
      };
    }

    if (createData.file_status === "offering") {
      // 在线但 auto_download OFF → 发 file_offer
      const myId = await apiGetMyId();
      const offerResp = await fetch("/api/offer_file", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          peer_addr: peerAddr,
          peer_id: peerId,
          file_name: fileName,
          file_size: fileSize,
          sender_msg_id: msgId,
        }),
      });
      if (!offerResp.ok) throw new Error("发送 file_offer 失败");

      return {
        success: true,
        status: "offered",
        msg_id: msgId,
        file_name: fileName,
      };
    }

    // 在线 + auto_download ON → 直接分块上传
    try {
      const myId = await apiGetMyId();

      console.log("[JS-API] Web 端分块上传");
      console.log("[JS-API] 文件信息:", fileName, fileSize, "字节");
      console.log("[JS-API] sender_id (我的ID):", myId);

      // 根据设备内存动态计算分块大小
      const chunkSize = calculateOptimalChunkSize(fileSize);
      const totalChunks = Math.ceil(fileSize / chunkSize);

      console.log(
        "[JS-API] 计算的分块大小:",
        Math.round(chunkSize / (1024 * 1024)),
        "MB, 总分块数:",
        totalChunks,
      );

      const uploadUrl = `http://${peerAddr}/api/upload`;
      console.log("[JS-API] 上传地址:", uploadUrl);

      let offset = 0;
      let chunkIndex = 0;
      const startTime = Date.now();
      let lastLogTime = startTime;

      while (offset < fileSize) {
        const size = Math.min(chunkSize, fileSize - offset);
        const chunk = file.slice(offset, offset + size);

        // 构造 FormData 上传这一块
        const formData = new FormData();
        formData.append("peer_id", myId);
        formData.append("file_name", fileName);
        formData.append("file_size", fileSize.toString());
        formData.append("chunk_index", chunkIndex.toString());
        formData.append("chunk_total", totalChunks.toString());
        formData.append("sender_msg_id", msgId.toString());
        const elapsed = (Date.now() - startTime) / 1000;
        const speed = chunkIndex > 0 && elapsed > 0 ? offset / (1024 * 1024) / elapsed : 0;
        formData.append("speed_mb_s", speed.toFixed(1));
        formData.append("chunk", chunk, "chunk");

        console.log("[JS-API] 上传分块", chunkIndex + 1, "大小:", size, "字节");

        const resp = await fetch(uploadUrl, {
          method: "POST",
          body: formData,
          mode: "cors",
        });

        if (!resp.ok) {
          const errorText = await resp.text();
          console.error("[JS-API] ✗ 上传分块失败，状态码:", resp.status);
          console.error("[JS-API] ✗ 错误响应:", errorText);
          throw new Error(`HTTP ${resp.status}: ${errorText}`);
        }

        // 检查秒传命中（仅第一块）
        if (chunkIndex === 0) {
          const respData = await resp.json();
          if (respData.status === "already_exists") {
            console.log("[JS-API] ✓ 秒传命中，接收端已有完整文件，停止上传");
            // 标记发送端本地记录为 accepted（await 确保 loadChatHistory 前已更新）
            await fetch("/api/mark_upload_complete", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ msg_id: createData.msg_id, status: "accepted" }),
            }).catch(e => console.warn("[JS-API] 标记秒传完成失败:", e));
            return {
              success: true,
              file_name: fileName,
              file_size: fileSize,
              instant_transfer: true,
            };
          }
        }

        offset += size;
        chunkIndex++;

        // 每秒打印一次进度并更新 UI
        const now = Date.now();
        if (now - lastLogTime > 1000) {
          const elapsed = (now - startTime) / 1000;
          const speed = offset / (1024 * 1024) / elapsed;
          console.log(
            "[JS-API] 已上传:",
            Math.round(offset / 1024 / 1024),
            "MB, 速度:",
            Math.round(speed),
            "MB/s",
          );

          // 更新 UI 中的速度显示
          const msgId = createData.msg_id;
          const msgEl = document.querySelector(`[data-sender-msg-id="${cssEscape(msgId)}"]`);
          const statusDiv = msgEl?.querySelector(".file-uploading");
          if (statusDiv) {
            statusDiv.textContent = Math.round(speed) + " MB/s";
          }

          lastLogTime = now;
        }
      }

      const totalTime = (Date.now() - startTime) / 1000;
      const avgSpeed = (fileSize / (1024 * 1024)) / totalTime;
      console.log(
        "[JS-API] ✓ 文件上传完成，共",
        chunkIndex,
        "块，耗时:",
        totalTime.toFixed(2),
        "秒，平均速度:",
        avgSpeed.toFixed(2),
        "MB/s",
      );

      // 更新发送端记录状态为 sent
      if (createData && createData.success) {
        await fetch("/api/update_upload_status", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            file_name: fileName,
            timestamp: Math.floor(Date.now() / 1000),
            status: "sent",
          }),
        });
      }

      return {
        success: true,
        file_name: fileName,
        file_size: fileSize,
      };
    } catch (e) {
      console.error("[JS-API] 文件上传失败:", e);
      throw new Error("上传失败: " + errText(e));
    }
  }
}
// 主题相关 API
async function apiGetThemeList() {
  const tauri = window.__TAURI__;
  if (tauri) {
    // 桌面端
    return await tauri.core.invoke("get_theme_list");
  } else {
    // Web 端
    const response = await fetch("/api/get_theme_list");
    if (!response.ok) {
      throw new Error("获取主题列表失败");
    }
    return await response.json();
  }
}

async function apiGetThemeCss(themeName) {
  const tauri = window.__TAURI__;
  if (tauri) {
    // 桌面端
    return await tauri.core.invoke("get_theme_css", { themeName });
  } else {
    // Web 端
    const response = await fetch(`/api/get_theme_css/${encodeURIComponent(themeName)}`);
    if (!response.ok) {
      throw new Error("获取主题CSS失败");
    }
    return await response.text();
  }
}

async function apiSaveCurrentTheme(themeName) {
  const tauri = window.__TAURI__;
  if (tauri) {
    // 桌面端
    return await tauri.core.invoke("save_current_theme", { themeName });
  } else {
    // Web 端
    const response = await fetch("/api/save_current_theme", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ theme_name: themeName }),
    });
    if (!response.ok) {
      throw new Error("保存主题失败");
    }
    return await response.json();
  }
}

async function apiGetCurrentTheme() {
  const tauri = window.__TAURI__;
  if (tauri) {
    // 桌面端
    return await tauri.core.invoke("get_current_theme");
  } else {
    // Web 端
    const response = await fetch("/api/get_current_theme");
    if (!response.ok) {
      throw new Error("获取当前主题失败");
    }
    const result = await response.json();
    return result.theme;
  }
}

// 获取分享文件
async function apiGetAndroidSharedFiles() {
  console.log("[JS-API] apiGetAndroidSharedFiles 被调用");

  // 直接从全局保险箱里拿数据！(不仅有数据，还完美自带原生层分配好的 fd)
  if (
    window.__ANDROID_SHARED_FILES__ &&
    window.__ANDROID_SHARED_FILES__.length > 0
  ) {
    console.log(
      "[JS-API] 成功截获原生层空投的分享数据:",
      window.__ANDROID_SHARED_FILES__,
    );
    // 返回深拷贝的数据，避免引用污染
    return JSON.parse(JSON.stringify(window.__ANDROID_SHARED_FILES__));
  }

  console.log("[JS-API] 全局变量为空，没有分享文件");
  return [];
}

// 清理分享文件（并安全释放底层资源）
async function apiClearAndroidSharedFiles() {
  console.log("[JS-API] 准备清除前端分享缓存...");

  if (
    window.__ANDROID_SHARED_FILES__ &&
    window.__ANDROID_SHARED_FILES__.length > 0
  ) {
    const tauri = getTauri();
    if (tauri) {
      // 遍历所有待发送的文件，通知 Rust 释放文件描述符
      for (const file of window.__ANDROID_SHARED_FILES__) {
        if (file.fd !== undefined && file.fd >= 0) {
          try {
            await tauri.core.invoke("close_android_fd", { fd: file.fd });
            console.log("[JS-API] 已通知 Rust 安全关闭 FD:", file.fd);
          } catch (e) {
            console.error("[JS-API] 通知 Rust 关闭 FD 失败:", e);
          }
        }
      }
    }
  }

  // 释放完毕，彻底清空前端全局变量
  window.__ANDROID_SHARED_FILES__ = null;
  console.log("[JS-API] 前端分享缓存已清空");
}

async function apiSendFileFromAndroidUri(peerId, peerAddr, fileInfo) {
  const tauri = getTauri();

  if (!tauri) {
    throw new Error("Tauri 不可用");
  }

  try {
    console.log("[JS-API] 从 Android URI 发送文件:", fileInfo);
    console.log("[JS-API] peerId:", peerId, "peerAddr:", peerAddr);

    // 确保文件名不为空
    let fileName = fileInfo.fileName;
    if (!fileName || fileName.trim() === "") {
      // 根据 MIME 类型生成默认文件名
      const timestamp = Date.now();
      const ext = fileInfo.mimeType
        ? fileInfo.mimeType.split("/")[1] || "dat"
        : "dat";
      fileName = `shared_file_${timestamp}.${ext}`;
      console.log("[JS-API] 文件名为空，生成默认文件名:", fileName);
    }

    // 检查是否有文件描述符
    if (fileInfo.fd && fileInfo.fd >= 0) {
      console.log("[JS-API] 使用文件描述符发送: fd=" + fileInfo.fd);

      // 使用 FD 发送文件
      const params = {
        peerId: peerId,
        peerAddr: peerAddr,
        fileName: fileName,
        fileSize: fileInfo.fileSize,
        fd: fileInfo.fd,
        originalUri: fileInfo.uri || null, // 传递原始 URI
      };

      console.log(
        "[JS-API] 调用 send_file_from_fd，参数:",
        JSON.stringify(params),
      );

      const result = await tauri.core.invoke("send_file_from_fd", params);
      console.log("[JS-API] 文件发送成功:", result);
      return result;
    } else {
      // 没有 FD，无法发送
      console.error("[JS-API] 没有有效的文件描述符: fd=" + fileInfo.fd);
      throw new Error("无法获取文件描述符，无法发送文件");
    }
  } catch (e) {
    console.error("[JS-API] 从 Android URI 发送文件失败:", e);
    throw e;
  }
}

// 分享文件到其他应用（仅 Android）
async function apiShareFileToOtherApp(filePath) {
  const tauri = getTauri();

  if (!tauri) {
    throw new Error("仅支持 Android 端");
  }

  try {
    console.log("[JS-API] 分享文件到其他应用:", filePath);
    await tauri.core.invoke("share_file_to_other_app", { filePath });
    console.log("[JS-API] 分享成功");
  } catch (e) {
    console.error("[JS-API] 分享文件失败:", e);
    throw e;
  }
}

// 媒体 Token 缓存（避免每次渲染图片都 invoke）
let _mediaTokenCache = null;
async function apiGetMediaToken() {
  if (_mediaTokenCache) return _mediaTokenCache;
  const tauri = getTauri();
  if (!tauri) return "";
  try {
    _mediaTokenCache = await tauri.core.invoke("get_media_token");
    console.log("[JS-API] 获取媒体 Token 成功");
  } catch (e) {
    console.error("[JS-API] 获取媒体 Token 失败:", e);
    _mediaTokenCache = "";
  }
  return _mediaTokenCache;
}

// 用对应应用打开文件（仅 Android）
async function apiOpenFileInAndroid(filePath) {
  const tauri = getTauri();

  if (!tauri) {
    throw new Error("仅支持 Android 端");
  }

  try {
    console.log("[JS-API] 打开文件:", filePath);
    await tauri.core.invoke("open_file_in_android", { filePath });
    console.log("[JS-API] 打开文件成功");
  } catch (e) {
    console.error("[JS-API] 打开文件失败:", e);
    throw e;
  }
}

// 批量删除消息
async function apiDeleteMessages(msgIds) {
  const tauri = getTauri();

  if (tauri) {
    // 桌面端
    try {
      await tauri.core.invoke("delete_messages", { msgIds });
    } catch (e) {
      console.error("[JS-API] 删除消息失败:", e);
      throw e;
    }
  } else {
    // Web 端
    const resp = await fetch("/api/delete_messages", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ msg_ids: msgIds }),
    });

    if (!resp.ok) {
      throw new Error("删除消息失败: " + resp.status);
    }
  }
}

async function apiClearChatHistory(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("clear_chat_history", { peerId });
  } else {
    const resp = await fetch("/api/clear_chat_history", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ peer_id: peerId }),
    });
    return await resp.json();
  }
}

async function apiDeleteUserComplete(peerId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("delete_user_complete", { peerId });
  } else {
    const resp = await fetch("/api/delete_user", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ peer_id: peerId }),
    });
    return await resp.json();
  }
}

async function apiGetCustomPeers() {
  const tauri = getTauri();

  if (tauri) {
    try {
      return await tauri.core.invoke("get_custom_peers");
    } catch (e) {
      console.error("[JS-API] 获取自定义 IP 失败:", e);
      return [];
    }
  } else {
    try {
      const resp = await fetch("/api/get_custom_peers");
      const data = await resp.json();
      return data.peers || [];
    } catch (e) {
      console.error("[JS-API] 获取自定义 IP 失败:", e);
      return [];
    }
  }
}

async function apiAddCustomPeer(peer) {
  const tauri = getTauri();

  if (tauri) {
    try {
      return await tauri.core.invoke("add_custom_peer", { peer });
    } catch (e) {
      console.error("[JS-API] 添加自定义 IP 失败:", e);
      throw e;
    }
  } else {
    const resp = await fetch("/api/add_custom_peer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ peer }),
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    return data;
  }
}

async function apiRemoveCustomPeer(peer) {
  const tauri = getTauri();

  if (tauri) {
    try {
      return await tauri.core.invoke("remove_custom_peer", { peer });
    } catch (e) {
      console.error("[JS-API] 删除自定义 IP 失败:", e);
      throw e;
    }
  } else {
    const resp = await fetch("/api/remove_custom_peer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ peer }),
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    return data;
  }
}
// 请求对端发送文件（手动下载）：Tauri request_file 命令 / 同源 /api/request_file，后端负责 mTLS。
// senderId 为可选的发送方设备 DID：P2P-only 对端 addr 为空时后端需靠 DID 定位发送方；
// 未提供时只发地址字段，保持旧 LAN 地址路径的向后兼容。
async function apiRequestFile(senderAddr, senderMsgId, senderId) {
  const tauri = getTauri();
  if (tauri) {
    return await tauri.core.invoke("request_file", {
      senderAddr,
      senderMsgId,
      ...(senderId ? { senderId } : {}),
    });
  }
  const resp = await fetch("/api/request_file", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sender_addr: senderAddr,
      sender_msg_id: senderMsgId,
      ...(senderId ? { sender_id: senderId } : {}),
    }),
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    throw new Error(data.error || `请求文件失败: HTTP ${resp.status}`);
  }
  return resp.json().catch(() => ({}));
}
// 说明：历史遗留的 apiCheckAutoDownload 以明文 http:// 直连对端 mTLS 端口，
// S6 后不可用且无调用点，已删除。文件传输统一走同源 /api/*（后端负责 mTLS）。

/** 请求通知权限（按需调用，不在初始化时触发以避免 WebKit 警告） */
async function requestNotificationPermission() {
  if (!("Notification" in window)) return;
  if (Notification.permission === "default") {
    await Notification.requestPermission().catch(() => {});
  }
}

/** Android 13+ 通知权限申请（Tauri 端使用插件原生 API） */
window.requestAndroidNotificationPermission = async function() {
  if (!window.__TAURI__) return;
  if (window.__TAURI__.notification) {
    try { await window.__TAURI__.notification.requestPermission(); }
    catch (_) {}
  } else {
    try { await window.__TAURI__.core.invoke("request_permission_on_android"); }
    catch (_) {}
  }
};

/** 显示桌面通知。Tauri 端调平台命令，Web 端用 Web Notification API */
async function showNotification(title, body, extra = {}) {
  // 存储 from_id 到 localStorage，供 Android 通知点击导航
  if (extra.from_id) {
    try { localStorage.setItem("pendingNotificationFromId", extra.from_id); } catch (_) {}
  }
  if (window.__TAURI__) {
    // Tauri 端：先检查通知开关（用缓存避免每次都调 invoke）
    if (window._notificationsEnabled === undefined) {
      try {
        window._notificationsEnabled = await window.__TAURI__.core.invoke("get_notifications_enabled");
      } catch (_) { window._notificationsEnabled = true; }
    }
    if (!window._notificationsEnabled) return;
    // 通过 Rust 命令（Windows→PowerShell, Linux→notify-send, macOS/Android→plugin）
    try {
      await window.__TAURI__.core.invoke("show_notification", { title, body, fromId: extra.from_id || "" });
    } catch (e) {
      console.error("[JS-API] 通知命令失败:", e);
    }
  } else if ("Notification" in window) {
    // Web 端：按需请求权限，仅在已授权时发送
    if (Notification.permission === "default") {
      try { await Notification.requestPermission(); } catch (_) {}
    }
    if (Notification.permission === "granted") {
      try {
        new Notification(title, { body });
      } catch (e) {
        console.error("[JS-API] 通知发送失败:", e);
      }
    }
  }
}
