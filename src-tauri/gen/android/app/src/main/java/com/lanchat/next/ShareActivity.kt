package com.lanchat.next

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.os.ParcelFileDescriptor
import android.view.ViewGroup
import android.widget.*

/**
 * 独立的分享处理 Activity
 * 检测主应用是否运行，如果运行则直接传递数据，否则启动主应用
 */
class ShareActivity : Activity() {

    private var sharedFiles: List<ShareFileInfo> = emptyList()

    companion object {
        // JNI：Rust 侧 fd 登记表。打开分享 fd 后登记，命令层只接受登记过的 fd。
        @JvmStatic
        private external fun nativeRegisterSharedFd(fd: Int)

        // JNI：从 Rust 侧 fd 登记表注销（符号与 Rust 导出同名同类）。
        @JvmStatic
        private external fun nativeUnregisterSharedFd(fd: Int)

        /**
         * 注销并关闭一个已登记的分享 fd（覆盖旧分享 / 注入重试放弃时调用）。
         * 必须先注销再关闭：fd 关闭后号码可能被 OS 复用给无关文件，
         * 登记表残留会让 Rust 侧校验误认被复用的 fd。任一步失败只记日志
         * 不抛异常（旧库缺符号时退化为仅关闭 fd，防泄漏优先）。
         */
        @JvmStatic
        fun closeSharedFdQuietly(fd: Int) {
            if (fd < 0) return
            try {
                nativeUnregisterSharedFd(fd)
            } catch (t: Throwable) {
                println("[ShareActivity] fd 注销登记失败: ${t.message}")
            }
            try {
                // Os.close 需要 FileDescriptor 对象；用 adoptFd 接管后关闭等效
                ParcelFileDescriptor.adoptFd(fd).close()
            } catch (t: Throwable) {
                println("[ShareActivity] fd 关闭失败: ${t.message}")
            }
        }
    }
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        println("[ShareActivity] 收到分享 Intent")
        
        // 处理分享数据（恶意 Intent 的类型混淆等异常不得崩进程）
        val handled = try {
            handleShareIntent(intent)
        } catch (e: Exception) {
            println("[ShareActivity] 分享 Intent 处理失败: ${e.message}")
            false
        }
        if (!handled) {
            finishAndRemoveTask()
            return
        }
        
        // 保存分享数据到全局单例。覆盖前先注销并关闭旧列表的 fd：
        // 旧 fd 无人持有会泄漏，且号码被复用后登记表残留会误判新文件。
        // 同一引用时跳过（防御重复赋值把刚写入的 fd 误关）。
        val previousSharedFiles = ShareDataHolder.sharedFiles
        if (previousSharedFiles != null && previousSharedFiles !== sharedFiles) {
            previousSharedFiles.forEach { oldFile ->
                if (oldFile.fd >= 0) {
                    closeSharedFdQuietly(oldFile.fd)
                }
            }
        }
        ShareDataHolder.sharedFiles = sharedFiles
        
        // 检查主应用是否在运行
        if (isMainActivityRunning()) {
            println("[ShareActivity] 主应用正在运行，直接传递数据")
            // 主应用在运行，直接通知它
            notifyMainActivity()
            finishAndRemoveTask()
        } else {
            println("[ShareActivity] 主应用未运行，启动主应用")
            // 主应用未运行，启动它
            launchMainApp()
            finishAndRemoveTask()
        }
    }
    
    private fun isMainActivityRunning(): Boolean {
        // as? 兜底：系统服务类型由框架保证，正常不会失败；失败按「未运行」走启动路径。
        val activityManager = getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return false
        val runningTasks = activityManager.appTasks
        
        for (task in runningTasks) {
            val taskInfo = task.taskInfo
            if (taskInfo.baseActivity?.className == "com.lanchat.next.MainActivity") {
                println("[ShareActivity] 检测到 MainActivity 正在运行")
                return true
            }
        }
        
        println("[ShareActivity] MainActivity 未运行")
        return false
    }
    
    private fun notifyMainActivity() {
        // 发送广播通知 MainActivity
        val intent = Intent("com.lanchat.next.SHARE_RECEIVED")
        sendBroadcast(intent)
        
        // 【修复】Android 14 跨任务栈拉起 Activity 需要正确的 Flags
        val mainIntent = Intent(this, MainActivity::class.java).apply {
            // NEW_TASK: 找到 LANChat 原本的任务栈并拉到前台
            // CLEAR_TOP + SINGLE_TOP: 确保不会重复创建 MainActivity 实例
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or 
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or 
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        startActivity(mainIntent)
    }
    
    private fun launchMainApp() {
        println("[ShareActivity] 启动主应用")
        
        // 启动主 Activity
        val mainIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        startActivity(mainIntent)
    }
    
    private fun handleShareIntent(intent: Intent?): Boolean {
        if (intent == null) return false
        
        val action = intent.action
        val type = intent.type
        
        println("[ShareActivity] Action: $action, Type: $type")
        
        when (action) {
            Intent.ACTION_SEND -> {
                if (type != null) {
                    val uri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                    if (uri != null) {
                        val fileInfo = getFileInfo(uri, type)
                        if (fileInfo != null) {
                            sharedFiles = listOf(fileInfo)
                            return true
                        }
                    }
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                if (type != null) {
                    val uris = intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
                    if (uris != null && uris.isNotEmpty()) {
                        // 数量上限：防恶意分享源用海量 URI 耗尽 FD/内存。
                        val capped = if (uris.size > 20) uris.take(20) else uris
                        val fileInfos = capped.mapNotNull { getFileInfo(it, type) }
                        if (fileInfos.isNotEmpty()) {
                            sharedFiles = fileInfos
                            return true
                        }
                    }
                }
            }
        }
        
        return false
    }
    
    private fun getFileInfo(uri: Uri, mimeType: String): ShareFileInfo? {
        // 只接受 content:// 授权通道（拒绝 file:// 任意本机路径）
        if (uri.scheme != "content") {
            println("[ShareActivity] 拒绝非 content URI")
            return null
        }
        return try {
            var fileName = "unknown"
            var fileSize = 0L
            
            // 尝试从 ContentResolver 获取文件信息
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                    
                    if (nameIndex != -1) {
                        val name = cursor.getString(nameIndex)
                        if (!name.isNullOrBlank()) {
                            fileName = name
                        }
                    }
                    if (sizeIndex != -1) {
                        fileSize = cursor.getLong(sizeIndex)
                    }
                }
            }
            
            // 如果文件名仍然是 unknown，尝试从 URI 中提取
            if (fileName == "unknown") {
                fileName = uri.lastPathSegment ?: "unknown"
                // 如果还是没有扩展名，根据 MIME 类型添加
                if (!fileName.contains(".")) {
                    val extension = when {
                        mimeType.startsWith("image/") -> when (mimeType) {
                            "image/jpeg" -> ".jpg"
                            "image/png" -> ".png"
                            "image/gif" -> ".gif"
                            "image/webp" -> ".webp"
                            else -> ".img"
                        }
                        mimeType.startsWith("video/") -> ".mp4"
                        mimeType.startsWith("audio/") -> ".mp3"
                        mimeType == "application/pdf" -> ".pdf"
                        mimeType.startsWith("text/") -> ".txt"
                        else -> ".dat"
                    }
                    fileName = "shared_file_${System.currentTimeMillis()}$extension"
                }
            }
            
            // 获取文件描述符
            val fd = try {
                val pfd = contentResolver.openFileDescriptor(uri, "r")
                if (pfd != null) {
                    val detachedFd = pfd.detachFd()
                    try {
                        nativeRegisterSharedFd(detachedFd)
                    } catch (t: Throwable) {
                        println("[ShareActivity] fd 登记失败: ${t.message}")
                    }
                    detachedFd
                } else {
                    println("[ShareActivity] 无法打开文件描述符")
                    -1
                }
            } catch (e: Exception) {
                println("[ShareActivity] 获取文件描述符失败: ${e.message}")
                -1
            }
            
            if (fd < 0) return null
            ShareFileInfo(uri.toString(), fileName.take(255), fileSize, mimeType, fd)
        } catch (e: Exception) {
            println("[ShareActivity] 获取文件信息失败: ${e.message}")
            null
        }
    }
    
    data class ShareFileInfo(
        val uri: String,
        val fileName: String,
        val fileSize: Long,
        val mimeType: String,
        val fd: Int  // 文件描述符
    )
}

/**
 * 全局单例，用于在 Activity 之间传递分享数据
 */
object ShareDataHolder {
    var sharedFiles: List<ShareActivity.ShareFileInfo>? = null
}
