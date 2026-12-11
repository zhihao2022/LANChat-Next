// android_fd.rs - Android 文件描述符处理 + URI 持久化权限 + FD 缓存

// ─── Android 实现 ───
#[cfg(target_os = "android")]
use std::os::unix::io::{FromRawFd, RawFd};

// ═══════════════════════════════════════════════════════════════
// FD Cache (全局、进程生命周期)
// 用于 Share Intent 文件：从外部应用分享进来时提前拿到 FD
// 缓存住，供后续 auto_download OFF 延迟上传使用
// ═══════════════════════════════════════════════════════════════

#[cfg(target_os = "android")]
use std::collections::HashMap;
#[cfg(target_os = "android")]
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "android")]
type FdCacheEntry = (RawFd, String, u64); // (raw_fd, file_name, file_size)

#[cfg(target_os = "android")]
const FD_CACHE_MAX: usize = 30;

/// FD 缓存：HashMap 存条目，VecDeque 记插入序（FIFO 淘汰替换原任意淘汰）。
#[cfg(target_os = "android")]
struct FdCache {
    map: HashMap<i64, FdCacheEntry>,
    order: std::collections::VecDeque<i64>,
}

#[cfg(target_os = "android")]
impl FdCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    /// 插入并返回被淘汰/被替换的旧 fd（调用方在锁外关闭）。
    fn insert(&mut self, msg_id: i64, entry: FdCacheEntry) -> Vec<RawFd> {
        let mut evicted = Vec::new();
        if let Some((old_fd, _, _)) = self.map.remove(&msg_id) {
            evicted.push(old_fd);
            // 从序队列摘掉旧位置，避免重复入队后淘汰误杀刚插入的新条目
            self.order.retain(|&id| id != msg_id);
        }
        while self.map.len() >= FD_CACHE_MAX {
            match self.order.pop_front() {
                Some(old_id) => {
                    if let Some((old_fd, _, _)) = self.map.remove(&old_id) {
                        evicted.push(old_fd);
                    }
                }
                None => break,
            }
        }
        self.order.push_back(msg_id);
        self.map.insert(msg_id, entry);
        evicted
    }
}

#[cfg(target_os = "android")]
fn fd_cache() -> &'static Mutex<FdCache> {
    static CACHE: OnceLock<Mutex<FdCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(FdCache::new()))
}

/// 进程内共享 FD 登记表（Kotlin 分享路径在打开 fd 后登记，命令层只接受表内 fd）。
#[cfg(target_os = "android")]
fn shared_fds() -> &'static Mutex<std::collections::HashSet<i32>> {
    static REGISTRY: OnceLock<Mutex<std::collections::HashSet<i32>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

#[cfg(target_os = "android")]
pub fn register_shared_fd(fd: i32) {
    if let Ok(mut g) = shared_fds().lock() {
        g.insert(fd);
    }
}

#[cfg(target_os = "android")]
pub fn is_registered_shared_fd(fd: i32) -> bool {
    shared_fds()
        .lock()
        .map(|g| g.contains(&fd))
        .unwrap_or(false)
}

#[cfg(target_os = "android")]
pub fn unregister_shared_fd(fd: i32) {
    if let Ok(mut g) = shared_fds().lock() {
        g.remove(&fd);
    }
}

/// JNI 导出：供 ShareActivity 在 openFileDescriptor 成功后登记 fd。
/// 函数名必须严格匹配 Kotlin: com_lanchat_next_ShareActivity_nativeRegisterSharedFd
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_ShareActivity_nativeRegisterSharedFd(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    fd: jni::sys::jint,
) {
    register_shared_fd(fd);
}

/// JNI 导出：供 ShareActivity 在覆盖/放弃旧分享文件时注销 fd 登记。
/// 必须严格匹配 Kotlin: com_lanchat_next_ShareActivity_nativeUnregisterSharedFd
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_ShareActivity_nativeUnregisterSharedFd(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    fd: jni::sys::jint,
) {
    unregister_shared_fd(fd);
}

/// 以独立打开文件描述（新偏移）打开同一文件，避免 dup 共享偏移串扰。
/// 非普通文件（管道等）返回 None，由调用方回退 try_clone。
#[cfg(target_os = "android")]
fn open_fd_independent(raw_fd: RawFd) -> Option<std::fs::File> {
    std::fs::File::open(format!("/proc/self/fd/{raw_fd}")).ok()
}

/// 缓存一个 FD 供后续使用（auto_download OFF 场景）。
/// 在 msg_id 已知后调用，将 FD 与 msg_id 绑定。
/// 超过 FD_CACHE_MAX 则 FIFO 淘汰最老的。
#[cfg(target_os = "android")]
pub fn cache_fd_for_msg(msg_id: i64, fd: RawFd, name: String, size: u64) {
    // FIFO 淘汰最老条目；同 msg_id 覆盖时关闭旧 fd（此前直接 insert 覆盖泄漏旧 fd）。
    let evicted = {
        let mut cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(msg_id, (fd, name, size))
    };
    for old_fd in evicted {
        unsafe { std::fs::File::from_raw_fd(old_fd) };
    }
    println!("[AndroidFD] FD 已缓存: msg_id={}, fd={}", msg_id, fd);
}

/// 从 FD 缓存中克隆一个文件对象（通过 try_clone / dup 系统调用），
/// 不消耗原始 FD，支持多次重试调用。
/// 返回 (tokio::fs::File, file_name, file_size)。
#[cfg(target_os = "android")]
pub fn duplicate_cached_file(msg_id: i64) -> Option<(tokio::fs::File, String, u64)> {
    use std::mem::ManuallyDrop;
    use std::os::unix::io::FromRawFd;

    // 持锁直到独立打开/dup 完成：解锁后淘汰/删除路径可能 close 该 fd，
    // fd 号被内核复用时 lock 外按号 open/clone 会命中无关文件（TOCTOU）。
    let cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
    let (raw_fd, name, size) = match cache.map.get(&msg_id) {
        Some((fd, n, s)) => (*fd, n.clone(), *s),
        None => {
            eprintln!("[AndroidFD] FD 缓存未命中: msg_id={}", msg_id);
            return None;
        }
    };
    // 优先独立打开（新文件描述/新偏移）：dup 与原 fd 共享偏移，克隆后任一
    // 消费者 seek 都会串扰其他在读流（媒体预览/下载/分享并发时损坏）。
    if let Some(f) = open_fd_independent(raw_fd) {
        return Some((tokio::fs::File::from_std(f), name, size));
    }
    // 回退 dup（管道等非普通文件无法独立打开；偏移共享风险在该类来源下不可避免）
    let mut original = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(raw_fd) });
    match original.try_clone() {
        Ok(cloned) => Some((tokio::fs::File::from_std(cloned), name, size)),
        Err(e) => {
            eprintln!(
                "[AndroidFD] FD try_clone 失败: msg_id={}, err={}",
                msg_id, e
            );
            None
        }
    }
}

/// 从缓存中移除 FD 并关闭底层文件描述符。
/// 在消息删除或传输终结时调用。
#[cfg(target_os = "android")]
pub fn remove_cached_fd(msg_id: i64) {
    let mut cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((fd, _, _)) = cache.map.remove(&msg_id) {
        // 同步摘除序队列条目，保持 order 与 map 键集合一致（否则残留过期 id
        // 使队列随删/插次数单调增长，淘汰时还要逐个跳过）
        cache.order.retain(|&id| id != msg_id);
        // drop File → 自动 close(fd)
        unsafe { std::fs::File::from_raw_fd(fd) };
        println!("[AndroidFD] FD 已移除并关闭: msg_id={}, fd={}", msg_id, fd);
    }
}

#[cfg(target_os = "android")]
pub fn cached_fd_count() -> usize {
    fd_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map
        .len()
}

/// 从 FD 缓存中克隆一个原始 FD（用于跨进程分享）。
/// 通过 try_clone (fcntl F_DUPFD_CLOEXEC) 纯内存复制。
/// 返回的 RawFd 所有权转移给调用者，调用者负责关闭。
#[cfg(target_os = "android")]
pub fn clone_fd_for_ipc(msg_id: i64) -> Option<RawFd> {
    use std::mem::ManuallyDrop;
    use std::os::unix::io::{FromRawFd, IntoRawFd};

    // 持锁直到独立打开/dup 完成（同 duplicate_cached_file 的 TOCTOU 说明）
    let cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
    let raw_fd = match cache.map.get(&msg_id) {
        Some((fd, _, _)) => *fd,
        None => return None,
    };
    // 优先独立打开（独立偏移），回退 dup（见 duplicate_cached_file 说明）。
    if let Some(f) = open_fd_independent(raw_fd) {
        return Some(f.into_raw_fd());
    }
    let original = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(raw_fd) });
    match original.try_clone() {
        Ok(cloned) => Some(cloned.into_raw_fd()),
        Err(e) => {
            eprintln!(
                "[AndroidFD] 跨进程分享 FD 克隆失败: msg_id={}, err={}",
                msg_id, e
            );
            None
        }
    }
}

/// 从 FD 缓存中获取文件名（用于构造带文件名的分享 URI）。
#[cfg(target_os = "android")]
pub fn get_cached_file_name(msg_id: i64) -> Option<String> {
    let cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache.map.get(&msg_id).map(|(_, name, _)| name.clone())
}

/// JNI 导出：供 FdContentProvider 调用，获取克隆的 FD
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_FdContentProvider_nativeGetClonedFd(
    _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    msg_id: jni::sys::jlong,
) -> jni::sys::jint {
    println!(
        "[AndroidFD] FdContentProvider 请求克隆 FD: msg_id={}",
        msg_id
    );
    match clone_fd_for_ipc(msg_id as i64) {
        Some(fd) => fd as jni::sys::jint,
        None => -1,
    }
}
/// 供 Kotlin 端 ContentProvider 查询文件大小
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_FdContentProvider_nativeGetFileSize(
    mut _env: jni::JNIEnv,
    _class: jni::objects::JClass,
    msg_id: jni::sys::jlong,
) -> jni::sys::jlong {
    let cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, _, size)) = cache.map.get(&(msg_id as i64)) {
        *size as jni::sys::jlong
    } else {
        -1
    }
}
/// 供 FdContentProvider 查询真实文件名（调用方 URI 段名不可信）。
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_FdContentProvider_nativeGetFileName(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    msg_id: jni::sys::jlong,
) -> jni::sys::jstring {
    let name = get_cached_file_name(msg_id as i64).unwrap_or_default();
    match env.new_string(name) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
#[cfg(target_os = "android")]
pub fn clear_all_cached_fds() {
    let fds: Vec<RawFd> = {
        let mut cache = fd_cache().lock().unwrap_or_else(|e| e.into_inner());
        cache.order.clear();
        cache.map.drain().map(|(_, (fd, _, _))| fd).collect()
    };
    for fd in fds {
        unsafe { std::fs::File::from_raw_fd(fd) };
    }
    println!("[AndroidFD] 全部 FD 缓存已清理");
}

// ═══════════════════════════════════════════════════════════════
// AndroidFile 结构体
//   - 从 FD 创建 File
//   - 从 content URI 打开 FD
//   - URI 持久化权限管理
//   - 系统 API level 查询
// ═══════════════════════════════════════════════════════════════

#[cfg(target_os = "android")]
pub struct AndroidFile {
    file: std::fs::File,
}

#[cfg(target_os = "android")]
impl AndroidFile {
    /// 从文件描述符创建 File 对象
    pub fn from_fd(fd: RawFd) -> Result<Self, String> {
        if fd < 3 {
            return Err("无效的文件描述符".to_string());
        }
        println!("[AndroidFD] 从 FD 创建文件对象: fd={}", fd);
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        // 已接管所有权：从登记表摘除（一次性消费，防同一 fd 被二次使用）
        unregister_shared_fd(fd);
        Ok(AndroidFile { file })
    }

    /// 获取内部的 File 对象
    pub fn into_file(self) -> std::fs::File {
        self.file
    }

    /// 获取内部的原始文件描述符（所有权转移，调用后 AndroidFile 被消费）
    pub fn into_raw_fd(self) -> RawFd {
        use std::os::unix::io::IntoRawFd;
        let fd = self.file.into_raw_fd();
        println!("[AndroidFD] into_raw_fd: {}", fd);
        fd
    }

    /// 从 content:// URI 获取文件描述符
    pub fn from_content_uri(uri: &str) -> Result<Self, String> {
        println!("[AndroidFD] 尝试从 content URI 获取 FD: {}", uri);

        use jni::objects::{JObject, JValue};
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        // 线程池线程残留的 pending exception 会在此后的 JNI 调用入口触发 ART abort。
        let _ = take_pending_exception(&mut env, "from_content_uri 入口");
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };

        let content_resolver = env
            .call_method(
                context,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )
            .map_err(|e| format!("无法获取 ContentResolver: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        let uri_string = env
            .new_string(uri)
            .map_err(|e| format!("无法创建 URI 字符串: {}", e))?;
        let uri_obj = env
            .call_static_method(
                "android/net/Uri",
                "parse",
                "(Ljava/lang/String;)Landroid/net/Uri;",
                &[JValue::Object(&JObject::from(uri_string))],
            )
            .map_err(|e| format!("无法解析 URI: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        let mode_string = env
            .new_string("r")
            .map_err(|e| format!("无法创建模式字符串: {}", e))?;
        let pfd_result = env.call_method(
            content_resolver,
            "openFileDescriptor",
            "(Landroid/net/Uri;Ljava/lang/String;)Landroid/os/ParcelFileDescriptor;",
            &[
                JValue::Object(&uri_obj),
                JValue::Object(&JObject::from(mode_string)),
            ],
        );

        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
            return Err(format!("content URI 权限已过期或文件不存在: {}", uri));
        }

        let pfd = pfd_result
            .map_err(|e| format!("无法打开文件描述符: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        if pfd.is_null() {
            return Err(format!("openFileDescriptor 返回 null: {}", uri));
        }

        let detach_result = env.call_method(pfd, "detachFd", "()I", &[]);
        if let Some(msg) = take_pending_exception(&mut env, "detachFd") {
            return Err(msg);
        }
        let fd = detach_result
            .map_err(|e| format!("无法分离文件描述符: {}", e))?
            .i()
            .map_err(|e| format!("无法转换为整数: {}", e))?;

        println!("[AndroidFD] 成功获取文件描述符: fd={}", fd);
        Self::from_fd(fd)
    }

    /// 通过 ContentResolver 查询 content URI 的真实文件名和大小
    pub fn query_content_uri_info(uri: &str) -> Result<(String, u64), String> {
        println!("[AndroidFD] 查询 content URI 文件信息: {}", uri);

        use jni::objects::{JObject, JValue};
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        let _ = take_pending_exception(&mut env, "query_content_uri_info 入口");
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };

        let content_resolver = env
            .call_method(
                &context,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )
            .map_err(|e| format!("无法获取 ContentResolver: {}", e))?
            .l()
            .map_err(|e| format!("转换失败: {}", e))?;

        let uri_jstring = env
            .new_string(uri)
            .map_err(|e| format!("创建字符串失败: {}", e))?;
        let uri_obj = env
            .call_static_method(
                "android/net/Uri",
                "parse",
                "(Ljava/lang/String;)Landroid/net/Uri;",
                &[JValue::Object(&JObject::from(uri_jstring))],
            )
            .map_err(|e| format!("解析 URI 失败: {}", e))?
            .l()
            .map_err(|e| format!("转换失败: {}", e))?;

        let cursor_result = env.call_method(
            &content_resolver,
            "query",
            "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;",
            &[
                JValue::Object(&uri_obj),
                JValue::Object(&JObject::null()),
                JValue::Object(&JObject::null()),
                JValue::Object(&JObject::null()),
                JValue::Object(&JObject::null()),
            ],
        );
        // query 对过期 URI 会抛 SecurityException/FileNotFoundException；
        // 必须先清除 pending exception 再返回 Err，否则毒化当前线程的 JNIEnv。
        if let Some(msg) = take_pending_exception(&mut env, "ContentResolver.query") {
            return Err(msg);
        }
        let cursor = cursor_result
            .map_err(|e| format!("query 失败: {}", e))?
            .l()
            .map_err(|e| format!("转换失败: {}", e))?;

        if cursor.is_null() {
            return Err("ContentResolver.query 返回 null".to_string());
        }

        // 闭包承载查询主体：无论成功失败都走到下方的 close + 清异常收尾
        // （此前任一 `?` 提前返回都会泄漏 Cursor 并残留 pending exception）。
        let query_result = (|env: &mut jni::JNIEnv| -> Result<(String, u64), String> {
            let has_row = env
                .call_method(&cursor, "moveToFirst", "()Z", &[])
                .map_err(|e| format!("moveToFirst 失败: {}", e))?
                .z()
                .map_err(|e| format!("转换失败: {}", e))?;

            if !has_row {
                return Err("Cursor 为空，无法获取文件信息".to_string());
            }

            let display_name_col = {
                let col_name = env
                    .new_string("_display_name")
                    .map_err(|e| format!("创建字符串失败: {}", e))?;
                env.call_method(
                    &cursor,
                    "getColumnIndex",
                    "(Ljava/lang/String;)I",
                    &[JValue::Object(&JObject::from(col_name))],
                )
                .map_err(|e| format!("getColumnIndex 失败: {}", e))?
                .i()
                .map_err(|e| format!("转换失败: {}", e))?
            };

            let size_col = {
                let col_name = env
                    .new_string("_size")
                    .map_err(|e| format!("创建字符串失败: {}", e))?;
                env.call_method(
                    &cursor,
                    "getColumnIndex",
                    "(Ljava/lang/String;)I",
                    &[JValue::Object(&JObject::from(col_name))],
                )
                .map_err(|e| format!("getColumnIndex 失败: {}", e))?
                .i()
                .map_err(|e| format!("转换失败: {}", e))?
            };

            let file_name = if display_name_col >= 0 {
                let name_obj = env
                    .call_method(
                        &cursor,
                        "getString",
                        "(I)Ljava/lang/String;",
                        &[JValue::Int(display_name_col)],
                    )
                    .map_err(|e| format!("getString 失败: {}", e))?
                    .l()
                    .map_err(|e| format!("转换失败: {}", e))?;

                if name_obj.is_null() {
                    String::new()
                } else {
                    let jstr = unsafe { jni::objects::JString::from_raw(name_obj.into_raw()) };
                    env.get_string(&jstr).map(|s| s.into()).unwrap_or_default()
                }
            } else {
                String::new()
            };

            let file_size = if size_col >= 0 {
                let raw: i64 = env
                    .call_method(&cursor, "getLong", "(I)J", &[JValue::Int(size_col)])
                    .map_err(|e| format!("getLong 失败: {}", e))?
                    .j()
                    .map_err(|e| format!("转换失败: {}", e))?;
                // SIZE 未知时为 -1：钳为 0（按流式发送以实际读到字节为准），
                // 禁止 -1i64 as u64 变 u64::MAX 继续毒化分块计算。
                u64::try_from(raw).unwrap_or(0)
            } else {
                0u64
            };

            Ok((file_name, file_size))
        })(&mut env);

        // 闭包内任一 JNI 失败都可能留 pending exception；先清掉再调 close()
        //（带 pending exception 调 JNI 方法可能被 ART 判死），close 自身的
        // 异常再清一次。
        let _ = take_pending_exception(&mut env, "query_content_uri_info 收尾前");
        let _ = env.call_method(&cursor, "close", "()V", &[]);
        let _ = take_pending_exception(&mut env, "query_content_uri_info 收尾");
        let (file_name, file_size) = query_result?;

        println!(
            "[AndroidFD] 查询结果: 文件名={}, 大小={}",
            file_name, file_size
        );
        Ok((file_name, file_size))
    }

    // ─── 新方法：URI 持久化权限 ───

    /// 获取 Android API level
    pub fn get_api_level() -> Result<i32, String> {
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        let _ = take_pending_exception(&mut env, "get_api_level 入口");

        let sdk_int = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")
            .map_err(|e| format!("获取 SDK_INT 失败: {}", e))?
            .i()
            .map_err(|e| format!("转换为 int 失败: {}", e))?;

        println!("[AndroidFD] API level: {}", sdk_int);
        Ok(sdk_int)
    }

    /// 持久化 content URI 的读取权限。
    /// 调用 ContentResolver.takePersistableUriPermission(uri, FLAG_GRANT_READ_URI_PERMISSION)
    pub fn take_persistable_uri_permission(uri: &str) -> Result<(), String> {
        // 入口清理在 attach 后完成（见下方 take_pending_exception 调用）
        use jni::objects::{JObject, JValue};
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        let _ = take_pending_exception(&mut env, "take_persistable 入口");
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };

        let content_resolver = env
            .call_method(
                context,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )
            .map_err(|e| format!("无法获取 ContentResolver: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        let uri_string = env
            .new_string(uri)
            .map_err(|e| format!("创建 URI 字符串失败: {}", e))?;
        let uri_obj = env
            .call_static_method(
                "android/net/Uri",
                "parse",
                "(Ljava/lang/String;)Landroid/net/Uri;",
                &[JValue::Object(&JObject::from(uri_string))],
            )
            .map_err(|e| format!("解析 URI 失败: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        // FLAG_GRANT_READ_URI_PERMISSION = 1
        let flags: i32 = 1;

        let call_result = env.call_method(
            content_resolver,
            "takePersistableUriPermission",
            "(Landroid/net/Uri;I)V",
            &[JValue::Object(&uri_obj), JValue::Int(flags)],
        );

        // ★ 必须先检查并清除 Java 异常，再处理 Result
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
            return Err(format!("URI 不支持持久化权限: {}", uri));
        }

        // 此时 JVM 状态干净，安全地处理 JNI Result
        call_result.map_err(|e| format!("takePersistableUriPermission JNI 错误: {}", e))?;

        println!("[AndroidFD] ✓ 持久化 URI 权限: {}", uri);
        Ok(())
    }

    /// 释放 content URI 的持久化权限。
    /// 调用 ContentResolver.releasePersistableUriPermission(uri, FLAG_GRANT_READ_URI_PERMISSION)
    pub fn release_persistable_uri_permission(uri: &str) -> Result<(), String> {
        use jni::objects::{JObject, JValue};
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        let _ = take_pending_exception(&mut env, "persistable_uri 入口");
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };

        let content_resolver = env
            .call_method(
                context,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )
            .map_err(|e| format!("无法获取 ContentResolver: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        let uri_string = env
            .new_string(uri)
            .map_err(|e| format!("创建 URI 字符串失败: {}", e))?;
        let uri_obj = env
            .call_static_method(
                "android/net/Uri",
                "parse",
                "(Ljava/lang/String;)Landroid/net/Uri;",
                &[JValue::Object(&JObject::from(uri_string))],
            )
            .map_err(|e| format!("解析 URI 失败: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        let flags: i32 = 1; // FLAG_GRANT_READ_URI_PERMISSION

        let call_result = env.call_method(
            content_resolver,
            "releasePersistableUriPermission",
            "(Landroid/net/Uri;I)V",
            &[JValue::Object(&uri_obj), JValue::Int(flags)],
        );

        // ★ 必须先检查并清除 Java 异常
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_describe();
            let _ = env.exception_clear();
            // 释放失败也 OK，可能这条 URI 已被系统回收
        } else {
            // 无异常时才需要处理 Result（异常已清除，Result 内容无关紧要）
            let _ = call_result;
        }

        println!("[AndroidFD] 释放 URI 权限: {}", uri);
        Ok(())
    }

    /// 查询当前系统记录的持久化 URI 权限数量。
    /// 调用 ContentResolver.getPersistedUriPermissions()
    pub fn get_persisted_uri_count() -> Result<i32, String> {
        use jni::objects::JObject;
        use jni::JavaVM;

        let ctx = ndk_context::android_context();
        let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
            .map_err(|e| format!("无法获取 JavaVM: {}", e))?;
        let mut env = vm
            .attach_current_thread()
            .map_err(|e| format!("无法附加到当前线程: {}", e))?;
        let _ = take_pending_exception(&mut env, "get_persisted_uri_count 入口");
        let context = unsafe { JObject::from_raw(ctx.context().cast()) };

        let content_resolver = env
            .call_method(
                context,
                "getContentResolver",
                "()Landroid/content/ContentResolver;",
                &[],
            )
            .map_err(|e| format!("无法获取 ContentResolver: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为对象: {}", e))?;

        // getPersistedUriPermissions() → java.util.List
        let list = env
            .call_method(
                content_resolver,
                "getPersistedUriPermissions",
                "()Ljava/util/List;",
                &[],
            )
            .map_err(|e| format!("getPersistedUriPermissions 失败: {}", e))?
            .l()
            .map_err(|e| format!("无法转换为 List: {}", e))?;

        // List.size() → int
        let count = env
            .call_method(&list, "size", "()I", &[])
            .map_err(|e| format!("List.size() 失败: {}", e))?
            .i()
            .map_err(|e| format!("转换为 int 失败: {}", e))?;

        println!("[AndroidFD] 系统持久化 URI 权限数量: {}", count);
        Ok(count)
    }

    /// JNI：主动调用 Kotlin 的 launchSafFilePicker 唤起系统文件选择器
    pub fn trigger_saf_picker_jni() -> Result<(), String> {
        call_activity_method("launchSafFilePicker", None)?;
        println!("[AndroidFD] JNI 已触发 launchSafFilePicker");
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════
// MainActivity 注册表
//
// 不能把 ndk_context 的 context 当作 Activity 使用：tao >= 0.37
//（Tauri 2.11+ / wry 0.58，见 b6a88cf 的升级）初始化 ndk_context 时
// 传入的是 activity.getApplicationContext() 的 GlobalRef，context 实际
// 类型是 Application。而 launchSafFilePicker / openFile / shareFile 只
// 定义在 MainActivity 上，对 Application 调用会抛 NoSuchMethodError。
// jni crate 在 Java 异常时只返回 Err、不会清除 pending exception，残留
// 异常会毒化 Tokio 线程池线程的 JNIEnv，ART 在下一次 JNI 调用时以
// "JNI DETECTED ERROR ... pending exception" 直接 abort，表现为点上传、
// 点已接收文件等文件操作即闪退。
//
// 因此由 Kotlin 在 onCreate/onResume 回调 nativeRegisterActivity 把
// Activity 本身注册为 GlobalRef；Rust 只经注册表调用 Activity 方法，
// 且每次调用后都 describe+clear 异常。若注册表为空则直接返回 Err，
// 绝不再对 ndk_context 的 context 调用 Activity 专属方法。
// ═══════════════════════════════════════════════════════════════

#[cfg(target_os = "android")]
fn activity_ref() -> &'static std::sync::Mutex<Option<jni::objects::GlobalRef>> {
    static ACTIVITY: OnceLock<std::sync::Mutex<Option<jni::objects::GlobalRef>>> = OnceLock::new();
    ACTIVITY.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(target_os = "android")]
fn registered_activity() -> Option<jni::objects::GlobalRef> {
    activity_ref().lock().ok().and_then(|g| g.clone())
}

/// 清除并报告当前线程 pending 的 Java 异常（若有）。
/// 返回 Some 时表示刚清除了一次异常，调用方应转为 Err 返回，
/// 避免异常残留到下一次 JNI 调用触发 ART abort。
#[cfg(target_os = "android")]
fn take_pending_exception(env: &mut jni::JNIEnv, what: &str) -> Option<String> {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
        eprintln!("[AndroidFD] 已清除 {what} 时的 Java 异常（防止毒化 JNIEnv 线程）");
        Some(format!("{what} 抛出 Java 异常（已清除 pending exception）"))
    } else {
        None
    }
}

/// 调用 MainActivity 上的方法（launchSafFilePicker / openFile / shareFile）。
/// arg 为 None 时调用无参方法，否则调用 (String) -> V 方法。
#[cfg(target_os = "android")]
pub fn call_activity_method(method: &str, arg: Option<&str>) -> Result<(), String> {
    use jni::objects::{JObject, JValue};
    use jni::JavaVM;

    // 只从 ndk_context 取 JavaVM；其 context 在新 tao 下是 Application，
    // 不是 Activity，禁止再用它调用 Activity 专属方法。
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("获取 JavaVM 失败: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("附加线程失败: {e}"))?;

    // 线程池线程可能残留上一次失败的 pending exception，先清掉，避免本次
    // JNI 调用在入口就被 ART 以 "pending exception" 判死。
    let _ = take_pending_exception(&mut env, "call_activity_method 入口");

    let activity = registered_activity().ok_or_else(|| {
        "MainActivity 未注册：Kotlin 尚未回调 nativeRegisterActivity（检查 onCreate/onResume）"
            .to_string()
    })?;

    let result = match arg {
        Some(path) => {
            let jpath = env
                .new_string(path)
                .map_err(|e| format!("创建字符串失败: {e}"))?;
            env.call_method(
                activity.as_obj(),
                method,
                "(Ljava/lang/String;)V",
                &[JValue::Object(&JObject::from(jpath))],
            )
        }
        None => env.call_method(activity.as_obj(), method, "()V", &[]),
    };

    if let Some(msg) = take_pending_exception(&mut env, method) {
        return Err(format!("JNI 调用 {method} 失败: {msg}"));
    }
    result
        .map(|_| ())
        .map_err(|e| format!("JNI 调用 {method} 失败: {e}"))
}

/// JNI 导出：供 Kotlin 在 onCreate/onResume 注册当前 MainActivity 实例。
/// 函数名必须严格匹配 Kotlin 的包名: com_lanchat_next_MainActivity_nativeRegisterActivity
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_MainActivity_nativeRegisterActivity(
    mut env: jni::JNIEnv,
    activity: jni::objects::JObject,
) {
    match env.new_global_ref(&activity) {
        Ok(global_ref) => {
            let old = match activity_ref().lock() {
                Ok(mut guard) => guard.replace(global_ref),
                Err(_) => None,
            };
            // 在锁外释放旧 GlobalRef（DeleteGlobalRef 可能触发 JNI）。
            drop(old);
            println!("[AndroidFD] MainActivity 已注册（供文件选择器/打开/分享 JNI 调用）");
        }
        Err(e) => eprintln!("[AndroidFD] MainActivity GlobalRef 创建失败: {e}"),
    }
}

/// JNI 导出：供 Kotlin 在 onDestroy 注销 MainActivity 实例。
/// 函数名必须严格匹配 Kotlin 的包名: com_lanchat_next_MainActivity_nativeUnregisterActivity
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_MainActivity_nativeUnregisterActivity(
    mut env: jni::JNIEnv,
    activity: jni::objects::JObject,
) {
    // 只注销自己那一份：旋转后新实例已注册时，旧实例 onDestroy 迟到不得摘掉新引用。
    let old = match activity_ref().lock() {
        Ok(mut guard) => {
            let is_self = match guard.as_ref() {
                Some(cur) => env.is_same_object(cur.as_obj(), &activity).unwrap_or(false),
                None => false,
            };
            if is_self {
                guard.take()
            } else {
                None
            }
        }
        Err(_) => None,
    };
    if old.is_some() {
        drop(old);
        println!("[AndroidFD] MainActivity 已注销");
    }
}

/// JNI 导出：供 Kotlin 在选完文件并提取持久化权限后回调
/// 函数名必须严格匹配 Kotlin 的包名: com_lanchat_next_MainActivity_nativeOnSafFileSelected
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_lanchat_next_MainActivity_nativeOnSafFileSelected(
    mut env: jni::JNIEnv,
    _activity: jni::objects::JObject,
    uri: jni::objects::JString,
    name: jni::objects::JString,
    size: jni::sys::jlong,
) {
    use tauri::Emitter;

    let uri_str: String = match env.get_string(&uri) {
        Ok(s) => s.into(),
        Err(e) => {
            eprintln!("[JNI-Callback] 获取 URI 失败: {}", e);
            return;
        }
    };
    let name_str: String = match env.get_string(&name) {
        Ok(s) => s.into(),
        Err(e) => {
            eprintln!("[JNI-Callback] 获取文件名失败: {}", e);
            return;
        }
    };
    let size_val: i64 = size;

    println!(
        "[JNI-Callback] 接收到 Kotlin 空投: uri={}, name={}, size={}",
        uri_str, name_str, size_val
    );

    if let Some(app) = crate::APP_HANDLE.get() {
        let payload = serde_json::json!({
            "uri": uri_str,
            "name": name_str,
            "size": size_val,
        });
        let _ = app.emit("saf-file-selected", payload);
        println!("[JNI-Callback] ✓ 已通过 AppHandle 广播 saf-file-selected 事件");
    } else {
        eprintln!("[JNI-Callback] 错误：全局 APP_HANDLE 尚未初始化！");
    }
}

#[cfg(not(target_os = "android"))]
pub struct AndroidFile;

#[cfg(not(target_os = "android"))]
impl AndroidFile {
    pub fn from_fd(_fd: i32) -> Result<Self, String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn into_file(self) -> std::fs::File {
        panic!("此功能仅在 Android 上可用")
    }

    pub fn from_content_uri(_uri: &str) -> Result<Self, String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn query_content_uri_info(_uri: &str) -> Result<(String, u64), String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn get_api_level() -> Result<i32, String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn take_persistable_uri_permission(_uri: &str) -> Result<(), String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn release_persistable_uri_permission(_uri: &str) -> Result<(), String> {
        Err("此功能仅在 Android 上可用".to_string())
    }

    pub fn into_raw_fd(self) -> i32 {
        panic!("此功能仅在 Android 上可用")
    }

    pub fn get_persisted_uri_count() -> Result<i32, String> {
        Err("此功能仅在 Android 上可用".to_string())
    }
}
