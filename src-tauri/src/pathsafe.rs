//! 路径安全工具。
//!
//! 本模块是 P0-2 / P0-3 的修复基础。所有来自网络的文件名、file_id、主题名都必须
//! 先经过这里的函数，再参与任何磁盘操作。
//!
//! 设计原则：
//!
//! 1. **白名单思维**：只保留确定安全的部分，其余一律拒绝，而不是试图黑名单过滤。
//! 2. **落盘名由服务端生成**：调用方提供的是「显示名」，存储名一律 UUID。
//! 3. **前缀校验用 `Path::starts_with`**：按路径分量比较，不用字符串 `starts_with`，
//!    避免 `C:\data` 误判 `C:\data-evil`。

use std::path::{Component, Path, PathBuf};

/// 上传/下载文件名净化失败的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    /// 空文件名或只有空白。
    Empty,
    /// 含 NUL 字节，可能造成截断。
    NulByte,
    /// 含路径分隔符，说明调用方试图指定目录。
    PathSeparator,
    /// 是绝对路径。
    Absolute,
    /// 含 `.` 或 `..` 之类的相对跳转分量。
    ParentTraversal,
    /// Windows 保留设备名（CON、NUL、COM1…）。
    ReservedName,
    /// 以点或空格结尾，Windows 会静默截断。
    TrailingDotOrSpace,
    /// 过长，超出常见文件系统限制。
    TooLong,
    /// 目标路径逃出了允许的根目录。
    EscapesRoot,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            PathError::Empty => "文件名为空",
            PathError::NulByte => "文件名包含 NUL 字节",
            PathError::PathSeparator => "文件名包含路径分隔符",
            PathError::Absolute => "文件名是绝对路径",
            PathError::ParentTraversal => "文件名包含上级目录跳转",
            PathError::ReservedName => "文件名是系统保留名",
            PathError::TrailingDotOrSpace => "文件名以点或空格结尾",
            PathError::TooLong => "文件名过长",
            PathError::EscapesRoot => "目标路径超出允许的根目录",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for PathError {}

/// Windows 保留设备名（不区分大小写，且带扩展名也算，如 `CON.txt`）。
const RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// 单个文件名分量的最大字节数。多数文件系统限制为 255 字节。
const MAX_NAME_LEN: usize = 200;

/// 把对端提供的文件名净化为一个**纯文件名**（不含任何目录分量）。
///
/// 与「只取 `file_name()`」相比更严格：含分隔符、绝对路径、`..` 一律**拒绝**，
/// 而不是静默截断。静默截断会让攻击者的输入看起来成功，掩盖了攻击意图。
pub fn sanitize_filename(raw: &str) -> Result<String, PathError> {
    // 尾随空格要看原始串：`trim()` 会把它吃掉，之后就查不出来了。
    // 但纯空白串应报 Empty 而非 TrailingDotOrSpace，所以先判定空串。
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PathError::Empty);
    }
    if raw.ends_with(' ') {
        return Err(PathError::TrailingDotOrSpace);
    }
    if raw.contains('\0') {
        return Err(PathError::NulByte);
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err(PathError::PathSeparator);
    }

    // 盘符或 UNC 前缀（`C:`、`\\srv` 已在上一步被拦，这里兜住 `C:name`）。
    if trimmed.contains(':') {
        return Err(PathError::Absolute);
    }

    // 用 Path 解析一遍，拒绝 . 和 .. 这两个特殊分量。
    let path = Path::new(trimmed);
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::ParentDir | Component::CurDir => return Err(PathError::ParentTraversal),
            Component::RootDir | Component::Prefix(_) => return Err(PathError::Absolute),
        }
    }

    // 双保险：file_name() 必须与原串完全一致，否则说明含目录信息。
    match path.file_name().and_then(|s| s.to_str()) {
        Some(name) if name == trimmed => {}
        _ => return Err(PathError::PathSeparator),
    }

    if trimmed == "." || trimmed == ".." {
        return Err(PathError::ParentTraversal);
    }

    // Windows 会把尾随的点或空格静默吃掉，导致「实际落盘名」与「显示名」不一致。
    if trimmed.ends_with('.') || trimmed.ends_with(' ') {
        return Err(PathError::TrailingDotOrSpace);
    }

    if trimmed.len() > MAX_NAME_LEN {
        return Err(PathError::TooLong);
    }

    // 保留设备名：COM1.txt 同样会被当作设备，所以比较主干部分。
    let stem = trimmed
        .split_once('.')
        .map(|(s, _)| s)
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    if RESERVED_NAMES.contains(&stem.as_str()) {
        return Err(PathError::ReservedName);
    }

    Ok(trimmed.to_string())
}

/// 确认下载根目录存在并返回其规范化路径。
///
/// 目录不存在时创建（下载目录可能被用户删除）。创建后再规范化，
/// 这样后续 [`ensure_within`] 的前缀校验比较的是真实路径。
pub async fn ensure_root(dir: &Path) -> Result<PathBuf, PathError> {
    if tokio::fs::metadata(dir).await.is_err() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|_| PathError::EscapesRoot)?;
    }
    dir.canonicalize().map_err(|_| PathError::EscapesRoot)
}

/// 确认 `candidate` 位于 `root` 之内，返回规范化后的绝对路径。
///
/// `root` 必须已存在（下载目录会在启动时创建）。`candidate` 可以尚不存在
/// （正在写入的新文件），因此校验的是其**父目录**规范化后再拼回文件名。
///
/// 用 `Path::starts_with`（按分量比较）而非字符串前缀比较，避免
/// `C:\downloads-evil` 被误判为在 `C:\downloads` 内。
pub fn ensure_within<P: AsRef<Path>>(root: &Path, candidate: P) -> Result<PathBuf, PathError> {
    let candidate = candidate.as_ref();
    let canonical_root = root.canonicalize().map_err(|_| PathError::EscapesRoot)?;

    // 目标可能还不存在；先规范化父目录，再拼上文件名。
    let abs = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };

    let file_name = abs.file_name().ok_or(PathError::Empty)?;

    let parent = abs.parent().ok_or(PathError::EscapesRoot)?;
    // 父目录可能尚未创建，逐级向上找到已存在的祖先再规范化。
    let canonical_parent = canonicalize_existing_ancestor(parent)?;

    let final_path = canonical_parent.join(file_name);

    if !final_path.starts_with(&canonical_root) {
        return Err(PathError::EscapesRoot);
    }

    Ok(final_path)
}

/// 找到 `path` 或其最近的、已存在的祖先，规范化后把剩余分量补回去。
fn canonicalize_existing_ancestor(path: &Path) -> Result<PathBuf, PathError> {
    let mut existing = path;
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();

    loop {
        match existing.canonicalize() {
            Ok(mut base) => {
                for comp in rest.iter().rev() {
                    base.push(comp);
                }
                return Ok(base);
            }
            Err(_) => {
                let parent = existing.parent().ok_or(PathError::EscapesRoot)?;
                let name = existing.file_name().ok_or(PathError::EscapesRoot)?;
                rest.push(name);
                if parent == existing {
                    // 到达根目录仍无法规范化。
                    return Err(PathError::EscapesRoot);
                }
                existing = parent;
            }
        }
    }
}

/// 生成服务端存储名：`<uuid>.<ext>`。扩展名只保留 ASCII 字母数字，最长 16 字节。
///
/// 扩展名来自不可信的原始文件名，但只用于「看起来像什么」，不参与任何路径判断。
pub fn storage_name(ext_hint: Option<&str>) -> String {
    let id = uuid::Uuid::new_v4().to_string();
    match ext_hint.and_then(sanitize_extension) {
        Some(ext) => format!("{}.{}", id, ext),
        None => id,
    }
}

/// 从原始文件名里取一个安全的扩展名。
fn sanitize_extension(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return None;
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// 从文件名里提取扩展名（不含点），供 [`storage_name`] 使用。
pub fn extension_of(file_name: &str) -> Option<String> {
    Path::new(file_name)
        .extension()
        .and_then(|s| s.to_str())
        .and_then(sanitize_extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用临时目录。
    ///
    /// 不能用 `tempfile::tempdir()`：本机 `%TEMP%` 所在的目录被安全软件/权限策略
    /// 限制为拒绝访问（`os error 5`），`tempdir()` 会直接 panic。改为在
    /// `target/test-tmp/` 下自建目录，随 `cargo clean` 一起清理。
    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(tag: &str) -> Self {
            let mut path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test-tmp");
            std::fs::create_dir_all(&path).expect("创建 test-tmp 失败");
            // 并发测试可能同名，拼上进程号与计数保证唯一。
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            path.push(format!("{}-{}-{}", tag, std::process::id(), n));
            std::fs::create_dir_all(&path).expect("创建测试目录失败");
            TestDir { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    // ── sanitize_filename：路径穿越与非法输入 ──────────────────────────────

    #[test]
    fn rejects_windows_parent_traversal() {
        assert_eq!(
            sanitize_filename(r"..\..\evil.txt"),
            Err(PathError::PathSeparator)
        );
    }

    #[test]
    fn rejects_unix_parent_traversal() {
        assert_eq!(
            sanitize_filename("foo/../../evil.txt"),
            Err(PathError::PathSeparator)
        );
    }

    #[test]
    fn rejects_absolute_windows_path() {
        assert_eq!(
            sanitize_filename(r"C:\Windows\System32\evil.dll"),
            Err(PathError::PathSeparator)
        );
    }

    #[test]
    fn rejects_drive_relative_path() {
        // `C:evil.txt` 在 Windows 上是「当前盘符的相对路径」，语义危险。
        assert!(sanitize_filename("C:evil.txt").is_err());
    }

    #[test]
    fn rejects_unc_path() {
        assert_eq!(
            sanitize_filename(r"\\server\share\evil.txt"),
            Err(PathError::PathSeparator)
        );
    }

    #[test]
    fn rejects_nul_byte() {
        assert_eq!(sanitize_filename("a\0b"), Err(PathError::NulByte));
    }

    #[test]
    fn rejects_dot_and_dotdot() {
        assert_eq!(sanitize_filename("."), Err(PathError::ParentTraversal));
        assert_eq!(sanitize_filename(".."), Err(PathError::ParentTraversal));
    }

    #[test]
    fn rejects_empty_and_whitespace() {
        assert_eq!(sanitize_filename(""), Err(PathError::Empty));
        assert_eq!(sanitize_filename("   "), Err(PathError::Empty));
    }

    #[test]
    fn rejects_windows_reserved_names() {
        for name in ["CON", "nul", "COM1", "LPT9", "CON.txt", "aux.tar.gz"] {
            assert_eq!(
                sanitize_filename(name),
                Err(PathError::ReservedName),
                "应拒绝保留名 {name}"
            );
        }
    }

    #[test]
    fn allows_names_that_merely_contain_reserved_prefix() {
        // `CONSOLE.txt` 的主干是 CONSOLE，不是 CON，应当放行。
        assert!(sanitize_filename("CONSOLE.txt").is_ok());
        assert!(sanitize_filename("COM10.txt").is_ok());
    }

    #[test]
    fn rejects_trailing_dot_or_space() {
        assert_eq!(
            sanitize_filename("evil."),
            Err(PathError::TrailingDotOrSpace)
        );
        assert_eq!(
            sanitize_filename("evil.txt "),
            Err(PathError::TrailingDotOrSpace)
        );
    }

    #[test]
    fn rejects_too_long_name() {
        let long = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(sanitize_filename(&long), Err(PathError::TooLong));
    }

    #[test]
    fn accepts_ordinary_names() {
        for name in ["report.pdf", "照片.jpg", "a.tar.gz", "x"] {
            assert_eq!(sanitize_filename(name).unwrap(), name);
        }
    }

    // ── ensure_within：前缀校验 ─────────────────────────────────────────

    #[test]
    fn accepts_file_inside_root() {
        let dir = TestDir::new("inside");
        let root = dir.path();
        let p = ensure_within(root, Path::new("a.txt")).unwrap();
        assert!(p.starts_with(root.canonicalize().unwrap()));
    }

    #[test]
    fn rejects_absolute_path_outside_root() {
        let dir = TestDir::new("abs-out");
        let other = TestDir::new("abs-other");
        let outside = other.path().join("secret.txt");
        assert_eq!(
            ensure_within(dir.path(), &outside),
            Err(PathError::EscapesRoot)
        );
    }

    #[test]
    fn rejects_parent_traversal_via_join() {
        let dir = TestDir::new("traversal");
        let root = dir.path();
        // 即使绕过 sanitize_filename 直接把 `..` 交给 ensure_within，也必须被拦。
        let escape = root.join("..").join("evil.txt");
        assert_eq!(ensure_within(root, &escape), Err(PathError::EscapesRoot));
    }

    #[test]
    fn rejects_sibling_directory_with_shared_prefix() {
        // `C:\downloads-evil` 与 `C:\downloads` 共享字符串前缀，必须判为越界。
        let base = TestDir::new("prefix");
        let good = base.path().join("downloads");
        let evil = base.path().join("downloads-evil");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::create_dir_all(&evil).unwrap();
        assert_eq!(
            ensure_within(&good, evil.join("x.txt")),
            Err(PathError::EscapesRoot)
        );
    }

    // ── storage_name / extension_of ─────────────────────────────────────

    #[test]
    fn storage_name_uses_uuid_and_keeps_safe_extension() {
        let name = storage_name(Some("pdf"));
        assert!(name.ends_with(".pdf"));
        // uuid 是 36 字符，加 `.pdf` 共 40。
        assert_eq!(name.len(), 40);
        assert_ne!(name, storage_name(Some("pdf")), "每次调用应不同");
    }

    #[test]
    fn storage_name_drops_unsafe_extension() {
        let name = storage_name(Some("../evil"));
        assert!(!name.contains('/'));
        assert!(!name.contains(".."));
        assert_eq!(name.len(), 36);
    }

    #[test]
    fn extension_of_extracts_safe_extension() {
        assert_eq!(extension_of("report.PDF").as_deref(), Some("pdf"));
        assert_eq!(extension_of("a.tar.gz").as_deref(), Some("gz"));
        assert_eq!(extension_of("noext"), None);
        assert_eq!(extension_of("bad.ex!e"), None);
    }
}
