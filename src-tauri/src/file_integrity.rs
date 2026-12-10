//! S8 文件完整性工具：SHA-256 校验与残留临时文件清理。
//!
//! 所有函数都是网络输入路径上的辅助逻辑：不信任调用方传入的 hex，
//! 非法输入一律返回校验失败而不是 panic。

use sha2::{Digest, Sha256};
use std::path::Path;
use tokio::io::AsyncReadExt;

/// 计算字节流的 SHA-256，返回小写 hex（64 字符）。
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    data_encoding::HEXLOWER.encode(&digest)
}

/// 纯函数：校验数据摘要是否与期望 hex 一致（大小写不敏感）。
///
/// 期望串必须是 64 位十六进制，否则直接判失败；调用方据此走「宽松模式」
/// 或拒绝路径，本函数不 panic。
pub fn verify_sha256(data: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    sha256_hex(data).eq_ignore_ascii_case(expected)
}

/// 流式校验文件摘要，避免把整块临时文件读进内存（1 GiB 传输 RSS 有界）。
///
/// 注意：此处已对文件字节完成 SHA-256，`finalize()` 得到的是 32 字节原始摘要，
/// 必须直接与期望 hex 比对；不能再调用 `verify_sha256`（那会把传入字节再哈希一次，
/// 变成 SHA256(SHA256(file))，导致所有合法文件都被判为不符）。
pub async fn verify_sha256_file(path: &Path, expected_hex: &str) -> Result<bool, String> {
    let expected = expected_hex.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| format!("打开文件失败: {}", e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取文件失败: {}", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    // hasher.finalize() 已经是文件字节的 SHA-256 摘要（32 字节），
    // 直接 hex 编码即可；绝不能再调用 sha256_hex/verify_sha256 二次哈希。
    let digest = hasher.finalize();
    let actual = data_encoding::HEXLOWER.encode(&digest);
    Ok(actual.eq_ignore_ascii_case(expected))
}

/// 启动期清理目录中的 `*.downloading` 残留（上次异常退出留下的半成品）。
///
/// 只删除当前目录的直接子项中的普通文件，不递归、不跟随符号链接。
/// 返回删除数量；目录不存在或不可读时视为 0 个残留，不影响启动。
pub async fn cleanup_downloading_files(dir: &Path) -> usize {
    let mut entries = match tokio::fs::read_dir(dir).await {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let mut removed = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry.path().extension().and_then(|s| s.to_str()) != Some("downloading") {
            continue;
        }
        let is_plain_file = match entry.file_type().await {
            Ok(ft) => ft.is_file(),
            Err(_) => false,
        };
        if is_plain_file && tokio::fs::remove_file(entry.path()).await.is_ok() {
            removed += 1;
            // 只记录文件名，不打印完整路径与消息正文。
            if let Some(name) = entry.path().file_name().and_then(|s| s.to_str()) {
                println!("[S8] 清理残留临时文件: {}", name);
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn verify_sha256_accepts_correct_lowercase() {
        assert!(verify_sha256(b"hello", HELLO_SHA256));
        assert!(verify_sha256(b"", EMPTY_SHA256));
    }

    #[test]
    fn verify_sha256_accepts_uppercase_hex() {
        assert!(verify_sha256(b"hello", &HELLO_SHA256.to_ascii_uppercase()));
    }

    #[test]
    fn verify_sha256_rejects_wrong_digest() {
        assert!(!verify_sha256(b"hello", EMPTY_SHA256));
        assert!(!verify_sha256(b"world", HELLO_SHA256));
    }

    #[test]
    fn verify_sha256_rejects_malformed_hex() {
        assert!(!verify_sha256(b"hello", "not-hex"));
        assert!(!verify_sha256(b"hello", &HELLO_SHA256[..63]));
        assert!(!verify_sha256(b"hello", ""));
        // 前后空白允许（multipart 文本字段常见），内部非法字符拒绝。
        assert!(verify_sha256(b"hello", &format!("  {}  ", HELLO_SHA256)));
        let mut bad = HELLO_SHA256.to_string();
        bad.replace_range(0..1, "g");
        assert!(!verify_sha256(b"hello", &bad));
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(sha256_hex(b"hello"), HELLO_SHA256);
        assert_eq!(sha256_hex(b""), EMPTY_SHA256);
    }

    /// 测试用临时目录：本机 `%TEMP%` 被安全软件限制为拒绝访问（os error 5），
    /// 与 identity.rs / pathsafe.rs 的测试一致，改用 `target/test-tmp`。
    fn temp_payload(data: &[u8]) -> std::path::PathBuf {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp");
        std::fs::create_dir_all(&base).expect("创建 test-tmp 失败");
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("sha-integrity-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("创建测试目录失败");
        let path = dir.join("payload.bin");
        std::fs::write(&path, data).unwrap();
        path
    }

    #[tokio::test]
    async fn verify_sha256_file_accepts_correct_digest() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 % 256) as u8).collect();
        let path = temp_payload(&data);
        let digest = sha256_hex(&data);
        assert!(verify_sha256_file(&path, &digest).await.unwrap());
        assert!(verify_sha256_file(&path, &digest.to_ascii_uppercase())
            .await
            .unwrap());
        assert!(!verify_sha256_file(&path, &"00".repeat(32)).await.unwrap());
        assert!(!verify_sha256_file(&path, "not-hex").await.unwrap());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// 回归：防止把已 finalize 的 32 字节摘要再哈希一次（旧实现实际比较的是
    /// SHA256(SHA256(file))，导致所有合法文件都被误判为不符）。
    #[tokio::test]
    async fn verify_sha256_file_is_not_double_hashed() {
        let path = temp_payload(b"hello");
        let double = sha256_hex(&sha2::Sha256::digest(b"hello"));
        assert!(!verify_sha256_file(&path, &double).await.unwrap());
        assert!(verify_sha256_file(&path, HELLO_SHA256).await.unwrap());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
