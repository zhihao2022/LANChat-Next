use rand::Rng;

pub fn generate_random_name() -> String {
    let adjs = ["Fast", "Swift", "Quiet", "Happy", "Brave", "Cool", "Lazy"];
    let animals = ["Crab", "Panda", "Tiger", "Fox", "Whale", "Eagle", "Cat"];

    let mut rng = rand::thread_rng();
    let adj = adjs[rng.gen_range(0..adjs.len())];
    let animal = animals[rng.gen_range(0..animals.len())];
    let num: u32 = rng.gen_range(100..999);

    format!("{}-{}-{}", adj, animal, num)
}

/// 校验自定义对端地址（`host:port`）。前端会做一次同类校验，但后端
/// 命令/HTTP 入口必须独立把关：任意地址会被周期性用于发送已签名心跳，
/// 并触发 DNS 查询（把设备在线状态信标到任意主机）。
///
/// 接受：IPv4 字面量、方括号 IPv6 字面量、合法主机名，均带显式端口。
/// 拒绝：空白/控制字符、`@` 与路径分隔符、空主机、广播/未指定地址、
/// 端口为 0 或越界、主机名标签非法。
pub fn validate_custom_peer_addr(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() < 3 || s.len() > 280 {
        return Err("地址长度非法".to_string());
    }
    if s.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '@' || c == '/' || c == '\\')
    {
        return Err("地址包含非法字符".to_string());
    }

    let (host, port_s) = if let Some(rest) = s.strip_prefix('[') {
        // [ipv6]:port
        let end = rest
            .find(']')
            .ok_or_else(|| "IPv6 地址缺少 ]".to_string())?;
        let tail = &rest[end + 1..];
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| "缺少端口".to_string())?;
        (&rest[..end], port)
    } else {
        s.rsplit_once(':')
            .ok_or_else(|| "缺少端口（格式应为 host:port）".to_string())?
    };

    let port: u16 = port_s.parse().map_err(|_| "端口非法".to_string())?;
    if port == 0 {
        return Err("端口不能为 0".to_string());
    }
    if host.is_empty() || host.len() > 253 {
        return Err("主机名非法".to_string());
    }
    if host.eq_ignore_ascii_case("255.255.255.255")
        || host == "0.0.0.0"
        || host.eq_ignore_ascii_case("::")
    {
        return Err("不能使用广播或未指定地址".to_string());
    }

    if host.contains(':') {
        // IPv6 字面量
        host.parse::<std::net::IpAddr>()
            .map_err(|_| "IPv6 地址非法".to_string())?;
    } else if host.parse::<std::net::Ipv4Addr>().is_ok() {
        // IPv4 字面量
    } else {
        // 主机名：字母数字与连字符的标签，以点分隔（允许尾随点）。
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if trimmed.is_empty()
            || !trimmed.is_ascii()
            || trimmed.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
        {
            return Err("主机名非法".to_string());
        }
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_custom_peer_addr;

    #[test]
    fn accepts_ipv4_ipv6_and_hostname() {
        assert!(validate_custom_peer_addr("192.168.1.20:8890").is_ok());
        assert!(validate_custom_peer_addr("[2001:db8::1]:8890").is_ok());
        assert!(validate_custom_peer_addr("my-host.lan:8890").is_ok());
        assert!(validate_custom_peer_addr("localhost:8890").is_ok());
    }

    #[test]
    fn rejects_malformed_broadcast_and_injection() {
        for bad in [
            "",
            "host",
            "host:0",
            "host:99999",
            "host:notaport",
            "255.255.255.255:8890",
            "0.0.0.0:8890",
            "[::]:8890",
            "user@host:8890",
            "ho st:8890",
            "-bad-.lan:8890",
            "bad..lan:8890",
            "host:8890/evil",
            ":8890",
        ] {
            assert!(validate_custom_peer_addr(bad).is_err(), "应拒绝: {bad}");
        }
    }
}
