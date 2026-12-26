//! 保存 / 启动前的同步参数校验：返回可直接展示给用户的中文原因，带字段名定位。

use std::net::IpAddr;

/// 目标主机：IPv4 / IPv6 或合法主机名（字母数字、点、连字符、下划线）
pub fn check_host(s: &str, label: &str) -> Result<(), String> {
    let t = s.trim();
    if t.is_empty() {
        return Err(format!("{label}不能为空"));
    }
    if t.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let ok = t.len() <= 253
        && !t.starts_with('-')
        && !t.ends_with('-')
        && !t.starts_with('.')
        && !t.ends_with('.')
        && !t.contains("..")
        && t.contains('.')
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("{label}「{t}」不是合法的 IP 或主机名"))
    }
}

/// 必须是 IP 字面量（监听地址、绑定地址）
pub fn check_ip(s: &str, label: &str) -> Result<(), String> {
    let t = s.trim();
    if t.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        Err(format!("{label}「{t}」不是合法的 IP 地址"))
    }
}

/// 端口范围 1–65535（u16 只需排除 0）
pub fn check_port(port: u16, label: &str) -> Result<(), String> {
    if port == 0 {
        Err(format!("{label}必须在 1–65535 之间"))
    } else {
        Ok(())
    }
}

/// 逗号分隔的 host:port 列表（Kafka brokers）
pub fn check_brokers(s: &str, label: &str) -> Result<(), String> {
    let t = s.trim();
    if t.is_empty() {
        return Err(format!("{label}不能为空（形如 127.0.0.1:9092）"));
    }
    for part in t.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((host, port)) = part.rsplit_once(':') else {
            return Err(format!("{label}「{part}」缺少端口，应形如 127.0.0.1:9092"));
        };
        check_host(host, label)?;
        let p: u16 = port
            .parse()
            .map_err(|_| format!("{label}「{part}」的端口不是有效数字"))?;
        if p == 0 {
            return Err(format!("{label}「{part}」的端口必须在 1–65535 之间"));
        }
    }
    Ok(())
}

/// 源地址：空 / 0.0.0.0 / 本机地址列表之一
pub fn check_source_ip(s: &str, local_ips: &[String], label: &str) -> Result<(), String> {
    let t = s.trim();
    if t.is_empty() || t == "0.0.0.0" {
        return Ok(());
    }
    if local_ips.iter().any(|ip| ip == t) {
        return Ok(());
    }
    let options = if local_ips.is_empty() {
        "0.0.0.0".to_string()
    } else {
        format!("0.0.0.0 或 {}", local_ips.join(" / "))
    };
    Err(format!("{label}「{t}」不是本机地址，可选：{options}"))
}

/// 速率：必须是大于 0 的有限数，且不超过 1000 万条/秒（防止异常大值触发巨大分配）
pub fn check_eps(eps: f64, label: &str) -> Result<(), String> {
    if eps.is_finite() && eps > 0.0 && eps <= 10_000_000.0 {
        Ok(())
    } else {
        Err(format!("{label}必须在 0 到 10000000 之间"))
    }
}

/// Syslog「补齐字节数」：0 表示不补齐；否则最大 65507（UDP 载荷上限）
pub fn check_pad_to(pad_to: usize, label: &str) -> Result<(), String> {
    if pad_to > 65_507 {
        Err(format!("{label}不能超过 65507"))
    } else {
        Ok(())
    }
}
