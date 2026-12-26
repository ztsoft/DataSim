//! 监控文本格式化（CLI / MCP 文本回答用）：当前快照、历史分桶、告警列表。
//!
//! 输入都是 [`super::current_json`] / [`super::history_json`] / [`super::alerts_json`]
//! 产出的 `Value`，缺失字段一律降级成 `—` / 空，不 panic。

use serde_json::Value;

use crate::core::util::fmt_bytes;

fn str_of(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn num(v: Option<&Value>, prec: usize) -> String {
    match v.and_then(Value::as_f64) {
        Some(x) => format!("{x:.prec$}"),
        None => "—".to_string(),
    }
}

/// 百分比（`12.5%`；null → `—`）
fn pct(v: Option<&Value>) -> String {
    match v {
        Some(Value::Null) | None => "—".to_string(),
        Some(x) => match x.as_f64() {
            Some(f) => format!("{f:.1}%"),
            None => "—".to_string(),
        },
    }
}

/// 速率（字节/秒；null → `—`）
fn bps(v: Option<&Value>) -> String {
    match v {
        Some(Value::Null) | None => "—".to_string(),
        Some(x) => match x.as_f64() {
            Some(f) => format!("{}/s", fmt_bytes(f.max(0.0).round() as u64)),
            None => "—".to_string(),
        },
    }
}

/// 计数器（null → `—`）
fn count(v: Option<&Value>) -> String {
    match v {
        Some(Value::Null) | None => "—".to_string(),
        Some(x) => match x.as_u64() {
            Some(n) => n.to_string(),
            None => match x.as_f64() {
                Some(f) => format!("{f:.0}"),
                None => "—".to_string(),
            },
        },
    }
}

fn bytes(v: Option<&Value>) -> String {
    match v.and_then(Value::as_u64) {
        Some(n) => fmt_bytes(n),
        None => "—".to_string(),
    }
}

/// 运行时长：`3 天 4 小时 5 分`
fn fmt_duration(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} 天 {h} 小时 {m} 分")
    } else if h > 0 {
        format!("{h} 小时 {m} 分")
    } else {
        format!("{m} 分 {} 秒", secs % 60)
    }
}

/// 当前快照文本：CPU / 内存 / 磁盘 / 网络 四块 + DataSim 自身 + 最近告警
pub fn format_current_text(v: &Value) -> String {
    if v.get("enabled").and_then(Value::as_bool) == Some(false) {
        let ts = str_of(v, "ts");
        return if ts.is_empty() {
            "监控未启用（monitor.json 的 enabled=false）".to_string()
        } else {
            format!("监控未启用（monitor.json 的 enabled=false）{ts}")
        };
    }

    let mut s = String::new();
    let ts = str_of(v, "ts");
    let host = str_of(v, "host");
    let scope = str_of(v, "scope");
    let interval = v.get("interval_ms").and_then(Value::as_u64).unwrap_or(0);
    let uptime = v.get("uptime_secs").and_then(Value::as_u64).unwrap_or(0);

    s.push_str(&format!("== 主机监控 {ts} ==\n"));
    let mut head = format!("主机 {}", if host.is_empty() { "—" } else { &host });
    if !scope.is_empty() {
        head.push_str(&format!(" · 作用域 {scope}"));
    }
    head.push_str(&format!(
        " · 采样间隔 {interval} ms · 已运行 {}",
        fmt_duration(uptime)
    ));
    s.push_str(&head);
    s.push('\n');

    // ---------------- CPU ----------------
    if let Some(cpu) = v.get("cpu") {
        s.push('\n');
        s.push_str("[CPU]\n");
        s.push_str(&format!(
            "  使用率    {:>7}    iowait {:>6}\n",
            pct(cpu.get("usage_pct")),
            pct(cpu.get("iowait_pct"))
        ));
        s.push_str(&format!(
            "  负载      {} / {} / {}（1 / 5 / 15 分钟）\n",
            num(cpu.get("load1"), 2),
            num(cpu.get("load5"), 2),
            num(cpu.get("load15"), 2)
        ));
        let cores = cpu.get("cores").and_then(Value::as_u64).unwrap_or(0);
        let model = cpu.get("model").and_then(Value::as_str).unwrap_or("");
        let mut line = format!("  处理器    {cores} 核");
        if !model.is_empty() {
            line.push_str(&format!(" · {model}"));
        }
        s.push_str(&line);
        s.push('\n');
        if let Some(arr) = cpu.get("per_core_pct").and_then(Value::as_array) {
            if !arr.is_empty() {
                let parts: Vec<String> = arr
                    .iter()
                    .enumerate()
                    .map(|(i, x)| format!("核{i} {}", pct(Some(x))))
                    .collect();
                s.push_str(&format!("  分核      {}\n", parts.join("  ")));
            }
        }
    }

    // ---------------- 内存 ----------------
    if let Some(mem) = v.get("mem") {
        s.push('\n');
        s.push_str("[内存]\n");
        s.push_str(&format!("  总量      {}\n", bytes(mem.get("total_bytes"))));
        s.push_str(&format!(
            "  已用      {}（{}）\n",
            bytes(mem.get("used_bytes")),
            pct(mem.get("used_pct"))
        ));
        s.push_str(&format!(
            "  可用      {}\n",
            bytes(mem.get("available_bytes"))
        ));
        s.push_str(&format!("  缓存      {}\n", bytes(mem.get("cached_bytes"))));
        s.push_str(&format!(
            "  交换      {}（已用 {}）\n",
            bytes(mem.get("swap_total_bytes")),
            pct(mem.get("swap_used_pct"))
        ));
    }

    // ---------------- 磁盘 ----------------
    s.push('\n');
    s.push_str("[磁盘]\n");
    let disks = v.get("disks").and_then(Value::as_array);
    match disks {
        Some(list) if !list.is_empty() => {
            s.push_str("  设备             挂载点            容量        使用率    读           写           读IOPS  写IOPS  util\n");
            for d in list {
                s.push_str(&format!(
                    "  {:<16} {:<17} {:<11} {:>7}   {:<12} {:<12} {:>6}  {:>6}  {}\n",
                    str_of(d, "device"),
                    str_of(d, "mount"),
                    bytes(d.get("total_bytes")),
                    pct(d.get("used_pct")),
                    bps(d.get("read_bps")),
                    bps(d.get("write_bps")),
                    count(d.get("read_iops")),
                    count(d.get("write_iops")),
                    pct(d.get("util_pct")),
                ));
            }
        }
        _ => s.push_str("  （无挂载点数据）\n"),
    }

    // ---------------- 网络 ----------------
    s.push('\n');
    s.push_str("[网络]\n");
    let nets = v.get("nets").and_then(Value::as_array);
    match nets {
        Some(list) if !list.is_empty() => {
            s.push_str("  网卡            接收         发送         收包/s  发包/s  错包(收/发)  丢包(收/发)  速率      默认路由\n");
            for n in list {
                let speed = match n.get("speed_mbps").and_then(Value::as_u64) {
                    Some(v) => format!("{v} Mbps"),
                    None => "—".to_string(),
                };
                s.push_str(&format!(
                    "  {:<14} {:<12} {:<12} {:>7} {:>7}  {:<11}  {:<11}  {:<9} {}\n",
                    str_of(n, "iface"),
                    bps(n.get("rx_bps")),
                    bps(n.get("tx_bps")),
                    count(n.get("rx_pps")),
                    count(n.get("tx_pps")),
                    format!("{}/{}", count(n.get("rx_errors")), count(n.get("tx_errors"))),
                    format!("{}/{}", count(n.get("rx_drops")), count(n.get("tx_drops"))),
                    speed,
                    if n.get("default_route").and_then(Value::as_bool) == Some(true) {
                        "是"
                    } else {
                        ""
                    },
                ));
            }
        }
        _ => s.push_str("  （无网卡数据）\n"),
    }

    // ---------------- DataSim 自身 ----------------
    if let Some(me) = v.get("self") {
        s.push('\n');
        s.push_str("[DataSim 自身]\n");
        s.push_str(&format!(
            "  CPU {} · 内存 {} · 线程 {} · 打开文件 {}\n",
            pct(me.get("cpu_pct")),
            bytes(me.get("rss_bytes")),
            count(me.get("threads")),
            count(me.get("fds")),
        ));
    }

    // ---------------- 最近告警 ----------------
    s.push('\n');
    s.push_str("[最近告警]\n");
    let alerts = v.get("alerts").and_then(Value::as_array);
    match alerts {
        Some(list) if !list.is_empty() => {
            for a in list {
                s.push_str(&format!(
                    "  {}  [{}]  {}\n",
                    str_of(a, "ts"),
                    str_of(a, "level"),
                    str_of(a, "message"),
                ));
            }
        }
        _ => s.push_str("  （暂无告警）\n"),
    }
    s
}

/// 历史分桶文本
pub fn format_history_text(v: &Value) -> String {
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return format!("监控历史查询失败：{e}");
    }
    let metric = str_of(v, "metric");
    let interval = v.get("interval_secs").and_then(Value::as_u64).unwrap_or(0);
    let from = str_of(v, "from");
    let to = str_of(v, "to");
    let mut s = format!("== 监控历史 {metric} · {interval} 秒一桶 ==\n{from} → {to}\n");
    let unit = if metric == "net" { "" } else { "%" };
    match v.get("points").and_then(Value::as_array) {
        Some(p) if !p.is_empty() => {
            s.push_str(&format!("{:<32} {:>12} {:>12}\n", "时间", "平均", "峰值"));
            for x in p {
                s.push_str(&format!(
                    "{:<32} {:>12} {:>12}\n",
                    str_of(x, "ts"),
                    fmt_metric(x.get("avg"), &metric, unit),
                    fmt_metric(x.get("max"), &metric, unit),
                ));
            }
        }
        _ => s.push_str("（无数据：查询时间窗内还没有采样点）\n"),
    }
    s
}

fn fmt_metric(v: Option<&Value>, metric: &str, unit: &str) -> String {
    match v.and_then(Value::as_f64) {
        Some(x) if metric == "net" => format!("{}/s", fmt_bytes(x.max(0.0) as u64)),
        Some(x) => format!("{x:.1}{unit}"),
        None => "—".to_string(),
    }
}

/// 告警列表文本
pub fn format_alerts_text(v: &Value) -> String {
    let list: &[Value] = v
        .get("alerts")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    if list.is_empty() {
        return "暂无监控告警".to_string();
    }
    let mut s = format!("== 监控告警（最近 {} 条）==\n", list.len());
    for a in list {
        let msg = str_of(a, "message");
        s.push_str(&format!(
            "  {}  [{}]  {}\n",
            str_of(a, "ts"),
            str_of(a, "level"),
            if msg.is_empty() {
                format!(
                    "{} = {}（阈值 {}）",
                    str_of(a, "metric"),
                    num(a.get("value"), 1),
                    num(a.get("threshold"), 1)
                )
            } else {
                msg
            }
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn disabled_text() {
        let t = format_current_text(&json!({"enabled": false, "ts": "2026-12-26T12:48:00+08:00"}));
        assert!(t.contains("未启用"));
    }

    #[test]
    fn current_text_has_four_blocks() {
        let v = json!({
            "enabled": true, "host": "h1", "ts": "2026-12-26T12:48:00+08:00",
            "uptime_secs": 86400, "interval_ms": 1000, "scope": "host",
            "cpu": {"usage_pct": 12.5, "iowait_pct": 0.3, "per_core_pct": [8.0, 17.0], "load1": 0.42, "load5": 0.38, "load15": 0.35, "cores": 4, "model": "Xeon"},
            "mem": {"total_bytes": 16777216000u64, "used_bytes": 5200000000u64, "available_bytes": 11000000000u64, "used_pct": 31.0, "cached_bytes": 3000000000u64, "swap_total_bytes": 0, "swap_used_pct": 0.0},
            "disks": [{"device": "nvme0n1", "mount": "/", "total_bytes": 100000000000u64, "used_pct": 42.1, "read_bps": null, "write_bps": null, "read_iops": null, "write_iops": null, "util_pct": 0.0}],
            "nets": [{"iface": "eth0", "rx_bps": 1250000u64, "tx_bps": 980000u64, "rx_pps": 420, "tx_pps": 380, "rx_errors": 0, "tx_errors": 0, "rx_drops": 0, "tx_drops": 0, "speed_mbps": 1000, "default_route": true}],
            "self": {"cpu_pct": 3.4, "rss_bytes": 48234496, "threads": 18, "fds": 64},
            "alerts": [{"ts": "2026-12-26T12:47:10+08:00", "metric": "cpu.usage_pct", "value": 95.2, "threshold": 90, "level": "warn", "message": "CPU 使用率 95.2% 超过阈值 90%（连续 5 次采样）"}]
        });
        let t = format_current_text(&v);
        for key in ["[CPU]", "[内存]", "[磁盘]", "[网络]", "[DataSim 自身]", "[最近告警]"] {
            assert!(t.contains(key), "missing {key} in:\n{t}");
        }
        assert!(t.contains("12.5%"));
        assert!(t.contains("eth0"));
        assert!(t.contains("CPU 使用率 95.2%"));
    }

    #[test]
    fn history_and_alerts_text() {
        let h = json!({"metric": "cpu", "interval_secs": 5, "from": "a", "to": "b", "points": [{"ts": "t1", "avg": 12.3, "max": 18.0}]});
        let t = format_history_text(&h);
        assert!(t.contains("12.3%") && t.contains("18.0%"));
        let e = format_history_text(&json!({"error": "未知的 metric：x", "points": []}));
        assert!(e.contains("未知的 metric"));
        assert!(format_alerts_text(&json!({"alerts": []})).contains("暂无"));
        let a = format_alerts_text(&json!({"alerts": [{"ts": "t", "level": "warn", "metric": "cpu.usage_pct", "value": 95.2, "threshold": 90, "message": "CPU 使用率 95.2% 超过阈值 90%（连续 5 次采样）"}]}));
        assert!(a.contains("95.2%"));
    }
}
