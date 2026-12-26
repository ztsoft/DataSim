//! 采样摘要的内存环形缓冲 + 历史分桶 + CSV 落盘/导出。
//!
//! - 每拍只留一行摘要 [`Sample`]（cpu/mem/disk 百分比 + 网络速率 + 错包速率），
//!   按 `retention_secs * 1000 / interval_ms` 封顶（最少 60、最多 86400 点）；
//! - 落盘：`logs/monitor/monitor-YYYYMMDD.csv`（本地日期），同表头追加；
//!   单文件 > 64 MiB 轮转为 `monitor-YYYYMMDD-1.csv`；超过 `keep_days` 的旧文件自动清理；
//! - 导出：`export_csv` 取最近 `minutes` 分钟——环形缓冲为主，时间跨度不足时从当日/前几日
//!   CSV 里按时间补齐（同一 ts_ms 以内存为准）。

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use chrono::{Local, NaiveDate};
use serde_json::{json, Value};

use super::round1;

/// CSV 表头（落盘与导出共用）
pub const CSV_HEADER: &str =
    "ts,cpu_usage_pct,mem_used_pct,disk_used_pct,net_rx_bps,net_tx_bps,net_err_per_sec";

/// 单文件轮转阈值：64 MiB
const ROTATE_BYTES: u64 = 64 * 1024 * 1024;

/// 一拍摘要
#[derive(Clone, Debug, Default)]
pub struct Sample {
    /// 本地时间 ISO（`2026-12-26T12:48:00+08:00`）
    pub ts: String,
    pub ts_ms: i64,
    pub cpu: f64,
    pub mem: f64,
    /// 各盘使用率的最大值
    pub disk: f64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub net_err_per_sec: f64,
}

/// 落盘/导出目录：`logs/monitor`
pub fn monitor_dir() -> PathBuf {
    crate::core::util::logs_dir().join("monitor")
}

/// 当前墙钟（毫秒）
pub fn now_ms() -> i64 {
    Local::now().timestamp_millis()
}

/// 毫秒 → 本地 ISO 时间串
pub fn iso_from_ms(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|d| {
            d.with_timezone(&Local)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
        .unwrap_or_default()
}

/// ISO 时间串 → 毫秒（解析失败返回 None）
pub fn ms_from_iso(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s.trim())
        .ok()
        .map(|d| d.timestamp_millis())
}

/// 环形缓冲封顶点数：`retention_secs * 1000 / interval_ms`，clamp 60..=86400
pub fn ring_cap(interval_ms: u64, retention_secs: u64) -> usize {
    let n = retention_secs
        .saturating_mul(1000)
        .checked_div(interval_ms.max(1))
        .unwrap_or(60);
    (n as usize).clamp(60, 86_400)
}

/// 摘要 → 一行 CSV（不含换行）
pub fn csv_row(s: &Sample) -> String {
    format!(
        "{},{:.1},{:.1},{:.1},{:.0},{:.0},{:.2}",
        s.ts, s.cpu, s.mem, s.disk, s.net_rx_bps, s.net_tx_bps, s.net_err_per_sec
    )
}

/// 一行 CSV → 摘要（表头/坏行返回 None）
pub fn parse_row(line: &str) -> Option<Sample> {
    let line = line.trim();
    if line.is_empty() || line.starts_with("ts,") {
        return None;
    }
    let f: Vec<&str> = line.split(',').collect();
    if f.len() < 7 {
        return None;
    }
    let ts = f[0].trim().to_string();
    let ts_ms = ms_from_iso(&ts)?;
    let g = |i: usize| {
        f.get(i)
            .and_then(|x| x.trim().parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    Some(Sample {
        ts,
        ts_ms,
        cpu: g(1),
        mem: g(2),
        disk: g(3),
        net_rx_bps: g(4),
        net_tx_bps: g(5),
        net_err_per_sec: g(6),
    })
}

// ---------------------------------------------------------------------------
// 历史分桶
// ---------------------------------------------------------------------------

/// metric 归一化：cpu / mem / disk / net（含常见别名）；未知返回 None
pub fn normalize_metric(metric: &str) -> Option<&'static str> {
    match metric.trim().to_ascii_lowercase().as_str() {
        "cpu" | "cpu_usage" | "cpu_usage_pct" | "cpu.usage_pct" => Some("cpu"),
        "mem" | "memory" | "mem_used" | "mem_used_pct" | "mem.used_pct" => Some("mem"),
        "disk" | "disk_used" | "disk_used_pct" | "disk.used_pct" => Some("disk"),
        "net" | "network" | "net_bps" => Some("net"),
        _ => None,
    }
}

/// 某个 metric 的取值（net = rx_bps + tx_bps 合计，字节/秒）
fn metric_value(s: &Sample, metric: &str) -> f64 {
    match metric {
        "cpu" => s.cpu,
        "mem" => s.mem,
        "disk" => s.disk,
        _ => s.net_rx_bps + s.net_tx_bps,
    }
}

/// 历史分桶：`(ts_ms - from_ms) / interval_ms` 归桶，每桶给 avg + max
pub fn history_points(samples: &[Sample], minutes: u64, interval_secs: u64, metric: &str) -> Value {
    let minutes = minutes.clamp(1, 1440);
    let interval_secs = interval_secs.clamp(1, 3600);
    let now = now_ms();
    let from_ms = now - (minutes as i64) * 60_000;
    let from_s = iso_from_ms(from_ms);
    let to_s = iso_from_ms(now);
    let Some(norm) = normalize_metric(metric) else {
        return json!({
            "error": format!("未知的 metric：{metric}（可用 cpu / mem / disk / net）"),
            "metric": metric,
            "interval_secs": interval_secs,
            "from": from_s,
            "to": to_s,
            "points": [],
        });
    };
    // 桶下标 → (求和, 最大值, 样本数)
    let step = (interval_secs as i64) * 1000;
    let mut buckets: BTreeMap<i64, (f64, f64, u64)> = BTreeMap::new();
    for s in samples {
        if s.ts_ms < from_ms || s.ts_ms > now {
            continue;
        }
        let v = metric_value(s, norm);
        if !v.is_finite() {
            continue;
        }
        let idx = (s.ts_ms - from_ms) / step;
        let e = buckets.entry(idx).or_insert((0.0, f64::MIN, 0));
        e.0 += v;
        if v > e.1 {
            e.1 = v;
        }
        e.2 += 1;
    }
    let points: Vec<Value> = buckets
        .into_iter()
        .map(|(idx, (sum, max, n))| {
            json!({
                "ts": iso_from_ms(from_ms + idx * step),
                "avg": round1(sum / n.max(1) as f64),
                "max": round1(max),
            })
        })
        .collect();
    json!({
        "metric": norm,
        "interval_secs": interval_secs,
        "from": from_s,
        "to": to_s,
        "points": points,
    })
}

// ---------------------------------------------------------------------------
// CSV 文件
// ---------------------------------------------------------------------------

/// 从文件名 `monitor-YYYYMMDD[-N].csv` 解析本地日期
fn file_date(name: &str) -> Option<NaiveDate> {
    let rest = name.strip_prefix("monitor-")?;
    if rest.len() < 8 {
        return None;
    }
    let d = rest.get(..8)?;
    if !d.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    NaiveDate::parse_from_str(d, "%Y%m%d").ok()
}

/// 清理超过 `keep_days` 天的 `monitor-*.csv`，返回删除个数
pub fn clean_old_files(keep_days: u32) -> usize {
    let keep = keep_days.clamp(1, 365) as i64;
    let cutoff = Local::now().date_naive() - chrono::Duration::days(keep);
    let Ok(rd) = std::fs::read_dir(monitor_dir()) else {
        return 0;
    };
    let mut removed = 0usize;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("monitor-") || !name.ends_with(".csv") {
            continue;
        }
        if let Some(d) = file_date(&name) {
            if d < cutoff && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// 追加一行到当天的 `logs/monitor/monitor-YYYYMMDD.csv`（文件不存在/为空时先写表头；
/// 超过 64 MiB 先轮转成 `monitor-YYYYMMDD-N.csv`）
pub fn append_sample(sample: &Sample) -> Result<(), String> {
    let dir = monitor_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let today = Local::now().format("%Y%m%d").to_string();
    let mut path = dir.join(format!("monitor-{today}.csv"));
    // 轮转：单文件超过 64 MiB 改名，当日文件重新开始
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > ROTATE_BYTES {
            let mut n = 1u32;
            loop {
                let alt = dir.join(format!("monitor-{today}-{n}.csv"));
                if !alt.exists() {
                    std::fs::rename(&path, &alt).map_err(|e| e.to_string())?;
                    break;
                }
                n += 1;
                if n > 999 {
                    break;
                }
            }
            path = dir.join(format!("monitor-{today}.csv"));
        }
    }
    let need_header = std::fs::metadata(&path).map(|m| m.len() == 0).unwrap_or(true);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    use std::io::Write;
    let mut w = std::io::BufWriter::new(file);
    if need_header {
        writeln!(w, "{CSV_HEADER}").map_err(|e| e.to_string())?;
    }
    writeln!(w, "{}", csv_row(sample)).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    Ok(())
}

/// 读磁盘上 `monitor-*.csv` 中 `ts_ms >= from_ms` 的行（只读日期可能覆盖到的文件）
fn load_file_samples(from_ms: i64) -> Vec<Sample> {
    let dir = monitor_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    // 文件按日期分：起始时间所在日期的前一天起的文件才可能有窗口内的数据
    let min_date = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(from_ms)
        .map(|d| d.with_timezone(&Local).date_naive() - chrono::Duration::days(1));
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().to_string()) else {
                return false;
            };
            if !name.starts_with("monitor-") || !name.ends_with(".csv") {
                return false;
            }
            match (file_date(&name), min_date) {
                (Some(d), Some(min)) => d >= min,
                (Some(_), None) => true,
                _ => false,
            }
        })
        .collect();
    files.sort();
    let mut out = Vec::new();
    for p in files {
        let Ok(f) = std::fs::File::open(&p) else { continue };
        for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
            if let Some(s) = parse_row(&line) {
                if s.ts_ms >= from_ms {
                    out.push(s);
                }
            }
        }
    }
    out
}

/// 导出最近 `minutes` 分钟的 CSV（含表头，按时间升序）：环形缓冲为主，磁盘文件补齐更早的部分
pub fn export_csv(minutes: u64, ring: &[Sample]) -> String {
    let minutes = minutes.clamp(1, 1440);
    let now = now_ms();
    let from_ms = now - (minutes as i64) * 60_000;
    let mut map: BTreeMap<i64, Sample> = BTreeMap::new();
    for s in load_file_samples(from_ms) {
        map.insert(s.ts_ms, s);
    }
    for s in ring {
        if s.ts_ms >= from_ms {
            map.insert(s.ts_ms, s.clone());
        }
    }
    let mut out = String::from(CSV_HEADER);
    out.push('\n');
    for (_, s) in map {
        out.push_str(&csv_row(&s));
        out.push('\n');
    }
    out
}

