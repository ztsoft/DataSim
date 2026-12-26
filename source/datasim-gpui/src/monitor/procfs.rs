//! Linux `/proc`、`/sys` 采集（纯 std 文件读取，不引外部依赖）。
//!
//! 全部函数在非 Linux 上也能编译（读不到文件即返回空/默认值，调用方按「无数据」处理）：
//! 只有 `statvfs` 需要 `#[cfg(unix)]`，放在 [`super::fs`]。
//!
//! 口径说明：
//! - CPU 使用率来自 `/proc/stat` 的累计计数器（`(total - idle - iowait) / total`），
//!   是「开机至今」的平均值，不需要上一拍数据；`iowait_pct = iowait / total`。
//! - 其余速率（磁盘/网络/自身 CPU）都由调用方用单调 `Instant` 的 Δt 求增量，不用墙钟。

use std::collections::HashMap;

// ---------------------------------------------------------------------------
// /proc/stat
// ---------------------------------------------------------------------------

/// `/proc/stat` 的 cpu 行累计值（单位：jiffies）
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
    pub iowait: u64,
}

/// user nice system idle iowait irq softirq steal（guest/guest_nice 已计入 user/nice，不重复相加）
fn times_of(nums: &[u64]) -> CpuTimes {
    let g = |i: usize| nums.get(i).copied().unwrap_or(0);
    let idle = g(3);
    let iowait = g(4);
    let total = g(0) + g(1) + g(2) + g(3) + g(4) + g(5) + g(6) + g(7);
    CpuTimes { total, idle, iowait }
}

/// 由累计值算 (usage_pct, iowait_pct)，均 clamp 到 0..=100
pub fn cpu_pct(t: &CpuTimes) -> (f64, f64) {
    if t.total == 0 {
        return (0.0, 0.0);
    }
    let tot = t.total as f64;
    let busy = t.total.saturating_sub(t.idle + t.iowait) as f64;
    (
        ((busy / tot) * 100.0).clamp(0.0, 100.0),
        ((t.iowait as f64 / tot) * 100.0).clamp(0.0, 100.0),
    )
}

/// 一拍 CPU 采集结果
#[derive(Clone, Debug, Default)]
pub struct CpuSample {
    pub usage_pct: f64,
    pub iowait_pct: f64,
    pub per_core: Vec<f64>,
    pub cores: usize,
}

/// 读 `/proc/stat` 汇总行 + 各 `cpuN` 行；读不到返回 None
pub fn read_cpu() -> Option<CpuSample> {
    let text = std::fs::read_to_string("/proc/stat").ok()?;
    let mut agg: Option<CpuTimes> = None;
    let mut per_core: Vec<f64> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(name) = it.next() else { continue };
        if !name.starts_with("cpu") {
            continue;
        }
        let nums: Vec<u64> = it.filter_map(|x| x.parse::<u64>().ok()).collect();
        let t = times_of(&nums);
        if name == "cpu" {
            agg = Some(t);
        } else if !name[3..].is_empty() && name[3..].chars().all(|c| c.is_ascii_digit()) {
            per_core.push(cpu_pct(&t).0);
        }
    }
    let agg = agg?;
    let (usage_pct, iowait_pct) = cpu_pct(&agg);
    let cores = per_core.len();
    Some(CpuSample {
        usage_pct,
        iowait_pct,
        per_core,
        cores,
    })
}

/// `/proc/loadavg` 的 1/5/15 分钟平均负载
pub fn read_loadavg() -> (f64, f64, f64) {
    let Ok(text) = std::fs::read_to_string("/proc/loadavg") else {
        return (0.0, 0.0, 0.0);
    };
    let v: Vec<f64> = text
        .split_whitespace()
        .take(3)
        .filter_map(|x| x.parse::<f64>().ok())
        .collect();
    (
        v.first().copied().unwrap_or(0.0),
        v.get(1).copied().unwrap_or(0.0),
        v.get(2).copied().unwrap_or(0.0),
    )
}

/// `/proc/cpuinfo` 的 `model name`（ARM 上可能叫 `Model` / `Hardware`）；读不到返回空串
pub fn cpu_model() -> String {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return String::new();
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let k = k.trim();
        if k == "model name" || k == "Model" || k == "Hardware" {
            let v = v.trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    String::new()
}

/// `/proc/cpuinfo` 里的 `processor` 行数（`/proc/stat` 解析不到 cpuN 时的兜底核数）
pub fn cpu_count_fallback() -> usize {
    std::fs::read_to_string("/proc/cpuinfo")
        .map(|t| {
            t.lines()
                .filter(|l| l.trim_start().starts_with("processor"))
                .count()
        })
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// /proc/meminfo
// ---------------------------------------------------------------------------

/// `/proc/meminfo`（已换算成字节）
#[derive(Clone, Copy, Debug, Default)]
pub struct MemInfo {
    pub total: u64,
    pub available: u64,
    pub free: u64,
    pub buffers: u64,
    pub cached: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

/// 读 `/proc/meminfo`（值单位是 kB，乘 1024 换成字节）；读不到返回全 0
pub fn read_meminfo() -> MemInfo {
    let mut m = MemInfo::default();
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return m;
    };
    for line in text.lines() {
        let Some((k, rest)) = line.split_once(':') else { continue };
        let kb: u64 = rest
            .split_whitespace()
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .unwrap_or(0);
        let bytes = kb.saturating_mul(1024);
        match k.trim() {
            "MemTotal" => m.total = bytes,
            "MemAvailable" => m.available = bytes,
            "MemFree" => m.free = bytes,
            "Buffers" => m.buffers = bytes,
            "Cached" => m.cached = bytes,
            "SwapTotal" => m.swap_total = bytes,
            "SwapFree" => m.swap_free = bytes,
            _ => {}
        }
    }
    m
}

// ---------------------------------------------------------------------------
// /proc/diskstats
// ---------------------------------------------------------------------------

/// 一块磁盘/分区的累计计数器（`/proc/diskstats`）
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskCounters {
    /// fields[3]：读完成次数
    pub reads: u64,
    /// fields[5] × 512：读扇区字节
    pub sectors_read: u64,
    /// fields[7]：写完成次数
    pub writes: u64,
    /// fields[9] × 512：写扇区字节
    pub sectors_written: u64,
    /// fields[12]：io 耗时（毫秒）
    pub ms_io: u64,
}

/// 虚拟设备前缀：loop / ram / devicemapper / zram / nbd / md / zram / fd / sr 光驱
fn is_virtual_disk(name: &str) -> bool {
    const SKIP: &[&str] = &[
        "loop", "ram", "dm-", "zram", "nbd", "md", "mtdblock", "zd", "fd", "sr",
    ];
    SKIP.iter().any(|p| name.starts_with(p))
}

/// 读 `/proc/diskstats` → 设备名到计数器的表（过滤虚拟设备）
pub fn read_diskstats() -> HashMap<String, DiskCounters> {
    let mut out: HashMap<String, DiskCounters> = HashMap::new();
    let Ok(text) = std::fs::read_to_string("/proc/diskstats") else {
        return out;
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 13 {
            continue;
        }
        let name = f[2].to_string();
        if is_virtual_disk(&name) {
            continue;
        }
        let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
        out.insert(
            name,
            DiskCounters {
                reads: n(3),
                sectors_read: n(5).saturating_mul(512),
                writes: n(7),
                sectors_written: n(9).saturating_mul(512),
                ms_io: n(12),
            },
        );
    }
    out
}

/// 按设备名在 diskstats 里找条目：先精确匹配，再取最长前缀匹配（如 nvme0n1p2 → nvme0n1）
pub fn match_disk<'a>(
    stats: &'a HashMap<String, DiskCounters>,
    device: &str,
) -> Option<(&'a str, &'a DiskCounters)> {
    if device.is_empty() {
        return None;
    }
    if let Some((k, v)) = stats.get_key_value(device) {
        return Some((k.as_str(), v));
    }
    let mut best: Option<(&'a str, &'a DiskCounters)> = None;
    for (k, v) in stats {
        if device.starts_with(k.as_str()) {
            if best.map(|(bk, _)| k.len() > bk.len()).unwrap_or(true) {
                best = Some((k.as_str(), v));
            }
        }
    }
    best
}

// ---------------------------------------------------------------------------
// /proc/net/dev、/sys/class/net、/proc/net/route
// ---------------------------------------------------------------------------

/// 一块网卡的累计计数器（`/proc/net/dev`）
#[derive(Clone, Copy, Debug, Default)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drops: u64,
}

/// 读 `/proc/net/dev`（按文件顺序返回全部网卡，含 lo）
pub fn read_net_dev() -> Vec<(String, NetCounters)> {
    let mut out = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/dev") else {
        return out;
    };
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else { continue };
        let iface = iface.trim();
        if iface.is_empty() {
            continue;
        }
        let f: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|x| x.parse::<u64>().ok())
            .collect();
        let g = |i: usize| f.get(i).copied().unwrap_or(0);
        out.push((
            iface.to_string(),
            NetCounters {
                rx_bytes: g(0),
                rx_packets: g(1),
                rx_errs: g(2),
                rx_drops: g(3),
                tx_bytes: g(8),
                tx_packets: g(9),
                tx_errs: g(10),
                tx_drops: g(11),
            },
        ));
    }
    out
}

/// `/sys/class/net/<iface>/speed`（Mbps）：读不到或 ≤ 0 → None（虚拟网卡返回 -1 或 EINVAL）
pub fn iface_speed_mbps(iface: &str) -> Option<u64> {
    // iface 来自 /proc/net/dev，正常只含字母数字与 . : - @，仍简单校验防路径穿越
    if iface.is_empty() || iface.contains('/') || iface.contains("..") {
        return None;
    }
    let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/speed")).ok()?;
    let v: i64 = text.trim().parse().ok()?;
    if v > 0 {
        Some(v as u64)
    } else {
        None
    }
}

/// `/proc/net/route` 里默认路由（Destination=0.0.0.0 且 Mask=0.0.0.0）的网卡名
pub fn default_route_ifaces() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/route") else {
        return out;
    };
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let iface = f[0];
        let dest = f[1];
        let mask = f[7];
        if dest == "00000000" && mask == "00000000" && !out.iter().any(|x| x == iface) {
            out.push(iface.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// /proc/uptime、/proc/self/*
// ---------------------------------------------------------------------------

/// `/proc/uptime` 的第一列（秒）
pub fn read_uptime_secs() -> u64 {
    std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|x| x.parse::<f64>().ok())
        })
        .map(|v| v.max(0.0) as u64)
        .unwrap_or(0)
}

/// DataSim 自身占用（`/proc/self/*`）
#[derive(Clone, Copy, Debug, Default)]
pub struct SelfStat {
    /// utime + stime（jiffies，CLK_TCK = 100）
    pub ticks: u64,
    pub rss_bytes: u64,
    pub threads: u64,
    pub fds: u64,
}

/// 读 `/proc/self/stat`、`/proc/self/status` 与 `/proc/self/fd` 目录计数
pub fn read_self_stat() -> SelfStat {
    let mut st = SelfStat::default();
    if let Ok(s) = std::fs::read_to_string("/proc/self/stat") {
        // comm 字段可能含空格与括号：先找到最后一个 ')'，再按空白切后续字段。
        // ')' 之后：state(3) ppid(4) … utime(14)=rest[11]、stime(15)=rest[12]
        if let Some(idx) = s.rfind(')') {
            let rest: Vec<&str> = s[idx + 1..].split_whitespace().collect();
            let u = |i: usize| {
                rest.get(i)
                    .and_then(|x| x.parse::<u64>().ok())
                    .unwrap_or(0)
            };
            st.ticks = u(11).saturating_add(u(12));
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(v) = line.strip_prefix("VmRSS:") {
                let kb: u64 = v
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .unwrap_or(0);
                st.rss_bytes = kb.saturating_mul(1024);
            } else if let Some(v) = line.strip_prefix("Threads:") {
                st.threads = v
                    .split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
    }
    // 打开文件描述符数：目录项计数（非 Linux 上 read_dir 失败 → 0）
    st.fds = std::fs::read_dir("/proc/self/fd")
        .map(|d| d.count() as u64)
        .unwrap_or(0);
    st
}

// ---------------------------------------------------------------------------
// cgroup v2（容器里的内存/CPU 上限）
// ---------------------------------------------------------------------------

/// cgroup v2 内存限制
#[derive(Clone, Copy, Debug, Default)]
pub struct CgroupMem {
    pub total: u64,
    pub used: u64,
    pub avail: u64,
}

/// 读到 `/sys/fs/cgroup/memory.max` 且不是 `max` → 视为容器，返回 (total, used, avail)
pub fn cgroup_memory() -> Option<CgroupMem> {
    let max = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
    let max = max.trim();
    if max.is_empty() || max == "max" {
        return None;
    }
    let total: u64 = max.parse().ok()?;
    if total == 0 {
        return None;
    }
    let used: u64 = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let used = used.min(total);
    Some(CgroupMem {
        total,
        used,
        avail: total - used,
    })
}

/// cgroup v2 `cpu.stat` 的 `usage_usec`（微秒，累计）
pub fn cgroup_cpu_usage_usec() -> Option<u64> {
    let text = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat").ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("usage_usec ") {
            if let Ok(n) = v.trim().parse::<u64>() {
                return Some(n);
            }
        }
    }
    None
}
