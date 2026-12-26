//! Linux 持续监控子系统（仅 `feature = "headless"` 编译，Windows GUI 构建零影响）。
//!
//! - [`procfs`]：`/proc`、`/sys` 采集（纯 std 文件读取）
//! - [`fs`]：挂载点容量（unix 走 `libc::statvfs`，其他平台桩）
//! - [`store`]：内存环形缓冲、历史分桶、CSV 落盘/导出
//! - [`report`]：当前快照 / 历史 / 告警的中文文本格式化
//!
//! 共享数据：`MonitorState::new()` 把第一个实例的 [`MonitorData`] 注册进 `static GLOBAL`，
//! 于是 MCP 工具与 CLI 直接调用模块级函数（`current_json` / `history_json` / `export_csv` /
//! `alerts_json` / `wait_next_sample`）就能读到引擎线程采到的最新数据，不需要接触 `Engine`。
//!
//! 时间口径：速率类（`*_bps` / `*_pps` / `util_pct` / `self.cpu_pct` / `net.err_per_sec`）一律用
//! 单调 `Instant` 的 Δt 求增量，不用墙钟；首拍没有上一拍计数器时 `*_bps` / `*_pps` 为 `null`。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::core::logbus::{bus, Level};

pub mod fs;
pub mod procfs;
pub mod report;
pub mod store;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

/// 落盘设置
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct PersistConfig {
    pub enabled: bool,
    pub interval_ms: u64,
    pub keep_days: u32,
}

impl Default for PersistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_ms: 5000,
            keep_days: 7,
        }
    }
}

/// 阈值告警设置
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct ThresholdsConfig {
    pub cpu_usage_pct: f64,
    pub mem_used_pct: f64,
    pub disk_used_pct: f64,
    pub net_err_per_sec: f64,
    pub consecutive: u32,
    pub cooldown_secs: u64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            cpu_usage_pct: 90.0,
            mem_used_pct: 90.0,
            disk_used_pct: 90.0,
            net_err_per_sec: 100.0,
            consecutive: 5,
            cooldown_secs: 60,
        }
    }
}

/// `data/config/monitor.json`（缺字段用 Default 值）
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct MonitorConfig {
    pub enabled: bool,
    pub interval_ms: u64,
    pub retention_secs: u64,
    pub include_loopback: bool,
    pub disk_mounts: Vec<String>,
    pub persist: PersistConfig,
    pub thresholds: ThresholdsConfig,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_ms: 1000,
            retention_secs: 3600,
            include_loopback: false,
            disk_mounts: Vec::new(),
            persist: PersistConfig::default(),
            thresholds: ThresholdsConfig::default(),
        }
    }
}

/// 配置校验（界面保存 / MCP patch_config / 启动加载共用同一套规则）
pub fn validate_monitor_cfg(cfg: &MonitorConfig) -> Result<(), String> {
    if !(200..=60_000).contains(&cfg.interval_ms) {
        return Err(format!(
            "interval_ms 必须在 200–60000 之间（当前 {}）",
            cfg.interval_ms
        ));
    }
    if !(1..=86_400).contains(&cfg.retention_secs) {
        return Err(format!(
            "retention_secs 必须在 1–86400 之间（当前 {}）",
            cfg.retention_secs
        ));
    }
    if !(1_000..=3_600_000).contains(&cfg.persist.interval_ms) {
        return Err(format!(
            "persist.interval_ms 必须在 1000–3600000 之间（当前 {}）",
            cfg.persist.interval_ms
        ));
    }
    if !(1..=365).contains(&cfg.persist.keep_days) {
        return Err(format!(
            "persist.keep_days 必须在 1–365 之间（当前 {}）",
            cfg.persist.keep_days
        ));
    }
    let t = &cfg.thresholds;
    if t.consecutive < 1 {
        return Err("thresholds.consecutive 必须 ≥ 1".into());
    }
    for (name, v) in [
        ("thresholds.cpu_usage_pct", t.cpu_usage_pct),
        ("thresholds.mem_used_pct", t.mem_used_pct),
        ("thresholds.disk_used_pct", t.disk_used_pct),
    ] {
        if !v.is_finite() || !(1.0..=100.0).contains(&v) {
            return Err(format!("{name} 必须在 1.0–100.0 之间（当前 {v}）"));
        }
    }
    if !t.net_err_per_sec.is_finite() || t.net_err_per_sec < 0.0 {
        return Err(format!(
            "thresholds.net_err_per_sec 必须 ≥ 0（当前 {}）",
            t.net_err_per_sec
        ));
    }
    for m in &cfg.disk_mounts {
        let p = std::path::Path::new(m);
        if !p.is_absolute() {
            return Err(format!("disk_mounts 必须是绝对路径：{m}"));
        }
        if !p.is_dir() {
            return Err(format!("disk_mounts 路径不存在或不是目录：{m}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

/// 保留 1 位小数（非有限值归 0）
fn round1(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 10.0).round() / 10.0
}

/// 保留 2 位小数（非有限值归 0）
fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

fn now_iso() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// 阈值文本：整数值不带小数点（90 而不是 90.0）
fn fmt_thr(v: f64) -> String {
    if (v.fract()).abs() < 1e-9 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// 阈值 JSON：整数写 int，否则写 float
fn thr_json(v: f64) -> Value {
    if (v.fract()).abs() < 1e-9 {
        json!(v as i64)
    } else {
        json!(v)
    }
}

// ---------------------------------------------------------------------------
// 共享数据（GLOBAL）
// ---------------------------------------------------------------------------

/// 告警环保留条数
const ALERT_CAP: usize = 50;
/// 快照里带出的最近告警条数
const SNAPSHOT_ALERTS: usize = 10;

/// 环形缓冲与最新快照（`GLOBAL` 持有；引擎线程写，工具/CLI 线程读）
pub struct MonitorData {
    inner: Mutex<Inner>,
    cv: Condvar,
}

struct Inner {
    /// 最近一次生效的 enabled（false 时 `current_json` 直接返回 `{"enabled": false}`）
    enabled: bool,
    /// 最近一拍完整快照（首拍前是空骨架：全 0 / null）
    latest: Value,
    /// 每拍摘要的环形缓冲
    ring: VecDeque<store::Sample>,
    ring_cap: usize,
    retention_ms: i64,
    /// 最近告警（最多 [`ALERT_CAP`] 条）
    alerts: VecDeque<Value>,
    /// 已完成采样拍数（`wait_next_sample` 用）
    seq: u64,
}

impl MonitorData {
    fn new(cfg: &MonitorConfig) -> Self {
        let inner = Inner {
            enabled: cfg.enabled,
            latest: empty_snapshot(cfg),
            ring: VecDeque::new(),
            ring_cap: store::ring_cap(cfg.interval_ms, cfg.retention_secs),
            retention_ms: (cfg.retention_secs as i64) * 1000,
            alerts: VecDeque::new(),
            seq: 0,
        };
        Self {
            inner: Mutex::new(inner),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Inner {
    fn push_sample(&mut self, s: store::Sample) {
        let cutoff = s.ts_ms - self.retention_ms;
        while let Some(f) = self.ring.front() {
            if f.ts_ms < cutoff {
                self.ring.pop_front();
            } else {
                break;
            }
        }
        self.ring.push_back(s);
        while self.ring.len() > self.ring_cap {
            self.ring.pop_front();
        }
        self.seq = self.seq.wrapping_add(1);
    }

    fn push_alert(&mut self, a: Value) {
        while self.alerts.len() >= ALERT_CAP {
            self.alerts.pop_front();
        }
        self.alerts.push_back(a);
    }

    fn recent_alerts(&self, n: usize) -> Vec<Value> {
        let skip = self.alerts.len().saturating_sub(n);
        self.alerts.iter().skip(skip).cloned().collect()
    }
}

/// 全局共享实例（`MonitorState::new()` 注册第一个实例）
static GLOBAL: OnceLock<Arc<MonitorData>> = OnceLock::new();

/// 空快照骨架（还没采到第一拍时用：字段齐全，数值全 0 / null）
fn empty_snapshot(cfg: &MonitorConfig) -> Value {
    json!({
        "enabled": cfg.enabled,
        "host": crate::core::util::hostname(),
        "ts": now_iso(),
        "uptime_secs": 0,
        "interval_ms": cfg.interval_ms,
        "scope": "host",
        "cpu": {
            "usage_pct": 0.0, "iowait_pct": 0.0, "per_core_pct": [],
            "load1": 0.0, "load5": 0.0, "load15": 0.0, "cores": 0, "model": ""
        },
        "mem": {
            "total_bytes": 0, "used_bytes": 0, "available_bytes": 0, "used_pct": 0.0,
            "cached_bytes": 0, "swap_total_bytes": 0, "swap_used_pct": 0.0
        },
        "disks": [],
        "nets": [],
        "self": { "cpu_pct": 0.0, "rss_bytes": 0, "threads": 0, "fds": 0 },
        "alerts": [],
    })
}

// ---------------------------------------------------------------------------
// 模块级共享 API（MCP 工具 / CLI 直接调用）
// ---------------------------------------------------------------------------

/// 当前快照（JSON）。未启用 → `{"enabled": false, "ts": ...}`；GLOBAL 未注册 → `{"enabled": false}`
pub fn current_json() -> Value {
    let Some(d) = GLOBAL.get() else {
        return json!({ "enabled": false });
    };
    let g = d.lock();
    if !g.enabled {
        return json!({ "enabled": false, "ts": now_iso() });
    }
    if g.latest.is_null() {
        return json!({ "enabled": false });
    }
    g.latest.clone()
}

/// 历史分桶：`{"metric","interval_secs","from","to","points":[{"ts","avg","max"}]}`
pub fn history_json(minutes: u64, interval_secs: u64, metric: &str) -> Value {
    let Some(d) = GLOBAL.get() else {
        return json!({
            "error": "监控尚未启动（未创建 MonitorState）",
            "metric": metric,
            "interval_secs": interval_secs.clamp(1, 3600),
            "from": Value::Null,
            "to": now_iso(),
            "points": [],
        });
    };
    let samples: Vec<store::Sample> = d.lock().ring.iter().cloned().collect();
    store::history_points(&samples, minutes, interval_secs, metric)
}

/// 导出最近 `minutes` 分钟的 CSV 文本（含表头，按时间升序）
pub fn export_csv(minutes: u64) -> String {
    let ring: Vec<store::Sample> = match GLOBAL.get() {
        Some(d) => d.lock().ring.iter().cloned().collect(),
        None => Vec::new(),
    };
    store::export_csv(minutes, &ring)
}

/// 最近 `limit` 条告警：`{"alerts":[...]}`
pub fn alerts_json(limit: usize) -> Value {
    let Some(d) = GLOBAL.get() else {
        return json!({ "alerts": [] });
    };
    let g = d.lock();
    let limit = limit.min(ALERT_CAP);
    json!({ "alerts": g.recent_alerts(limit) })
}

/// 等下一拍采样完成（最多等 `timeout_ms`，上限 5000ms 兜底）；返回是否等到了新的一拍
pub fn wait_next_sample(timeout_ms: u64) -> bool {
    let Some(d) = GLOBAL.get() else {
        return false;
    };
    if timeout_ms == 0 {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(5000));
    let mut g = d.lock();
    let base = g.seq;
    loop {
        if g.seq != base {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (ng, res) = d
            .cv
            .wait_timeout(g, deadline - now)
            .unwrap_or_else(|e| e.into_inner());
        g = ng;
        if g.seq != base {
            return true;
        }
        if res.timed_out() {
            return false;
        }
    }
}

// ---------------------------------------------------------------------------
// MonitorState（Engine 持有，单线程驱动）
// ---------------------------------------------------------------------------

/// 监控运行态：`Engine::tick` 每 ~100ms 调 [`MonitorState::tick`]，内部按 `interval_ms` 节流
pub struct MonitorState {
    data: Arc<MonitorData>,
    cfg: MonitorConfig,
    last_sample: Option<Instant>,
    last_persist: Option<Instant>,
    last_clean: Option<Instant>,
    /// 上一拍采样的单调时刻（算 Δt）
    prev_instant: Option<Instant>,
    prev_disks: HashMap<String, procfs::DiskCounters>,
    prev_nets: HashMap<String, procfs::NetCounters>,
    prev_self_ticks: Option<u64>,
    prev_cg_usec: Option<u64>,
    /// 各阈值指标连续超限拍数（下标 0 cpu / 1 mem / 2 disk / 3 net_err）
    streak: [u32; 4],
    /// 各指标上次告警时刻（冷却用）
    last_alert: [Option<Instant>; 4],
    last_persisted_ts: Option<i64>,
    last_persist_err_log: Option<Instant>,
}

impl MonitorState {
    /// 读 `data/config/monitor.json`（校验不过 → Warn 日志 + 默认值），注册 GLOBAL，清理过期 CSV
    pub fn new() -> Self {
        let cfg = load_cfg();
        let data = Arc::new(MonitorData::new(&cfg));
        let _ = GLOBAL.set(data.clone());
        store::clean_old_files(cfg.persist.keep_days);
        Self {
            data,
            cfg,
            last_sample: None,
            last_persist: None,
            last_clean: Some(Instant::now()),
            prev_instant: None,
            prev_disks: HashMap::new(),
            prev_nets: HashMap::new(),
            prev_self_ticks: None,
            prev_cg_usec: None,
            streak: [0; 4],
            last_alert: [None; 4],
            last_persisted_ts: None,
            last_persist_err_log: None,
        }
    }

    /// 重新加载配置（MCP `patch_config` 保存后调用）
    pub fn reload_config(&mut self) {
        let cfg = load_cfg();
        self.apply_cfg(cfg);
    }

    /// 当前生效配置
    pub fn config(&self) -> &MonitorConfig {
        &self.cfg
    }

    /// 每 ~100ms 调用：内部按 `interval_ms` 节流采样，并驱动落盘与阈值告警。
    /// `enabled=false` 直接返回（不采样、不落盘）。
    pub fn tick(&mut self) {
        if !self.cfg.enabled {
            return;
        }
        let now = Instant::now();
        let due = match self.last_sample {
            None => true,
            Some(t) => now.duration_since(t) >= Duration::from_millis(self.cfg.interval_ms),
        };
        if due {
            self.last_sample = Some(now);
            self.sample_once(now);
        }
        if self.cfg.persist.enabled {
            let due_p = match self.last_persist {
                None => true,
                Some(t) => {
                    now.duration_since(t) >= Duration::from_millis(self.cfg.persist.interval_ms)
                }
            };
            if due_p {
                self.last_persist = Some(now);
                self.persist_once(now);
            }
        }
    }

    fn apply_cfg(&mut self, cfg: MonitorConfig) {
        let was_enabled = self.cfg.enabled;
        let old_interval = self.cfg.interval_ms;
        let old_persist = self.cfg.persist.interval_ms;
        self.cfg = cfg;
        {
            let mut g = self.data.lock();
            g.enabled = self.cfg.enabled;
            g.ring_cap = store::ring_cap(self.cfg.interval_ms, self.cfg.retention_secs);
            g.retention_ms = (self.cfg.retention_secs as i64) * 1000;
            while g.ring.len() > g.ring_cap {
                g.ring.pop_front();
            }
        }
        if self.cfg.enabled && (!was_enabled || old_interval != self.cfg.interval_ms) {
            // 刚启用或采样间隔变了：下一拍 tick 立即采样
            self.last_sample = None;
        }
        if old_persist != self.cfg.persist.interval_ms {
            self.last_persist = None;
        }
        if !self.cfg.enabled {
            self.streak = [0; 4];
            self.last_alert = [None; 4];
        }
    }

    /// 采一拍：读 /proc /sys → 算增量 → 阈值告警 → 写入共享数据（快照 + 环形缓冲）
    fn sample_once(&mut self, now_instant: Instant) {
        let cfg = self.cfg.clone();
        let ts = now_iso();
        let ts_ms = chrono::Local::now().timestamp_millis();

        // Δt（单调时钟）；首拍没有上一拍 → has_prev=false（速率类输出 null）
        let dt = self
            .prev_instant
            .map(|t| now_instant.duration_since(t).as_secs_f64())
            .filter(|d| *d > 0.0005);
        let has_prev = dt.is_some();
        let dt = dt.unwrap_or(0.0);

        // ---------------- CPU ----------------
        let cpu_s = procfs::read_cpu();
        let cg_mem = procfs::cgroup_memory();
        let cg_usec_cur = procfs::cgroup_cpu_usage_usec();
        let in_cgroup = cg_mem.is_some();
        let scope = if in_cgroup { "cgroup" } else { "host" };

        let mut cores = cpu_s.as_ref().map(|c| c.cores).unwrap_or(0);
        if cores == 0 {
            cores = procfs::cpu_count_fallback();
        }
        if cores == 0 {
            cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0);
        }
        let model = procfs::cpu_model();
        let host_usage = cpu_s.as_ref().map(|c| c.usage_pct).unwrap_or(0.0);
        let iowait_pct = cpu_s.as_ref().map(|c| c.iowait_pct).unwrap_or(0.0);
        let per_core: Vec<f64> = cpu_s
            .as_ref()
            .map(|c| c.per_core.iter().map(|v| round1(*v)).collect())
            .unwrap_or_default();

        // 容器口径：usage_usec 增量 / Δt / 核数 → 整机百分比（首拍无增量时退回 /proc/stat）
        let cg_usage = match (cg_usec_cur, self.prev_cg_usec, has_prev) {
            (Some(cur), Some(prev), true) if cur >= prev && dt > 0.0 && cores > 0 => {
                let pct = ((cur - prev) as f64 / 1_000_000.0) / dt / cores as f64 * 100.0;
                Some(pct.clamp(0.0, 100.0))
            }
            _ => None,
        };
        let usage_pct = if in_cgroup {
            cg_usage.unwrap_or(host_usage)
        } else {
            host_usage
        };
        let (load1, load5, load15) = procfs::read_loadavg();

        // ---------------- 内存 ----------------
        let mi = procfs::read_meminfo();
        let (mem_total, mem_used, mem_avail, mem_pct, mem_cached, swap_total, swap_used_pct) =
            if let Some(cg) = cg_mem {
                let pct = if cg.total > 0 {
                    cg.used as f64 / cg.total as f64 * 100.0
                } else {
                    0.0
                };
                (cg.total, cg.used, cg.avail, pct, 0u64, 0u64, 0.0f64)
            } else {
                let total = mi.total;
                let avail = if mi.available > 0 {
                    mi.available
                } else {
                    mi.free.saturating_add(mi.buffers).saturating_add(mi.cached)
                }
                .min(total);
                let used = total.saturating_sub(avail);
                let pct = if total > 0 {
                    used as f64 / total as f64 * 100.0
                } else {
                    0.0
                };
                let cached = mi.buffers.saturating_add(mi.cached);
                let swap_pct = if mi.swap_total > 0 {
                    let sf = mi.swap_free.min(mi.swap_total);
                    (mi.swap_total - sf) as f64 / mi.swap_total as f64 * 100.0
                } else {
                    0.0
                };
                (total, used, avail, pct, cached, mi.swap_total, swap_pct)
            };

        // ---------------- 磁盘 ----------------
        let disk_cur = procfs::read_diskstats();
        let mounts = fs::targets(&cfg.disk_mounts);
        let mut disks: Vec<Value> = Vec::with_capacity(mounts.len());
        let mut disk_max_pct = 0.0f64;
        for m in &mounts {
            let space = fs::space_of(m);
            let device = fs::device_of_mount(m);
            let mut read_bps = Value::from(0u64);
            let mut write_bps = Value::from(0u64);
            let mut read_iops = Value::from(0u64);
            let mut write_iops = Value::from(0u64);
            let mut util_pct = Value::from(0.0f64);
            if let Some((name, c)) = procfs::match_disk(&disk_cur, &device) {
                if has_prev && dt > 0.0 {
                    let p = self.prev_disks.get(name).copied().unwrap_or_default();
                    let dsr = c.sectors_read.saturating_sub(p.sectors_read) as f64 / dt;
                    let dsw = c.sectors_written.saturating_sub(p.sectors_written) as f64 / dt;
                    let dr = c.reads.saturating_sub(p.reads) as f64 / dt;
                    let dw = c.writes.saturating_sub(p.writes) as f64 / dt;
                    let dms = c.ms_io.saturating_sub(p.ms_io) as f64;
                    let util = (dms / (dt * 1000.0) * 100.0).clamp(0.0, 100.0);
                    read_bps = Value::from(dsr.round() as u64);
                    write_bps = Value::from(dsw.round() as u64);
                    read_iops = Value::from(dr.round() as u64);
                    write_iops = Value::from(dw.round() as u64);
                    util_pct = Value::from(round1(util));
                } else {
                    // 首拍：没有上一拍计数器 → 速率为 null
                    read_bps = Value::Null;
                    write_bps = Value::Null;
                    read_iops = Value::Null;
                    write_iops = Value::Null;
                }
            }
            let (total_bytes, used_pct) = match space {
                Some(s) => (s.total, s.used_pct),
                None => (0u64, 0.0f64),
            };
            if used_pct > disk_max_pct {
                disk_max_pct = used_pct;
            }
            disks.push(json!({
                "device": device,
                "mount": m,
                "total_bytes": total_bytes,
                "used_pct": round1(used_pct),
                "read_bps": read_bps,
                "write_bps": write_bps,
                "read_iops": read_iops,
                "write_iops": write_iops,
                "util_pct": util_pct,
            }));
        }

        // ---------------- 网络 ----------------
        let net_cur = procfs::read_net_dev();
        let defaults = procfs::default_route_ifaces();
        let mut nets: Vec<Value> = Vec::with_capacity(net_cur.len());
        let mut net_rx_total = 0.0f64;
        let mut net_tx_total = 0.0f64;
        let mut net_err_total = 0.0f64;
        for (iface, c) in &net_cur {
            if !cfg.include_loopback && iface == "lo" {
                continue;
            }
            let mut rx_bps = Value::Null;
            let mut tx_bps = Value::Null;
            let mut rx_pps = Value::Null;
            let mut tx_pps = Value::Null;
            if has_prev && dt > 0.0 {
                let p = self.prev_nets.get(iface).copied().unwrap_or_default();
                let drx = c.rx_bytes.saturating_sub(p.rx_bytes) as f64 / dt;
                let dtx = c.tx_bytes.saturating_sub(p.tx_bytes) as f64 / dt;
                let drp = c.rx_packets.saturating_sub(p.rx_packets) as f64 / dt;
                let dtp = c.tx_packets.saturating_sub(p.tx_packets) as f64 / dt;
                rx_bps = Value::from(drx.round() as u64);
                tx_bps = Value::from(dtx.round() as u64);
                rx_pps = Value::from(drp.round() as u64);
                tx_pps = Value::from(dtp.round() as u64);
                let derr = (c.rx_errs.saturating_sub(p.rx_errs)
                    + c.tx_errs.saturating_sub(p.tx_errs)
                    + c.rx_drops.saturating_sub(p.rx_drops)
                    + c.tx_drops.saturating_sub(p.tx_drops)) as f64
                    / dt;
                net_err_total += derr;
                net_rx_total += drx;
                net_tx_total += dtx;
            }
            let speed = procfs::iface_speed_mbps(iface);
            nets.push(json!({
                "iface": iface,
                "rx_bps": rx_bps,
                "tx_bps": tx_bps,
                "rx_pps": rx_pps,
                "tx_pps": tx_pps,
                "rx_errors": c.rx_errs,
                "tx_errors": c.tx_errs,
                "rx_drops": c.rx_drops,
                "tx_drops": c.tx_drops,
                "speed_mbps": match speed { Some(v) => Value::from(v), None => Value::Null },
                "default_route": defaults.iter().any(|d| d == iface),
            }));
        }

        // ---------------- DataSim 自身 ----------------
        let ss = procfs::read_self_stat();
        let self_cpu_pct = match (self.prev_self_ticks, has_prev) {
            (Some(prev), true) if dt > 0.0 && ss.ticks >= prev => {
                // Δticks / CLK_TCK(100) / Δt * 100（单核口径）
                (ss.ticks.saturating_sub(prev) as f64 / 100.0) / dt * 100.0
            }
            _ => 0.0,
        };

        // ---------------- 阈值告警 ----------------
        let t = &cfg.thresholds;
        let labels = ["CPU 使用率", "内存使用率", "磁盘使用率", "网络错包"];
        let metric_names = [
            "cpu.usage_pct",
            "mem.used_pct",
            "disk.used_pct",
            "net.err_per_sec",
        ];
        let values = [usage_pct, mem_pct, disk_max_pct, net_err_total];
        let thrs = [
            t.cpu_usage_pct,
            t.mem_used_pct,
            t.disk_used_pct,
            t.net_err_per_sec,
        ];
        let need = t.consecutive.max(1);
        let cooldown = Duration::from_secs(t.cooldown_secs);
        let mut new_alerts: Vec<Value> = Vec::new();
        for i in 0..4 {
            if !(values[i] > thrs[i]) {
                self.streak[i] = 0;
                continue;
            }
            self.streak[i] = self.streak[i].saturating_add(1);
            if self.streak[i] < need {
                continue;
            }
            let cooling = self.last_alert[i]
                .map(|prev| now_instant.duration_since(prev) < cooldown)
                .unwrap_or(false);
            if cooling {
                continue;
            }
            self.last_alert[i] = Some(now_instant);
            self.streak[i] = 0;
            let message = if i == 3 {
                format!(
                    "{} {:.1} 个/秒 超过阈值 {}（连续 {} 次采样）",
                    labels[i],
                    values[i],
                    fmt_thr(thrs[i]),
                    need
                )
            } else {
                format!(
                    "{} {:.1}% 超过阈值 {}%（连续 {} 次采样）",
                    labels[i],
                    values[i],
                    fmt_thr(thrs[i]),
                    need
                )
            };
            bus().push(Level::Warn, "监控", message.clone());
            new_alerts.push(json!({
                "ts": ts,
                "metric": metric_names[i],
                "value": round1(values[i]),
                "threshold": thr_json(thrs[i]),
                "level": "warn",
                "message": message,
            }));
        }

        // ---------------- 组装快照 ----------------
        let mut snap = json!({
            "enabled": true,
            "host": crate::core::util::hostname(),
            "ts": ts,
            "uptime_secs": procfs::read_uptime_secs(),
            "interval_ms": cfg.interval_ms,
            "scope": scope,
            "cpu": {
                "usage_pct": round1(usage_pct),
                "iowait_pct": round1(iowait_pct),
                "per_core_pct": per_core,
                "load1": round2(load1),
                "load5": round2(load5),
                "load15": round2(load15),
                "cores": cores,
                "model": model,
            },
            "mem": {
                "total_bytes": mem_total,
                "used_bytes": mem_used,
                "available_bytes": mem_avail,
                "used_pct": round1(mem_pct),
                "cached_bytes": mem_cached,
                "swap_total_bytes": swap_total,
                "swap_used_pct": round1(swap_used_pct),
            },
            "disks": disks,
            "nets": nets,
            "self": {
                "cpu_pct": round1(self_cpu_pct),
                "rss_bytes": ss.rss_bytes,
                "threads": ss.threads,
                "fds": ss.fds,
            },
        });

        // ---------------- 写入共享数据 ----------------
        let sample = store::Sample {
            ts,
            ts_ms,
            cpu: round1(usage_pct),
            mem: round1(mem_pct),
            disk: round1(disk_max_pct),
            net_rx_bps: net_rx_total,
            net_tx_bps: net_tx_total,
            net_err_per_sec: net_err_total,
        };
        {
            let mut g = self.data.lock();
            for a in new_alerts {
                g.push_alert(a);
            }
            snap["alerts"] = Value::Array(g.recent_alerts(SNAPSHOT_ALERTS));
            g.latest = snap;
            g.push_sample(sample);
        }
        self.data.cv.notify_all();

        // ---------------- 记录上一拍计数器 ----------------
        self.prev_instant = Some(now_instant);
        self.prev_disks = disk_cur;
        self.prev_nets = net_cur.into_iter().collect();
        self.prev_self_ticks = Some(ss.ticks);
        self.prev_cg_usec = cg_usec_cur;
    }

    /// 落盘一拍（`persist.enabled` 时每 `persist.interval_ms` 一行）+ 定期清理过期 CSV
    fn persist_once(&mut self, now: Instant) {
        // 清理过期文件：启动时清过一次，运行中每小时一次
        let due_clean = match self.last_clean {
            None => true,
            Some(t) => now.duration_since(t) >= Duration::from_secs(3600),
        };
        if due_clean {
            self.last_clean = Some(now);
            store::clean_old_files(self.cfg.persist.keep_days);
        }
        let latest = self.data.lock().ring.back().cloned();
        let Some(sample) = latest else { return };
        if self.last_persisted_ts == Some(sample.ts_ms) {
            return;
        }
        if let Err(e) = store::append_sample(&sample) {
            // 失败日志限流 60 秒，避免每 5 秒刷屏
            let quiet = self
                .last_persist_err_log
                .map(|t| now.duration_since(t) < Duration::from_secs(60))
                .unwrap_or(false);
            if !quiet {
                self.last_persist_err_log = Some(now);
                bus().push(Level::Warn, "监控", format!("监控数据落盘失败：{e}"));
            }
            return;
        }
        self.last_persisted_ts = Some(sample.ts_ms);
    }
}

/// 读配置并校验：文件不存在用默认值；校验不过写 Warn 日志并回退默认值
fn load_cfg() -> MonitorConfig {
    let cfg: MonitorConfig = crate::core::config::load("monitor");
    match validate_monitor_cfg(&cfg) {
        Ok(()) => cfg,
        Err(e) => {
            bus().push(
                Level::Warn,
                "监控",
                format!("monitor.json 校验未通过（{e}），已改用默认配置"),
            );
            MonitorConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cfg_is_valid() {
        assert!(validate_monitor_cfg(&MonitorConfig::default()).is_ok());
    }

    #[test]
    fn cfg_defaults_match_spec() {
        let c = MonitorConfig::default();
        assert!(c.enabled);
        assert_eq!(c.interval_ms, 1000);
        assert_eq!(c.retention_secs, 3600);
        assert!(!c.include_loopback);
        assert!(c.disk_mounts.is_empty());
        assert!(c.persist.enabled);
        assert_eq!(c.persist.interval_ms, 5000);
        assert_eq!(c.persist.keep_days, 7);
        assert_eq!(c.thresholds.cpu_usage_pct, 90.0);
        assert_eq!(c.thresholds.mem_used_pct, 90.0);
        assert_eq!(c.thresholds.disk_used_pct, 90.0);
        assert_eq!(c.thresholds.net_err_per_sec, 100.0);
        assert_eq!(c.thresholds.consecutive, 5);
        assert_eq!(c.thresholds.cooldown_secs, 60);
    }

    #[test]
    fn cfg_partial_json_uses_defaults() {
        let c: MonitorConfig = serde_json::from_str(r#"{"interval_ms": 2000}"#).unwrap();
        assert_eq!(c.interval_ms, 2000);
        assert!(c.enabled);
        assert_eq!(c.thresholds.consecutive, 5);
        assert_eq!(c.persist.interval_ms, 5000);
    }

    #[test]
    fn validate_rejects_out_of_range() {
        let mut c = MonitorConfig::default();
        c.interval_ms = 100;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.retention_secs = 0;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.persist.interval_ms = 500;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.persist.keep_days = 0;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.thresholds.consecutive = 0;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.thresholds.cpu_usage_pct = 0.5;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.thresholds.net_err_per_sec = -1.0;
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.disk_mounts = vec!["relative/path".into()];
        assert!(validate_monitor_cfg(&c).is_err());
        let mut c = MonitorConfig::default();
        c.disk_mounts = vec!["/definitely/not/here-xyz".into()];
        assert!(validate_monitor_cfg(&c).is_err());
    }

    #[test]
    fn ring_cap_bounds() {
        assert_eq!(store::ring_cap(1000, 3600), 3600);
        assert_eq!(store::ring_cap(200, 1), 60);
        assert_eq!(store::ring_cap(1000, 86400), 86_400);
    }

    #[test]
    fn history_bucketing() {
        let now = store::now_ms();
        let mk = |off_ms: i64, cpu: f64| store::Sample {
            ts: store::iso_from_ms(now - off_ms),
            ts_ms: now - off_ms,
            cpu,
            mem: 1.0,
            disk: 2.0,
            net_rx_bps: 100.0,
            net_tx_bps: 50.0,
            net_err_per_sec: 0.0,
        };
        let samples = vec![mk(0, 10.0), mk(1000, 20.0), mk(61_000, 30.0)];
        let v = store::history_points(&samples, 15, 5, "cpu");
        assert_eq!(v["metric"], "cpu");
        let pts = v["points"].as_array().unwrap();
        assert!(!pts.is_empty());
        let total_avg: f64 = pts.iter().map(|p| p["avg"].as_f64().unwrap()).sum();
        assert!(total_avg > 0.0);
        assert!(pts.iter().all(|p| p["ts"].is_string() && p["max"].is_number()));
        // 别名与未知 metric
        assert_eq!(store::history_points(&samples, 15, 5, "cpu_usage_pct")["metric"], "cpu");
        assert!(store::history_points(&samples, 15, 5, "bogus").get("error").is_some());
    }

    #[test]
    fn csv_row_roundtrip() {
        let s = store::Sample {
            ts: "2026-12-26T12:48:00+08:00".into(),
            ts_ms: store::ms_from_iso("2026-12-26T12:48:00+08:00").unwrap(),
            cpu: 12.5,
            mem: 31.0,
            disk: 42.1,
            net_rx_bps: 1250000.0,
            net_tx_bps: 980000.0,
            net_err_per_sec: 0.0,
        };
        let row = store::csv_row(&s);
        let back = store::parse_row(&row).unwrap();
        assert_eq!(back.ts_ms, s.ts_ms);
        assert_eq!(back.cpu, 12.5);
        assert_eq!(back.disk, 42.1);
        assert_eq!(back.net_rx_bps, 1250000.0);
        assert!(store::parse_row(store::CSV_HEADER).is_none());
    }
}
