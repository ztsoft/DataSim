//! 发送统计：原子计数 + 瞬时速率采样。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Stats {
    pub sent: AtomicU64,
    pub failed: AtomicU64,
    pub bytes: AtomicU64,
    started: Mutex<Option<Instant>>,
    sample: Mutex<(Option<Instant>, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct StatsSnapshot {
    pub sent: u64,
    pub failed: u64,
    pub bytes: u64,
    pub elapsed_secs: f64,
    pub instant_eps: f64,
    pub avg_eps: f64,
}

impl Stats {
    pub fn reset(&self) {
        self.sent.store(0, Ordering::Relaxed);
        self.failed.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
        *self.started.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        *self.sample.lock().unwrap_or_else(|e| e.into_inner()) = (Some(Instant::now()), 0);
    }

    /// 开始一轮统计：新建的 Stats 重置为零并记录起始时间；
    /// 已用 [`Self::resume_from`] 预置过累计值的则原样保留（发送中重启时接着上一轮）。
    pub fn begin(&self) {
        let fresh = self.started.lock().unwrap_or_else(|e| e.into_inner()).is_none();
        if fresh {
            self.reset();
        }
    }

    /// 承接上一轮的累计值与运行时长（发送中改配置重启发送时用，计数不归零）。
    pub fn resume_from(&self, snap: &StatsSnapshot) {
        self.sent.store(snap.sent, Ordering::Relaxed);
        self.failed.store(snap.failed, Ordering::Relaxed);
        self.bytes.store(snap.bytes, Ordering::Relaxed);
        let now = Instant::now();
        let started = now
            .checked_sub(Duration::from_secs_f64(snap.elapsed_secs.max(0.0)))
            .unwrap_or(now);
        *self.started.lock().unwrap_or_else(|e| e.into_inner()) = Some(started);
        *self.sample.lock().unwrap_or_else(|e| e.into_inner()) = (Some(now), snap.sent);
    }

    pub fn add_sent(&self, bytes: u64) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let sent = self.sent.load(Ordering::Relaxed);
        let failed = self.failed.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        let elapsed = self
            .started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|s| s.elapsed().as_secs_f64())
            .unwrap_or(0.0);

        let mut sample = self.sample.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let instant_eps = match sample.0 {
            Some(prev) => {
                let dt = now.duration_since(prev).as_secs_f64();
                let delta = sent.saturating_sub(sample.1);
                if dt >= 0.2 {
                    *sample = (Some(now), sent);
                    delta as f64 / dt
                } else {
                    if dt <= 0.0 {
                        0.0
                    } else {
                        delta as f64 / dt
                    }
                }
            }
            None => {
                *sample = (Some(now), sent);
                0.0
            }
        };
        drop(sample);

        StatsSnapshot {
            sent,
            failed,
            bytes,
            elapsed_secs: elapsed,
            instant_eps,
            avg_eps: if elapsed > 0.1 { sent as f64 / elapsed } else { 0.0 },
        }
    }
}
