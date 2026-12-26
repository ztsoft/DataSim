//! 令牌桶限速器。
//!
//! 采用"批量取令牌 + 精确补充"的方式，既能支持每秒 1 条的极低速，
//! 也能支持每秒数万条的高速发送，且不会因为逐条 sleep 导致累积误差。

use std::time::{Duration, Instant};

pub struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate_per_sec: f64) -> Self {
        let rate = rate_per_sec.max(0.01);
        Self {
            rate,
            // 允许 100ms 的突发额度，兼顾平滑与吞吐
            capacity: (rate * 0.1).max(1.0),
            tokens: (rate * 0.1).max(1.0),
            last: Instant::now(),
        }
    }

    #[allow(dead_code)]
    pub fn set_rate(&mut self, rate_per_sec: f64) {
        self.rate = rate_per_sec.max(0.01);
        self.capacity = (self.rate * 0.1).max(1.0);
        self.tokens = self.tokens.min(self.capacity);
    }

    #[allow(dead_code)]
    pub fn rate(&self) -> f64 {
        self.rate
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.rate).min(self.capacity);
            self.last = now;
        }
    }

    /// 尝试取出最多 `want` 个令牌，返回实际可用数量。
    pub fn take(&mut self, want: u32) -> u32 {
        self.refill();
        let avail = self.tokens.floor();
        if avail < 1.0 {
            return 0;
        }
        let n = (avail as u32).min(want.max(1));
        self.tokens -= n as f64;
        n
    }

    /// 距下一个令牌可用还需等待多久。
    pub fn wait_time(&mut self) -> Duration {
        self.refill();
        if self.tokens >= 1.0 {
            return Duration::ZERO;
        }
        let need = 1.0 - self.tokens;
        let secs = (need / self.rate).clamp(0.0, 1.0);
        Duration::from_secs_f64(secs)
    }
}
