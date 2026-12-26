#![allow(dead_code)]
//! 高精度定时器。
//!
//! Windows 默认定时器粒度为 15.6 ms：即使请求 `sleep(100µs)`，实际也会睡满一个
//! 时间片。对高 EPS 发送（如 10 万条/秒）这意味着"每 15.6 ms 突发一批"，虽然总速率
//! 由令牌桶保证正确，但瞬时突发会让接收端丢包、压测曲线失真。
//!
//! 调用 `timeBeginPeriod(1)` 把粒度降到 1 ms，可显著改善节拍均匀度。

#[cfg(windows)]
#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(uperiod: u32) -> u32;
    fn timeEndPeriod(uperiod: u32) -> u32;
}

/// 持有期间系统定时器保持高精度；析构时自动恢复。
pub struct HighResTimer {
    active: bool,
}

impl HighResTimer {
    /// 提升系统定时器精度到 1 ms。
    pub fn start() -> Self {
        #[cfg(windows)]
        {
            let rc = unsafe { timeBeginPeriod(1) };
            Self { active: rc == 0 }
        }
        #[cfg(not(windows))]
        {
            Self { active: false }
        }
    }

    /// 是否成功提升（失败时不影响发送，只是节拍均匀度差一些）。
    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for HighResTimer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            unsafe {
                timeEndPeriod(1);
            }
        }
    }
}
