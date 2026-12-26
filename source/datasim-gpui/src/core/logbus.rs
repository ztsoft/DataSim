//! 运行日志总线：后台任务写入，界面读取展示。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use chrono::Local;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Info,
    Ok,
    Warn,
    Error,
}

impl Level {
    pub fn tag(&self) -> &'static str {
        match self {
            Level::Info => "信息",
            Level::Ok => "成功",
            Level::Warn => "警告",
            Level::Error => "错误",
        }
    }
}

#[derive(Clone, Debug)]
pub struct LogItem {
    pub ts: String,
    pub level: Level,
    pub source: String,
    pub msg: String,
}

pub struct LogBus {
    items: Mutex<VecDeque<LogItem>>,
    cap: usize,
    file: Mutex<Option<std::io::BufWriter<std::fs::File>>>,
}

impl LogBus {
    fn new(cap: usize) -> Self {
        Self {
            items: Mutex::new(VecDeque::with_capacity(cap)),
            cap,
            file: Mutex::new(None),
        }
    }

    /// 挂接日志文件（超过 5MB 自动轮转一次）；位置：exe 同级 `logs\runtime.log`
    pub fn attach_file(&self) {
        let dir = crate::core::util::logs_dir();
        let path = dir.join("runtime.log");
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > 5 * 1024 * 1024 {
                let _ = std::fs::rename(&path, dir.join("runtime.log.1"));
            }
        }
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            *self.file.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::io::BufWriter::new(f));
        }
    }

    pub fn push(&self, level: Level, source: &str, msg: impl Into<String>) {
        // 统一清洗：换行/回车/制表/控制字符替换为空格（防止日志注入伪造整行），并限长
        let msg = clean_log_line(&msg.into());
        let ts = Local::now().format("%H:%M:%S%.3f").to_string();
        {
            let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
            if items.len() >= self.cap {
                items.pop_front();
            }
            items.push_back(LogItem {
                ts: ts.clone(),
                level,
                source: source.to_string(),
                msg: msg.clone(),
            });
        }
        if let Ok(mut guard) = self.file.lock() {
            if let Some(w) = guard.as_mut() {
                use std::io::Write;
                let _ = writeln!(w, "{} [{}] {} {}", ts, level.tag(), source, msg);
                let _ = w.flush();
            }
        }
    }

    pub fn snapshot(&self) -> Vec<LogItem> {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
    }

    #[allow(dead_code)]
    pub fn clear(&self) {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

static BUS: OnceLock<Arc<LogBus>> = OnceLock::new();

pub fn bus() -> Arc<LogBus> {
    BUS.get_or_init(|| Arc::new(LogBus::new(800))).clone()
}

macro_rules! log_info {
    ($src:expr, $($arg:tt)*) => {
        $crate::core::logbus::bus().push($crate::core::logbus::Level::Info, $src, format!($($arg)*))
    };
}
macro_rules! log_ok {
    ($src:expr, $($arg:tt)*) => {
        $crate::core::logbus::bus().push($crate::core::logbus::Level::Ok, $src, format!($($arg)*))
    };
}
macro_rules! log_warn {
    ($src:expr, $($arg:tt)*) => {
        $crate::core::logbus::bus().push($crate::core::logbus::Level::Warn, $src, format!($($arg)*))
    };
}
macro_rules! log_err {
    ($src:expr, $($arg:tt)*) => {
        $crate::core::logbus::bus().push($crate::core::logbus::Level::Error, $src, format!($($arg)*))
    };
}

pub(crate) use {log_err, log_info, log_ok, log_warn};

/// 日志单行化与清洗：控制字符变空格，最多保留 4000 字符
fn clean_log_line(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(4096) + 8);
    let mut n = 0usize;
    for c in msg.chars() {
        if n >= 4000 {
            out.push('…');
            break;
        }
        let c2 = if c == '\n' || c == '\r' || c == '\t' {
            ' '
        } else if c.is_control() {
            '?'
        } else {
            c
        };
        out.push(c2);
        n += 1;
    }
    out
}
