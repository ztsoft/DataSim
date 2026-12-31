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
        // 统一清洗：换行（含 Unicode 行分隔符）/制表/控制与双向控制字符（防止日志注入或显示欺骗），并限长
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

/// 日志单行化与清洗：
/// - 换行/回车/制表以及 U+2028/U+2029 等 Unicode 行分隔符替换为空格，保证渲染为单行；
/// - 其余 C0/C1 控制字符及双向控制字符（U+061C、U+200E/U+200F、U+202A..=U+202E、
///   U+2066..=U+2069）替换为 `?`，避免日志显示被控制序列或 RTL 覆盖伪造；
/// - 最多保留 4000 字符。
fn clean_log_line(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(4096) + 8);
    let mut n = 0usize;
    for c in msg.chars() {
        if n >= 4000 {
            out.push('…');
            break;
        }
        let c2 = if matches!(c, '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}') {
            ' '
        } else if is_bidi_control(c) {
            '?'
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

/// Unicode 双向控制字符（Bidi_Control）：不可见、可重排后续文本，必须从单行日志中剔除
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::clean_log_line;

    #[test]
    fn ordinary_text_is_unchanged() {
        assert_eq!(clean_log_line("SNMP 请求处理完成（12ms）"), "SNMP 请求处理完成（12ms）");
        assert_eq!(clean_log_line("line1 line2"), "line1 line2");
    }

    #[test]
    fn newlines_tabs_and_controls_are_sanitized() {
        assert_eq!(clean_log_line("a\nb\rc\td"), "a b c d");
        assert_eq!(clean_log_line("a\0b\u{1b}[31mc"), "a?b?[31mc");
        // C1 控制字符（NEL U+0085）也不能产生换行
        assert_eq!(clean_log_line("a\u{85}b"), "a?b");
    }

    #[test]
    fn unicode_line_separators_are_sanitized() {
        assert_eq!(clean_log_line("第一行\u{2028}第二行"), "第一行 第二行");
        assert_eq!(clean_log_line("第一段\u{2029}第二段"), "第一段 第二段");
        let cleaned = clean_log_line("a\u{2028}b\u{2029}c\n\u{2028}d");
        assert!(!cleaned.contains('\u{2028}') && !cleaned.contains('\u{2029}'));
        assert!(!cleaned.contains('\n'));
        assert_eq!(cleaned, "a b c  d");
    }

    #[test]
    fn bidi_controls_are_replaced() {
        let bidi = "\u{061C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}";
        assert_eq!(clean_log_line(bidi), "????????????");
        let cleaned = clean_log_line("user\u{202E}evil\u{202C}");
        assert_eq!(cleaned, "user?evil?");
        for c in cleaned.chars() {
            assert!(!matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'));
        }
    }

    #[test]
    fn length_is_capped_at_4000_chars_with_ellipsis() {
        let exact = "a".repeat(4000);
        assert_eq!(clean_log_line(&exact), exact);
        let long = "b".repeat(4001);
        let cleaned = clean_log_line(&long);
        assert_eq!(cleaned.chars().count(), 4001);
        assert!(cleaned.ends_with('…'));
        assert_eq!(&cleaned[..4000], "b".repeat(4000));
    }
}
