//! 通用工具：本机 IP 枚举、格式化、目录定位。

use std::net::{IpAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Mutex;

/// 本机 IPv4 列表缓存。
///
/// 各页面在构造默认状态时都会取一次地址表，若不缓存，启动瞬间会连续执行
/// 多次 ipconfig；即使隐藏了窗口，也白白增加启动延迟。刷新按钮走
/// [`local_ipv4_list_refresh`] 强制重扫。
static IP_CACHE: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// 枚举本机所有 IPv4 地址（首次扫描后缓存）。
pub fn local_ipv4_list() -> Vec<String> {
    let mut guard = IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = guard.as_ref() {
        return v.clone();
    }
    let v = scan_local_ipv4();
    *guard = Some(v.clone());
    v
}

/// 重新扫描网卡地址（用于界面上的「刷新」按钮）。
pub fn local_ipv4_list_refresh() -> Vec<String> {
    let v = scan_local_ipv4();
    let mut guard = IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(v.clone());
    v
}

/// 实际扫描：直接调用系统网卡枚举（GetAdaptersAddresses），不起任何子进程。
///
/// 早期版本解析 `ipconfig` 输出，但那是控制台程序，在 GUI 程序里会弹出黑窗，
/// 且输出随系统语言变化，解析脆弱。改用 API 后既无窗口也与语言无关。
fn scan_local_ipv4() -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    let mut link_local: Vec<String> = Vec::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for ifa in ifaces {
            if let IpAddr::V4(v4) = ifa.addr.ip() {
                if v4.is_loopback() {
                    continue;
                }
                let s = v4.to_string();
                // 169.254/16 是链路本地地址，通常无实际用途，排到后面
                let bucket = if v4.is_link_local() {
                    &mut link_local
                } else {
                    &mut list
                };
                if !bucket.contains(&s) {
                    bucket.push(s);
                }
            }
        }
    }
    list.extend(link_local);

    if let Some(ip) = primary_local_ip() {
        let s = ip.to_string();
        if !list.contains(&s) {
            list.push(s);
        }
    }

    if !list.iter().any(|x| x == "127.0.0.1") {
        list.push("127.0.0.1".to_string());
    }
    list
}

/// 通过一次 UDP connect 探测默认出口地址。
pub fn primary_local_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

#[cfg(not(unix))]
pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "localhost".to_string())
}

#[cfg(unix)]
pub fn hostname() -> String {
    // systemd 服务默认不导出 HOSTNAME，优先读内核主机名
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let s = s.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string())
}

pub fn fmt_bytes(n: u64) -> String {
    const KB: f64 = 1024.0;
    let v = n as f64;
    if v < KB {
        format!("{n} B")
    } else if v < KB * KB {
        format!("{:.1} KB", v / KB)
    } else if v < KB * KB * KB {
        format!("{:.2} MB", v / (KB * KB))
    } else {
        format!("{:.2} GB", v / (KB * KB * KB))
    }
}

pub fn fmt_eps(v: f64) -> String {
    if v >= 10000.0 {
        format!("{:.0}", v)
    } else if v >= 100.0 {
        format!("{:.1}", v)
    } else {
        format!("{:.2}", v)
    }
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 数据根目录（Windows）：优先 exe 同级 `data`，不可写时退回用户目录。
///
/// 只探测一次并缓存（`OnceLock`）：避免每次 `config_path()` 都写/删 `.write_test`，
/// 也避免瞬时 IO 失败导致同一进程内前后看到不同目录。
#[cfg(not(unix))]
pub fn data_root() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let portable = exe_dir().join("data");
        if std::fs::create_dir_all(&portable).is_ok() {
            // 简单可写性探测（整个进程仅一次）
            let probe = portable.join(".write_test");
            if std::fs::write(&probe, b"1").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return portable;
            }
        }
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".to_string());
        let p = PathBuf::from(home).join("DataSimulator");
        let _ = std::fs::create_dir_all(&p);
        p
    })
    .clone()
}

/// 日志目录（Windows）：与 exe 同级的 `logs`；不可写时退回数据目录下的 `logs`。
#[cfg(not(unix))]
pub fn logs_dir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let portable = exe_dir().join("logs");
        if std::fs::create_dir_all(&portable).is_ok() {
            let probe = portable.join(".write_test");
            if std::fs::write(&probe, b"1").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return portable;
            }
        }
        let p = data_root().join("logs");
        let _ = std::fs::create_dir_all(&p);
        p
    })
    .clone()
}

/// Linux 部署根目录（`$DATASIM_HOME`，其下是 `data/ logs/ run/ pki/`）。
///
/// 优先级：环境变量 `DATASIM_HOME`（命令行 `--home` 由无头入口在最早时机写进它）>
/// root 用户且未设置 → `/var/lib/datasim` > `$XDG_DATA_HOME/datasim` > `~/.local/share/datasim`。
/// 只解析一次并缓存（首次调用后不再看环境变量）。
#[cfg(unix)]
pub fn home_root() -> PathBuf {
    static HOME: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        if let Ok(h) = std::env::var("DATASIM_HOME") {
            let h = h.trim();
            if !h.is_empty() {
                return PathBuf::from(h);
            }
        }
        let is_root = unsafe { libc::geteuid() == 0 };
        if is_root {
            return PathBuf::from("/var/lib/datasim");
        }
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            let x = x.trim();
            if !x.is_empty() {
                return PathBuf::from(x).join("datasim");
            }
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".local/share/datasim")
    })
    .clone()
}

/// 目录收紧为 0700（仅属主可读写进入；忽略失败：例如挂载卷不支持 chmod）
#[cfg(unix)]
pub fn restrict_dir_0700(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
}

/// 文件收紧为 0600（私钥 / 口令 / Token）
#[cfg(unix)]
pub fn restrict_file_0600(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}

/// 数据目录（Linux）：`$DATASIM_HOME/data`（0700，首次调用创建）。
#[cfg(unix)]
pub fn data_root() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let p = home_root().join("data");
        let _ = std::fs::create_dir_all(&p);
        restrict_dir_0700(&p);
        p
    })
    .clone()
}

/// 日志目录（Linux）：`$DATASIM_HOME/logs`。
#[cfg(unix)]
pub fn logs_dir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let p = home_root().join("logs");
        let _ = std::fs::create_dir_all(&p);
        p
    })
    .clone()
}

/// 把任意字符串转成安全的 CSV 字段（含外层双引号）。
///
/// - 回车/换行/制表符及控制字符替换为空格，防止一条记录被拆成多行；
/// - 以 `= + - @` 开头的值前置单引号 `'`，防止 Excel 等表格软件把单元格当公式执行；
/// - 双引号按 CSV 规则双写，整体用双引号包裹。
#[allow(dead_code)]
pub fn csv_field(s: &str) -> String {
    format!("\"{}\"", csv_escape(s))
}

/// CSV 单元格内容（不含外层双引号）：清洗控制字符 + 双写引号 + 中和公式前缀。
/// 调用方用 `format!("\"{}\"", csv_escape(x))` 或直接 [`csv_field`]。
pub fn csv_escape(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut body = cleaned.replace('"', "\"\"");
    let first = body.chars().next();
    // 纯数值（如 -5 / +3）不中和，保留数值语义；其余以公式起始字符开头的值前置单引号
    let numeric_like = matches!(first, Some('-') | Some('+'))
        && body[1..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
        && body[1..].parse::<f64>().is_ok();
    if matches!(first, Some('=') | Some('@') | Some('|'))
        || (matches!(first, Some('+') | Some('-')) && !numeric_like)
    {
        body.insert(0, '\'');
    }
    body
}

/// 把路径规范化成小写比较串（Windows：统一 `/` 与 `\`、小写折叠、去末尾分隔符）用于前缀判断。
#[cfg(not(unix))]
pub fn norm_path_key(p: &std::path::Path) -> String {
    let mut s = p.to_string_lossy().replace('/', "\\").to_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

/// 路径比较串（Unix：区分大小写、不换分隔符，仅去掉末尾 `/`；根目录 `/` 保留）。
#[cfg(unix)]
pub fn norm_path_key(p: &std::path::Path) -> String {
    let mut s = p.to_string_lossy().to_string();
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

/// `child` 是否位于 `parent` 目录之内（含相等）。两者都应先经 [`std::path::absolute`] / [`real_path`] 规范化。
#[cfg(not(unix))]
pub fn path_within(child: &std::path::Path, parent: &std::path::Path) -> bool {
    let c = norm_path_key(child);
    let p = norm_path_key(parent);
    c == p || c.starts_with(&(p.clone() + "\\"))
}

/// `child` 是否位于 `parent` 目录之内（含相等，Unix：按路径分隔后的组件前缀比较，不做大小写折叠）。
#[cfg(unix)]
pub fn path_within(child: &std::path::Path, parent: &std::path::Path) -> bool {
    let c = norm_path_key(child);
    let p = norm_path_key(parent);
    if c == p {
        return true;
    }
    if p == "/" {
        return c.starts_with('/');
    }
    c.starts_with(&(p + "/"))
}

/// 规范化路径用于比较（`canonicalize` 会展开 `\\?\` 前缀、8.3 短名、尾随点与 junction）。
/// 目标不存在时：规范化其父目录后拼上文件名；父目录也无法规范化时原样返回。
pub fn real_path(p: &std::path::Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return c;
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
        if let Ok(cp) = std::fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    p.to_path_buf()
}

/// 日志文件路径：`logs\<name>`（runtime.log / panic.log / boot.log / selftest*.log / missing-icons.log）
pub fn log_path(name: &str) -> PathBuf {
    logs_dir().join(name)
}

pub fn certs_dir() -> PathBuf {
    let p = data_root().join("certs");
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn config_path(name: &str) -> PathBuf {
    let p = data_root().join("config");
    let _ = std::fs::create_dir_all(&p);
    p.join(name)
}
