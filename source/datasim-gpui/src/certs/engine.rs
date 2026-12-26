//! 证书生成引擎：支持 Tongsuo（铜锁，国密）与 OpenSSL，可自动探测或手动指定。
//!
//! 铜锁是 OpenSSL 的国密分支，命令行参数与 openssl 兼容，
//! 因此同一套生成逻辑可驱动两种引擎，差异只在可执行文件与版本信息。

use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    Tongsuo,
    OpenSsl,
}

impl EngineKind {
    pub fn label(&self) -> &'static str {
        match self {
            EngineKind::Tongsuo => "铜锁 Tongsuo（国密）",
            EngineKind::OpenSsl => "OpenSSL",
        }
    }
}

#[derive(Clone, Debug)]
pub struct EngineInfo {
    pub kind: EngineKind,
    pub path: PathBuf,
    pub version: String,
}

impl EngineInfo {
    pub fn is_tongsuo(&self) -> bool {
        self.kind == EngineKind::Tongsuo
    }
}

/// 子进程超时（秒）：探测版本输出通常 < 100 ms；候选程序卡死时不无限等待
const VERSION_TIMEOUT_SECS: u64 = 3;

fn run_version(path: &Path) -> Option<String> {
    // 必须是隐藏窗口的子进程，否则 GUI 启动时会闪黑窗
    let mut cmd = crate::core::proc::hidden(path);
    cmd.arg("version");
    let out = crate::core::proc::output_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(VERSION_TIMEOUT_SECS),
    )
    .ok()??;
    if !out.status.success() {
        return None;
    }
    // 只认 stdout 的版本输出（stderr 里的任意回显不能作为「像 OpenSSL」的依据）
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// 版本输出是否像 OpenSSL / Tongsuo 系（防止把任意可执行文件当成引擎）
fn looks_like_openssl(version: &str) -> bool {
    let v = version.to_ascii_lowercase();
    ["openssl", "tongsuo", "babassl", "baba ssl", "libressl", "boringssl"]
        .iter()
        .any(|k| v.contains(k))
}

/// 探测单个可执行文件：能跑通 version 且输出像 OpenSSL/Tongsuo 才算有效
pub fn probe(path: &Path) -> Option<EngineInfo> {
    let version = run_version(path)?;
    if !looks_like_openssl(&version) {
        return None;
    }
    let kind = classify(&version);
    Some(EngineInfo {
        kind,
        path: path.to_path_buf(),
        version,
    })
}

/// 校验用户/配置指定的引擎路径：
/// - Windows：必须是绝对路径的本地 `openssl.exe` / `tongsuo.exe`，拒绝 UNC、`..`、临时目录与其它文件名；
/// - Unix：必须是绝对路径的 `openssl` / `tongsuo`，拒绝 `..`、临时目录与 `/proc` `/sys` `/dev`。
pub fn validate_user_path(raw: &str) -> Result<PathBuf, String> {
    let p = raw.trim();
    if p.is_empty() {
        return Err("引擎路径不能为空".into());
    }
    #[cfg(not(unix))]
    {
        if p.starts_with(r"\\") || p.starts_with("//") {
            return Err("不支持 UNC / 网络路径作为引擎路径".into());
        }
        if p.char_indices().any(|(i, c)| c == ':' && i != 1) {
            return Err("引擎路径不能包含冒号（盘符除外）".into());
        }
        let pb = PathBuf::from(p);
        if !pb.is_absolute() {
            return Err("引擎路径必须是绝对路径".into());
        }
        if pb
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("引擎路径不能包含 ..".into());
        }
        // 文件名必须精确为 openssl.exe / tongsuo.exe（只按 file_stem 比较会放行 .bat/.cmd/.com/无扩展名）
        let fname = pb
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if fname != "openssl.exe" && fname != "tongsuo.exe" {
            return Err("可执行文件名必须是 openssl.exe 或 tongsuo.exe".into());
        }
        if !pb.is_file() {
            return Err("文件不存在".into());
        }
        // 用规范化后的真实路径比较（否则 `\\?\` 写法可绕过临时目录守卫）
        if crate::core::util::path_within(
            &crate::core::util::real_path(&pb),
            &crate::core::util::real_path(&std::env::temp_dir()),
        ) {
            return Err("不能使用临时目录中的程序作为引擎".into());
        }
        Ok(pb)
    }
    #[cfg(unix)]
    {
        let pb = PathBuf::from(p);
        if !pb.is_absolute() {
            return Err("引擎路径必须是绝对路径".into());
        }
        if pb
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("引擎路径不能包含 ..".into());
        }
        // 文件名必须精确为 openssl / tongsuo（顺带拒绝目录、.so、.sh 等其它名字）
        let fname = pb
            .file_name()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if fname != "openssl" && fname != "tongsuo" {
            return Err("可执行文件名必须是 openssl 或 tongsuo".into());
        }
        if !pb.is_file() {
            return Err("文件不存在".into());
        }
        // 规范化后比较，避免符号链接 / 相对写法绕过下面的目录守卫
        let real = crate::core::util::real_path(&pb);
        for sysdir in ["/proc", "/sys", "/dev"] {
            if crate::core::util::path_within(
                &real,
                &crate::core::util::real_path(Path::new(sysdir)),
            ) {
                return Err("不能使用 /proc、/sys、/dev 下的程序作为引擎".into());
            }
        }
        if crate::core::util::path_within(
            &real,
            &crate::core::util::real_path(&std::env::temp_dir()),
        ) {
            return Err("不能使用临时目录中的程序作为引擎".into());
        }
        Ok(pb)
    }
}

/// 引擎是否位于受信任目录（MCP 侧限制用；界面里用户手动指定不受此限）：
/// - Windows：程序目录及其上级的 `tools`、`%ProgramFiles%`、`%ProgramFiles(x86)%`、
///   `%LOCALAPPDATA%\Programs`、`%SystemRoot%\System32`；
/// - Unix：程序目录及其上级的 `tools`、`/usr/bin`、`/usr/local/bin`、`/opt/tongsuo`、`/opt/openssl`，
///   外加 settings.json 中 `engine_trusted_dirs` 显式配置的目录。
#[cfg(not(unix))]
pub fn is_trusted_engine_dir(p: &Path) -> bool {
    let real = crate::core::util::real_path(p);
    let mut roots: Vec<PathBuf> = Vec::new();
    let exe_dir = crate::core::util::exe_dir();
    roots.push(exe_dir.join("tools"));
    if let Some(parent) = exe_dir.parent() {
        roots.push(parent.join("tools"));
    }
    for k in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(v) = std::env::var(k) {
            if !v.trim().is_empty() {
                roots.push(PathBuf::from(v));
            }
        }
    }
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        if !v.trim().is_empty() {
            roots.push(PathBuf::from(v).join("Programs"));
        }
    }
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:////Windows".into());
    roots.push(PathBuf::from(sys).join("System32"));
    roots.iter().any(|r| {
        crate::core::util::path_within(&real, &crate::core::util::real_path(r))
    })
}

#[cfg(unix)]
pub fn is_trusted_engine_dir(p: &Path) -> bool {
    let real = crate::core::util::real_path(p);
    let mut roots: Vec<PathBuf> = Vec::new();
    let exe_dir = crate::core::util::exe_dir();
    roots.push(exe_dir.join("tools"));
    if let Some(parent) = exe_dir.parent() {
        roots.push(parent.join("tools"));
    }
    for r in ["/usr/bin", "/usr/local/bin", "/opt/tongsuo", "/opt/openssl"] {
        roots.push(PathBuf::from(r));
    }
    // 配置中显式信任的额外目录（只接受绝对路径，防止相对路径被解释成任意位置）
    for r in crate::core::settings::load().engine_trusted_dirs {
        let t = r.trim();
        if !t.is_empty() && Path::new(t).is_absolute() {
            roots.push(PathBuf::from(t));
        }
    }
    roots.iter().any(|r| {
        crate::core::util::path_within(&real, &crate::core::util::real_path(r))
    })
}

/// 校验并探测用户/配置指定的引擎路径（严格版本；失败返回中文原因）
pub fn probe_user(raw: &str) -> Result<EngineInfo, String> {
    let pb = validate_user_path(raw)?;
    probe(&pb).ok_or_else(|| format!("该路径不是可用的 Tongsuo / OpenSSL：{raw}"))
}

/// 候选路径：铜锁优先，其次 OpenSSL
#[cfg(not(unix))]
fn candidates() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let exe_dir = crate::core::util::exe_dir();

    // 随程序分发的铜锁（用户自行放入）
    for base in [
        exe_dir.join("tools").join("tongsuo").join("bin"),
        exe_dir
            .parent()
            .map(|p| p.join("tools").join("tongsuo").join("bin"))
            .unwrap_or_default(),
    ] {
        v.push(base.join("tongsuo.exe"));
        v.push(base.join("openssl.exe"));
    }

    // 常见安装位置
    for p in [
        r"C:\Program Files\Tongsuo\bin\tongsuo.exe",
        r"C:\Program Files\Tongsuo\bin\openssl.exe",
        r"C:\tongsuo\bin\tongsuo.exe",
        r"D:\tongsuo\bin\tongsuo.exe",
        r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Windows\System32\openssl.exe",
    ] {
        v.push(PathBuf::from(p));
    }

    // Git for Windows 的用户级安装（安装器默认装到 LOCALAPPDATA）
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        v.push(
            PathBuf::from(local)
                .join("Programs")
                .join("Git")
                .join("usr")
                .join("bin")
                .join("openssl.exe"),
        );
    }
    // WorkBuddy 自带 PortableGit：OpenSSL 3.5+，是后量子算法最可能的来源。
    // 安装盘符不固定（实测在 D 盘），版本目录名随升级变化，因此按盘符 + 目录扫描，
    // 而不是依赖 ProgramFiles 环境变量（它只指向系统盘）。
    for drive in ['C', 'D', 'E', 'F', 'G'] {
        let versions = PathBuf::from(format!("{drive}:\\Program Files\\WorkBuddy\\versions"));
        if let Ok(rd) = std::fs::read_dir(&versions) {
            let mut found: Vec<PathBuf> = rd
                .flatten()
                .map(|e| {
                    e.path()
                        .join("resources")
                        .join("vendor")
                        .join("PortableGit")
                        .join("usr")
                        .join("bin")
                        .join("openssl.exe")
                })
                .filter(|p| p.is_file())
                .collect();
            found.sort();
            v.extend(found);
        }
    }

    // PATH 中的命令
    v.push(PathBuf::from("tongsuo"));
    v.push(PathBuf::from("openssl"));
    v
}

/// Unix 候选路径：铜锁优先，其次 OpenSSL；最后回落到 PATH 中的 `tongsuo` / `openssl`
#[cfg(unix)]
fn candidates() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let exe_dir = crate::core::util::exe_dir();

    // 随程序分发的铜锁（用户自行放入）
    let mut bases: Vec<PathBuf> = vec![exe_dir.join("tools").join("tongsuo").join("bin")];
    if let Some(parent) = exe_dir.parent() {
        bases.push(parent.join("tools").join("tongsuo").join("bin"));
    }
    for base in bases {
        v.push(base.join("tongsuo"));
        v.push(base.join("openssl"));
    }

    // 常见安装位置
    for p in [
        "/usr/local/tongsuo/bin/tongsuo",
        "/opt/tongsuo/bin/tongsuo",
        "/opt/openssl/bin/openssl",
        "/usr/local/ssl/bin/openssl",
        "/usr/local/bin/tongsuo",
        "/usr/local/bin/openssl",
        "/usr/bin/tongsuo",
        "/usr/bin/openssl",
    ] {
        v.push(PathBuf::from(p));
    }

    // PATH 中的命令
    v.push(PathBuf::from("tongsuo"));
    v.push(PathBuf::from("openssl"));
    v
}

/// 探测所有可用引擎，铜锁排在前面
pub fn detect_all() -> Vec<EngineInfo> {
    let mut out: Vec<EngineInfo> = Vec::new();
    for c in candidates() {
        if c.is_absolute() && !c.is_file() {
            continue;
        }
        if let Some(info) = probe(&c) {
            // 去重（同一路径只保留一次）
            if !out.iter().any(|e| e.path == info.path) {
                out.push(info);
            }
        }
    }
    out.sort_by_key(|e| match e.kind {
        EngineKind::Tongsuo => 0,
        EngineKind::OpenSsl => 1,
    });
    out
}

/// 选定的引擎：手动指定优先，否则自动探测（铜锁优先）
pub fn resolve(preferred: Option<&Path>) -> Option<EngineInfo> {
    if let Some(p) = preferred {
        let s = p.to_string_lossy().to_string();
        // 指定路径必须通过白名单校验（绝对路径 + openssl / tongsuo + 非临时目录等）
        return probe_user(&s).ok();
    }
    detect_all().into_iter().next()
}

/// 根据 version 输出判定引擎类型
pub fn classify(version: &str) -> EngineKind {
    let lower = version.to_lowercase();
    if lower.contains("tongsuo") || lower.contains("babassl") || lower.contains("baba ssl") {
        EngineKind::Tongsuo
    } else {
        // 默认为 OpenSSL 兼容实现
        EngineKind::OpenSsl
    }
}

/// 判断某版本描述是否具备国密能力：
/// - 铜锁：全系支持 SM2/SM3/SM4
/// - OpenSSL：需 3.0 及以上
pub fn sm_supported(kind: EngineKind, version: &str) -> bool {
    match kind {
        EngineKind::Tongsuo => true,
        EngineKind::OpenSsl => {
            // 用 ASCII 小写找下标（字节长度不变），再切原串；并做边界与字符边界保护
            let lower = version.to_ascii_lowercase();
            let rest = match lower.find("openssl") {
                Some(i) if i + 7 <= version.len() && version.is_char_boundary(i + 7) => {
                    &version[i + 7..]
                }
                _ => version,
            };
            let major: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            major.parse::<u32>().map(|m| m >= 3).unwrap_or(false)
        }
    }
}

/// 该引擎是否具备国密能力
pub fn supports_sm(info: &EngineInfo) -> bool {
    sm_supported(info.kind, &info.version)
}

/// 从版本串里取主次版本号，例如
/// `OpenSSL 3.5.4 30 Sep 2026` → (3, 5)、`Tongsuo 8.5.0 (Library: ...)` → (8, 5)
fn major_minor(version: &str) -> (u32, u32) {
    let bytes = version.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let frag = &version[start..i];
            let mut it = frag.split('.');
            let major = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let minor = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            return (major, minor);
        }
        i += 1;
    }
    (0, 0)
}

/// 该引擎是否具备后量子能力（ML-DSA / SLH-DSA）。
///
/// OpenSSL 3.5 起提供这两族算法；铜锁从 **8.5.0** 起合入 ML-KEM / ML-DSA / SLH-DSA
/// （基于 OpenSSL 3.5.4），8.4 及更早没有。
pub fn pqc_supported(kind: EngineKind, version: &str) -> bool {
    let (major, minor) = major_minor(version);
    match kind {
        EngineKind::Tongsuo => major > 8 || (major == 8 && minor >= 5),
        EngineKind::OpenSsl => major > 3 || (major == 3 && minor >= 5),
    }
}

/// 该引擎是否具备后量子能力
pub fn supports_pqc(info: &EngineInfo) -> bool {
    pqc_supported(info.kind, &info.version)
}
