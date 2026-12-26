//! MCP / CLI 写操作的路径安全校验（自 mcp_host.rs 迁入）。
//! 拒绝危险前缀（Windows：NT 设备/verbatim/UNC/非常规冒号；Linux：`//` 开头与 NUL）、
//! 导出拒绝覆盖（create_new，不跟随符号链接）、禁止写 data/config|certs|keys、
//! 引擎路径必须位于受信任目录。路径比较统一走 `core::util::real_path` / `path_within`（按平台）。

use crate::core::logbus::{bus, Level};

/// 拒绝 NT 设备/verbatim/UNC 前缀，以及除盘符外的冒号（ADS 数据流、`\\?\`、`\\.\`、UNC 一律不接受）
#[cfg(not(unix))]
pub fn reject_tricky_path(raw: &str, label: &str) -> Result<(), String> {
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err(format!("{label}不支持 UNC / 网络路径或 \\\\?\\ / \\\\.\\ 前缀"));
    }
    if raw.char_indices().any(|(i, c)| c == ':' && i != 1) {
        return Err(format!("{label}不能包含冒号（盘符除外）"));
    }
    Ok(())
}

/// 拒绝 `//` 开头的路径（POSIX 下实现定义，按网络路径拒绝）与 NUL 字符；Unix 文件名允许冒号，不限制
#[cfg(unix)]
pub fn reject_tricky_path(raw: &str, label: &str) -> Result<(), String> {
    if raw.starts_with("//") {
        return Err(format!("{label}不支持以 // 开头的路径"));
    }
    if raw.contains('\0') {
        return Err(format!("{label}不能包含 NUL 字符"));
    }
    Ok(())
}

/// 导出写文件：目标已存在则拒绝覆盖（避免误覆写其它软件的同名文件）
pub fn write_new_file(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut f) => {
            f.write_all(content)?;
            f.flush()
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "目标文件已存在，拒绝覆盖（请换文件名或先删除旧文件）",
        )),
        Err(e) => Err(e),
    }
}

/// 复制为新文件（目标必须不存在，语义同 write_new_file）
pub fn copy_new_file(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    let data = std::fs::read(src)?;
    write_new_file(dst, &data)
}

/// 校验 MCP 导出/写入的目标路径：
/// - 拒绝 UNC/\\\\?\\/\\\\.\\ 前缀与非常规冒号；不含 `..`；相对路径按当前工作目录转绝对路径；
/// - 扩展名必须在允许列表内；
/// - 所在目录必须已存在；
/// - 不得写入 DataSim 的 config / certs / keys 目录（比较前先 canonicalize，防止 `\\\\?\\`、尾随点、8.3 短名绕过）。
pub fn safe_export_path(raw: &str, exts: &[&str], label: &str) -> Result<std::path::PathBuf, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(format!("{label}路径为空"));
    }
    reject_tricky_path(raw, label)?;
    let pb = std::path::PathBuf::from(raw);
    if pb
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("{label}路径不能包含 .."));
    }
    let abs = if pb.is_absolute() {
        pb
    } else {
        std::path::absolute(&pb).map_err(|e| format!("{label}路径无法解析：{e}"))?
    };
    let ext = abs
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if !exts.iter().any(|x| x.eq_ignore_ascii_case(&ext)) {
        let allowed: Vec<String> = exts.iter().map(|x| format!(".{x}")).collect();
        return Err(format!("{label}扩展名必须为 {}", allowed.join(" / ")));
    }
    let Some(parent) = abs.parent() else {
        return Err(format!("{label}缺少所在目录"));
    };
    if !parent.is_dir() {
        return Err(format!("{label}所在目录不存在：{}", parent.display()));
    }
    let data = crate::core::util::data_root();
    let real = crate::core::util::real_path(&abs);
    for protected in [data.join("config"), data.join("certs"), data.join("keys")] {
        if crate::core::util::path_within(&real, &crate::core::util::real_path(&protected)) {
            return Err(format!(
                "{label}不能写入 DataSim 的 {} 目录",
                protected.display()
            ));
        }
    }
    Ok(abs)
}

/// MCP 写文件审计：成功导出后记一条警告级日志（带工具名与路径）
pub fn audit_export(tool: &str, path: &std::path::Path) {
    bus().push(
        Level::Warn,
        "导出",
        format!("MCP 工具 {tool} 写入文件：{}", path.display()),
    );
}

/// H-8：MCP 写入的 syslog / kafka 配置若使用文件数据源，`log_file` 必须位于 DataSim 的 data 目录内
/// （界面里由用户自己点「选择文件」不受此限，这里只限制 AI 传入的路径）。
pub fn check_mcp_log_file(
    src: crate::core::generator::BodySource,
    log_file: Option<&str>,
    section: &str,
) -> Result<(), String> {
    if src != crate::core::generator::BodySource::File {
        return Ok(());
    }
    let Some(raw) = log_file.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(()); // 空路径留给启动时校验报「未指定日志文件」
    };
    reject_tricky_path(raw, "`log_file` ")?;
    let p = std::path::PathBuf::from(raw);
    if p.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("`log_file` 路径不能包含 ..".into());
    }
    let abs = std::path::absolute(&p).map_err(|e| format!("`log_file` 路径无法解析：{e}"))?;
    let real = crate::core::util::real_path(&abs);
    let data = crate::core::util::data_root();
    // data 内的配置/证书/密钥目录存放明文私钥与敏感配置，不允许被 MCP 当作数据源读出发送
    for protected in [data.join("config"), data.join("certs"), data.join("keys")] {
        if crate::core::util::path_within(&real, &crate::core::util::real_path(&protected)) {
            return Err(format!(
                "MCP 不能把 DataSim 的配置/证书/密钥目录作为数据源外发（{section}.log_file 指向 {}）；请改用 data 目录下的普通数据文件",
                protected.display()
            ));
        }
    }
    if !crate::core::util::path_within(&real, &crate::core::util::real_path(&data)) {
        return Err(format!(
            "MCP 只允许使用 DataSim 的 data 目录内的数据文件（{section}.log_file）；{LOG_FILE_HINT}"
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
const LOG_FILE_HINT: &str = "其它路径请在界面中用「选择文件」指定";
#[cfg(unix)]
const LOG_FILE_HINT: &str = "其它路径请直接编辑 data/config 下的配置文件指定（CLI 同样受此门禁约束）";

/// MCP 侧设置证书引擎路径的统一门禁：先做与界面相同的白名单校验（给出原有中文原因），
/// 再要求路径位于受信任目录（Windows：程序目录 tools、Program Files、LOCALAPPDATA\Programs、System32；
/// Linux：程序目录 tools、/usr/bin、/usr/local/bin、/opt/tongsuo、/opt/openssl，以及 settings 的 engine_trusted_dirs）。
pub fn check_mcp_engine_path(raw: &str) -> Result<(), String> {
    if let Err(e) = crate::certs::engine::validate_user_path(raw) {
        return Err(format!("该路径不是可用的 Tongsuo / OpenSSL：{raw}（{e}）"));
    }
    if !crate::certs::engine::is_trusted_engine_dir(std::path::Path::new(raw)) {
        return Err(ENGINE_TRUST_HINT.into());
    }
    Ok(())
}

#[cfg(not(unix))]
const ENGINE_TRUST_HINT: &str = "MCP 只能使用受信任目录下的 openssl.exe / tongsuo.exe（程序目录 tools、Program Files、LOCALAPPDATA\\Programs、System32）；其它路径请在界面中手动指定";
#[cfg(unix)]
const ENGINE_TRUST_HINT: &str = "只能使用受信任目录下的 openssl / tongsuo（程序目录 tools、/usr/bin、/usr/local/bin、/opt/tongsuo、/opt/openssl）；其它路径可写入 settings.json 的 engine_trusted_dirs 后重试";
