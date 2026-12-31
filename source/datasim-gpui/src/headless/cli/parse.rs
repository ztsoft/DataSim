use std::path::PathBuf;
use std::sync::atomic::{ Ordering };

use serde_json::{ Value };


use super::runtime::*;

// ---------------------------------------------------------------------------
// 参数解析与输出
// ---------------------------------------------------------------------------

/// 无值开关选项（`--flag`）。
/// 注意 `--json` 在 `config set` / `monitor export` 里是「带值选项」，那两个子命令会在
/// [`parse_args`] 的 `value_only` 里把它排除掉。
pub(crate) const BOOL_FLAGS: &[&str] = &[
    "json",
    "quiet",
    "local",
    "insecure",
    "follow",
    "save",
    "force",
    "replace",
    "watch",
    "mib",
    "sequential",
    "is-ca",
    "embed-sym",
    "export-p12",
    "dual-cert",
    "with-key",
];

#[derive(Debug, Default)]
pub(crate) struct Parsed {
    /// 位置参数
    pub(crate) pos: Vec<String>,
    /// 带值选项（保序，可重复）
    pub(crate) opts: Vec<(String, String)>,
    /// 开关选项
    pub(crate) flags: Vec<String>,
}

impl Parsed {
    pub(crate) fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|k| k == key)
    }
    pub(crate) fn value(&self, key: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    pub(crate) fn values(&self, key: &str) -> Vec<&str> {
        self.opts
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub(crate) fn positional(&self, idx: usize) -> Option<&str> {
        self.pos.get(idx).map(String::as_str)
    }
}

/// 解析 `--key value` / `--key=value` / `--flag` / 位置参数（`-n N` 视作 `--limit N`）
pub(crate) fn parse_args(args: &[String], value_only: &[&str]) -> Result<Parsed, String> {
    let mut out = Parsed::default();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(body) = a.strip_prefix("--") {
            let (key, inline) = match body.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (body.to_string(), None),
            };
            if key.is_empty() {
                return Err("选项名不能为空（形如 --key value 或 --key=value）".into());
            }
            let is_flag = BOOL_FLAGS.contains(&key.as_str()) && !value_only.contains(&key.as_str());
            if is_flag {
                match inline {
                    None => out.flags.push(key),
                    Some(v) => match v.as_str() {
                        "true" | "1" | "yes" | "on" => out.flags.push(key),
                        "false" | "0" | "no" | "off" => {}
                        other => return Err(format!("--{key} 是开关选项，不接受取值 {other}")),
                    },
                }
            } else {
                let value = match inline {
                    Some(v) => v,
                    None => match args.get(i + 1) {
                        Some(v) if !(v.starts_with('-') && v.len() > 1) => {
                            i += 1;
                            v.clone()
                        }
                        _ => {
                            return Err(format!(
                                "--{key} 缺少参数值（值以 - 开头时请写成 --{key}=<值>）"
                            ))
                        }
                    },
                };
                out.opts.push((key, value));
            }
        } else if a == "-n" {
            match args.get(i + 1) {
                Some(v) => {
                    i += 1;
                    out.opts.push(("limit".to_string(), v.clone()));
                }
                None => return Err("-n 缺少参数值".into()),
            }
        } else if a.starts_with('-') && a.len() > 1 {
            return Err(format!("未知选项：{a}（`datasim help <子命令>` 查看用法）"));
        } else {
            out.pos.push(a.to_string());
        }
        i += 1;
    }
    Ok(out)
}

/// 通用上下文：输出模式（`--timeout` 在解析时已写入全局覆盖值）
#[derive(Clone, Copy)]
pub(crate) struct Ctx {
    pub(crate) json: bool,
    pub(crate) quiet: bool,
}

pub(crate) fn ctx_of(p: &Parsed) -> Result<Ctx, String> {
    if let Some(v) = p.value("timeout") {
        let secs: u64 = v
            .parse()
            .map_err(|_| format!("--timeout 需要整数秒数：{v}"))?;
        if secs == 0 {
            return Err("--timeout 必须大于 0".into());
        }
        TIMEOUT_OVERRIDE_SECS.store(secs, Ordering::Relaxed);
    }
    // 运行模式与连接选项：只第一次解析生效（`--local` 一旦给了就粘住）
    if p.flag("local") {
        LOCAL_MODE.store(true, Ordering::Relaxed);
    }
    let cert = p.value("client-cert").map(PathBuf::from);
    let key = p.value("client-key").map(PathBuf::from);
    // `--local` 下这些连接选项是「接受并忽略」，不做配对校验
    if !local_mode() && cert.is_some() != key.is_some() {
        return Err("--client-cert 与 --client-key 必须同时提供（mTLS 需要证书与私钥）".into());
    }
    let _ = CONN_OPTS.set(ConnOpts {
        url: p
            .value("url")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        token: p
            .value("token")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        cacert: p.value("cacert").map(PathBuf::from),
        insecure: p.flag("insecure"),
        client_cert: cert.zip(key),
    });
    Ok(Ctx {
        json: p.flag("json"),
        quiet: p.flag("quiet"),
    })
}

/// 一次性「解析参数 + 取上下文」：`--timeout` 的校验也在这里
pub(crate) fn prep(args: &[String], value_only: &[&str]) -> Result<(Parsed, Ctx), String> {
    let p = parse_args(args, value_only)?;
    let ctx = ctx_of(&p)?;
    Ok((p, ctx))
}

/// 拒绝不属于本子命令的选项（防止拼错的选项被静默忽略）。
/// 全局可用：`--json` / `--quiet` / `--local` / `--timeout <秒>` /
/// `--url <URL>` / `--token <TOKEN>` / `--cacert <FILE>` / `--insecure` /
/// `--client-cert <FILE>` / `--client-key <FILE>`。
pub(crate) fn check_opts(p: &Parsed, opts: &[&str], flags: &[&str]) -> Result<(), String> {
    for (k, _) in &p.opts {
        if matches!(
            k.as_str(),
            "timeout" | "url" | "token" | "cacert" | "client-cert" | "client-key"
        ) {
            continue;
        }
        if !opts.contains(&k.as_str()) {
            return Err(format!(
                "未知选项：--{k}（`datasim help` 查看该子命令的可用选项）"
            ));
        }
    }
    for f in &p.flags {
        if matches!(f.as_str(), "json" | "quiet" | "local" | "insecure") {
            continue;
        }
        if !flags.contains(&f.as_str()) {
            return Err(format!(
                "未知选项：--{f}（`datasim help` 查看该子命令的可用选项）"
            ));
        }
    }
    Ok(())
}

/// 解析参数 + 取上下文 + 校验选项名（每个子命令的入口都走这里）
pub(crate) fn prep_checked(
    args: &[String],
    value_only: &[&str],
    opts: &[&str],
    flags: &[&str],
) -> Result<(Parsed, Ctx), String> {
    let (p, ctx) = prep(args, value_only)?;
    check_opts(&p, opts, flags)?;
    Ok((p, ctx))
}


/// 解析时长：`30s` / `10m` / `1h` / `90`（纯数字按秒），返回秒
pub(crate) fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("时长不能为空（可用 30s / 10m / 1h / 90）".into());
    }
    let last = s.chars().last().unwrap_or(' ');
    let (num, mul) = match last {
        's' => (&s[..s.len() - 1], 1u64),
        'm' => (&s[..s.len() - 1], 60u64),
        'h' => (&s[..s.len() - 1], 3600u64),
        _ => (s.as_str(), 1u64),
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("时长格式不对：{raw}（可用 30s / 10m / 1h / 90）"))?;
    if n == 0 {
        return Err("时长必须大于 0".into());
    }
    n.checked_mul(mul)
        .ok_or_else(|| format!("时长过大：{raw}"))
}

pub(crate) fn opt_u64(p: &Parsed, key: &str) -> Result<Option<u64>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要非负整数：{v}")),
    }
}

pub(crate) fn opt_u16(p: &Parsed, key: &str) -> Result<Option<u16>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<u16>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要 0~65535 的整数：{v}")),
    }
}

pub(crate) fn opt_f64(p: &Parsed, key: &str) -> Result<Option<f64>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<f64>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要数字：{v}")),
    }
}

/// 配置段清单：取自工具清单里 `get_config` 的 `section` 枚举（与 `tools.rs` 的 SECTIONS 同源）
pub(crate) fn config_sections() -> Vec<String> {
    crate::core::mcp::tool_list()
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some("get_config"))
        .and_then(|t| t.pointer("/inputSchema/properties/section/enum"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}
