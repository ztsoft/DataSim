use std::time::Duration;
use serde_json::{json, Map, Value};
use super::CallError;
use super::spec::*;
use super::super::answers;
use crate::core::param_specs as ps;

// ---------------------------------------------------------------------------
// 参数校验
// ---------------------------------------------------------------------------

/// 读取参数对象并把未知键挡掉
pub(super) fn object<'a>(
    name: &str,
    args: &'a Value,
    known: &[&str],
) -> Result<Option<&'a Map<String, Value>>, CallError> {
    match args {
        Value::Null => Ok(None),
        Value::Object(map) => {
            for key in map.keys() {
                if !known.contains(&key.as_str()) {
                    let what = if known.is_empty() {
                        "it takes no argument".to_string()
                    } else {
                        format!("it takes {}", known.join(", "))
                    };
                    return Err(CallError::Arguments(format!(
                        "{name} takes no argument `{key}`; {what}."
                    )));
                }
            }
            Ok(Some(map))
        }
        _ => Err(CallError::Arguments(format!(
            "{name}: the arguments are a JSON object."
        ))),
    }
}

pub(super) fn limit(o: Option<&Map<String, Value>>, default: usize, max: usize) -> Result<usize, CallError> {
    let Some(o) = o else { return Ok(default) };
    match o.get("limit") {
        None | Some(Value::Null) => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 && (n as usize) <= max => Ok(n as usize),
            _ => Err(CallError::Arguments(format!("`limit` is 1 to {max}."))),
        },
    }
}

pub(super) fn choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
    default: &str,
) -> Result<String, CallError> {
    let Some(o) = o else {
        return Ok(default.to_string());
    };
    match o.get(key) {
        None | Some(Value::Null) => Ok(default.to_string()),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(s.clone()),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

/// 可选的枚举参数：未传返回 None（不覆盖既有值），传了必须合法
pub(super) fn opt_choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
) -> Result<Option<String>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(Some(s.clone())),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

pub(super) fn required_choice(
    o: Option<&Map<String, Value>>,
    key: &str,
    options: &[&str],
) -> Result<String, CallError> {
    let Some(o) = o else {
        return Err(CallError::Arguments(format!("`{key}` is required.")));
    };
    match o.get(key) {
        None | Some(Value::Null) => Err(CallError::Arguments(format!("`{key}` is required."))),
        Some(Value::String(s)) if options.contains(&s.as_str()) => Ok(s.clone()),
        _ => Err(CallError::Arguments(format!(
            "`{key}` is one of {}.",
            options.join(", ")
        ))),
    }
}

/// 单个字符串参数上限（字节）：防止异常超长参数写入配置或触发大内存占用
pub(super) const MAX_TEXT_BYTES: usize = 64 * 1024;

pub(super) fn text(o: Option<&Map<String, Value>>, key: &str) -> Result<Option<String>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > MAX_TEXT_BYTES {
                return Err(CallError::Arguments(format!(
                    "`{key}` is too long (max {MAX_TEXT_BYTES} bytes)."
                )));
            }
            Ok(Some(s.clone()))
        }
        _ => Err(CallError::Arguments(format!("`{key}` is a string."))),
    }
}

pub(super) fn required_text(o: Option<&Map<String, Value>>, key: &str) -> Result<String, CallError> {
    match text(o, key)? {
        Some(s) if !s.trim().is_empty() => Ok(s),
        _ => Err(CallError::Arguments(format!("`{key}` is required."))),
    }
}

pub(super) fn integer(
    o: Option<&Map<String, Value>>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n >= min && n <= max => Ok(Some(n)),
            _ => Err(CallError::Arguments(format!("`{key}` is {min} to {max}."))),
        },
    }
}

pub(super) fn boolean(o: Option<&Map<String, Value>>, key: &str) -> Result<Option<bool>, CallError> {
    let Some(o) = o else { return Ok(None) };
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(CallError::Arguments(format!("`{key}` is true or false."))),
    }
}

/// 工具调用的等待时长口径（远端模式与 action 共用）
pub(super) fn tool_timeout(name: &str, args: &Value) -> Duration {
    if name == "generate_cert" {
        // 界面侧生成上限 120 秒 + 余量
        Duration::from_secs(150)
    } else if name == "snmp_query" {
        // 与界面等待时长同口径：单次超时 ×（重试+1）+ 余量（界面最多等 240 秒）
        let t = args.get("timeoutMs").and_then(Value::as_u64).unwrap_or(2000);
        let r = args.get("retries").and_then(Value::as_u64).unwrap_or(1);
        let secs = (t.saturating_mul(r + 1) / 1000 + 15).clamp(30, 260);
        Duration::from_secs(secs)
    } else if name == "probe_tls" || name == "probe_ssh" {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(10)
    }
}

/// 把写操作交给界面执行；界面返回 ok=false 或超时都按工具失败回给模型
pub(super) fn action(name: &str, args: Value) -> Result<Value, CallError> {
    let timeout = tool_timeout(name, &args);
    match super::super::backend::get().call(name, &args, timeout) {
        Ok(res) if res.ok => {
            let mut out = json!({ "ok": true, "message": res.message });
            if !res.data.is_null() {
                out["data"] = res.data;
            }
            Ok(out)
        }
        Ok(res) => Err(CallError::Failed(res.message)),
        Err(e) => Err(CallError::Failed(e)),
    }
}

/// 工具调用入口：远程模式（`datasim mcp` 连 daemon）下读工具也送 daemon 执行
/// （运行态/监控与写操作同一视图）；GUI 与 `--local` 读工具本地直接查（原行为）。
/// 只读工具（读工具远程模式下也送 daemon；写工具仍走 `action` 以保持返回形状不变）
pub(super) fn is_read_only(name: &str) -> bool {
    matches!(
        name,
        "get_overview"
            | "get_syslog_status"
            | "get_kafka_status"
            | "get_kafka_consume_status"
            | "get_snmp_status"
            | "get_config"
            | "list_logs"
            | "list_certs"
            | "list_samples"
            | "list_mib"
            | "monitor_current"
            | "monitor_history"
    )
}

pub fn call(name: &str, args: &Value) -> Result<Value, CallError> {
    if super::super::backend::remote_all() && is_read_only(name) {
        let timeout = tool_timeout(name, args);
        return match super::super::backend::get().call(name, args, timeout) {
            Ok(res) if res.ok => {
                if !res.data.is_null() {
                    Ok(res.data)
                } else {
                    Ok(serde_json::from_str::<Value>(&res.message).unwrap_or(Value::Null))
                }
            }
            Ok(res) => Err(CallError::Failed(res.message)),
            Err(e) => Err(CallError::Failed(e)),
        };
    }
    call_local(name, args)
}

pub(super) fn call_local(name: &str, args: &Value) -> Result<Value, CallError> {
    match name {
        // ---------------- 只读 ----------------
        "get_overview" => {
            object(name, args, &[])?;
            Ok(answers::overview())
        }
        "get_syslog_status" => {
            object(name, args, &[])?;
            Ok(answers::syslog_status())
        }
        "get_kafka_status" => {
            object(name, args, &[])?;
            Ok(answers::kafka_status())
        }
        "get_kafka_consume_status" => {
            let o = object(name, args, &["limit"])?;
            let limit = limit(o, 10, 50)?;
            Ok(answers::kafka_consume(limit))
        }
        "get_snmp_status" => {
            object(name, args, &[])?;
            Ok(answers::snmp_status())
        }
        "get_config" => {
            let o = object(name, args, &["section"])?;
            let section = required_choice(o, "section", SECTIONS)?;
            Ok(answers::config_section(&section))
        }
        "list_logs" => {
            let o = object(name, args, &["limit", "level", "contains"])?;
            let limit = limit(o, 30, 200)?;
            let level = choice(o, "level", &["all", "info", "ok", "warn", "error"], "all")?;
            let contains = text(o, "contains")?;
            Ok(answers::logs(limit, &level, contains.as_deref()))
        }
        "list_certs" => {
            let o = object(name, args, &["limit"])?;
            let limit = limit(o, 50, 200)?;
            Ok(answers::certs(limit))
        }
        "list_samples" => {
            let o = object(name, args, &["protocol", "category", "limit"])?;
            let protocol = choice(o, "protocol", &["syslog", "kafka"], "syslog")?;
            let category = text(o, "category")?;
            let limit = limit(o, 30, 60)?;
            Ok(answers::samples(&protocol, category.as_deref(), limit))
        }
        "list_mib" => {
            let o = object(name, args, &["limit", "offset"])?;
            let lim = limit(o, 200, 2000)?;
            let off = match o.and_then(|m| m.get("offset")) {
                None | Some(Value::Null) => 0usize,
                Some(v) => match v.as_u64() {
                    Some(n) if n <= 1_000_000 => n as usize,
                    _ => return Err(CallError::Arguments("`offset` is 0 to 1000000.".into())),
                },
            };
            Ok(answers::mib(lim, off))
        }
        // ---------------- 启停（无参数） ----------------
        "start_syslog" | "stop_syslog" | "start_snmp_agent" | "stop_snmp_agent"
        | "start_snmp_trap" | "stop_snmp_trap" | "start_kafka_produce"
        | "stop_kafka_produce" | "start_kafka_consume" | "stop_kafka_consume"
        | "clear_kafka_consume" => {
            object(name, args, &[])?;
            action(name, json!({}))
        }
        // ---------------- SNMP 查询 ----------------
        "snmp_query" => {
            let o = object(
                name,
                args,
                &[
                    "oid", "op", "targetIp", "targetPort", "community", "version", "timeoutMs",
                    "retries", "maxRows", "v3", "exportPath",
                ],
            )?;
            let oid = required_text(o, "oid")?;
            let op = choice(o, "op", &["get", "getnext", "walk"], "get")?;
            let mut a = json!({ "oid": oid, "op": op });
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            if let Some(ip) = text(o, "targetIp")? {
                a["targetIp"] = json!(ip);
            }
            if let Some(port) = integer(o, "targetPort", 1, 65535)? {
                a["targetPort"] = json!(port);
            }
            if let Some(c) = text(o, "community")? {
                a["community"] = json!(c);
            }
            if let Some(v) = integer(o, "version", 1, 3)? {
                a["version"] = json!(v);
            }
            if let Some(v) = integer(o, "timeoutMs", 100, 60000)? {
                a["timeoutMs"] = json!(v);
            }
            if let Some(v) = integer(o, "retries", 0, 10)? {
                a["retries"] = json!(v);
            }
            if let Some(v) = integer(o, "maxRows", 1, 100000)? {
                a["maxRows"] = json!(v);
            }
            if let Some(v3) = o.and_then(|m| m.get("v3")) {
                if !v3.is_null() {
                    let Some(map) = v3.as_object() else {
                        return Err(CallError::Arguments("`v3` is a JSON object.".into()));
                    };
                    for key in map.keys() {
                        if ![
                            "user",
                            "authProto",
                            "authPass",
                            "privProto",
                            "privPass",
                            "contextName",
                        ]
                        .contains(&key.as_str())
                        {
                            return Err(CallError::Arguments(format!(
                                "v3 takes no argument `{key}`; it takes user, authProto, authPass, privProto, privPass, contextName."
                            )));
                        }
                    }
                    let sub = Some(map);
                    let mut out = json!({});
                    if let Some(v) = text(sub, "user")? {
                        out["user"] = json!(v);
                    }
                    if let Some(v) = opt_choice(sub, "authProto", AUTH_PROTOS)? {
                        out["authProto"] = json!(v);
                    }
                    if let Some(v) = text(sub, "authPass")? {
                        out["authPass"] = json!(v);
                    }
                    if let Some(v) = opt_choice(sub, "privProto", PRIV_PROTOS)? {
                        out["privProto"] = json!(v);
                    }
                    if let Some(v) = text(sub, "privPass")? {
                        out["privPass"] = json!(v);
                    }
                    if let Some(v) = text(sub, "contextName")? {
                        out["contextName"] = json!(v);
                    }
                    a["v3"] = out;
                    match a.get("version").and_then(Value::as_u64) {
                        Some(3) => {}
                        Some(_) => {
                            return Err(CallError::Arguments(
                                "`v3` is only for `version` 3.".into(),
                            ))
                        }
                        None => a["version"] = json!(3),
                    }
                }
            }
            action(name, a)
        }
        // ---------------- 算法探测 ----------------
        "probe_tls" => {
            let o = object(
                name,
                args,
                &["host", "port", "sni", "timeoutMs", "mode", "concurrency", "exportPath"],
            )?;
            let host = required_text(o, "host")?;
            let port = integer(
                o,
                "port",
                ps::PROBE_PORT_MIN as u64,
                ps::PROBE_PORT_MAX as u64,
            )?
            .unwrap_or(ps::PROBE_TLS_PORT_DEFAULT as u64);
            let mut a = json!({ "host": host, "port": port });
            if let Some(sni) = text(o, "sni")? {
                a["sni"] = json!(sni);
            }
            if let Some(t) = integer(
                o,
                "timeoutMs",
                ps::PROBE_TIMEOUT_MS_MIN,
                ps::PROBE_TIMEOUT_MS_MAX,
            )? {
                a["timeoutMs"] = json!(t);
            }
            if let Some(m) = opt_choice(o, "mode", ps::PROBE_MODE_VALUES)? {
                a["mode"] = json!(m);
            }
            if let Some(c) = integer(
                o,
                "concurrency",
                ps::PROBE_CONCURRENCY_MIN,
                ps::PROBE_CONCURRENCY_MAX,
            )? {
                a["concurrency"] = json!(c);
            }
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            action(name, a)
        }
        "probe_ssh" => {
            let o = object(
                name,
                args,
                &["host", "port", "timeoutMs", "mode", "concurrency", "exportPath"],
            )?;
            let host = required_text(o, "host")?;
            let port = integer(
                o,
                "port",
                ps::PROBE_PORT_MIN as u64,
                ps::PROBE_PORT_MAX as u64,
            )?
            .unwrap_or(ps::PROBE_SSH_PORT_DEFAULT as u64);
            let mut a = json!({ "host": host, "port": port });
            if let Some(t) = integer(
                o,
                "timeoutMs",
                ps::PROBE_TIMEOUT_MS_MIN,
                ps::PROBE_TIMEOUT_MS_MAX,
            )? {
                a["timeoutMs"] = json!(t);
            }
            // 与 probe_tls 参数对齐并严格校验；SSH 单连接探测，界面侧接受但忽略（不影响结果）
            if let Some(m) = opt_choice(o, "mode", ps::PROBE_MODE_VALUES)? {
                a["mode"] = json!(m);
            }
            if let Some(c) = integer(
                o,
                "concurrency",
                ps::PROBE_CONCURRENCY_MIN,
                ps::PROBE_CONCURRENCY_MAX,
            )? {
                a["concurrency"] = json!(c);
            }
            if let Some(p) = text(o, "exportPath")? {
                a["exportPath"] = json!(p);
            }
            action(name, a)
        }
        // ---------------- 证书 ----------------
        "generate_cert" => {
            let o = object(
                name,
                args,
                &[
                    "name", "algo", "cn", "org", "ou", "country", "state", "locality", "days",
                    "sanDns", "sanIp", "isCa", "digest", "bits", "symAlgo", "embedSym",
                    "exportP12", "p12Cipher", "p12Password", "dualCert", "enginePath",
                ],
            )?;
            let cert_name = required_text(o, "name")?;
            let algo = choice(o, "algo", GEN_ALGOS, "rsa2048")?;
            let mut a = json!({ "name": cert_name, "algo": algo });
            for key in [
                "cn",
                "org",
                "ou",
                "country",
                "state",
                "locality",
                "sanDns",
                "sanIp",
                "enginePath",
            ] {
                if let Some(v) = text(o, key)? {
                    a[key] = json!(v);
                }
            }
            if let Some(days) = integer(o, "days", 1, 3650)? {
                a["days"] = json!(days);
            }
            if let Some(bits) = integer(o, "bits", 1024, 16384)? {
                if !algo.starts_with("rsa") {
                    return Err(CallError::Arguments(
                        "`bits` is for RSA algorithms only.".into(),
                    ));
                }
                a["bits"] = json!(bits);
            }
            if let Some(v) = opt_choice(o, "digest", GEN_DIGESTS)? {
                a["digest"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "symAlgo", SYM_ALGOS)? {
                a["symAlgo"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "p12Cipher", P12_CIPHERS)? {
                a["p12Cipher"] = json!(v);
            }
            if let Some(v) = text(o, "p12Password")? {
                a["p12Password"] = json!(v);
            }
            for key in ["isCa", "embedSym", "exportP12", "dualCert"] {
                if let Some(v) = boolean(o, key)? {
                    a[key] = json!(v);
                }
            }
            action(name, a)
        }
        "delete_cert" => {
            let o = object(name, args, &["id"])?;
            let id = required_text(o, "id")?;
            action(name, json!({ "id": id }))
        }
        "export_cert" => {
            let o = object(name, args, &["id", "path"])?;
            let id = required_text(o, "id")?;
            let path = required_text(o, "path")?;
            action(name, json!({ "id": id, "path": path }))
        }
        "generate_kem" => {
            let o = object(name, args, &["name", "algo"])?;
            let kem_name = required_text(o, "name")?;
            let algo = choice(o, "algo", KEM_ALGOS, "ml-kem-768")?;
            action(name, json!({ "name": kem_name, "algo": algo }))
        }
        "set_cert_engine" => {
            let o = object(name, args, &["path"])?;
            let mut a = json!({});
            if let Some(p) = text(o, "path")? {
                a["path"] = json!(p);
            }
            action(name, a)
        }
        "export_logs" => {
            let o = object(name, args, &["path", "level", "contains", "limit"])?;
            let path = required_text(o, "path")?;
            let level = choice(o, "level", &["all", "info", "ok", "warn", "error"], "all")?;
            let contains = text(o, "contains")?;
            let limit = limit(o, 300, 1000)?;
            let mut a = json!({ "path": path, "level": level, "limit": limit });
            if let Some(c) = contains {
                a["contains"] = json!(c);
            }
            action(name, a)
        }
        // ---------------- 配置 ----------------
        "patch_config" => {
            let o = object(name, args, &["section", "patch"])?;
            let section = required_choice(o, "section", SECTIONS)?;
            let patch = o
                .and_then(|m| m.get("patch"))
                .cloned()
                .unwrap_or(Value::Null);
            if !patch.is_object() {
                return Err(CallError::Arguments("`patch` is a JSON object.".into()));
            }
            if serde_json::to_string(&patch).map(|t| t.len() > 256 * 1024).unwrap_or(false) {
                return Err(CallError::Arguments(
                    "`patch` is too large (max 262144 bytes).".into(),
                ));
            }
            action(name, json!({ "section": section, "patch": patch }))
        }
        // ---------------- SNMP Agent 的 OID 条目 ----------------
        "random_oids" => {
            let o = object(
                name,
                args,
                &[
                    "prefix",
                    "count",
                    "depthMin",
                    "depthMax",
                    "sequential",
                    "kind",
                    "mode",
                    "min",
                    "max",
                    "replace",
                ],
            )?;
            let mut a = json!({});
            if let Some(v) = text(o, "prefix")? {
                a["prefix"] = json!(v);
            }
            if let Some(v) = integer(o, "count", 1, 1000)? {
                a["count"] = json!(v);
            }
            if let Some(v) = integer(o, "depthMin", 0, 12)? {
                a["depthMin"] = json!(v);
            }
            if let Some(v) = integer(o, "depthMax", 0, 12)? {
                a["depthMax"] = json!(v);
            }
            if let Some(v) = boolean(o, "sequential")? {
                a["sequential"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "kind", OID_KINDS)? {
                a["kind"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "mode", OID_MODES)? {
                a["mode"] = json!(v);
            }
            if let Some(v) = text(o, "min")? {
                a["min"] = json!(v);
            }
            if let Some(v) = text(o, "max")? {
                a["max"] = json!(v);
            }
            if let Some(v) = boolean(o, "replace")? {
                a["replace"] = json!(v);
            }
            action(name, a)
        }
        "import_oids" => {
            let o = object(name, args, &["path", "mib"])?;
            let path = text(o, "path")?;
            let mib = boolean(o, "mib")?.unwrap_or(false);
            if mib && path.is_some() {
                return Err(CallError::Arguments(
                    "`mib` and `path` are mutually exclusive.".into(),
                ));
            }
            if !mib && path.is_none() {
                return Err(CallError::Arguments(
                    "either `path` or `mib: true` is required.".into(),
                ));
            }
            let mut a = json!({});
            if let Some(p) = path {
                a["path"] = json!(p);
            }
            if mib {
                a["mib"] = json!(true);
            }
            action(name, a)
        }
        "export_oids" => {
            let o = object(name, args, &["path"])?;
            let path = required_text(o, "path")?;
            action(name, json!({ "path": path }))
        }
        "upsert_oid" => {
            let o = object(name, args, &["index", "oid", "kind", "mode", "min", "max"])?;
            let mut a = json!({});
            if let Some(v) = integer(o, "index", 0, 100000)? {
                a["index"] = json!(v);
            }
            if let Some(v) = text(o, "oid")? {
                a["oid"] = json!(v);
            }
            if a.get("index").is_none() && a.get("oid").is_none() {
                return Err(CallError::Arguments(
                    "`oid` is required when adding a new entry (no `index`).".into(),
                ));
            }
            if let Some(v) = opt_choice(o, "kind", OID_KINDS)? {
                a["kind"] = json!(v);
            }
            if let Some(v) = opt_choice(o, "mode", OID_MODES)? {
                a["mode"] = json!(v);
            }
            if let Some(v) = text(o, "min")? {
                a["min"] = json!(v);
            }
            if let Some(v) = text(o, "max")? {
                a["max"] = json!(v);
            }
            action(name, a)
        }
        "delete_oid" => {
            let o = object(name, args, &["index", "oid"])?;
            let index = integer(o, "index", 0, 100000)?;
            let oid = text(o, "oid")?;
            match (&index, &oid) {
                (None, None) => {
                    return Err(CallError::Arguments(
                        "either `index` or `oid` is required.".into(),
                    ))
                }
                (Some(_), Some(_)) => {
                    return Err(CallError::Arguments(
                        "`index` and `oid` are mutually exclusive.".into(),
                    ))
                }
                _ => {}
            }
            let mut a = json!({});
            if let Some(v) = index {
                a["index"] = json!(v);
            }
            if let Some(v) = oid {
                a["oid"] = json!(v);
            }
            action(name, a)
        }
        "clear_oids" => {
            object(name, args, &[])?;
            action(name, json!({}))
        }
        // ---------------- 持续监控（仅 Linux 无头版，只读） ----------------
        #[cfg(feature = "headless")]
        "monitor_current" => {
            let o = object(name, args, &["wait_ms"])?;
            if let Some(w) = integer(o, "wait_ms", 0, 2000)? {
                if w > 0 {
                    let _ = crate::monitor::wait_next_sample(w);
                }
            }
            Ok(crate::monitor::current_json())
        }
        #[cfg(feature = "headless")]
        "monitor_history" => {
            let o = object(name, args, &["minutes", "interval_secs", "metric"])?;
            let minutes = integer(o, "minutes", 1, 1440)?.unwrap_or(15);
            let interval_secs = integer(o, "interval_secs", 1, 3600)?.unwrap_or(5);
            let metric = choice(o, "metric", &["cpu", "mem", "disk", "net"], "cpu")?;
            Ok(crate::monitor::history_json(minutes, interval_secs, &metric))
        }
        _ => Err(CallError::Unknown),
    }
}
