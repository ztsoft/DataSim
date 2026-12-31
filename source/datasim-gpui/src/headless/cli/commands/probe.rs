
use serde_json::{json, Map, Value};

use crate::core::param_specs as ps;

use super::super::{ help::*, output::*, parse::* };

// ---------------------------------------------------------------------------
// probe
// ---------------------------------------------------------------------------

pub(crate) fn cmd_probe(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（tls / ssh）");
        eprint!("{}", help_probe());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "tls" => probe_cmd(rest, "tls"),
        "ssh" => probe_cmd(rest, "ssh"),
        other => {
            eprintln!("✗ 未知的 probe 子操作：{other}");
            eprint!("{}", help_probe());
            1
        }
    }
}

/// 把 `host:port` 拆开：支持 IPv6 字面量 `[::1]:443`；无端口时用 `default_port`
pub(crate) fn split_target(raw: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("--target 不能为空".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = match tail.strip_prefix(':') {
                Some(p) if !p.is_empty() => p
                    .parse::<u16>()
                    .map_err(|_| format!("--target 里的端口无效：{p}"))?,
                _ => default_port,
            };
            return Ok((host.to_string(), port));
        }
        return Err(format!("--target 格式不对：{s}（IPv6 请写成 [::1]:443）"));
    }
    // 只有一个冒号时才按 host:port 解析（避免把裸 IPv6 拆坏）
    if s.matches(':').count() == 1 {
        if let Some((host, port)) = s.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                let p: u16 = port
                    .parse()
                    .map_err(|_| format!("--target 里的端口无效：{port}"))?;
                return Ok((host.to_string(), p));
            }
        }
    }
    Ok((s.to_string(), default_port))
}

pub(crate) fn probe_cmd(args: &[String], kind: &str) -> i32 {
    let (p, ctx) = match prep_checked(
        args,
        &[],
        &["target", "port", "sni", "timeout-ms", "mode", "concurrency", "export"],
        &[],
    ) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("probe {kind} 不接受位置参数：{}", p.pos.join(" ")));
    }
    let Some(target) = p.value("target") else {
        return bad("需要 --target <host:port>");
    };
    let default_port: u16 = if kind == "tls" {
        ps::PROBE_TLS_PORT_DEFAULT
    } else {
        ps::PROBE_SSH_PORT_DEFAULT
    };
    let (host, mut port) = match split_target(target, default_port) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    match opt_u16(&p, "port") {
        Ok(Some(x)) => port = x,
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if !(ps::PROBE_PORT_MIN..=ps::PROBE_PORT_MAX).contains(&port) {
        return bad(&format!(
            "端口需在 {}~{} 之间：{port}",
            ps::PROBE_PORT_MIN,
            ps::PROBE_PORT_MAX
        ));
    }
    let mut a = Map::new();
    a.insert("host".into(), json!(host));
    a.insert("port".into(), json!(port));
    if kind == "tls" {
        if let Some(sni) = p.value("sni") {
            a.insert("sni".into(), json!(sni));
        }
    } else if p.value("sni").is_some() {
        if !ctx.quiet {
            println!("  提示：probe ssh 没有 SNI 参数，--sni 已忽略");
        }
    }
    match opt_u64(&p, "timeout-ms") {
        Ok(Some(t)) if (ps::PROBE_TIMEOUT_MS_MIN..=ps::PROBE_TIMEOUT_MS_MAX).contains(&t) => {
            a.insert("timeoutMs".into(), json!(t));
        }
        Ok(Some(t)) => {
            return bad(&format!(
                "--timeout-ms 需在 {}~{} 之间：{t}",
                ps::PROBE_TIMEOUT_MS_MIN,
                ps::PROBE_TIMEOUT_MS_MAX
            ))
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if let Some(raw) = p.value("mode") {
        let m = raw.trim();
        if !ps::PROBE_MODE_VALUES.contains(&m) {
            return bad(&format!(
                "--mode 只能是 {} 或 {}：{raw}",
                ps::PROBE_MODE_FULL,
                ps::PROBE_MODE_STANDARD
            ));
        }
        a.insert("mode".into(), json!(m));
    }
    match opt_u64(&p, "concurrency") {
        Ok(Some(n)) if (ps::PROBE_CONCURRENCY_MIN..=ps::PROBE_CONCURRENCY_MAX).contains(&n) => {
            a.insert("concurrency".into(), json!(n));
        }
        Ok(Some(n)) => {
            return bad(&format!(
                "--concurrency 需在 {}~{} 之间：{n}",
                ps::PROBE_CONCURRENCY_MIN,
                ps::PROBE_CONCURRENCY_MAX
            ))
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if let Some(path) = p.value("export") {
        a.insert("exportPath".into(), json!(path));
    }
    let tool = if kind == "tls" { "probe_tls" } else { "probe_ssh" };
    let v = match write_tool(tool, &Value::Object(a)) {
        Ok(v) => v,
        Err(code) => return code,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    if !ctx.quiet {
        out_ok(
            &ctx,
            v.get("message").and_then(Value::as_str).unwrap_or("探测完成"),
        );
    }
    let data = v.get("data").cloned().unwrap_or(Value::Null);
    let verdict = data.get("verdict").cloned().unwrap_or(Value::Null);
    if !verdict.is_null() {
        let gaps = verdict
            .get("gaps")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let passes = verdict
            .get("passes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        println!("标准：{}", scalar_text(&verdict["standard"]));
        println!(
            "结论：{}（通过 {} 项 / 差距 {} 项）",
            scalar_text(&verdict["conclusion"]),
            passes.len(),
            gaps.len(),
        );
        if !gaps.is_empty() {
            println!("差距项：");
            for g in &gaps {
                println!("  - {}", scalar_text(g));
            }
        }
        println!("（完整测评项对照与实测证据见 --json 或 --export <file.csv>）");
    }
    if let Some(exported) = data.get("exported").and_then(Value::as_str) {
        if !ctx.quiet {
            println!("已导出 CSV：{exported}");
        }
    }
    0
}
