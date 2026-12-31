use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::core::util;

use super::super::{help::*, output::*, parse::*, runtime::*};

// ---------------------------------------------------------------------------
// snmp
// ---------------------------------------------------------------------------

pub(crate) fn cmd_snmp(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（agent / trap / get / walk）");
        eprint!("{}", help_snmp());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "agent" => snmp_agent(rest),
        "trap" => snmp_trap(rest),
        "get" => snmp_query_cmd(rest, "get"),
        "walk" => snmp_query_cmd(rest, "walk"),
        other => {
            eprintln!("✗ 未知的 snmp 子操作：{other}");
            eprint!("{}", help_snmp());
            1
        }
    }
}

pub(crate) fn snmp_agent(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（start / stop / status）");
        eprint!("{}", help_snmp());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "start" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "start_snmp_agent", json!({}))
        }
        "stop" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "stop_snmp_agent", json!({}))
        }
        "status" => {
            let (p, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            if !p.pos.is_empty() {
                return bad("snmp agent status 不接受位置参数");
            }
            host_ready();
            let v = match read_tool("get_snmp_status", &json!({})) {
                Ok(v) => v,
                Err(c) => return c,
            };
            if ctx.json {
                print_json(&v);
                return 0;
            }
            println!("{}", snmp_status_text(&v));
            0
        }
        other => {
            eprintln!("✗ 未知的 snmp agent 子操作：{other}");
            eprint!("{}", help_snmp());
            1
        }
    }
}

pub(crate) fn snmp_status_text(v: &Value) -> String {
    let a = v.get("agent").cloned().unwrap_or(Value::Null);
    let t = v.get("trap").cloned().unwrap_or(Value::Null);
    let mut out = String::new();
    out.push_str(&format!(
        "SNMP Agent：{} · 监听 {}:{} · v{} · OID 条目 {} · USM 用户 {}\n",
        if a["running"].as_bool().unwrap_or(false) {
            "运行中"
        } else {
            "已停止"
        },
        scalar_text(&a["bindIp"]),
        scalar_text(&a["port"]),
        scalar_text(&a["version"]),
        scalar_text(&a["oidEntries"]),
        scalar_text(&a["v3Users"]),
    ));
    out.push_str(&format!(
        "  统计：{}\n",
        fmt_task(a.get("stats").unwrap_or(&Value::Null))
    ));
    out.push_str(&format!(
        "SNMP Trap：{} · → {}:{} · v{} · 间隔 {} ms · 条数 {} · Inform {} · varbind {} · trapOid {}\n",
        if t["running"].as_bool().unwrap_or(false) {
            "运行中"
        } else {
            "已停止"
        },
        scalar_text(&t["targetIp"]),
        scalar_text(&t["targetPort"]),
        scalar_text(&t["version"]),
        scalar_text(&t["intervalMs"]),
        scalar_text(&t["count"]),
        if t["sendInform"].as_bool().unwrap_or(false) {
            "是"
        } else {
            "否"
        },
        scalar_text(&t["varbinds"]),
        scalar_text(&t["trapOid"]),
    ));
    out.push_str(&format!(
        "  统计：{}",
        fmt_task(t.get("stats").unwrap_or(&Value::Null))
    ));
    out
}

/// `--version`：`1` / `2c` / `2` / `3` → SNMP 版本号
pub(crate) fn parse_snmp_version(raw: &str) -> Result<u64, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "v1" => Ok(1),
        "2" | "2c" | "v2" | "v2c" => Ok(2),
        "3" | "v3" => Ok(3),
        other => Err(format!("--version 只能是 1 / 2c / 3：{other}")),
    }
}

pub(crate) fn snmp_trap(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（send）");
        eprint!("{}", help_snmp());
        return 1;
    };
    let rest = &args[1..];
    if sub != "send" {
        eprintln!("✗ 未知的 snmp trap 子操作：{sub}（仅支持 send）");
        eprint!("{}", help_snmp());
        return 1;
    }
    let (p, ctx) = match prep_checked(rest, &[], &["target", "port", "version", "community", "count", "interval-ms"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "snmp trap send 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    let Some(target) = p.value("target") else {
        return bad("需要 --target <IP>（trap 目标地址）");
    };
    let mut patch = Map::new();
    patch.insert("target_ip".into(), json!(target));
    match opt_u16(&p, "port") {
        Ok(Some(port)) => {
            patch.insert("target_port".into(), json!(port));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if let Some(v) = p.value("version") {
        match parse_snmp_version(v) {
            Ok(n) => {
                patch.insert("version".into(), json!(n));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(c) = p.value("community") {
        match resolve_secret(c) {
            Ok(s) => {
                patch.insert("community".into(), json!(s));
            }
            Err(e) => return bad(&e),
        }
    }
    let count: u64 = match opt_u64(&p, "count") {
        Ok(Some(n)) => {
            if n == 0 {
                return bad("--count 必须大于 0");
            }
            n
        }
        Ok(None) => 1,
        Err(e) => return bad(&e),
    };
    patch.insert("count".into(), json!(count));
    let interval_ms: Option<u64> = match opt_u64(&p, "interval-ms") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    if let Some(ms) = interval_ms {
        if ms == 0 {
            return bad("--interval-ms 必须大于 0");
        }
        patch.insert("interval_ms".into(), json!(ms));
    }

    // 1) patch_config(snmp_trap) —— 不恢复（目标/团体名是用户显式配置，可持久）
    if let Err(code) = write_tool(
        "patch_config",
        &json!({ "section": "snmp_trap", "patch": Value::Object(patch) }),
    ) {
        return code;
    }
    // 2) start_snmp_trap
    if let Err(code) = write_tool("start_snmp_trap", &json!({})) {
        return code;
    }
    if !ctx.json {
        out_ok(
            &ctx,
            &format!("SNMP Trap 发送已启动 → {target}（目标 {count} 条）"),
        );
    }
    // 3) 轮询直到 sent >= count
    let interval_eff = interval_ms.unwrap_or(1000);
    let wait_ms = interval_eff
        .saturating_mul(count)
        .saturating_add(10_000)
        .clamp(15_000, 600_000);
    let started_at = Instant::now();
    let deadline = started_at + Duration::from_millis(wait_ms);
    // 运行快照 1 秒才写一次盘：启动后 1.5 秒内的「未运行」可能是旧快照，不能据此收尾
    let grace = Duration::from_millis(1500);
    // 轮询到 sent >= count / 任务已停 / 等待上限（任一时退出并带出最后一次统计）
    let (sent, failed, target_ip, target_port): (u64, u64, String, u32) = loop {
        let st = match read_tool("get_snmp_status", &json!({})) {
            Ok(st) => st,
            Err(code) => return code,
        };
        let t = st.get("trap").cloned().unwrap_or(Value::Null);
        let sent = t
            .pointer("/stats/sent")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let failed = t
            .pointer("/stats/failed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let ip = t
            .get("targetIp")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| target.to_string());
        let port = t
            .get("targetPort")
            .and_then(Value::as_u64)
            .map(|p| p as u32)
            .unwrap_or(162u32);
        let running = t.get("running").and_then(Value::as_bool).unwrap_or(false);
        // 达到目标条数，或过了启动宽限期后任务已停（达到条数 / 出错），或等待上限到
        let stopped = !running && started_at.elapsed() >= grace;
        if sent >= count || stopped || Instant::now() >= deadline {
            break (sent, failed, ip, port);
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    // 4) stop_snmp_trap（已达条数时任务可能已自行结束，这里保证停止并回收）
    let _ = write_tool("stop_snmp_trap", &json!({}));

    let reached = sent >= count;
    let summary = if reached {
        format!("SNMP Trap 已发送 {sent} 条 → {target_ip}:{target_port}（失败 {failed}）")
    } else {
        format!(
            "SNMP Trap 未达目标：已发 {sent} / {count} 条 → {target_ip}:{target_port}（失败 {failed}）"
        )
    };
    if ctx.json {
        print_json(&json!({
            "ok": reached,
            "message": summary,
            "data": { "sent": sent, "failed": failed, "target": target_ip, "port": target_port, "count": count }
        }));
        return if reached { 0 } else { 2 };
    }
    if reached {
        out_ok(&ctx, &summary);
        0
    } else {
        out_err(2, &summary)
    }
}

/// 把 `--auth` 的常见写法映射到 tools.rs 的 `v3.authProto` 枚举值
pub(crate) fn parse_auth_proto(raw: &str) -> Result<String, String> {
    let v = match raw.trim().to_ascii_lowercase().as_str() {
        "md5" => "md5",
        "sha" | "sha1" => "sha1",
        "sha224" => "sha224",
        "sha256" => "sha256",
        "sha384" => "sha384",
        "sha512" => "sha512",
        other => {
            return Err(format!(
                "--auth 只能是 MD5 / SHA / SHA1 / SHA224 / SHA256 / SHA384 / SHA512：{other}"
            ))
        }
    };
    Ok(v.to_string())
}

/// 把 `--priv` 的常见写法映射到 tools.rs 的 `v3.privProto` 枚举值
pub(crate) fn parse_priv_proto(raw: &str) -> Result<String, String> {
    let v = match raw.trim().to_ascii_lowercase().as_str() {
        "none" => "none",
        "des" => "des",
        "aes" | "aes128" => "aes128",
        "aes192" => "aes192",
        "aes256" => "aes256",
        other => {
            return Err(format!(
                "--priv 只能是 NONE / DES / AES / AES128 / AES192 / AES256：{other}"
            ))
        }
    };
    Ok(v.to_string())
}

pub(crate) fn snmp_query_cmd(args: &[String], sub: &str) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["oid", "op", "target", "port", "community", "version", "v3-user", "auth", "auth-pass", "priv", "priv-pass", "context", "timeout-ms", "retries", "max-rows", "format", "csv"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("snmp {sub} 不接受位置参数：{}", p.pos.join(" ")));
    }
    let Some(oid) = p.value("oid") else {
        return bad("需要 --oid <OID>（GET 可用逗号分隔多个）");
    };
    let Some(target) = p.value("target") else {
        return bad("需要 --target <IP>");
    };
    // op：显式 --op 优先，否则 get→get、walk→walk
    let op = p
        .value("op")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| sub.to_string());
    if !["get", "getnext", "walk"].contains(&op.as_str()) {
        return bad(&format!("--op 只能是 get / getnext / walk：{op}"));
    }
    let format = p.value("format").unwrap_or("table").to_string();
    if !["table", "json", "csv", "raw"].contains(&format.as_str()) {
        return bad(&format!(
            "--format 只能是 table / json / csv / raw：{format}"
        ));
    }

    let mut a = Map::new();
    a.insert("oid".into(), json!(oid));
    a.insert("op".into(), json!(op));
    a.insert("targetIp".into(), json!(target));
    match opt_u16(&p, "port") {
        Ok(Some(port)) => {
            a.insert("targetPort".into(), json!(port));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if let Some(c) = p.value("community") {
        match resolve_secret(c) {
            Ok(s) => {
                a.insert("community".into(), json!(s));
            }
            Err(e) => return bad(&e),
        }
    }
    let version: Option<u64> = match p.value("version") {
        Some(v) => match parse_snmp_version(v) {
            Ok(n) => Some(n),
            Err(e) => return bad(&e),
        },
        None => None,
    };
    // v3 参数
    let mut v3 = Map::new();
    if let Some(u) = p.value("v3-user") {
        v3.insert("user".into(), json!(u));
    }
    if let Some(x) = p.value("auth") {
        match parse_auth_proto(x) {
            Ok(v) => {
                v3.insert("authProto".into(), json!(v));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(x) = p.value("auth-pass") {
        match resolve_secret(x) {
            Ok(v) => {
                v3.insert("authPass".into(), json!(v));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(x) = p.value("priv") {
        match parse_priv_proto(x) {
            Ok(v) => {
                v3.insert("privProto".into(), json!(v));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(x) = p.value("priv-pass") {
        match resolve_secret(x) {
            Ok(v) => {
                v3.insert("privPass".into(), json!(v));
            }
            Err(e) => return bad(&e),
        }
    }
    if let Some(x) = p.value("context") {
        v3.insert("contextName".into(), json!(x));
    }
    if !v3.is_empty() {
        // 传 v3 时 version 自动取 3（tools.rs 的规则）；显式给了非 3 的 version 由 tools 报参数错
        if let Some(v) = version {
            a.insert("version".into(), json!(v));
        }
        a.insert("v3".into(), Value::Object(v3));
    } else if let Some(v) = version {
        a.insert("version".into(), json!(v));
    }
    match opt_u64(&p, "timeout-ms") {
        Ok(Some(t)) => {
            a.insert("timeoutMs".into(), json!(t));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    match opt_u64(&p, "retries") {
        Ok(Some(r)) => {
            a.insert("retries".into(), json!(r));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    // walk 默认传 maxRows（引擎侧默认 500；CLI 默认 200 与结果展示上限一致）
    let max_rows = match opt_u64(&p, "max-rows") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    let max_rows = max_rows.or(if op == "walk" { Some(200) } else { None });
    if let Some(m) = max_rows {
        a.insert("maxRows".into(), json!(m));
    }
    if let Some(csv) = p.value("csv") {
        a.insert("exportPath".into(), json!(csv));
    }

    let v = match write_tool("snmp_query", &Value::Object(a)) {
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
            v.get("message").and_then(Value::as_str).unwrap_or("查询完成"),
        );
    }
    let data = v.get("data").cloned().unwrap_or(Value::Null);
    let rows = data
        .get("rows")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let returned = data
        .get("returned")
        .and_then(Value::as_u64)
        .unwrap_or(rows.len() as u64);
    match format.as_str() {
        "json" => print_json(&data),
        "csv" => {
            println!("OID,类型,值,耗时(ms),备注");
            for r in &rows {
                println!(
                    "\"{}\",\"{}\",\"{}\",{},\"{}\"",
                    util::csv_escape(&scalar_text(&r["oid"])),
                    util::csv_escape(&scalar_text(&r["type"])),
                    util::csv_escape(&scalar_text(&r["value"])),
                    scalar_text(&r["elapsedMs"]),
                    util::csv_escape(&scalar_text(&r["note"])),
                );
            }
        }
        "raw" => {
            for r in &rows {
                let note = r["note"].as_str().unwrap_or("");
                if note.is_empty() {
                    println!("{} = {}", scalar_text(&r["oid"]), scalar_text(&r["value"]));
                } else {
                    println!(
                        "{} = {}  # {}",
                        scalar_text(&r["oid"]),
                        scalar_text(&r["value"]),
                        note
                    );
                }
            }
        }
        _ => {
            if rows.is_empty() {
                if !ctx.quiet {
                    println!("（没有结果行）");
                }
            } else {
                let table_rows: Vec<Vec<String>> = rows
                    .iter()
                    .map(|r| {
                        vec![
                            scalar_text(&r["oid"]),
                            scalar_text(&r["type"]),
                            scalar_text(&r["value"]),
                            scalar_text(&r["elapsedMs"]),
                            scalar_text(&r["note"]),
                        ]
                    })
                    .collect();
                print!(
                    "{}",
                    table(&["OID", "类型", "值", "耗时(ms)", "备注"], &table_rows)
                );
            }
        }
    }
    if returned > rows.len() as u64 {
        println!(
            "（结果共 {returned} 行，仅显示前 {} 行；完整结果请用 --csv <file> 导出）",
            rows.len()
        );
    }
    if let Some(exported) = data.get("exported").and_then(Value::as_str) {
        if !ctx.quiet {
            println!("已导出 CSV：{exported}");
        }
    }
    0
}
