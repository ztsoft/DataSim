use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::core::util;

use super::super::{help::*, output::*, parse::*, runtime::*};

// ---------------------------------------------------------------------------
// syslog
// ---------------------------------------------------------------------------

pub(crate) fn cmd_syslog(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（start / stop / status / send）");
        eprint!("{}", help_syslog());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "start" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "start_syslog", json!({}))
        }
        "stop" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "stop_syslog", json!({}))
        }
        "status" => syslog_status_cmd(rest),
        "send" => syslog_send(rest),
        other => {
            eprintln!("✗ 未知的 syslog 子操作：{other}");
            eprint!("{}", help_syslog());
            1
        }
    }
}

pub(crate) fn syslog_status_cmd(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "syslog status 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    host_ready();
    let v = match read_tool("get_syslog_status", &json!({})) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!("{}", syslog_status_text(&v));
    0
}

pub(crate) fn syslog_status_text(v: &Value) -> String {
    let running = v.get("running").and_then(Value::as_bool).unwrap_or(false);
    let c = v.get("config").cloned().unwrap_or(Value::Null);
    let mut out = String::new();
    out.push_str(&format!(
        "Syslog 发送：{}\n",
        if running { "运行中" } else { "已停止" }
    ));
    out.push_str(&format!(
        "配置：{} → {}:{}（源 {}）· {} 条/秒 · 连接 {} · 持续 {} 秒 · 总条数上限 {}\n",
        scalar_text(&c["transport"]),
        scalar_text(&c["targetIp"]),
        scalar_text(&c["targetPort"]),
        scalar_text(&c["sourceIp"]),
        util::fmt_eps(c["rateEps"].as_f64().unwrap_or(0.0)),
        scalar_text(&c["connections"]),
        scalar_text(&c["durationSeconds"]),
        scalar_text(&c["totalLimit"]),
    ));
    out.push_str(&format!(
        "封装：主机名 {} · 应用 {} · severity {} · facility {}\n",
        scalar_text(&c["hostname"]),
        scalar_text(&c["app"]),
        scalar_text(&c["severity"]),
        scalar_text(&c["facility"]),
    ));
    out.push_str(&format!(
        "模板：{}\n",
        truncate_chars(&scalar_text(&c["template"]), 120)
    ));
    out.push_str(&format!(
        "统计：{}",
        fmt_task(v.get("stats").unwrap_or(&Value::Null))
    ));
    out
}

pub(crate) fn syslog_send(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["target", "port", "transport", "eps", "count", "duration", "body-file"], &["save", "follow"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "syslog send 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    // ---- 组装 patch（字段名与 data/config/syslog.json 一致）----
    let mut patch = Map::new();
    if let Some(t) = p.value("target") {
        patch.insert("target_ip".into(), json!(t));
    }
    match opt_u16(&p, "port") {
        Ok(Some(port)) => {
            patch.insert("target_port".into(), json!(port));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    if let Some(tr) = p.value("transport") {
        let t = tr.to_ascii_lowercase();
        if !["udp", "tcp", "tls", "tlcp"].contains(&t.as_str()) {
            return bad(&format!(
                "--transport 只能是 udp / tcp / tls / tlcp：{tr}"
            ));
        }
        patch.insert("transport".into(), json!(t));
    }
    match opt_f64(&p, "eps") {
        Ok(Some(eps)) => {
            if !(eps.is_finite() && eps > 0.0) {
                return bad("--eps 必须是大于 0 的数字");
            }
            patch.insert("eps".into(), json!(eps));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    let count: Option<u64> = match opt_u64(&p, "count") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    if let Some(n) = count {
        if n == 0 {
            return bad("--count 必须大于 0（不限条数用 --duration）");
        }
        patch.insert("total_limit".into(), json!(n));
    }
    let duration: Option<u64> = match p.value("duration") {
        Some(raw) => match parse_duration_secs(raw) {
            Ok(d) => Some(d),
            Err(e) => return bad(&e),
        },
        None => None,
    };
    if let Some(d) = duration {
        patch.insert("duration_secs".into(), json!(d));
    }
    if let Some(f) = p.value("body-file") {
        patch.insert("body_source".into(), json!("File"));
        patch.insert("log_file".into(), json!(f));
    }
    if patch.is_empty() {
        return bad(
            "syslog send 至少需要一个参数（--target / --port / --transport / --eps / --count / --duration / --body-file）；只按现有配置启动请用 `datasim syslog start`",
        );
    }
    let save = p.flag("save");
    let follow = p.flag("follow");

    // ---- 1) 备份 data/config/syslog.json 原字节 ----
    let cfg_path = util::config_path("syslog.json");
    let backup: Option<Vec<u8>> = std::fs::read(&cfg_path).ok();

    // ---- 2) patch_config ----
    if let Err(code) = write_tool(
        "patch_config",
        &json!({ "section": "syslog", "patch": Value::Object(patch) }),
    ) {
        return code; // patch 失败：配置未被保存，无需恢复
    }

    // 之后任何失败都要恢复配置
    let restore = |explicit: bool| -> Option<String> {
        if save && !explicit {
            return None;
        }
        match &backup {
            Some(bytes) => match std::fs::write(&cfg_path, bytes) {
                Ok(_) => None,
                Err(e) => Some(format!("恢复 syslog.json 失败：{e}")),
            },
            None => match std::fs::remove_file(&cfg_path) {
                Ok(_) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => Some(format!("删除临时写入的 syslog.json 失败：{e}")),
            },
        }
    };

    // ---- 3) start_syslog ----
    let started = match write_tool("start_syslog", &json!({})) {
        Ok(v) => v,
        Err(code) => {
            if let Some(w) = restore(false) {
                eprintln!("  {w}");
            }
            return code;
        }
    };
    let start_msg = started
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("Syslog 发送已启动")
        .to_string();
    if !ctx.json {
        out_ok(&ctx, &start_msg);
    }

    // ---- 4) 等到量 / 到时 ----
    let mut sent = 0u64;
    let mut failed = 0u64;
    let mut bytes = 0u64;
    let mut reached = true;
    if count.is_some() || duration.is_some() {
        let started_at = Instant::now();
        // 读取启动后的配置速率，用于估算等待上限
        let eps_eff = match read_tool("get_syslog_status", &json!({})) {
            Ok(st) => st
                .pointer("/config/rateEps")
                .and_then(Value::as_f64)
                .unwrap_or(0.0),
            Err(_) => 0.0,
        };
        let mut deadline_secs: u64 = 3600;
        if let Some(d) = duration {
            deadline_secs = deadline_secs.min(d.saturating_add(15));
        }
        if let Some(n) = count {
            let expect = if eps_eff > 0.0 {
                (n as f64 / eps_eff).ceil() as u64 * 2 + 15
            } else {
                60
            };
            deadline_secs = deadline_secs.min(expect.clamp(20, 3600));
        }
        let deadline = started_at + Duration::from_secs(deadline_secs);
        let mut next_report = started_at + Duration::from_secs(1);
        loop {
            let last_running: bool;
            match read_tool("get_syslog_status", &json!({})) {
                Ok(st) => {
                    sent = st.pointer("/stats/sent").and_then(Value::as_u64).unwrap_or(0);
                    failed = st
                        .pointer("/stats/failed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    bytes = st
                        .pointer("/stats/bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    last_running = st.get("running").and_then(Value::as_bool).unwrap_or(false);
                }
                Err(code) => {
                    if let Some(w) = restore(false) {
                        eprintln!("  {w}");
                    }
                    return code;
                }
            }
            let now = Instant::now();
            if follow && now >= next_report && !ctx.json {
                match (count, duration) {
                    (Some(n), _) => println!("  已发 {sent} / {n} 条…"),
                    (None, Some(d)) => println!(
                        "  已发 {sent} 条 · 已运行 {:.0} / {d} 秒…",
                        started_at.elapsed().as_secs_f64()
                    ),
                    _ => println!("  已发 {sent} 条…"),
                }
                flush_out();
                next_report = now + Duration::from_secs(1);
            }
            if let Some(n) = count {
                if sent >= n {
                    break;
                }
            }
            if let Some(d) = duration {
                if started_at.elapsed() >= Duration::from_secs(d) {
                    break;
                }
            }
            // 任务自己停了（达到上限 / 出错）：运行快照 1 秒才写一次盘，
            // 因此启动后 1.5 秒内的「未运行」可能是旧快照，过了宽限期才据此收尾
            if !last_running && started_at.elapsed() >= Duration::from_millis(1500) {
                break;
            }
            if now >= deadline {
                reached = false;
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if let Some(n) = count {
            if sent < n {
                reached = false;
            }
        }
        if !reached && !ctx.json {
            eprintln!(
                "✗ 等待上限到达：已发 {sent} 条{}",
                count
                    .map(|n| format!("，目标 {n} 条"))
                    .unwrap_or_default()
            );
        }
    }

    // ---- 5) stop_syslog ----
    // 达到 --count / --duration 时任务可能已自行停止（此时 stop 只会回「未在发送」），
    // 因此这里只保证停止动作发生，总结文案用本次统计自行拼装
    let stop_msg = match write_tool("stop_syslog", &json!({})) {
        Ok(v) => v
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Syslog 已停止")
            .to_string(),
        Err(_) => "Syslog 已停止（未取得停止结果）".to_string(),
    };

    // ---- 6) 未 --save 时恢复原字节 ----
    let restore_err = if save { None } else { restore(true) };
    if let Some(w) = &restore_err {
        eprintln!("  {w}");
    }

    let restore_note = if save {
        "配置已保存（--save）"
    } else if restore_err.is_some() {
        "配置恢复失败"
    } else {
        "配置已恢复原样"
    };
    let stop_note = if stop_msg.contains("未在发送") {
        String::new()
    } else {
        format!("；{stop_msg}")
    };
    let summary = if count.is_some() || duration.is_some() {
        format!(
            "Syslog 发送结束：已发 {sent} 条（失败 {failed}，{}）{stop_note}；{restore_note}",
            util::fmt_bytes(bytes)
        )
    } else {
        let tail = if local_mode() {
            "（--local 进程内执行：进程退出后发送任务停止）"
        } else {
            "（daemon 模式：发送任务继续在 daemon 中运行）"
        };
        format!("{start_msg}；{restore_note}{tail}")
    };
    if ctx.json {
        print_json(&json!({
            "ok": reached,
            "message": summary,
            "data": {
                "sent": sent,
                "failed": failed,
                "bytes": bytes,
                "saved": save,
                "restored": !save && restore_err.is_none(),
                "reached": reached,
            }
        }));
    } else if count.is_some() || duration.is_some() {
        println!("✓ {summary}");
    } else if !ctx.quiet {
        if local_mode() {
            println!("  （未指定 --count / --duration：不等待，进程退出后任务随之停止）");
        } else {
            println!("  （未指定 --count / --duration：不等待，发送任务由 daemon 继续运行）");
        }
    }
    if reached && restore_err.is_none() {
        0
    } else {
        2
    }
}
