use std::time::{ Duration };

use serde_json::{json, Map, Value};


use super::super::{help::*, output::*, parse::*, runtime::*};

// ---------------------------------------------------------------------------
// monitor
// ---------------------------------------------------------------------------

pub(crate) fn cmd_monitor(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（show / history / export / alerts）");
        eprint!("{}", help_monitor());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "show" => monitor_show(rest),
        "history" => monitor_history(rest),
        "export" => monitor_export(rest),
        "alerts" => monitor_alerts(rest),
        other => {
            eprintln!("✗ 未知的 monitor 子操作：{other}");
            eprint!("{}", help_monitor());
            1
        }
    }
}

/// 指标名：cpu / mem / disk / net
pub(crate) fn check_metric(raw: &str) -> Result<String, String> {
    let m = raw.trim().to_ascii_lowercase();
    if ["cpu", "mem", "disk", "net"].contains(&m.as_str()) {
        Ok(m)
    } else {
        Err(format!("--metric 只能是 cpu / mem / disk / net：{raw}"))
    }
}

/// 当前监控快照：daemon 模式 `GET /api/v1/monitor/current`，`--local` 读进程内引擎
pub(crate) fn monitor_current_data() -> Result<Value, i32> {
    if local_mode() {
        return Ok(crate::monitor::current_json());
    }
    rest_json("GET", "/api/v1/monitor/current", None)
}

/// 监控历史分桶：daemon 模式 `GET /api/v1/monitor/history?minutes=&interval=&metric=`，
/// `--local` 读进程内引擎
pub(crate) fn monitor_history_data(minutes: u64, interval: u64, metric: &str) -> Result<Value, i32> {
    if local_mode() {
        return Ok(crate::monitor::history_json(minutes, interval, metric));
    }
    rest_json(
        "GET",
        &format!("/api/v1/monitor/history?minutes={minutes}&interval={interval}&metric={metric}"),
        None,
    )
}

pub(crate) fn monitor_show(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["interval"], &["watch"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("monitor show 不接受位置参数");
    }
    let watch = p.flag("watch");
    let interval_secs: u64 = match opt_u64(&p, "interval") {
        Ok(Some(n)) => {
            if n == 0 {
                return bad("--interval 必须大于 0（秒）");
            }
            n
        }
        Ok(None) => 1,
        Err(e) => return bad(&e),
    };
    monitor_ready();
    if watch {
        loop {
            let v = match monitor_current_data() {
                Ok(v) => v,
                Err(c) => return c,
            };
            if ctx.json {
                println!("{v}");
            } else {
                // 清屏 + 光标归位后重绘
                print!("\x1b[2J\x1b[H");
                println!("{}", crate::monitor::report::format_current_text(&v));
            }
            flush_out();
            std::thread::sleep(Duration::from_secs(interval_secs));
        }
    }
    let v = match monitor_current_data() {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!("{}", crate::monitor::report::format_current_text(&v));
    0
}

pub(crate) fn monitor_history(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["minutes", "interval", "metric"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("monitor history 不接受位置参数");
    }
    let minutes = match opt_u64(&p, "minutes") {
        Ok(Some(n)) => n,
        Ok(None) => 15,
        Err(e) => return bad(&e),
    };
    let interval = match opt_u64(&p, "interval") {
        Ok(Some(n)) => {
            if n == 0 {
                return bad("--interval 必须大于 0（秒）");
            }
            n
        }
        Ok(None) => 5,
        Err(e) => return bad(&e),
    };
    let metric = match p.value("metric") {
        Some(m) => match check_metric(m) {
            Ok(x) => x,
            Err(e) => return bad(&e),
        },
        None => "cpu".to_string(),
    };
    monitor_ready();
    // 多等一拍，保证至少有两个样本点（仅 --local 需要；daemon 侧一直是常驻采样）
    if local_mode() {
        let _ = crate::monitor::wait_next_sample(1200);
    }
    let v = match monitor_history_data(minutes, interval, &metric) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!("{}", crate::monitor::report::format_history_text(&v));
    0
}

pub(crate) fn monitor_export(args: &[String]) -> i32 {
    // 注意：本子命令的 `--json` 是「输出文件路径」，不是全局 JSON 输出开关
    let (p, ctx) = match prep_checked(args, &["json"], &["csv", "json", "minutes", "interval", "metric"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("monitor export 不接受位置参数（用 --csv / --json 指定文件）");
    }
    let csv_path = p.value("csv").map(str::to_string);
    let json_path = p.value("json").map(str::to_string);
    if csv_path.is_none() && json_path.is_none() {
        return bad("用法：datasim monitor export --csv <file> | --json <file> [--minutes 60]");
    }
    let minutes = match opt_u64(&p, "minutes") {
        Ok(Some(n)) => n,
        Ok(None) => 60,
        Err(e) => return bad(&e),
    };
    let interval = match opt_u64(&p, "interval") {
        Ok(Some(n)) => {
            if n == 0 {
                return bad("--interval 必须大于 0（秒）");
            }
            n
        }
        Ok(None) => 5,
        Err(e) => return bad(&e),
    };
    let metric = match p.value("metric") {
        Some(m) => match check_metric(m) {
            Ok(x) => Some(x),
            Err(e) => return bad(&e),
        },
        None => None,
    };
    monitor_ready();
    if local_mode() {
        let _ = crate::monitor::wait_next_sample(1200);
    }

    let mut written: Vec<(String, String, usize)> = Vec::new(); // (kind, path, lines)
    if let Some(path) = &csv_path {
        if local_mode() {
            let text = crate::monitor::export_csv(minutes);
            if let Err(e) = std::fs::write(path, text.as_bytes()) {
                return out_err(2, &format!("写入失败（{path}）：{e}"));
            }
            written.push(("CSV".into(), path.clone(), text.lines().count()));
        } else {
            // daemon 模式：`GET /api/v1/monitor/export?minutes=N&format=csv`，响应体原样落盘
            let (status, bytes, _ct) = match rest_raw(
                "GET",
                &format!("/api/v1/monitor/export?minutes={minutes}&format=csv"),
                None,
            ) {
                Ok(x) => x,
                Err(c) => return c,
            };
            if status != 200 {
                return out_err(2, &crate::api::client::error_message(status, &bytes));
            }
            if let Err(e) = std::fs::write(path, &bytes) {
                return out_err(2, &format!("写入失败（{path}）：{e}"));
            }
            written.push((
                "CSV".into(),
                path.clone(),
                String::from_utf8_lossy(&bytes).lines().count(),
            ));
        }
    }
    if let Some(path) = &json_path {
        let payload = if local_mode() {
            match &metric {
                Some(m) => json!({
                    "minutes": minutes,
                    "intervalSeconds": interval,
                    "metric": m,
                    "series": crate::monitor::history_json(minutes, interval, m),
                }),
                None => {
                    let mut series = Map::new();
                    for m in ["cpu", "mem", "disk", "net"] {
                        series.insert(
                            m.to_string(),
                            crate::monitor::history_json(minutes, interval, m),
                        );
                    }
                    json!({
                        "minutes": minutes,
                        "intervalSeconds": interval,
                        "series": Value::Object(series),
                    })
                }
            }
        } else {
            // daemon 模式：当前快照 + 每个 metric 各 GET 一次 history
            let current = match monitor_current_data() {
                Ok(v) => v,
                Err(c) => return c,
            };
            let metrics: Vec<&str> = match &metric {
                Some(m) => vec![m.as_str()],
                None => vec!["cpu", "mem", "disk", "net"],
            };
            let mut history = Map::new();
            for m in metrics {
                let h = match monitor_history_data(minutes, interval, m) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                history.insert(m.to_string(), h);
            }
            json!({
                "exportedAt": chrono::Local::now()
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "minutes": minutes,
                "intervalSeconds": interval,
                "current": current,
                "history": Value::Object(history),
            })
        };
        let text = match serde_json::to_string_pretty(&payload) {
            Ok(t) => t,
            Err(e) => return out_err(2, &format!("序列化失败：{e}")),
        };
        if let Err(e) = std::fs::write(path, text.as_bytes()) {
            return out_err(2, &format!("写入失败（{path}）：{e}"));
        }
        written.push(("JSON".into(), path.clone(), text.lines().count()));
    }
    if ctx.json {
        let items: Vec<Value> = written
            .iter()
            .map(|(kind, path, lines)| json!({ "kind": kind, "path": path, "lines": lines }))
            .collect();
        print_json(&json!({ "written": items }));
        return 0;
    }
    for (kind, path, lines) in &written {
        out_ok(&ctx, &format!("已写入 {kind}：{path}（{lines} 行）"));
    }
    0
}

pub(crate) fn monitor_alerts(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("monitor alerts 不接受位置参数");
    }
    let limit = match opt_u64(&p, "limit") {
        Ok(Some(n)) => n as usize,
        Ok(None) => 20,
        Err(e) => return bad(&e),
    };
    monitor_ready();
    let v = if local_mode() {
        crate::monitor::alerts_json(limit)
    } else {
        // daemon 模式：`GET /api/v1/monitor/current` 取 alerts，截取最近 limit 条（保持时间顺序）
        let cur = match monitor_current_data() {
            Ok(v) => v,
            Err(c) => return c,
        };
        let arr = cur
            .get("alerts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let skip = arr.len().saturating_sub(limit);
        json!({ "alerts": arr[skip..].to_vec() })
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!("{}", crate::monitor::report::format_alerts_text(&v));
    0
}
