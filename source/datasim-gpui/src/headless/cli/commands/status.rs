
use serde_json::{ json, Value };

use crate::core::util;

use super::super::{ output::*, parse::*, runtime::* };

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

pub(crate) fn cmd_status(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("status 不接受位置参数：{}", p.pos.join(" ")));
    }
    if local_mode() {
        host_ready();
        let v = match read_tool("get_overview", &json!({})) {
            Ok(v) => v,
            Err(c) => return c,
        };
        if ctx.json {
            print_json(&v);
            return 0;
        }
        println!("{}", overview_text(&v));
        return 0;
    }
    // daemon 模式：`GET /api/v1/status`（get_overview + daemon 信息 + 监控摘要）
    let v = match rest_json("GET", "/api/v1/status", None) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let mut text = overview_text(&v);
    if let Some(d) = v.get("daemon") {
        text.push_str(&format!(
            "\ndaemon：pid {} · 已运行 {} 秒 · 监听 {}",
            scalar_text(d.get("pid").unwrap_or(&Value::Null)),
            scalar_text(d.get("uptimeSecs").unwrap_or(&Value::Null)),
            scalar_text(d.get("listen").unwrap_or(&Value::Null)),
        ));
    }
    println!("{text}");
    0
}

pub(crate) fn overview_text(v: &Value) -> String {
    let version = v.get("version").and_then(Value::as_str).unwrap_or("?");
    let now = v.get("now").and_then(Value::as_str).unwrap_or("?");
    let live = v
        .pointer("/runtime/live")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let age = v
        .pointer("/runtime/ageSeconds")
        .and_then(Value::as_f64)
        .unwrap_or(-1.0);
    let updated = v
        .pointer("/runtime/updatedAt")
        .and_then(Value::as_str)
        .unwrap_or("无");
    let ai = v.get("aiAccess").and_then(Value::as_bool).unwrap_or(false);
    let mut out = String::new();
    out.push_str(&format!("DataSim {version} · 本机时间 {now}\n"));
    out.push_str(&format!(
        "运行快照：{updated}（{age:.1} 秒前，{}）\n",
        if live { "实时" } else { "非实时" }
    ));
    out.push_str(&format!(
        "AI 访问：{}\n",
        if ai { "已开启" } else { "已关闭" }
    ));
    out.push_str("任务：\n");
    for (key, label) in [
        ("syslog", "Syslog"),
        ("snmpAgent", "SNMP Agent"),
        ("snmpTrap", "SNMP Trap"),
        ("kafka", "Kafka 生产"),
    ] {
        let t = v.get("tasks").and_then(|t| t.get(key)).unwrap_or(&Value::Null);
        out.push_str(&format!("  {}  {}\n", pad_to(label, 12), fmt_task(t)));
    }
    let certs = v.get("certs").cloned().unwrap_or(Value::Null);
    out.push_str(&format!(
        "证书：共 {} 张（已过期 {}，30 天内到期 {}）\n",
        scalar_text(&certs["total"]),
        scalar_text(&certs["expired"]),
        scalar_text(&certs["expiringWithin30Days"]),
    ));
    let log_bytes = v
        .get("runtimeLogBytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    out.push_str(&format!(
        "运行日志：{}（logs/runtime.log）\n",
        util::fmt_bytes(log_bytes)
    ));
    out.push_str(&format!(
        "内置样本：syslog {} 条 / kafka {} 条\n",
        scalar_text(v.pointer("/samples/syslog").unwrap_or(&Value::Null)),
        scalar_text(v.pointer("/samples/kafka").unwrap_or(&Value::Null)),
    ));
    out.trim_end().to_string()
}
