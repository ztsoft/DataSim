
use serde_json::{json, Map, Value};

use crate::core::util;

use super::super::{help::*, output::*, parse::*, runtime::*};

// ---------------------------------------------------------------------------
// kafka
// ---------------------------------------------------------------------------

pub(crate) fn cmd_kafka(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（produce / consume）");
        eprint!("{}", help_kafka());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "produce" => kafka_produce(rest),
        "consume" => kafka_consume(rest),
        other => {
            eprintln!("✗ 未知的 kafka 子操作：{other}");
            eprint!("{}", help_kafka());
            1
        }
    }
}

pub(crate) fn kafka_produce(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（start / stop / status）");
        eprint!("{}", help_kafka());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "start" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "start_kafka_produce", json!({}))
        }
        "stop" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "stop_kafka_produce", json!({}))
        }
        "status" => {
            let (p, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            if !p.pos.is_empty() {
                return bad("kafka produce status 不接受位置参数");
            }
            host_ready();
            let v = match read_tool("get_kafka_status", &json!({})) {
                Ok(v) => v,
                Err(c) => return c,
            };
            if ctx.json {
                print_json(&v);
                return 0;
            }
            println!("{}", kafka_status_text(&v));
            0
        }
        other => {
            eprintln!("✗ 未知的 kafka produce 子操作：{other}");
            eprint!("{}", help_kafka());
            1
        }
    }
}

pub(crate) fn kafka_status_text(v: &Value) -> String {
    let running = v.get("running").and_then(Value::as_bool).unwrap_or(false);
    let c = v.get("config").cloned().unwrap_or(Value::Null);
    let mut out = String::new();
    out.push_str(&format!(
        "Kafka 生产：{}\n",
        if running { "运行中" } else { "已停止" }
    ));
    out.push_str(&format!(
        "配置：{} → {}（分区 {}）· {} 条/秒 · 批量 {} · key {} · 压缩 {} · SASL {}\n",
        scalar_text(&c["brokers"]),
        scalar_text(&c["topic"]),
        scalar_text(&c["partition"]),
        util::fmt_eps(c["rateEps"].as_f64().unwrap_or(0.0)),
        scalar_text(&c["batchSize"]),
        scalar_text(&c["keyMode"]),
        scalar_text(&c["compression"]),
        scalar_text(&c["saslMode"]),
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

pub(crate) fn kafka_consume(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（start / stop / status / clear / show）");
        eprint!("{}", help_kafka());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "start" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "start_kafka_consume", json!({}))
        }
        "stop" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "stop_kafka_consume", json!({}))
        }
        "clear" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "clear_kafka_consume", json!({}))
        }
        "status" | "show" => kafka_consume_status(rest, sub == "show"),
        other => {
            eprintln!("✗ 未知的 kafka consume 子操作：{other}");
            eprint!("{}", help_kafka());
            1
        }
    }
}

pub(crate) fn kafka_consume_status(args: &[String], show: bool) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("kafka consume status/show 不接受位置参数");
    }
    let limit = match opt_u64(&p, "limit") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    let mut a = Map::new();
    if let Some(n) = limit {
        a.insert("limit".into(), json!(n));
    }
    host_ready();
    let v = match read_tool("get_kafka_consume_status", &Value::Object(a)) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let c = v.get("config").cloned().unwrap_or(Value::Null);
    let running = v.get("running").and_then(Value::as_bool).unwrap_or(false);
    let live = v.get("live").and_then(Value::as_bool).unwrap_or(false);
    println!(
        "Kafka 订阅：{} · 已拉取 {} 条 · 缓存 {} 条（快照 {}，{}）",
        if running { "运行中" } else { "已停止" },
        scalar_text(&v["fetched"]),
        scalar_text(&v["cached"]),
        scalar_text(&v["updatedAt"]),
        if live { "实时" } else { "非实时" },
    );
    println!(
        "配置：{} → {}（分区 {}）· follow {} · 最大条数 {} · 关键字 {} · SASL {}",
        scalar_text(&c["brokers"]),
        scalar_text(&c["topic"]),
        scalar_text(&c["partition"]),
        scalar_text(&c["follow"]),
        scalar_text(&c["maxMessages"]),
        scalar_text(&c["keyword"]),
        scalar_text(&c["saslMode"]),
    );
    if show {
        let msgs = v
            .get("messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        println!("最近消息（{} 条）：", msgs.len());
        if msgs.is_empty() {
            println!("  （暂无消息）");
        }
        for m in &msgs {
            let key = truncate_chars(&scalar_text(&m["key"]), 40);
            let val = truncate_chars(&scalar_text(&m["value"]), 160);
            println!(
                "  [{}:{}] {}  key={}  value={}",
                scalar_text(&m["partition"]),
                scalar_text(&m["offset"]),
                scalar_text(&m["ts"]),
                key,
                val,
            );
        }
    }
    0
}
