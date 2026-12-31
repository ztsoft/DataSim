use std::time::{ Duration };

use serde_json::{json, Map, Value};


use super::super::{ output::*, parse::*, runtime::* };

// ---------------------------------------------------------------------------
// logs
// ---------------------------------------------------------------------------

pub(crate) fn cmd_logs(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit", "level", "contains"], &["follow"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("logs 不接受位置参数：{}", p.pos.join(" ")));
    }
    let level = p.value("level").unwrap_or("all").to_string();
    if !["all", "info", "ok", "warn", "error"].contains(&level.as_str()) {
        return bad(&format!(
            "--level 只能是 all / info / ok / warn / error：{level}"
        ));
    }
    let contains = p.value("contains").map(str::to_string);
    if p.flag("follow") {
        return logs_follow(&ctx, &level, contains.as_deref());
    }
    let limit = match opt_u64(&p, "limit") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    let v = match read_logs(limit, &level, contains.as_deref()) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let lines = log_lines(&v);
    if lines.is_empty() {
        if !ctx.quiet {
            println!("（没有匹配的日志行）");
        }
        return 0;
    }
    for l in &lines {
        println!("{l}");
    }
    0
}

/// 取运行日志：daemon 模式 `GET /api/v1/logs?limit=&level=&contains=`（等价 `list_logs`），
/// `--local` 走本地 `list_logs` 工具
pub(crate) fn read_logs(limit: Option<u64>, level: &str, contains: Option<&str>) -> Result<Value, i32> {
    if local_mode() {
        let mut a = Map::new();
        a.insert("level".into(), json!(level));
        if let Some(n) = limit {
            a.insert("limit".into(), json!(n));
        }
        if let Some(c) = contains {
            a.insert("contains".into(), json!(c));
        }
        return read_tool("list_logs", &Value::Object(a));
    }
    // daemon 侧 limit 上限 200（超出会被拒），这里先收紧
    let limit = limit.unwrap_or(30).clamp(1, 200);
    let mut path = format!(
        "/api/v1/logs?limit={limit}&level={}",
        url_encode(level)
    );
    if let Some(c) = contains {
        path.push_str(&format!("&contains={}", url_encode(c)));
    }
    rest_json("GET", &path, None)
}

pub(crate) fn log_lines(v: &Value) -> Vec<String> {
    v.get("lines")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// 比上一批新增的行：找上一批最后一行在当前批中的位置，其后即新增；
/// 找不到（日志轮转或一次新增超过一批）时退化为按内容差集。
pub(crate) fn new_log_lines(prev: &[String], cur: &[String]) -> Vec<String> {
    if let Some(last) = prev.last() {
        if let Some(idx) = cur.iter().rposition(|l| l == last) {
            return cur[idx + 1..].to_vec();
        }
    }
    let seen: std::collections::HashSet<&String> = prev.iter().collect();
    cur.iter()
        .filter(|l| !seen.contains(l))
        .cloned()
        .collect()
}

pub(crate) fn logs_follow(ctx: &Ctx, level: &str, contains: Option<&str>) -> i32 {
    if !ctx.quiet {
        println!("正在跟随日志（每 500ms 拉取最新 200 行，按内容去重只打印新增行；Ctrl-C 退出）…");
        flush_out();
    }
    let mut prev: Vec<String> = Vec::new();
    let mut first = true;
    loop {
        match read_logs(Some(200), level, contains) {
            Ok(v) => {
                let cur = log_lines(&v);
                let fresh = if first {
                    cur.clone()
                } else {
                    new_log_lines(&prev, &cur)
                };
                first = false;
                for l in &fresh {
                    println!("{l}");
                }
                if !fresh.is_empty() {
                    flush_out();
                }
                prev = cur;
            }
            Err(code) => return code,
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

// 注意：不提供 `logs export` 子命令。MCP 的 export_logs 工具读的是当前进程的
// 内存日志环（logbus::bus().snapshot()），P3 一次性 CLI 进程里几乎总是空的
// （会直接报「当前筛选条件下没有日志」），因此不把它暴露成看起来可用的子命令；
// 日志 CSV 导出由 P4 的 daemon（常驻进程内持有完整日志环）提供。
