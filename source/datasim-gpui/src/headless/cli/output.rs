
use serde_json::{ Value };

use crate::core::mcp::CallError;
use crate::core::util;

use super::parse::*;
use super::runtime::*;

pub(crate) fn out_err(code: i32, msg: &str) -> i32 {
    eprintln!("✗ {msg}");
    code
}

pub(crate) fn bad(msg: &str) -> i32 {
    out_err(1, msg)
}

pub(crate) fn out_ok(ctx: &Ctx, msg: &str) {
    if !ctx.quiet {
        println!("✓ {msg}");
    }
}

pub(crate) fn print_json(v: &Value) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(_) => println!("{v}"),
    }
}

pub(crate) fn flush_out() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

/// 工具错误 → 退出码：参数/校验错 1，执行失败 2
pub(crate) fn tool_err(e: CallError) -> i32 {
    match e {
        CallError::Unknown => out_err(1, "内部错误：调用了未知工具"),
        CallError::Arguments(m) => out_err(1, &format!("参数错误：{m}")),
        CallError::Failed(m) => out_err(2, &m),
    }
}

/// 只读工具：daemon 模式走 REST（`POST /api/v1/tools/{name}`，与 MCP 同源），
/// `--local` 时读本机文件 / 运行快照（不需要 Engine）
pub(crate) fn read_tool(tool: &str, args: &Value) -> Result<Value, i32> {
    if local_mode() {
        return crate::core::mcp::call_tool(tool, args).map_err(tool_err);
    }
    let client = match daemon_client() {
        Ok(c) => c,
        Err(e) => return Err(daemon_unavailable(&e)),
    };
    match client.call_tool(tool, args, http_timeout()) {
        Ok((true, _, _text, data)) => Ok(data),
        Ok((false, _, text, _)) => {
            // daemon 侧的参数/校验错文案以「参数错误」开头 → 1，其余执行失败 → 2
            let code = if text.starts_with("参数错误") { 1 } else { 2 };
            Err(out_err(code, &text))
        }
        Err(e) => Err(out_err(2, &e)),
    }
}

/// 写工具：daemon 模式经 `HttpBackend`（`backend::set` 已在 `daemon_client` 里设好）送到 daemon；
/// `--local` 先确保进程内宿主与后端就绪，再经 `tools::call`（同 MCP 一套校验）执行。
/// 成功返回 `{"ok":true,"message":..,"data":..}`；失败已打印 `✗`，返回退出码。
pub(crate) fn write_tool(tool: &str, args: &Value) -> Result<Value, i32> {
    if local_mode() {
        let _ = host();
    } else if let Err(e) = daemon_client() {
        return Err(daemon_unavailable(&e));
    }
    crate::core::mcp::call_tool(tool, args).map_err(tool_err)
}

/// 写工具 + 默认输出（成功打 `✓ <message>`；`--json` 打整个结果信封）
pub(crate) fn run_write(ctx: &Ctx, tool: &str, args: Value) -> i32 {
    match write_tool(tool, &args) {
        Ok(v) => {
            if ctx.json {
                print_json(&v);
            } else {
                out_ok(
                    ctx,
                    v.get("message").and_then(Value::as_str).unwrap_or("完成"),
                );
                // start_* 启动的任务在 --local 下活在本次调用的进程内，退出即停：明确告知
                if tool.starts_with("start_") && local_mode() && !ctx.quiet {
                    println!(
                        "  （--local 进程内执行：本次调用结束后该任务随之停止；常驻请用 `datasim daemon`）"
                    );
                }
            }
            0
        }
        Err(code) => code,
    }
}

// ---------------------------------------------------------------------------
// 文本工具
// ---------------------------------------------------------------------------

/// CJK / 全角字符按 2 列计的显示宽度
pub(crate) fn disp_width(s: &str) -> usize {
    s.chars()
        .map(|c| if !c.is_ascii() && (c as u32) >= 0x1100 { 2 } else { 1 })
        .sum()
}

pub(crate) fn pad_to(s: &str, width: usize) -> String {
    let w = disp_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

/// 简单左对齐表格（首行表头 + 分隔线）
pub(crate) fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| disp_width(h)).collect();
    for r in rows {
        for (i, cell) in r.iter().enumerate() {
            if i < widths.len() && disp_width(cell) > widths[i] {
                widths[i] = disp_width(cell);
            }
        }
    }
    let mut out = String::new();
    let head: Vec<String> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| pad_to(h, widths[i]))
        .collect();
    out.push_str(head.join("  ").trim_end());
    out.push('\n');
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push_str(sep.join("  ").trim_end());
    out.push('\n');
    for r in rows {
        let cells: Vec<String> = widths
            .iter()
            .enumerate()
            .map(|(i, w)| pad_to(r.get(i).map(String::as_str).unwrap_or(""), *w))
            .collect();
        out.push_str(cells.join("  ").trim_end());
        out.push('\n');
    }
    out
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

pub(crate) fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_string(),
        other => other.to_string(),
    }
}

/// 任务统计一行：`运行中 · 已发 N · 失败 M · 1.2 MB · 100 条/秒`
pub(crate) fn fmt_task(v: &Value) -> String {
    if v.get("known").and_then(Value::as_bool) != Some(true) {
        return "未采样（本进程尚未驱动该任务）".to_string();
    }
    let running = v.get("running").and_then(Value::as_bool).unwrap_or(false);
    let sent = v.get("sent").and_then(Value::as_u64).unwrap_or(0);
    let failed = v.get("failed").and_then(Value::as_u64).unwrap_or(0);
    let bytes = v.get("bytes").and_then(Value::as_u64).unwrap_or(0);
    let eps = v.get("instantEps").and_then(Value::as_f64).unwrap_or(0.0);
    format!(
        "{} · 已发 {sent} · 失败 {failed} · {} · {} 条/秒",
        if running { "运行中" } else { "已停止" },
        util::fmt_bytes(bytes),
        util::fmt_eps(eps)
    )
}

/// `--set k=v` 的值：先按 JSON 解析，失败按字符串
pub(crate) fn set_value(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => v,
        Err(_) => Value::String(raw.to_string()),
    }
}

/// 口令类参数取值：`@env:VAR` / `@file:path` / `@stdin`，无前缀原样返回
pub(crate) fn resolve_secret(raw: &str) -> Result<String, String> {
    if let Some(var) = raw.strip_prefix("@env:") {
        let name = var.trim();
        if name.is_empty() {
            return Err("@env: 缺少环境变量名".into());
        }
        return std::env::var(name)
            .map_err(|_| format!("环境变量 {name} 未设置（用了 @env:{name}）"));
    }
    if let Some(path) = raw.strip_prefix("@file:") {
        if path.trim().is_empty() {
            return Err("@file: 缺少文件路径".into());
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("读取口令文件 {path} 失败：{e}"))?;
        // 去掉文末换行（口令文件常由 echo/编辑器写入换行）
        return Ok(text.trim_end_matches(|c| c == '\n' || c == '\r').to_string());
    }
    if raw == "@stdin" {
        use std::io::BufRead;
        let mut line = String::new();
        let n = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("读取 stdin 失败：{e}"))?;
        if n == 0 {
            return Err("@stdin：没有读到口令（标准输入为空）".into());
        }
        return Ok(line.trim_end_matches(|c| c == '\n' || c == '\r').to_string());
    }
    Ok(raw.to_string())
}

