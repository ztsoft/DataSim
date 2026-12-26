//! 无界面版 CLI 子命令表（`datasim <子命令>`）。
//!
//! 设计要点：
//! - **不另写一套业务逻辑**：每个子命令最终都映射成 `core::mcp::tools` 的工具名与参数，
//!   经 `core::mcp::call_tool` 执行 —— 参数校验（未知键 / 类型 / 枚举）、敏感字段脱敏、
//!   配置保存与访问审计都与 MCP（`datasim mcp`）完全共用同一份实现。
//! - **P4 默认连 `datasim daemon` 的 HTTPS REST**：按 `$DATASIM_HOME/run/daemon.json`
//!   自动发现 url / 证书信任锚 / 令牌文件（或用 `--url/--token/--cacert/--insecure/
//!   --client-cert/--client-key` 显式指定），把 `HttpBackend` 设为全局写操作后端，读写都
//!   打到 daemon（工具调用语义与 MCP 同源）。此模式下**不启动本地 EngineHost**（否则会与
//!   daemon 争抢 `runtime_status.json`）。连不上 daemon（发现失败）→ 退出码 3。
//! - **`--local` 走进程内执行（保留 P3 行为）**：`tools::action` 把写操作交给当前 `backend`；
//!   本模块在第一次需要写操作时启动 `EngineHost`（后台线程独占 `Engine`、每 100ms tick），
//!   并用薄包装 `CliBackend` 把 `InProcBackend` 设为全局后端，因此写工具与
//!   `datasim mcp --local` 走同一条通道（Linux 无头进程里默认的文件桥不可用，绝不能被用到）。
//!   此时 start 类命令启动的任务随进程退出停止。
//! - **超时口径与 tools.rs 一致**（generate_cert 150s / snmp_query 按 timeoutMs×(retries+1)
//!   计算 / probe 60s / 其它 10s），`--timeout <秒>` 经 `CliBackend` / `HttpBackend` 覆盖。
//! - 输出约定：默认中文人读（成功 `✓ <消息>`、失败 stderr `✗ <消息>`）；`--json` 时 stdout
//!   只打纯 JSON；退出码 0 成功 / 1 参数或校验错误 / 2 执行失败 / 3 连不上 daemon。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::api::client::{ApiClient, HttpBackend};
use crate::core::mcp::backend::Backend;
use crate::core::mcp::bridge::CommandResult;
use crate::core::mcp::CallError;
use crate::core::util;
use crate::headless::local::{EngineHost, InProcBackend};

// ---------------------------------------------------------------------------
// 进程内 Engine 宿主 + 写操作后端
// ---------------------------------------------------------------------------

static HOST: OnceLock<EngineHost> = OnceLock::new();
/// `--timeout <秒>` 的覆盖值（0 = 用 tools.rs 的默认口径）
static TIMEOUT_OVERRIDE_SECS: AtomicU64 = AtomicU64::new(0);

/// 把 `tools::action` 算出的超时替换为 `--timeout` 指定值的薄包装后端
struct CliBackend {
    inner: InProcBackend,
}

impl Backend for CliBackend {
    fn call(&self, name: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String> {
        let secs = TIMEOUT_OVERRIDE_SECS.load(Ordering::Relaxed);
        let effective = if secs > 0 {
            Duration::from_secs(secs)
        } else {
            timeout
        };
        self.inner.call(name, args, effective)
    }
}

/// 启动（或复用）进程内 Engine 宿主，并把 `tools::action` 的写操作后端设为进程内后端
fn host() -> &'static EngineHost {
    HOST.get_or_init(|| {
        let h = EngineHost::start();
        let backend = CliBackend {
            inner: h.backend.clone(),
        };
        // 每个 CLI 进程只设一次；已设置则说明本进程内已有后端，保持第一个即可
        let _ = crate::core::mcp::backend::set(Box::new(backend));
        h
    })
}

/// 启动宿主并等运行快照落盘（tick 第一拍立即写盘，100ms 一拍；等 250ms 兜底）。
/// 仅 `--local` 生效：daemon 模式下运行态由 daemon 提供，绝不启动本地引擎。
fn host_ready() {
    if !local_mode() {
        return;
    }
    let _ = host();
    std::thread::sleep(Duration::from_millis(250));
}

/// 启动宿主并等监控采样就绪（有采样则等下一拍；监控关闭/超时时兜底 sleep 400ms）。仅 `--local`。
fn monitor_ready() {
    if !local_mode() {
        return;
    }
    let _ = host();
    if !crate::monitor::wait_next_sample(2000) {
        std::thread::sleep(Duration::from_millis(400));
    }
}

// ---------------------------------------------------------------------------
// P4：运行模式（默认连 daemon 的 HTTPS REST，`--local` 进程内执行）
// ---------------------------------------------------------------------------

/// `--local`：进程内执行（保留 P3 行为）；默认 false = 连 `datasim daemon`
static LOCAL_MODE: AtomicBool = AtomicBool::new(false);
/// 全局连接选项（`ctx_of` 首次解析时写入）
static CONN_OPTS: OnceLock<ConnOpts> = OnceLock::new();

/// `--url` / `--token` / `--cacert` / `--insecure` / `--client-cert` + `--client-key`
#[derive(Debug, Default)]
struct ConnOpts {
    url: Option<String>,
    token: Option<String>,
    cacert: Option<PathBuf>,
    insecure: bool,
    client_cert: Option<(PathBuf, PathBuf)>,
}

fn local_mode() -> bool {
    LOCAL_MODE.load(Ordering::Relaxed)
}

fn conn_opts() -> &'static ConnOpts {
    CONN_OPTS.get_or_init(ConnOpts::default)
}

/// `--timeout <秒>` 覆盖后的 HTTP 超时（默认 10s，与 tools.rs 默认口径一致）
fn http_timeout() -> Duration {
    let secs = TIMEOUT_OVERRIDE_SECS.load(Ordering::Relaxed);
    Duration::from_secs(if secs > 0 { secs } else { 10 })
}

/// daemon 模式的 REST 客户端（懒构造一次），并把写操作后端设为 `HttpBackend`
fn daemon_client() -> Result<&'static ApiClient, String> {
    static CLIENT: OnceLock<Result<ApiClient, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let o = conn_opts();
            let client = ApiClient::from_options(
                o.url.as_deref(),
                o.token.as_deref(),
                o.cacert.as_deref(),
                o.insecure,
                o.client_cert
                    .as_ref()
                    .map(|(c, k)| (c.as_path(), k.as_path())),
            )?;
            let secs = TIMEOUT_OVERRIDE_SECS.load(Ordering::Relaxed);
            let timeout = if secs > 0 {
                Some(Duration::from_secs(secs))
            } else {
                None
            };
            // backend 只第一次生效；daemon 模式下绝不启动本地 EngineHost / 设 CliBackend
            let _ = crate::core::mcp::backend::set(Box::new(HttpBackend {
                client: client.clone(),
                timeout,
            }));
            Ok(client)
        })
        .as_ref()
        .map_err(|e| e.clone())
}

/// 未发现 daemon（读不到 daemon.json / 未给 --url 或缺令牌）：打印排查提示，退出码 3
fn daemon_unavailable(e: &str) -> i32 {
    eprintln!("✗ 连不上 datasim daemon / 未发现 $DATASIM_HOME/run/daemon.json：{e}");
    eprintln!("  请先 `datasim daemon --detach` 启动 daemon，或用 --local 进程内执行");
    3
}

/// daemon 模式发一个 HTTP 请求；连接 / IO 失败 → `✗ {e}` + 退出码 2
fn rest_raw(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Vec<u8>, String), i32> {
    let client = match daemon_client() {
        Ok(c) => c,
        Err(e) => return Err(daemon_unavailable(&e)),
    };
    client
        .request(method, path, body, http_timeout())
        .map_err(|e| out_err(2, &e))
}

/// daemon 模式发请求并解析 JSON 响应体（非 200 → `✗ HTTP {status} …` + 退出码 2）
fn rest_json(method: &str, path: &str, body: Option<&Value>) -> Result<Value, i32> {
    let (status, bytes, _ct) = rest_raw(method, path, body)?;
    if status != 200 {
        return Err(out_err(2, &crate::api::client::error_message(status, &bytes)));
    }
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|e| out_err(2, &format!("daemon 响应不是合法 JSON：{e}")))
}

/// 查询串取值编码（只保留 RFC 3986 unreserved 字符）
fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 参数解析与输出
// ---------------------------------------------------------------------------

/// 无值开关选项（`--flag`）。
/// 注意 `--json` 在 `config set` / `monitor export` 里是「带值选项」，那两个子命令会在
/// [`parse_args`] 的 `value_only` 里把它排除掉。
const BOOL_FLAGS: &[&str] = &[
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
struct Parsed {
    /// 位置参数
    pos: Vec<String>,
    /// 带值选项（保序，可重复）
    opts: Vec<(String, String)>,
    /// 开关选项
    flags: Vec<String>,
}

impl Parsed {
    fn flag(&self, key: &str) -> bool {
        self.flags.iter().any(|k| k == key)
    }
    fn value(&self, key: &str) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn values(&self, key: &str) -> Vec<&str> {
        self.opts
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn positional(&self, idx: usize) -> Option<&str> {
        self.pos.get(idx).map(String::as_str)
    }
}

/// 解析 `--key value` / `--key=value` / `--flag` / 位置参数（`-n N` 视作 `--limit N`）
fn parse_args(args: &[String], value_only: &[&str]) -> Result<Parsed, String> {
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
struct Ctx {
    json: bool,
    quiet: bool,
}

fn ctx_of(p: &Parsed) -> Result<Ctx, String> {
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
fn prep(args: &[String], value_only: &[&str]) -> Result<(Parsed, Ctx), String> {
    let p = parse_args(args, value_only)?;
    let ctx = ctx_of(&p)?;
    Ok((p, ctx))
}

/// 拒绝不属于本子命令的选项（防止拼错的选项被静默忽略）。
/// 全局可用：`--json` / `--quiet` / `--local` / `--timeout <秒>` /
/// `--url <URL>` / `--token <TOKEN>` / `--cacert <FILE>` / `--insecure` /
/// `--client-cert <FILE>` / `--client-key <FILE>`。
fn check_opts(p: &Parsed, opts: &[&str], flags: &[&str]) -> Result<(), String> {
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
fn prep_checked(
    args: &[String],
    value_only: &[&str],
    opts: &[&str],
    flags: &[&str],
) -> Result<(Parsed, Ctx), String> {
    let (p, ctx) = prep(args, value_only)?;
    check_opts(&p, opts, flags)?;
    Ok((p, ctx))
}

fn out_err(code: i32, msg: &str) -> i32 {
    eprintln!("✗ {msg}");
    code
}

fn bad(msg: &str) -> i32 {
    out_err(1, msg)
}

fn out_ok(ctx: &Ctx, msg: &str) {
    if !ctx.quiet {
        println!("✓ {msg}");
    }
}

fn print_json(v: &Value) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => println!("{s}"),
        Err(_) => println!("{v}"),
    }
}

fn flush_out() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

/// 工具错误 → 退出码：参数/校验错 1，执行失败 2
fn tool_err(e: CallError) -> i32 {
    match e {
        CallError::Unknown => out_err(1, "内部错误：调用了未知工具"),
        CallError::Arguments(m) => out_err(1, &format!("参数错误：{m}")),
        CallError::Failed(m) => out_err(2, &m),
    }
}

/// 只读工具：daemon 模式走 REST（`POST /api/v1/tools/{name}`，与 MCP 同源），
/// `--local` 时读本机文件 / 运行快照（不需要 Engine）
fn read_tool(tool: &str, args: &Value) -> Result<Value, i32> {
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
fn write_tool(tool: &str, args: &Value) -> Result<Value, i32> {
    if local_mode() {
        let _ = host();
    } else if let Err(e) = daemon_client() {
        return Err(daemon_unavailable(&e));
    }
    crate::core::mcp::call_tool(tool, args).map_err(tool_err)
}

/// 写工具 + 默认输出（成功打 `✓ <message>`；`--json` 打整个结果信封）
fn run_write(ctx: &Ctx, tool: &str, args: Value) -> i32 {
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
fn disp_width(s: &str) -> usize {
    s.chars()
        .map(|c| if !c.is_ascii() && (c as u32) >= 0x1100 { 2 } else { 1 })
        .sum()
}

fn pad_to(s: &str, width: usize) -> String {
    let w = disp_width(s);
    if w >= width {
        s.to_string()
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

/// 简单左对齐表格（首行表头 + 分隔线）
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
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

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_string(),
        other => other.to_string(),
    }
}

/// 任务统计一行：`运行中 · 已发 N · 失败 M · 1.2 MB · 100 条/秒`
fn fmt_task(v: &Value) -> String {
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
fn set_value(raw: &str) -> Value {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => v,
        Err(_) => Value::String(raw.to_string()),
    }
}

/// 口令类参数取值：`@env:VAR` / `@file:path` / `@stdin`，无前缀原样返回
fn resolve_secret(raw: &str) -> Result<String, String> {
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

/// 解析时长：`30s` / `10m` / `1h` / `90`（纯数字按秒），返回秒
fn parse_duration_secs(raw: &str) -> Result<u64, String> {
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

fn opt_u64(p: &Parsed, key: &str) -> Result<Option<u64>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要非负整数：{v}")),
    }
}

fn opt_u16(p: &Parsed, key: &str) -> Result<Option<u16>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<u16>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要 0~65535 的整数：{v}")),
    }
}

fn opt_f64(p: &Parsed, key: &str) -> Result<Option<f64>, String> {
    match p.value(key) {
        None => Ok(None),
        Some(v) => v
            .parse::<f64>()
            .map(Some)
            .map_err(|_| format!("--{key} 需要数字：{v}")),
    }
}

/// 配置段清单：取自工具清单里 `get_config` 的 `section` 枚举（与 `tools.rs` 的 SECTIONS 同源）
fn config_sections() -> Vec<String> {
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

// ---------------------------------------------------------------------------
// 入口：run / print_help
// ---------------------------------------------------------------------------

/// 执行子命令，返回进程退出码（0 成功 / 1 参数或校验错误 / 2 执行失败）
pub fn run(cmd: &str, rest: &[String]) -> i32 {
    if cmd == "help" {
        print_help(rest.first().map(String::as_str));
        return 0;
    }
    // `datasim <子命令> ... --help`：打印该子命令帮助
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print_help(Some(cmd));
        return 0;
    }
    match cmd {
        "status" => cmd_status(rest),
        "config" => cmd_config(rest),
        "logs" => cmd_logs(rest),
        "syslog" => cmd_syslog(rest),
        "kafka" => cmd_kafka(rest),
        "snmp" => cmd_snmp(rest),
        "cert" => cmd_cert(rest),
        "oid" => cmd_oid(rest),
        "kem" => cmd_kem(rest),
        "probe" => cmd_probe(rest),
        "monitor" => cmd_monitor(rest),
        other => {
            eprintln!("✗ 未知子命令：{other}");
            eprintln!("  运行 `datasim help` 查看全部子命令。");
            1
        }
    }
}

/// 打印中文帮助：`topic = None` 输出总览，`Some(子命令)` 输出该子命令的用法
pub fn print_help(topic: Option<&str>) {
    print!("{}", help_text(topic));
}

fn help_text(topic: Option<&str>) -> String {
    match topic {
        None | Some("") | Some("all") | Some("global") => help_overview(),
        Some("status") => help_status(),
        Some("config") => help_config(),
        Some("logs") => help_logs(),
        Some("syslog") => help_syslog(),
        Some("kafka") => help_kafka(),
        Some("snmp") => help_snmp(),
        Some("cert") => help_cert(),
        Some("oid") => help_oid(),
        Some("kem") => help_kem(),
        Some("probe") => help_probe(),
        Some("monitor") => help_monitor(),
        Some(other) => format!(
            "未找到子命令 `{other}` 的帮助。\n\n{}",
            help_overview()
        ),
    }
}

fn help_overview() -> String {
    format!(
        r#"DataSim {ver} 无界面版（datasim）· Syslog / SNMP / Kafka 模拟发送、证书管理、算法探测

用法
  datasim <子命令> [选项]
  datasim help [子命令]        查看总览或某个子命令的详细用法
  datasim --version            打印版本
  datasim selftest             无界面版自检
  datasim mcp [--local]        stdio MCP 服务（与 CLI 共用同一套工具实现）
  datasim daemon [--detach]    常驻 REST API 服务（HTTPS，推荐：任务与监控采样常驻）

全局选项（任意子命令可用）
  --json              以纯 JSON 输出到 stdout（写操作输出 {{"ok":..,"message":..,"data":..}}）
  --quiet             抑制非必要输出（错误仍写 stderr）
  --timeout <秒>      覆盖等待引擎完成本次操作的超时秒数（默认口径同 tools.rs）
  --local             进程内执行（兜底）：不连 daemon，本进程内启动引擎，任务随进程退出停止
  --url <URL>         覆盖 daemon 地址（形如 https://127.0.0.1:18765）；默认取
                      $DATASIM_HOME/run/daemon.json 的 url
  --token <TOKEN>     Bearer 令牌；默认取环境变量 DATASIM_API_TOKEN 或 daemon.json 的 tokenFile
  --cacert <FILE>     信任锚 PEM；默认用 daemon.json 的 tls.certFile（自签服务端证书）
  --insecure          跳过服务端证书校验（仅本机调试用，不要用于生产）
  --client-cert <FILE>  mTLS 客户端证书 PEM（须与 --client-key 同时给出）
  --client-key <FILE>   mTLS 客户端私钥 PEM
  --home <目录>       数据根目录（等价环境变量 DATASIM_HOME），须写在命令最前面
  口令类参数          支持 @env:VAR、@file:路径、@stdin 取值（无前缀原样使用）

P4 说明
  默认模式连 `datasim daemon`：先 `datasim daemon --detach` 启动常驻服务，CLI 按
  $DATASIM_HOME/run/daemon.json 自动发现（url + 证书信任锚 + 令牌文件），读写都经
  HTTPS REST 打到 daemon，因此 start / stop 启动的任务、监控采样与历史都由 daemon
  常驻持有，跨进程可见。`--local` 是进程内兜底（等同 P3 行为）：在本进程内启动本地
  引擎、执行操作、打印结果后退出，任务随退出停止。两种模式都复用 MCP 工具的参数校验、
  脱敏与配置保存逻辑，不绕过工具另写一套实现。

子命令一览（详细用法：datasim help <子命令>）
  status                                  打印运行态总览
  config list|get|set|validate|export|import
                                          配置段的查看、修改、校验、导出与导入
  logs [-n N] [--level ..] [--contains ..] [--follow]
                                          查看运行日志（可按级别与关键字过滤、--follow 跟随）
  syslog start|stop|status                启动 / 停止 / 查看 Syslog 发送
  syslog send --target IP --port N        按本次参数发送（结束后默认恢复原配置）
  kafka produce start|stop|status         Kafka 生产
  kafka consume start|stop|status|clear|show
                                          Kafka 订阅与消息查看
  snmp agent start|stop|status            SNMP Agent
  snmp trap send --target IP              发送 SNMP Trap
  snmp get|walk --target IP --oid OID     SNMP 查询（get / getnext / walk）
  cert list|generate|delete|export        证书库操作
  cert engine list|probe|set              证书生成引擎（Tongsuo / OpenSSL）探测与切换
  oid list|random|import|export|upsert|delete|clear
                                          SNMP Agent 的 OID 条目（MIB）管理
  kem generate --name N                   ML-KEM 后量子密钥对生成与自检
  probe tls --target host:port            HTTPS/TLS/TLCP 能力与合规探测
  probe ssh --target host:port            SSH 算法与合规探测
  monitor show|history|export|alerts      本机资源监控

退出码
  0  成功
  1  参数或校验错误（含未知子命令）
  2  执行失败（引擎拒绝、超时、IO 错误、HTTP 非 200 等）
  3  连不上 daemon（未发现 $DATASIM_HOME/run/daemon.json 或无法建立连接）
"#,
        ver = crate::changelog::VERSION
    )
}

fn help_status() -> String {
    r#"datasim status [--json]

打印运行态总览：版本、本机时间、运行快照新鲜度、AI 访问开关、四个发送任务
（Syslog / SNMP Agent / SNMP Trap / Kafka）的状态与计数、证书数量与过期情况、
运行日志大小与内置样本数。

选项
  --json     输出 get_overview 的完整 JSON（daemon 模式另含 daemon 与 monitor 摘要）

说明
  默认走 REST：`GET /api/v1/status`（daemon 侧 = get_overview + daemon 信息 + 监控
  摘要），因此能看到 daemon 里常驻运行的任务。`--local` 才在本进程内启动引擎读本地
  快照（「运行中」只反映该进程，看不到已退出的上一次调用启动的任务）。
"#
    .to_string()
}

fn help_config() -> String {
    r#"datasim config <子操作> [选项]

子操作
  list [--json]
        列出全部配置段（data/config/<段>.json；文件不存在时使用内置默认值），
        每段显示来源与字段数。--json 输出每段的 get_config 结果。
  get <section> [--json]
        读取某段的已保存配置（团体名 / SASL 密码 / USM 口令等敏感字段打码为 ***）。
        section 可用：syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、
        probe、certs（以 `datasim config list` 为准）。
  set <section> --json '<patch>'  |  --set k=v [--set k=v ...]
        修改并保存配置（写工具 patch_config，与 MCP 同一套校验与保存逻辑）。
        --json 给一整块 JSON 对象补丁；--set 给单个字段，值先按 JSON 解析
        （100 → 数字、true → 布尔、"10.0.0.5" → 字符串），解析失败按字符串。
        可混用（--set 后生效）。字段名与 data/config/<段>.json 一致，例如：
          datasim config set syslog --set target_ip=10.0.0.5 --set eps=100
          datasim config set certs --json '{"engine_path":""}'
        注意：本节里的 --json 是「补丁 JSON」，不是输出开关；结果用 config get 查看。
  validate [--json]
        逐段校验：先检查 data/config/<段>.json 是否为有效 JSON（无效时不会改动文件），
        再调用 get_config 确认可读。有任何一段失败则退出码 1。
  export <目录> [--force]
        把配置段文件（<段>.json，按 config list 的段清单）拷到目标目录；
        目标文件已存在时需要 --force 覆盖（否则退出码 1）。
  import <目录> [--force]
        把源目录里的配置段文件拷入 data/config（--force 覆盖已存在）。
        导入后可运行 `datasim config validate` 复核。

退出码：0 成功 / 1 参数或校验错误（含目标已存在需 --force）/ 2 执行失败
"#
    .to_string()
}

fn help_logs() -> String {
    r#"datasim logs [选项]

查看运行日志（logs/runtime.log）末尾若干行；行首时间只有时分秒、没有日期。

选项
  -n N | --limit N        返回条数上限（1~200，默认 30）
  --level L               级别过滤：all（默认）/ info / ok / warn / error
  --contains S            只保留包含关键字 S 的行（不区分大小写）
  --follow                持续跟随：每 500ms 拉取最新 200 行，按内容去重只打印新增行，
                          直到 Ctrl-C 退出
  --json                  输出 list_logs 的 JSON（source / level / matched / lines）
  --quiet                 不打印提示行（--follow 的起始提示）

说明
  默认走 REST：`GET /api/v1/logs?limit=&level=&contains=`（daemon 侧等价 list_logs，
  读 logs/runtime.log），结果与 `--local` 读本地 list_logs 同源。本子命令能看到的日志
  是落盘的运行日志，历史调用留下的行都在。

示例
  datasim logs -n 50 --level error
  datasim logs --contains 证书 --follow
"#
    .to_string()
}

fn help_syslog() -> String {
    r#"datasim syslog <子操作> [选项]

子操作
  start                   按已保存配置启动 Syslog 发送（写工具 start_syslog）
  stop                    停止 Syslog 发送（写工具 stop_syslog）
  status [--json]         配置摘要 + 最近一次采样的统计（读工具 get_syslog_status）
  send [选项]             按本次参数覆盖配置 → 启动 → 等到量/到时 → 停止 →（默认）恢复配置

send 选项
  --target IP                     目标地址（写入 syslog.target_ip）
  --port N                        目标端口（syslog.target_port）
  --transport udp|tcp|tls|tlcp    传输协议（syslog.transport；tls/tlcp 的证书等参数请先用
                                  `datasim config set syslog --json '...'` 设置）
  --eps N                         每秒发送条数（syslog.eps）
  --count N                       总条数上限（syslog.total_limit）；sent 达到 N 后停止
  --duration 10m|30s|1h|90        持续时间（syslog.duration_secs；纯数字按秒）
  --body-file F                   把数据源改为文件（body_source=File、log_file=F）；
                                  与 MCP 同口径：文件必须位于 DataSim 的 data 目录内
  --save                          保留本次写入的配置（默认结束后把 syslog.json 恢复原样）
  --follow                        等待期间每秒打印一行进度（已发条数）
  --timeout S                     覆盖单次引擎调用的超时秒数

send 流程（与 MCP 同口径，全部经 patch_config / start_syslog / stop_syslog 工具）
  1) 备份 data/config/syslog.json 原字节
  2) patch_config(syslog, 本次参数)
  3) start_syslog
  4) 给了 --count 或 --duration 时：每 200ms 轮询 get_syslog_status，直到
     sent >= --count 或到达 --duration（另设等待上限兜底）
  5) stop_syslog
  6) 未给 --save 时把 syslog.json 恢复为第 1 步的原字节（原文件不存在则删除）
  未给 --count / --duration / --follow 时不等待：打印启动结果后进程退出。
  daemon 模式下发送任务继续在 daemon 里运行（跨进程可见）；`--local` 下任务随本进程
  退出而停止。

示例
  datasim syslog send --target 10.0.0.5 --port 514 --eps 200 --count 1000 --follow
  datasim syslog send --target 10.0.0.5 --port 514 --duration 30s
  datasim syslog send --target 10.0.0.5 --port 601 --transport tcp --count 100 --save
"#
    .to_string()
}

fn help_kafka() -> String {
    r#"datasim kafka produce <start|stop|status> [--json]
datasim kafka consume <start|stop|status|clear|show> [选项]

produce（Kafka 生产）
  start                   按已保存配置启动生产（写工具 start_kafka_produce）
  stop                    停止生产（stop_kafka_produce）
  status [--json]         brokers / topic / 速率等配置摘要 + 统计（读工具 get_kafka_status）

consume（Kafka 订阅）
  start                   启动订阅（start_kafka_consume）
  stop                    停止订阅（stop_kafka_consume）
  clear                   清空已拉取的消息缓冲区（clear_kafka_consume，不影响订阅任务）
  status [--json]         订阅状态与配置摘要（get_kafka_consume_status，默认取最近 10 条）
  show [--limit N] [--json]
                          查看最近拉取到的消息（get_kafka_consume_status {limit}，1~50，默认 10）
                          --json 输出完整 JSON；默认人读列表（partition:offset 时间 key value）

说明
  daemon 模式（默认）：start 启动的任务常驻在 daemon 里，可用 status / show 跨进程
  查看计数。`--local`：进程内一次性执行，start 启动的任务随本进程退出而停止，需要观察
  运行中的计数时请在同一次调用里用 --json 查看结果。
"#
    .to_string()
}

fn help_snmp() -> String {
    r#"datasim snmp agent <start|stop|status> [--json]
datasim snmp trap send --target IP [选项]
datasim snmp get --target IP --oid OID [选项]
datasim snmp walk --target IP --oid OID [选项]

agent
  start / stop            启动 / 停止 SNMP Agent（start_snmp_agent / stop_snmp_agent）
  status [--json]         Agent 与 Trap 的配置摘要与统计（读工具 get_snmp_status）

trap send 选项
  --target IP             目标地址（必填，snmp_trap.target_ip）
  --port N                目标端口（默认沿用配置 162）
  --version 1|2c|3        SNMP 版本（写入 snmp_trap.version：1 / 2 / 3）
  --community X           团体名（写入 snmp_trap.community；支持 @env:/@file:/@stdin）
  --count N               发送条数（默认 1；写入 snmp_trap.count）
  --interval-ms N         发送间隔毫秒（写入 snmp_trap.interval_ms）
  --timeout S             覆盖单次引擎调用的超时秒数

trap send 流程：patch_config(snmp_trap, 本次参数) → start_snmp_trap →
每 200ms 轮询 get_snmp_status 直到 trap 统计 sent >= --count → stop_snmp_trap。
**不恢复配置文件**：目标 / 团体名等是用户显式给出的配置，会保留在 snmp_trap.json 中。

get / walk 选项
  --target IP             目标地址（必填，targetIp）
  --port N                目标端口（默认沿用配置 161）
  --version 1|2c|3        SNMP 版本（1 / 2 / 3；给了 v3 参数时自动取 3）
  --community X           团体名（v1/v2c；支持 @env:/@file:/@stdin）
  --v3-user U             SNMPv3 USM 用户名
  --auth PROTO            认证协议：MD5 / SHA / SHA1 / SHA224 / SHA256 / SHA384 / SHA512
  --auth-pass P           认证口令（≥8 字符；支持 @env:/@file:/@stdin）
  --priv PROTO            加密协议：NONE / DES / AES / AES128 / AES192 / AES256
  --priv-pass P           加密口令（≥8 字符；支持 @env:/@file:/@stdin）
  --context S             SNMPv3 上下文名（contextName）
  --oid OID               要查询的 OID（必填；get 可用逗号分隔多个）
  --op get|getnext|walk   查询方式（get 默认 get；walk 默认 walk）
  --timeout-ms N          单次请求超时毫秒（100~60000）
  --retries N             超时重试次数（0~10）
  --max-rows N            WALK 最大行数（walk 默认 200；get/getnext 不传则用配置值）
  --format table|json|csv|raw
                          输出格式（默认 table）：
                            table 对齐表格 / json 结果 JSON / csv CSV 文本 / raw `oid = 值`
  --csv <file>            把完整结果导出为 CSV（工具 exportPath；扩展名须 .csv，
                          不能写入 data/config、data/certs、data/keys）
  --json                  输出写工具的完整结果信封（ok / message / data）
  --timeout S             覆盖等待引擎完成查询的超时秒数

说明
  结果行由引擎返回（最多 200 行）；行数更多时请用 --csv 导出完整结果。
  v3 参数与 --community 同时给时由引擎按版本决定（version=3 用 v3 参数）。

示例
  datasim snmp get --target 10.0.0.5 --community public --oid 1.3.6.1.2.1.1.1.0
  datasim snmp walk --target 10.0.0.5 --version 2c --community public --oid 1.3.6.1.2.1.1 --format csv
  datasim snmp walk --target 10.0.0.5 --v3-user monitor --auth SHA --auth-pass @env:SNMP_AUTHPASS \
      --priv AES --priv-pass @env:SNMP_PRIVPASS --oid 1.3.6.1.2.1.2.2.1 --max-rows 300 --csv /tmp/if.csv
"#
    .to_string()
}

fn help_cert() -> String {
    r#"datasim cert list [--limit N] [--json]
datasim cert generate --name N --algo ALGO [选项]
datasim cert delete <id>
datasim cert export <id> --out <file> [--with-key] [--password P]
datasim cert engine list|probe [<path>]|set <path|auto>

list
  --limit N               返回条数上限（1~200，默认 50）
  --json                  输出 list_certs 的 JSON（含主题、算法、有效期、状态等）

generate（写工具 generate_cert，耗时随算法不同，最长几十秒）
  --name N                证书名称（同时用作入库 id，必填）
  --algo A                算法（默认 rsa2048）：rsa2048 / rsa3072 / rsa4096 / ec-p256 / ec-p384 /
                          ec-p521 / ed25519 / sm2 / ml-dsa-44 / ml-dsa-65 / ml-dsa-87 /
                          slh-dsa-sha2-128s …（全表见 MCP 工具 generate_cert）
  --cn S                  主题 CN；--org O；--ou U；--country C；--state ST；--locality L
  --days N                有效期天数（1~3650）
  --san-dns S             SAN DNS（逗号或分号分隔）；--san-ip S  SAN IP
  --is-ca                 生成 CA 证书（isCa=true）
  --digest D              sha256（默认，沿用配置）/ sha384 / sha512（RSA / EC 有效）
  --bits N                RSA 密钥长度（1024~16384，仅 RSA 算法可给）
  --sym-algo none|aes128|aes192|aes256|sm4   同时生成的对称密钥算法
  --embed-sym             把对称密钥写入证书扩展（测试用途）
  --export-p12            同时导出 PKCS#12
  --p12-cipher aes128|aes256|sm4             PKCS#12 私钥保护算法
  --p12-password P        PKCS#12 保护口令（支持 @env:/@file:/@stdin）
  --dual-cert             国密双证书（仅 SM2 有效）
  --engine <path|auto>    本次生成用的引擎路径（enginePath；auto 表示恢复自动选择）
  --timeout S             覆盖等待生成的超时秒数（默认 150 秒）

delete <id>               从证书库删除证书及其证书/私钥文件（不可恢复）

export <id> --out <file>  导出证书到 .crt 文件（写工具 export_cert {id, path}）；
                          同目录同名会自动写出 .key（私钥在库时）与 .p12（已生成时）。
                          --with-key / --password 为兼容参数：export_cert 总是自动连同
                          .key / .p12 导出，这两项被接受但不产生额外效果
                          （PKCS#12 口令请在 generate 时用 --p12-password 指定）。

engine（生成引擎管理）
  list [--json]           探测本机可用引擎（crate::certs::engine::detect_all()，只读），
                          并显示 certs.engine_path 当前配置（空 = 自动选择）
  probe [<path>]          给出路径时校验该可执行文件是否可用的 Tongsuo / OpenSSL（只读）；
                          不给路径时等同于 list
  set <path>              校验并切换到指定引擎（写工具 set_cert_engine）
  set auto                把 certs.engine_path 写回空串恢复自动选择（patch_config）
"#
    .to_string()
}

fn help_oid() -> String {
    r#"datasim oid <子操作> [选项]

SNMP Agent 的 MIB OID 条目（对应界面 SNMP Agent 页的 OID 数据表）。

子操作
  list [--limit N] [--offset N] [--json]
        查看条目（读工具 list_mib；limit 1~2000 默认 200，offset ≥0 默认 0）
  random --count N [选项]
        随机生成一批条目（写工具 random_oids；写入后立即保存配置）
          --prefix S        OID 前缀（默认沿用配置：1.3.6.1.4.1.99999）
          --count N         生成条数（1~1000，必填）
          --depth-min N     前缀之后最少段数（0~12）
          --depth-max N     前缀之后最多段数（0~12）
          --sequential      末段使用连续索引
          --kind K          integer / octetstring / counter32 / gauge32 / timeticks /
                            ipaddress / oid / counter64
          --mode M          fixed（固定值）/ random（随机）
          --min S           固定值或随机最小值；--max S  随机最大值
          --replace         替换当前列表（默认追加）
          --save            接受并忽略：random_oids 总是立即保存配置
  import <file.json> | --mib
        从 JSON 文件导入并替换当前列表（import_oids {path}），
        或 --mib 载入内置标准 MIB（import_oids {mib:true}）；二者互斥
  export <file.json>
        把当前条目导出为 JSON 文件（export_oids {path}）
  upsert [--index N] [--oid OID] [--kind K] [--mode M] [--min S] [--max S]
        新增或修改一条（upsert_oid）：给 --index 修改该下标（0 起，未给的字段保留原值）；
        不给 --index 则新增（此时 --oid 必填）
  delete <index> | delete --oid OID
        删除一条（delete_oid）：index 与 oid 二选一
  clear 清空全部条目（clear_oids）

说明：--kind / --mode 的取值与 MCP 工具一致（小写）；list 输出里的类型/取值方式
为配置中的枚举名（Integer / OctetString / Fixed / Random …）。
"#
    .to_string()
}

fn help_kem() -> String {
    r#"datasim kem generate --name N [--algo ml-kem-768] [--json]

生成一对 ML-KEM 后量子密钥并做一次封装/解封装自检（写工具 generate_kem）。
产物落在 data/keys/<name>/（私钥、公钥、密文）。

选项
  --name N        名称（字母、数字、-、_；同时作为产物目录名，必填）
  --algo A        ml-kem-512 / ml-kem-768（默认）/ ml-kem-1024
  --json          输出结果信封 JSON
  --timeout S     覆盖等待生成的超时秒数

说明：需要 OpenSSL 3.5+ 或 Tongsuo 8.5+ 引擎（`datasim cert engine list` 可查看）。
"#
    .to_string()
}

fn help_probe() -> String {
    r#"datasim probe tls --target host:port [选项]
datasim probe ssh --target host:port [选项]

算法能力与合规探测（写工具 probe_tls / probe_ssh；耗时数秒到几十秒）。

选项
  --target H[:PORT]    目标，形如 10.0.0.5:443 或 example.com；IPv6 用 [::1]:443。
                       不给端口时 tls 默认 443、ssh 默认 22
  --port N             覆盖端口（优先于 --target 里的端口）
  --sni S              （tls）TLS SNI / 证书主机名；默认使用 host（IP 字面量不发送 SNI）
  --timeout-ms N       单次握手超时毫秒（200~30000，默认 2500）
  --export <file.csv>  把探测报告按界面「导出 CSV」同格式写入文件（exportPath）
  --json               输出完整结果 JSON（含逐条测评项与实测证据）
  --timeout S          覆盖等待探测完成的超时秒数（默认 60 秒）

输出（默认人读）：结论行 + 等保 2.0 三级 / 密评三级总体结论、差距项清单；
完整测评项对照（符合 / 部分符合 / 不符合 / 不适用）请用 --json 或 --export。

示例
  datasim probe tls --target 10.0.0.5:443 --sni example.com
  datasim probe ssh --target 10.0.0.5 --export /tmp/ssh-report.csv
"#
    .to_string()
}

fn help_monitor() -> String {
    r#"datasim monitor <子操作> [选项]

本机资源监控。默认走 REST（daemon 模式）：show=`GET /api/v1/monitor/current`、
history=`GET /api/v1/monitor/history`、export=CSV 走 `GET /api/v1/monitor/export`
（JSON 则由 current + 4 个 metric 的 history 组装）；采样与历史由 daemon 常驻累积。
`--local` 才在本进程内启动 EngineHost 采样（一次性，历史样本随退出丢弃）。

子操作
  show [--watch] [--interval N] [--json]
        当前快照。--json 直接输出 current_json()；
        默认输出 format_current_text()（人读文本）。
        --watch           每 --interval 秒（默认 1）清屏重绘，直到 Ctrl-C
  history [--minutes N] [--interval N] [--metric M] [--json]
        历史曲线数据（history_json）。--minutes 默认 15；--interval 采样间隔秒，默认 5；
        --metric 指标：cpu（默认）/ mem / disk / net。默认人读文本（format_history_text）
  export --csv <file> | --json <file> [--minutes N] [--interval N] [--metric M]
        导出监控数据：
          --csv <file>     用 export_csv(minutes) 写 CSV 文件（--minutes 默认 60）
          --json <file>    把 history_json 写 JSON 文件；给了 --metric 只写该指标，
                           否则写 cpu / mem / disk / net 四个指标
        注意：本子操作里的 --json 是「输出文件路径」，不是全局 JSON 输出开关。
  alerts [--limit N] [--json]
        告警列表（alerts_json；--limit 默认 20）。默认输出 format_alerts_text()

说明
  监控采样与阈值告警的开关在配置里（若监控被关闭，快照会显示 enabled=false、
  历史与告警为空）。默认连 daemon：采样、历史样本与告警由 daemon 常驻累积，跨进程
  可见；`--local` 为进程内一次性采样（进程退出后历史样本不保留）。
"#
    .to_string()
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

fn cmd_status(args: &[String]) -> i32 {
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

fn overview_text(v: &Value) -> String {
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

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

fn cmd_config(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / get / set / validate / export / import）");
        eprint!("{}", help_config());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => config_list(rest),
        "get" => config_get(rest),
        "set" => config_set(rest),
        "validate" => config_validate(rest),
        "export" => config_export(rest),
        "import" => config_import(rest),
        other => {
            eprintln!("✗ 未知的 config 子操作：{other}");
            eprint!("{}", help_config());
            1
        }
    }
}

fn config_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("config list 不接受位置参数：{}", p.pos.join(" ")));
    }
    let sections = config_sections();
    if sections.is_empty() {
        return out_err(2, "内部错误：工具清单里没有 get_config 的 section 枚举");
    }
    let mut items: Vec<Value> = Vec::new();
    for s in &sections {
        match read_tool("get_config", &json!({ "section": s })) {
            Ok(v) => items.push(v),
            Err(c) => return c,
        }
    }
    if ctx.json {
        print_json(&json!({ "sections": items }));
        return 0;
    }
    println!("配置段（data/config/<段>.json；文件不存在时显示内置默认值）");
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|it| {
            let section = scalar_text(&it["section"]);
            let source = scalar_text(&it["source"]);
            let fields = it
                .get("config")
                .and_then(Value::as_object)
                .map(|m| m.len())
                .unwrap_or(0);
            vec![section, source, format!("{fields} 个字段")]
        })
        .collect();
    print!("{}", table(&["配置段", "来源", "内容"], &rows));
    0
}

fn config_get(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(section) = p.positional(0) else {
        return bad("用法：datasim config get <section> [--json]");
    };
    if p.pos.len() > 1 {
        return bad("config get 只接受一个配置段");
    }
    let v = match read_tool("get_config", &json!({ "section": section })) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!(
        "配置段：{section}（来源 {}）",
        scalar_text(&v["source"])
    );
    print_json(v.get("config").unwrap_or(&Value::Null));
    0
}

fn config_set(args: &[String]) -> i32 {
    // 注意：本子命令的 `--json` 是「补丁 JSON 字符串」，不是全局输出开关
    let (p, ctx) = match prep_checked(args, &["json"], &["json", "set"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(section) = p.positional(0) else {
        return bad("用法：datasim config set <section> --json '<patch>' | --set k=v ...");
    };
    if p.pos.len() > 1 {
        return bad("config set 只接受一个配置段");
    }
    let mut patch = Map::new();
    for raw in p.values("json") {
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(m)) => {
                for (k, v) in m {
                    patch.insert(k, v);
                }
            }
            Ok(_) => {
                return bad("--json 需要 JSON 对象，例如 --json '{\"eps\":100}'");
            }
            Err(e) => return bad(&format!("--json 解析失败：{e}")),
        }
    }
    for kv in p.values("set") {
        let Some((k, v)) = kv.split_once('=') else {
            return bad(&format!("--set 需要 k=v 形式：{kv}"));
        };
        let key = k.trim();
        if key.is_empty() {
            return bad(&format!("--set 缺少字段名：{kv}"));
        }
        patch.insert(key.to_string(), set_value(v));
    }
    if patch.is_empty() {
        return bad("config set 需要 --json '<patch>' 或 --set k=v（可重复）");
    }
    run_write(
        &ctx,
        "patch_config",
        json!({ "section": section, "patch": Value::Object(patch) }),
    )
}

fn config_validate(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "config validate 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    let sections = config_sections();
    if sections.is_empty() {
        return out_err(2, "内部错误：工具清单里没有 get_config 的 section 枚举");
    }
    let mut report: Vec<(String, bool, String)> = Vec::new();
    for s in &sections {
        let path = util::config_path(&format!("{s}.json"));
        let mut ok = true;
        let mut detail;
        if path.is_file() {
            // 先做纯读的 JSON 语法检查：避免 get_config 在坏文件上走「改名 .json.bad」的恢复流程
            match std::fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
                {
                    Ok(_) => detail = format!("JSON 有效（{}）", path.display()),
                    Err(e) => {
                        ok = false;
                        detail = format!("JSON 解析失败（{}）：{e}", path.display());
                    }
                },
                Err(e) => {
                    ok = false;
                    detail = format!("读取失败（{}）：{e}", path.display());
                }
            }
        } else {
            detail = "文件不存在，使用内置默认值".to_string();
        }
        if ok {
            match read_tool("get_config", &json!({ "section": s })) {
                Ok(v) => {
                    detail = format!("{detail}；get_config 可读（{}）", scalar_text(&v["source"]));
                }
                Err(_) => {
                    ok = false;
                    detail = format!("{detail}；get_config 读取失败");
                }
            }
        }
        report.push((s.clone(), ok, detail));
    }
    let failed = report.iter().filter(|(_, ok, _)| !ok).count();
    if ctx.json {
        let items: Vec<Value> = report
            .iter()
            .map(|(s, ok, detail)| json!({ "section": s, "ok": ok, "detail": detail }))
            .collect();
        print_json(&json!({ "failed": failed, "sections": items }));
    } else {
        for (s, ok, detail) in &report {
            println!("{} {}：{detail}", if *ok { "✓" } else { "✗" }, s);
        }
        println!(
            "{}",
            if failed == 0 {
                "全部配置段校验通过。".to_string()
            } else {
                format!("{failed} 个配置段校验失败。")
            }
        );
    }
    if failed > 0 {
        eprintln!("✗ {failed} 个配置段校验失败");
        1
    } else {
        0
    }
}

/// 目录下的 `*.json` 文件（不递归）
fn copy_config_sections(
    sections: &[String],
    src: &std::path::Path,
    dest: &std::path::Path,
    force: bool,
) -> Result<Vec<String>, (i32, String)> {
    // 先收集要复制的文件
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    for s in sections {
        let p = src.join(format!("{s}.json"));
        if p.is_file() {
            files.push((format!("{s}.json"), p));
        }
    }
    // 冲突检查（目标已存在且没有 --force）
    let mut conflicts: Vec<String> = Vec::new();
    if !force {
        for (name, _) in &files {
            let target = dest.join(name);
            if target.exists() {
                conflicts.push(target.display().to_string());
            }
        }
    }
    if !conflicts.is_empty() {
        return Err((
            1,
            format!(
                "目标已存在（加 --force 覆盖）：{}",
                conflicts.join("、")
            ),
        ));
    }
    if let Err(e) = std::fs::create_dir_all(dest) {
        return Err((2, format!("创建目录失败（{}）：{e}", dest.display())));
    }
    let mut copied: Vec<String> = Vec::new();
    for (name, from) in &files {
        let target = dest.join(name);
        if let Err(e) = std::fs::copy(from, &target) {
            return Err((
                2,
                format!("复制失败（{} → {}）：{e}", from.display(), target.display()),
            ));
        }
        copied.push(name.clone());
    }
    Ok(copied)
}

fn config_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["force"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(dest) = p.positional(0) else {
        return bad("用法：datasim config export <目录> [--force]");
    };
    if p.pos.len() > 1 {
        return bad("config export 只接受一个目标目录");
    }
    let sections = config_sections();
    let src = util::data_root().join("config");
    let dest_dir = std::path::PathBuf::from(dest);
    let copied = match copy_config_sections(&sections, &src, &dest_dir, p.flag("force")) {
        Ok(v) => v,
        Err((code, msg)) => return out_err(code, &msg),
    };
    if ctx.json {
        print_json(&json!({
            "source": src.display().to_string(),
            "dest": dest_dir.display().to_string(),
            "files": copied,
        }));
        return 0;
    }
    if copied.is_empty() {
        out_ok(
            &ctx,
            &format!("没有可导出的配置段（{} 下没有 <段>.json）", src.display()),
        );
        return 0;
    }
    out_ok(
        &ctx,
        &format!("已导出 {} 个配置段到 {}", copied.len(), dest_dir.display()),
    );
    if !ctx.quiet {
        for name in &copied {
            println!("  {name}");
        }
    }
    0
}

fn config_import(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["force"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(src_arg) = p.positional(0) else {
        return bad("用法：datasim config import <目录> [--force]");
    };
    if p.pos.len() > 1 {
        return bad("config import 只接受一个源目录");
    }
    let src_dir = std::path::PathBuf::from(src_arg);
    if !src_dir.is_dir() {
        return bad(&format!("导入源不是目录：{}", src_dir.display()));
    }
    let sections = config_sections();
    let dest = util::data_root().join("config");
    let copied = match copy_config_sections(&sections, &src_dir, &dest, p.flag("force")) {
        Ok(v) => v,
        Err((code, msg)) => return out_err(code, &msg),
    };
    if copied.is_empty() {
        return bad(&format!(
            "源目录里没有可导入的配置段文件（需要 {} 之一）",
            sections
                .iter()
                .map(|s| format!("{s}.json"))
                .collect::<Vec<_>>()
                .join("、")
        ));
    }
    if ctx.json {
        print_json(&json!({
            "source": src_dir.display().to_string(),
            "dest": dest.display().to_string(),
            "files": copied,
        }));
        return 0;
    }
    out_ok(
        &ctx,
        &format!(
            "已导入 {} 个配置段到 {}（建议随后运行 `datasim config validate` 复核）",
            copied.len(),
            dest.display()
        ),
    );
    if !ctx.quiet {
        for name in &copied {
            println!("  {name}");
        }
    }
    0
}

// ---------------------------------------------------------------------------
// logs
// ---------------------------------------------------------------------------

fn cmd_logs(args: &[String]) -> i32 {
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
fn read_logs(limit: Option<u64>, level: &str, contains: Option<&str>) -> Result<Value, i32> {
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

fn log_lines(v: &Value) -> Vec<String> {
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
fn new_log_lines(prev: &[String], cur: &[String]) -> Vec<String> {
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

fn logs_follow(ctx: &Ctx, level: &str, contains: Option<&str>) -> i32 {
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

// ---------------------------------------------------------------------------
// syslog
// ---------------------------------------------------------------------------

fn cmd_syslog(args: &[String]) -> i32 {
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

fn syslog_status_cmd(args: &[String]) -> i32 {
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

fn syslog_status_text(v: &Value) -> String {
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

fn syslog_send(args: &[String]) -> i32 {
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

// ---------------------------------------------------------------------------
// kafka
// ---------------------------------------------------------------------------

fn cmd_kafka(args: &[String]) -> i32 {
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

fn kafka_produce(args: &[String]) -> i32 {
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

fn kafka_status_text(v: &Value) -> String {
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

fn kafka_consume(args: &[String]) -> i32 {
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

fn kafka_consume_status(args: &[String], show: bool) -> i32 {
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

// ---------------------------------------------------------------------------
// snmp
// ---------------------------------------------------------------------------

fn cmd_snmp(args: &[String]) -> i32 {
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

fn snmp_agent(args: &[String]) -> i32 {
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

fn snmp_status_text(v: &Value) -> String {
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
fn parse_snmp_version(raw: &str) -> Result<u64, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "v1" => Ok(1),
        "2" | "2c" | "v2" | "v2c" => Ok(2),
        "3" | "v3" => Ok(3),
        other => Err(format!("--version 只能是 1 / 2c / 3：{other}")),
    }
}

fn snmp_trap(args: &[String]) -> i32 {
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
fn parse_auth_proto(raw: &str) -> Result<String, String> {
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
fn parse_priv_proto(raw: &str) -> Result<String, String> {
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

fn snmp_query_cmd(args: &[String], sub: &str) -> i32 {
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

// ---------------------------------------------------------------------------
// cert
// ---------------------------------------------------------------------------

fn cmd_cert(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / generate / delete / export / engine）");
        eprint!("{}", help_cert());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => cert_list(rest),
        "generate" => cert_generate(rest),
        "delete" => cert_delete(rest),
        "export" => cert_export(rest),
        "engine" => cert_engine(rest),
        other => {
            eprintln!("✗ 未知的 cert 子操作：{other}");
            eprint!("{}", help_cert());
            1
        }
    }
}

fn cert_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("cert list 不接受位置参数");
    }
    let limit = match opt_u64(&p, "limit") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    let mut a = Map::new();
    if let Some(n) = limit {
        a.insert("limit".into(), json!(n));
    }
    let v = match read_tool("list_certs", &Value::Object(a)) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let items = v
        .get("certs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!(
        "证书库：共 {} 张，显示 {} 张",
        scalar_text(&v["total"]),
        scalar_text(&v["returned"]),
    );
    if items.is_empty() {
        if !ctx.quiet {
            println!("（证书库为空）");
        }
        return 0;
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|c| {
            let algo = format!(
                "{}{}",
                scalar_text(&c["publicKeyAlgorithm"]),
                c["publicKeyBits"]
                    .as_u64()
                    .map(|b| format!("/{b}"))
                    .unwrap_or_default()
            );
            vec![
                scalar_text(&c["id"]),
                scalar_text(&c["name"]),
                algo,
                scalar_text(&c["daysLeft"]),
                scalar_text(&c["status"]),
            ]
        })
        .collect();
    print!(
        "{}",
        table(&["ID", "名称", "公钥算法", "剩余天数", "状态"], &rows)
    );
    0
}

fn cert_generate(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["name", "algo", "cn", "org", "ou", "country", "state", "locality", "san-dns", "san-ip", "days", "digest", "bits", "sym-algo", "p12-cipher", "p12-password", "engine"], &["is-ca", "embed-sym", "export-p12", "dual-cert"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "cert generate 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    let Some(name) = p.value("name") else {
        return bad("需要 --name <证书名称>");
    };
    let mut a = Map::new();
    a.insert("name".into(), json!(name));
    if let Some(algo) = p.value("algo") {
        a.insert("algo".into(), json!(algo));
    }
    // 字符串字段（CLI 选项名 → 工具参数名）
    for (opt, key) in [
        ("cn", "cn"),
        ("org", "org"),
        ("ou", "ou"),
        ("country", "country"),
        ("state", "state"),
        ("locality", "locality"),
        ("san-dns", "sanDns"),
        ("san-ip", "sanIp"),
        ("digest", "digest"),
        ("sym-algo", "symAlgo"),
        ("p12-cipher", "p12Cipher"),
        ("engine", "enginePath"),
    ] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    if let Some(raw) = p.value("p12-password") {
        match resolve_secret(raw) {
            Ok(s) => {
                a.insert("p12Password".into(), json!(s));
            }
            Err(e) => return bad(&e),
        }
    }
    for (opt, key) in [("days", "days"), ("bits", "bits")] {
        match opt_u64(&p, opt) {
            Ok(Some(v)) => {
                a.insert(key.into(), json!(v));
            }
            Ok(None) => {}
            Err(e) => return bad(&e),
        }
    }
    for (flag, key) in [
        ("is-ca", "isCa"),
        ("embed-sym", "embedSym"),
        ("export-p12", "exportP12"),
        ("dual-cert", "dualCert"),
    ] {
        if p.flag(flag) {
            a.insert(key.into(), json!(true));
        }
    }
    run_write(&ctx, "generate_cert", Value::Object(a))
}

fn cert_delete(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(id) = p.positional(0) else {
        return bad("用法：datasim cert delete <id>");
    };
    if p.pos.len() > 1 {
        return bad("cert delete 只接受一个证书 id");
    }
    run_write(&ctx, "delete_cert", json!({ "id": id }))
}

fn cert_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["out", "password"], &["with-key"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(id) = p.positional(0) else {
        return bad("用法：datasim cert export <id> --out <file>");
    };
    if p.pos.len() > 1 {
        return bad("cert export 只接受一个证书 id");
    }
    let Some(out) = p.value("out") else {
        return bad("需要 --out <文件路径>（.crt / .pem / .cer）");
    };
    if !ctx.quiet {
        if p.flag("with-key") || p.value("password").is_some() {
            println!(
                "  提示：export_cert 会自动同时写出同目录同名的 .key 与 .p12（若在库），--with-key / --password 无需指定"
            );
        }
    }
    run_write(&ctx, "export_cert", json!({ "id": id, "path": out }))
}

fn cert_engine(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / probe / set）");
        eprint!("{}", help_cert());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" | "probe" => cert_engine_list(&rest.to_vec(), sub == "probe"),
        "set" => cert_engine_set(rest),
        other => {
            eprintln!("✗ 未知的 cert engine 子操作：{other}");
            eprint!("{}", help_cert());
            1
        }
    }
}

fn cert_engine_list(args: &[String], probe_mode: bool) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.pos.len() > 1 {
        return bad("cert engine list/probe 最多接受一个引擎路径");
    }
    // 当前配置（certs.engine_path，空串 = 自动选择）
    let configured = read_tool("get_config", &json!({ "section": "certs" }))
        .ok()
        .and_then(|v| {
            v.pointer("/config/engine_path")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();

    // 给了路径：只探测该可执行文件（只读校验）；否则探测本机候选
    let engines: Vec<crate::certs::engine::EngineInfo> = if let Some(path) = p.positional(0) {
        match crate::certs::engine::probe_user(path) {
            Ok(info) => vec![info],
            Err(e) => {
                if ctx.json {
                    print_json(&json!({
                        "configured": configured,
                        "engines": [],
                        "error": e,
                    }));
                } else {
                    eprintln!("✗ {e}");
                }
                return 1;
            }
        }
    } else {
        crate::certs::engine::detect_all()
    };

    if ctx.json {
        let items: Vec<Value> = engines
            .iter()
            .map(|e| {
                json!({
                    "kind": e.kind.label(),
                    "version": e.version,
                    "path": e.path.display().to_string(),
                })
            })
            .collect();
        print_json(&json!({
            "configured": if configured.is_empty() { Value::Null } else { json!(configured) },
            "mode": if configured.is_empty() { "auto" } else { "manual" },
            "engines": items,
        }));
        return 0;
    }
    if !probe_mode || p.positional(0).is_none() {
        println!(
            "当前引擎配置：{}",
            if configured.is_empty() {
                "自动选择（certs.engine_path 为空）".to_string()
            } else {
                format!("手动指定 {configured}")
            }
        );
    }
    if engines.is_empty() {
        println!("未探测到可用的 Tongsuo / OpenSSL 引擎（可放入 tools/tongsuo，或用 cert engine set <path> 指定）");
        return 0;
    }
    println!("探测到 {} 个可用引擎（铜锁优先）：", engines.len());
    for (i, e) in engines.iter().enumerate() {
        println!(
            "  {}) {} · {} → {}",
            i + 1,
            e.kind.label(),
            truncate_chars(e.version.trim(), 60),
            e.path.display()
        );
    }
    0
}

fn cert_engine_set(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(target) = p.positional(0) else {
        return bad("用法：datasim cert engine set <引擎可执行文件路径|auto>");
    };
    if p.pos.len() > 1 {
        return bad("cert engine set 只接受一个参数");
    }
    if target.eq_ignore_ascii_case("auto") {
        // 恢复自动选择：certs.engine_path 写回空串（tools.rs：空串表示自动选择）
        return run_write(
            &ctx,
            "patch_config",
            json!({ "section": "certs", "patch": { "engine_path": "" } }),
        );
    }
    run_write(&ctx, "set_cert_engine", json!({ "path": target }))
}

// ---------------------------------------------------------------------------
// oid
// ---------------------------------------------------------------------------

fn cmd_oid(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / random / import / export / upsert / delete / clear）");
        eprint!("{}", help_oid());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => oid_list(rest),
        "random" => oid_random(rest),
        "import" => oid_import(rest),
        "export" => oid_export(rest),
        "upsert" => oid_upsert(rest),
        "delete" => oid_delete(rest),
        "clear" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "clear_oids", json!({}))
        }
        other => {
            eprintln!("✗ 未知的 oid 子操作：{other}");
            eprint!("{}", help_oid());
            1
        }
    }
}

fn oid_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit", "offset"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid list 不接受位置参数");
    }
    let mut a = Map::new();
    match opt_u64(&p, "limit") {
        Ok(Some(n)) => {
            a.insert("limit".into(), json!(n));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    match opt_u64(&p, "offset") {
        Ok(Some(n)) => {
            a.insert("offset".into(), json!(n));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    let v = match read_tool("list_mib", &Value::Object(a)) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let entries = v
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!(
        "MIB 条目：共 {} 条（来源 {}），本次返回 {} 条，偏移 {}{}",
        scalar_text(&v["count"]),
        scalar_text(&v["source"]),
        scalar_text(&v["returned"]),
        scalar_text(&v["offset"]),
        if v.get("truncated").and_then(Value::as_bool) == Some(true) {
            "（还有更多，可用 --offset 翻页）"
        } else {
            ""
        }
    );
    if entries.is_empty() {
        if !ctx.quiet {
            println!("（没有条目）");
        }
        return 0;
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                scalar_text(&e["oid"]),
                scalar_text(&e["kind"]),
                scalar_text(&e["mode"]),
                scalar_text(&e["min"]),
                scalar_text(&e["max"]),
            ]
        })
        .collect();
    print!(
        "{}",
        table(&["OID", "类型", "方式", "固定值/最小值", "最大值"], &rows)
    );
    0
}

fn oid_random(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["count", "prefix", "depth-min", "depth-max", "depth_min", "depth_max", "kind", "mode", "min", "max"], &["sequential", "replace", "save"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid random 不接受位置参数");
    }
    let count = match opt_u64(&p, "count") {
        Ok(Some(n)) => n,
        Ok(None) => return bad("需要 --count <条数>（1~1000）"),
        Err(e) => return bad(&e),
    };
    let mut a = Map::new();
    a.insert("count".into(), json!(count));
    if let Some(v) = p.value("prefix") {
        a.insert("prefix".into(), json!(v));
    }
    for (opt, key) in [
        ("depth-min", "depthMin"),
        ("depth-max", "depthMax"),
        ("depth_min", "depthMin"),
        ("depth_max", "depthMax"),
    ] {
        match opt_u64(&p, opt) {
            Ok(Some(v)) => {
                a.insert(key.into(), json!(v));
            }
            Ok(None) => {}
            Err(e) => return bad(&e),
        }
    }
    if p.flag("sequential") {
        a.insert("sequential".into(), json!(true));
    }
    if p.flag("replace") {
        a.insert("replace".into(), json!(true));
    }
    for (opt, key) in [("kind", "kind"), ("mode", "mode"), ("min", "min"), ("max", "max")] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    run_write(&ctx, "random_oids", Value::Object(a))
}

fn oid_import(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["mib"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.flag("mib") {
        if p.positional(0).is_some() {
            return bad("--mib 与 <file.json> 互斥（二选一）");
        }
        return run_write(&ctx, "import_oids", json!({ "mib": true }));
    }
    let Some(path) = p.positional(0) else {
        return bad("用法：datasim oid import <file.json> | datasim oid import --mib");
    };
    if p.pos.len() > 1 {
        return bad("oid import 只接受一个文件路径");
    }
    run_write(&ctx, "import_oids", json!({ "path": path }))
}

fn oid_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(path) = p.positional(0) else {
        return bad("用法：datasim oid export <file.json>");
    };
    if p.pos.len() > 1 {
        return bad("oid export 只接受一个文件路径");
    }
    run_write(&ctx, "export_oids", json!({ "path": path }))
}

fn oid_upsert(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["index", "oid", "kind", "mode", "min", "max"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid upsert 不接受位置参数（用 --index / --oid 指定条目）");
    }
    let mut a = Map::new();
    match opt_u64(&p, "index") {
        Ok(Some(i)) => {
            a.insert("index".into(), json!(i));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    for (opt, key) in [
        ("oid", "oid"),
        ("kind", "kind"),
        ("mode", "mode"),
        ("min", "min"),
        ("max", "max"),
    ] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    run_write(&ctx, "upsert_oid", Value::Object(a))
}

fn oid_delete(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["oid"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.pos.len() > 1 {
        return bad("oid delete 只接受一个条目下标（或改用 --oid）");
    }
    let mut a = Map::new();
    if let Some(pos) = p.positional(0) {
        match pos.parse::<u64>() {
            Ok(i) => {
                a.insert("index".into(), json!(i));
            }
            Err(_) => return bad(&format!("条目下标需要非负整数：{pos}（或改用 --oid <OID>）")),
        }
    }
    if let Some(oid) = p.value("oid") {
        a.insert("oid".into(), json!(oid));
    }
    if a.is_empty() {
        return bad("用法：datasim oid delete <index> | datasim oid delete --oid <OID>");
    }
    run_write(&ctx, "delete_oid", Value::Object(a))
}

// ---------------------------------------------------------------------------
// kem
// ---------------------------------------------------------------------------

fn cmd_kem(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（generate）");
        eprint!("{}", help_kem());
        return 1;
    };
    let rest = &args[1..];
    if sub != "generate" {
        eprintln!("✗ 未知的 kem 子操作：{sub}（仅支持 generate）");
        eprint!("{}", help_kem());
        return 1;
    }
    let (p, ctx) = match prep_checked(rest, &[], &["name", "algo"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("kem generate 不接受位置参数（用 --name / --algo）");
    }
    let Some(name) = p.value("name") else {
        return bad("需要 --name <名称>（字母、数字、-、_）");
    };
    let mut a = Map::new();
    a.insert("name".into(), json!(name));
    if let Some(algo) = p.value("algo") {
        a.insert("algo".into(), json!(algo));
    }
    run_write(&ctx, "generate_kem", Value::Object(a))
}

// ---------------------------------------------------------------------------
// probe
// ---------------------------------------------------------------------------

fn cmd_probe(args: &[String]) -> i32 {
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
fn split_target(raw: &str, default_port: u16) -> Result<(String, u16), String> {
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

fn probe_cmd(args: &[String], kind: &str) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["target", "port", "sni", "timeout-ms", "export"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("probe {kind} 不接受位置参数：{}", p.pos.join(" ")));
    }
    let Some(target) = p.value("target") else {
        return bad("需要 --target <host:port>");
    };
    let default_port: u16 = if kind == "tls" { 443 } else { 22 };
    let (host, mut port) = match split_target(target, default_port) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    match opt_u16(&p, "port") {
        Ok(Some(x)) => port = x,
        Ok(None) => {}
        Err(e) => return bad(&e),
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
        Ok(Some(t)) => {
            a.insert("timeoutMs".into(), json!(t));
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

// ---------------------------------------------------------------------------
// monitor
// ---------------------------------------------------------------------------

fn cmd_monitor(args: &[String]) -> i32 {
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
fn check_metric(raw: &str) -> Result<String, String> {
    let m = raw.trim().to_ascii_lowercase();
    if ["cpu", "mem", "disk", "net"].contains(&m.as_str()) {
        Ok(m)
    } else {
        Err(format!("--metric 只能是 cpu / mem / disk / net：{raw}"))
    }
}

/// 当前监控快照：daemon 模式 `GET /api/v1/monitor/current`，`--local` 读进程内引擎
fn monitor_current_data() -> Result<Value, i32> {
    if local_mode() {
        return Ok(crate::monitor::current_json());
    }
    rest_json("GET", "/api/v1/monitor/current", None)
}

/// 监控历史分桶：daemon 模式 `GET /api/v1/monitor/history?minutes=&interval=&metric=`，
/// `--local` 读进程内引擎
fn monitor_history_data(minutes: u64, interval: u64, metric: &str) -> Result<Value, i32> {
    if local_mode() {
        return Ok(crate::monitor::history_json(minutes, interval, metric));
    }
    rest_json(
        "GET",
        &format!("/api/v1/monitor/history?minutes={minutes}&interval={interval}&metric={metric}"),
        None,
    )
}

fn monitor_show(args: &[String]) -> i32 {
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

fn monitor_history(args: &[String]) -> i32 {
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

fn monitor_export(args: &[String]) -> i32 {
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

fn monitor_alerts(args: &[String]) -> i32 {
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
