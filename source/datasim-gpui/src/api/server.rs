//! 手写 HTTP/1.1 REST 服务端（只用 tokio 的 `AsyncRead` / `AsyncWrite` + `serde_json`）。
//!
//! 由 `datasim daemon` 驱动：daemon 负责 TCP 监听与 TLS 握手，把建立好的流交给
//! [`serve_conn`]（async 流：TCP / native-tls / TLCP）或 [`serve_conn_sync`]
//! （阻塞流：Linux 上 OpenSSL mTLS 的 `SslStream`）。两条传输路径共用同一个同步核心
//! [`handle_request_bytes`]（解析 / 路由 / 鉴权 / 访问日志 / 响应），语义一致；
//! 本模块只做「解析 1 个请求 → 路由 → 写响应 → 关闭连接」。
//!
//! 约定：
//! - 每条连接只处理 1 个请求（`Connection: close`，响应带 `Cache-Control: no-store`）；
//! - 请求头 ≤ 16 KiB（超出 431），请求体 ≤ 1 MiB（超出 413），不支持 `Transfer-Encoding`（400）；
//! - 读取完整请求（头 + 体）总时限 15 秒（超出 408）；只限制读取，不限制工具执行与写响应；
//! - `/health` 免鉴权，其余路径要求 `Authorization: Bearer <token>`（常数时间比较）；
//! - 非回环来源且 `allow_remote == false` → 403（在鉴权之前拦住）；
//! - 错误信封统一 `{"error":{"code","message"}}`；工具结果信封 `{"ok","isError","text","data"}`，
//!   其中 `text` 与 MCP `content[0].text` 逐字一致（读工具 = `value.to_string()`，写工具 = `CommandResult.message`）；
//! - 每次工具调用都写一条访问日志（`data/config/mcp_access.jsonl`，与 MCP 同一套脱敏/截断规则）。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::core::mcp::CONFIG_SECTIONS;

/// 请求头上限 16 KiB
const MAX_HEAD: usize = 16 * 1024;
/// 请求体上限 1 MiB
const MAX_BODY: usize = 1024 * 1024;
/// 读取完整请求（头 + 体）的总时限：防慢速滴流攻击，不限制工具执行（最长 150s）与写响应
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// 同步（阻塞 socket）路径的读轮询超时上限：调用方（daemon 的 OpenSSL 分支）把底层 socket 的
/// 读超时设为此值，`serve_conn_sync*` 按 `REQUEST_READ_TIMEOUT` 总截止时间判 408，
/// 请求读取结束后由 `after_read` 恢复为 `None`，避免影响工具执行与写响应。
pub const SYNC_READ_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// 同步路径遇到 WouldBlock / TimedOut 且未到总截止时间时的短暂退避（防止非阻塞流上空转）
const SYNC_READ_RETRY_BACKOFF: Duration = Duration::from_millis(10);

/// 服务端运行态（由 daemon 组装一次，每个连接 clone 一份 `Arc`）
pub struct ServerState {
    /// 进程内 Engine 宿主（写工具经它交给独占 `Engine` 的线程执行）
    pub host: Arc<crate::headless::local::EngineHost>,
    /// 访问令牌（`Authorization: Bearer <token>` 与运行令牌文件内容一致）
    pub token: String,
    /// 实际监听地址（如 `127.0.0.1:18765`），回给 `/health` 与 `/api/v1/status`
    pub listen: String,
    /// 是否允许非回环来源访问（默认 false：只接受本机）
    pub allow_remote: bool,
    /// 进程启动时刻（算 `uptimeSecs`）
    pub started: Instant,
    /// `POST /api/v1/shutdown` 后 `send(true)`，daemon 据此优雅退出
    pub shutdown: tokio::sync::watch::Sender<bool>,
}

/// 对端信息：TCP 地址 + mTLS 客户端证书 CN（非 mTLS 或无客户端证书时为 `None`）
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub tls_cn: Option<String>,
}

/// 已解析的完整 HTTP 请求（请求头 + 请求体）
struct ParsedReq {
    head: Head,
    body: Vec<u8>,
}

/// 处理单条 async 连接（已完成的 TCP / TLS / TLCP 流）：解析 1 个 HTTP/1.1 请求 → 路由 → 写响应 → 关闭
pub async fn serve_conn<S>(mut io: S, peer: SocketAddr, state: Arc<ServerState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // 只给「读请求（头 + 体）」设总时限：防慢速滴流攻击；工具执行（最长 150s）与写响应不受影响
    let req = match read_request_async_timeout(&mut io, REQUEST_READ_TIMEOUT).await {
        Ok(Some(r)) => r,
        // 客户端连上就断开（没发请求）：不回包
        Ok(None) => return,
        Err(e) => {
            let _ = io.write_all(&e.into_response().to_bytes()).await;
            let _ = io.flush().await;
            let _ = io.shutdown().await;
            return;
        }
    };
    let peer_info = PeerInfo {
        addr: peer,
        tls_cn: None,
    };
    // 共享核心是同步的（工具调用本身阻塞），丢到阻塞线程池执行
    let st = state.clone();
    let response = match tokio::task::spawn_blocking(move || {
        handle_request_bytes(&req, &peer_info, &st)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => error_response(500, "internal", &format!("内部任务失败：{e}")),
    };
    let _ = io.write_all(&response.to_bytes()).await;
    let _ = io.flush().await;
    let _ = io.shutdown().await;
}

/// 处理单条同步（阻塞）连接（Linux 上 OpenSSL mTLS 的 `SslStream<TcpStream>`）：
/// 同步读 1 个 HTTP/1.1 请求 → 共享核心 → 写响应（`Connection: close`）；流由调用方关闭
/// （TLS 流 drop 时发送 close_notify，这里不主动 shutdown）。
/// 调用方须先把阻塞 socket 的读超时设为不超过 `SYNC_READ_POLL_INTERVAL`（不能为 `None`），
/// 读取才会在总时限内返回 408；请求读完后请用 [`serve_conn_sync_with`] 恢复读超时。
pub fn serve_conn_sync<S: std::io::Read + std::io::Write>(
    io: &mut S,
    peer: SocketAddr,
    tls_cn: Option<String>,
    state: &Arc<ServerState>,
) {
    serve_conn_sync_with(io, peer, tls_cn, state, |_| {});
}

/// 同 [`serve_conn_sync`]，但在请求读取结束（成功 / 失败 / 客户端直接断开）后、执行工具前
/// 调用一次 `after_read(io)`：同步 socket 路径的调用方借此把轮询读超时恢复为 `None`，
/// 避免影响后续工具调用与写响应。
pub fn serve_conn_sync_with<S, F>(
    io: &mut S,
    peer: SocketAddr,
    tls_cn: Option<String>,
    state: &Arc<ServerState>,
    after_read: F,
) where
    S: std::io::Read + std::io::Write,
    F: FnOnce(&mut S),
{
    let read = read_request_sync(io);
    after_read(io);
    let req = match read {
        Ok(Some(r)) => r,
        // 客户端连上就断开（没发请求）：不回包
        Ok(None) => return,
        Err(e) => {
            let out = e.into_response().to_bytes();
            let _ = std::io::Write::write_all(io, &out);
            let _ = std::io::Write::flush(io);
            return;
        }
    };
    let peer_info = PeerInfo {
        addr: peer,
        tls_cn,
    };
    // 与 async 路径（spawn_blocking 的 JoinError → 500）保持同一错误码语义
    let response = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handle_request_bytes(&req, &peer_info, state)
    })) {
        Ok(r) => r,
        Err(_) => error_response(500, "internal", "内部任务失败：panic"),
    };
    let out = response.to_bytes();
    let _ = std::io::Write::write_all(io, &out);
    let _ = std::io::Write::flush(io);
}

// ---------------------------------------------------------------------------
// HTTP 基础：解析 / 错误 / 响应
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HttpError {
    code: u16,
    kind: &'static str,
    message: String,
}

impl HttpError {
    fn new(code: u16, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
        }
    }

    fn into_response(self) -> Response {
        error_response(self.code, self.kind, &self.message)
    }
}

fn bad_request(message: impl Into<String>) -> HttpError {
    HttpError::new(400, "bad_request", message)
}

fn request_timeout() -> HttpError {
    HttpError::new(
        408,
        "request_timeout",
        format!(
            "读取请求超时（超过 {} 秒）",
            REQUEST_READ_TIMEOUT.as_secs()
        ),
    )
}

struct Response {
    code: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Response {
    fn json(v: &Value) -> Self {
        Self::json_status(200, v)
    }

    fn json_status(code: u16, v: &Value) -> Self {
        Self {
            code,
            content_type: "application/json; charset=utf-8".to_string(),
            body: v.to_string().into_bytes(),
        }
    }

    fn text(code: u16, content_type: &str, body: String) -> Self {
        Self {
            code,
            content_type: content_type.to_string(),
            body: body.into_bytes(),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            self.code,
            reason_phrase(self.code),
            self.content_type,
            self.body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

/// 统一错误信封：`{"error":{"code","message"}}`
fn error_response(code: u16, kind: &str, message: &str) -> Response {
    Response::json_status(code, &json!({ "error": { "code": kind, "message": message } }))
}

/// 已解析的请求头
struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl Head {
    /// 取请求头（名字大小写不敏感）
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// 解析请求行 + 头（输入是到 `\r\n\r\n` 为止的原始字节转成的文本）
fn parse_head(raw: &str) -> Result<Head, HttpError> {
    let mut lines = raw.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty() || target.is_empty() || version.is_empty() {
        return Err(bad_request("请求行必须是 `METHOD 路径 HTTP/1.1`"));
    }
    if !version.starts_with("HTTP/1.") {
        return Err(bad_request(format!("不支持的 HTTP 版本：{version}")));
    }
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        // obs-fold（以空白开头的续行）不支持
        let Some((k, v)) = line.split_once(':') else {
            return Err(bad_request(format!("请求头无法解析：{line}")));
        };
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(Head {
        method: method.to_ascii_uppercase(),
        target: target.to_string(),
        headers,
    })
}

/// 读请求头；返回 `(头字节, 头之后已读到的多余字节)`，连接直接关闭时返回 `None`
async fn read_head<S: AsyncRead + Unpin>(
    io: &mut S,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, HttpError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok(Some((head, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Err(HttpError::new(
                431,
                "headers_too_large",
                format!("请求头超过 {} KiB", MAX_HEAD / 1024),
            ));
        }
        let n = io
            .read(&mut tmp)
            .await
            .map_err(|e| bad_request(format!("读取请求失败：{e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(bad_request("请求在请求头结束前就断了"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// 读满 `len` 字节请求体（`body` 是读请求头时顺带读到的多余字节）
async fn read_body<S: AsyncRead + Unpin>(
    io: &mut S,
    mut body: Vec<u8>,
    len: usize,
) -> Result<Vec<u8>, HttpError> {
    let mut tmp = [0u8; 8192];
    while body.len() < len {
        let want = (len - body.len()).min(tmp.len());
        let n = io
            .read(&mut tmp[..want])
            .await
            .map_err(|e| bad_request(format!("读取请求体失败：{e}")))?;
        if n == 0 {
            return Err(bad_request("请求体不完整（Content-Length 与实际长度不符）"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(len);
    Ok(body)
}

/// 共享：解析请求头原始字节并校验 `Transfer-Encoding` / `Content-Length` → `(Head, 体长度)`
fn parse_request_head(head_bytes: &[u8]) -> Result<(Head, usize), HttpError> {
    let raw = String::from_utf8_lossy(head_bytes).to_string();
    let head = parse_head(&raw)?;

    if head.header("transfer-encoding").is_some() {
        return Err(bad_request("不支持 Transfer-Encoding，请用 Content-Length"));
    }
    let len = match head.header("content-length") {
        None => 0usize,
        Some(v) => v
            .trim()
            .parse::<usize>()
            .map_err(|_| bad_request(format!("Content-Length 不合法：{v:?}")))?,
    };
    if len > MAX_BODY {
        return Err(HttpError::new(
            413,
            "payload_too_large",
            format!(
                "请求体上限 {} KiB（Content-Length={len}）",
                MAX_BODY / 1024
            ),
        ));
    }
    Ok((head, len))
}

/// async 路径：读头 + 共享校验 + 读体
async fn read_request_async<S: AsyncRead + Unpin>(
    io: &mut S,
) -> Result<Option<ParsedReq>, HttpError> {
    let Some((head_bytes, leftover)) = read_head(io).await? else {
        return Ok(None);
    };
    let (head, len) = parse_request_head(&head_bytes)?;
    let body = read_body(io, leftover, len).await?;
    Ok(Some(ParsedReq { head, body }))
}

/// async 路径：给「读头 + 读体」整体加总时限（工具执行与写响应不在计时范围内）
async fn read_request_async_timeout<S: AsyncRead + Unpin>(
    io: &mut S,
    timeout: Duration,
) -> Result<Option<ParsedReq>, HttpError> {
    match tokio::time::timeout(timeout, read_request_async(io)).await {
        Ok(r) => r,
        Err(_) => Err(request_timeout()),
    }
}

/// 同步路径（与 async 路径同一套限制与错误码）：对任意阻塞 `Read` 读 1 个请求
fn read_request_sync<S: std::io::Read>(io: &mut S) -> Result<Option<ParsedReq>, HttpError> {
    read_request_sync_until(io, Instant::now() + REQUEST_READ_TIMEOUT)
}

/// 同步路径：在 `deadline` 前读头 + 共享校验 + 读体（测试可注入短截止时间）
fn read_request_sync_until<S: std::io::Read>(
    io: &mut S,
    deadline: Instant,
) -> Result<Option<ParsedReq>, HttpError> {
    let Some((head_bytes, leftover)) = read_head_sync(io, deadline)? else {
        return Ok(None);
    };
    let (head, len) = parse_request_head(&head_bytes)?;
    let body = read_body_sync(io, leftover, len, deadline)?;
    Ok(Some(ParsedReq { head, body }))
}

/// 同步读的可重试错误：阻塞 socket 的短轮询超时（WouldBlock/TimedOut）与信号中断（Interrupted）
fn is_retryable_sync_read(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

/// 同步读遇到可重试错误：未到总截止时间则短暂退避后继续；已到则统一 408
fn wait_sync_read_retry(e: &std::io::Error, deadline: Instant) -> Result<(), HttpError> {
    if Instant::now() >= deadline {
        return Err(request_timeout());
    }
    if !matches!(e.kind(), std::io::ErrorKind::Interrupted) {
        std::thread::sleep(SYNC_READ_RETRY_BACKOFF);
    }
    Ok(())
}

/// 同步读请求头；返回 `(头字节, 头之后已读到的多余字节)`，连接直接关闭时返回 `None`
fn read_head_sync<S: std::io::Read>(
    io: &mut S,
    deadline: Instant,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, HttpError> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok(Some((head, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Err(HttpError::new(
                431,
                "headers_too_large",
                format!("请求头超过 {} KiB", MAX_HEAD / 1024),
            ));
        }
        if Instant::now() >= deadline {
            return Err(request_timeout());
        }
        match std::io::Read::read(io, &mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(bad_request("请求在请求头结束前就断了"));
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if is_retryable_sync_read(&e) => wait_sync_read_retry(&e, deadline)?,
            Err(e) => return Err(bad_request(format!("读取请求失败：{e}"))),
        }
    }
}

/// 同步读满 `len` 字节请求体（`body` 是读请求头时顺带读到的多余字节）
fn read_body_sync<S: std::io::Read>(
    io: &mut S,
    mut body: Vec<u8>,
    len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, HttpError> {
    let mut tmp = [0u8; 8192];
    while body.len() < len {
        if Instant::now() >= deadline {
            return Err(request_timeout());
        }
        let want = (len - body.len()).min(tmp.len());
        match std::io::Read::read(io, &mut tmp[..want]) {
            Ok(0) => {
                return Err(bad_request("请求体不完整（Content-Length 与实际长度不符）"));
            }
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(e) if is_retryable_sync_read(&e) => wait_sync_read_retry(&e, deadline)?,
            Err(e) => return Err(bad_request(format!("读取请求体失败：{e}"))),
        }
    }
    body.truncate(len);
    Ok(body)
}

// ---------------------------------------------------------------------------
// 路由
// ---------------------------------------------------------------------------

enum Route {
    Health,
    Status,
    Tools,
    ToolCall(String),
    ConfigList,
    ConfigSection(String),
    ConfigValidate,
    Logs,
    LogsAccess,
    Certs,
    MonitorCurrent,
    MonitorHistory,
    MonitorExport,
    Shutdown,
}

fn resolve_route(path: &str) -> Option<Route> {
    match path {
        "/health" => Some(Route::Health),
        "/api/v1/status" => Some(Route::Status),
        "/api/v1/tools" => Some(Route::Tools),
        "/api/v1/config" => Some(Route::ConfigList),
        "/api/v1/config/validate" => Some(Route::ConfigValidate),
        "/api/v1/logs" => Some(Route::Logs),
        "/api/v1/logs/access" => Some(Route::LogsAccess),
        "/api/v1/certs" => Some(Route::Certs),
        "/api/v1/monitor/current" => Some(Route::MonitorCurrent),
        "/api/v1/monitor/history" => Some(Route::MonitorHistory),
        "/api/v1/monitor/export" => Some(Route::MonitorExport),
        "/api/v1/shutdown" => Some(Route::Shutdown),
        _ => {
            if let Some(rest) = path.strip_prefix("/api/v1/tools/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Some(Route::ToolCall(rest.to_string()));
                }
                return None;
            }
            if let Some(rest) = path.strip_prefix("/api/v1/config/") {
                // 注意：`/api/v1/config/validate` 上面已精确匹配（那是动作，不是配置段）
                if !rest.is_empty() && !rest.contains('/') {
                    return Some(Route::ConfigSection(rest.to_string()));
                }
            }
            None
        }
    }
}

fn allowed_methods(route: &Route) -> &'static [&'static str] {
    match route {
        Route::Health
        | Route::Status
        | Route::Tools
        | Route::ConfigList
        | Route::Logs
        | Route::LogsAccess
        | Route::Certs
        | Route::MonitorCurrent
        | Route::MonitorHistory
        | Route::MonitorExport => &["GET"],
        Route::ToolCall(_) | Route::ConfigValidate | Route::Shutdown => &["POST"],
        Route::ConfigSection(_) => &["GET", "PATCH"],
    }
}

/// 常数时间比较（长度 + 逐字节异或累计）
fn secure_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 兼容 absolute-form 请求目标（`GET http://host/path HTTP/1.1`）：剥掉 `http(s)://主机`
fn strip_absolute_form(target: &str) -> &str {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"));
    match rest {
        Some(r) => match r.find('/') {
            Some(pos) => &r[pos..],
            None => "/",
        },
        None => target,
    }
}

type Query = Vec<(String, String)>;

fn parse_query(raw: &str) -> Query {
    let mut out = Vec::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn q_get<'a>(q: &'a Query, key: &str) -> Option<&'a str> {
    q.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// 读一个整数查询参数（缺省/空串用 `default`，非整数或越界 → 400）
fn q_int(q: &Query, key: &str, default: u64, min: u64, max: u64) -> Result<u64, HttpError> {
    match q_get(q, key) {
        None => Ok(default),
        Some(s) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(default);
            }
            let n: u64 = s
                .parse()
                .map_err(|_| bad_request(format!("{key} 必须是整数（当前 {s:?}）")))?;
            if n < min || n > max {
                return Err(bad_request(format!(
                    "{key} 必须在 {min}–{max} 之间（当前 {n}）"
                )));
            }
            Ok(n)
        }
    }
}

/// 门禁 + 鉴权 + 路由 + 方法校验（纯函数，便于单测）
fn precheck(
    head: &Head,
    peer_ip: IpAddr,
    token: &str,
    allow_remote: bool,
) -> Result<(Route, Query), HttpError> {
    // 1) 来源门禁：非回环来源在 allow_remote=false 时一律 403（含 /health）
    if !peer_ip.is_loopback() && !allow_remote {
        return Err(HttpError::new(
            403,
            "forbidden",
            format!("不接受来自 {peer_ip} 的访问（daemon 默认只允许回环来源）"),
        ));
    }
    // 2) 目标 → path + query（去尾部斜杠）
    let target = head.target.trim();
    let no_abs = strip_absolute_form(target);
    let (raw_path, raw_query) = match no_abs.split_once('?') {
        Some((p, q)) => (p, q),
        None => (no_abs, ""),
    };
    let mut path = raw_path.to_string();
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    if path.is_empty() {
        path = "/".to_string();
    }
    let query = parse_query(raw_query);

    // 3) /health 免鉴权
    if path == "/health" {
        if head.method != "GET" {
            return Err(HttpError::new(405, "method_not_allowed", "/health 只支持 GET"));
        }
        return Ok((Route::Health, query));
    }

    // 4) Bearer Token（先鉴权再暴露路由表）
    if token.is_empty() {
        return Err(HttpError::new(
            401,
            "unauthorized",
            "daemon 没有配置访问令牌（run/token 缺失）",
        ));
    }
    let got = head.header("authorization").unwrap_or("");
    let ok = match got.split_once(' ') {
        Some((scheme, rest)) => {
            scheme.eq_ignore_ascii_case("bearer")
                && secure_eq(rest.trim().as_bytes(), token.as_bytes())
        }
        None => false,
    };
    if !ok {
        return Err(HttpError::new(401, "unauthorized", "缺少或错误的 Bearer Token"));
    }

    // 5) 路由与方法
    let route = resolve_route(&path)
        .ok_or_else(|| HttpError::new(404, "not_found", format!("未知路径：{path}")))?;
    let allow = allowed_methods(&route);
    if !allow.contains(&head.method.as_str()) {
        return Err(HttpError::new(
            405,
            "method_not_allowed",
            format!("{path} 只支持 {}", allow.join(" / ")),
        ));
    }
    Ok((route, query))
}

// ---------------------------------------------------------------------------
// 连接主流程
// ---------------------------------------------------------------------------

/// 共享核心（同步）：已解析请求 + 对端信息 → 门禁/鉴权/路由/分发/访问日志 → 响应。
///
/// async 路径经 `spawn_blocking` 调用、同步路径（OpenSSL mTLS）直接调用，两边看到的
/// 状态码 / 信封 / 文本完全一致。
fn handle_request_bytes(req: &ParsedReq, peer: &PeerInfo, state: &ServerState) -> Response {
    let (route, query) = match precheck(&req.head, peer.addr.ip(), &state.token, state.allow_remote)
    {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let base = req
        .head
        .header("x-datasim-client")
        .map(sanitize_client)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rest".to_string());
    // mTLS 客户端证书 CN 进访问日志：`{base}[cn={cn}]`
    let client = match peer
        .tls_cn
        .as_deref()
        .map(sanitize_client)
        .filter(|s| !s.is_empty())
    {
        Some(cn) => format!("{base}[cn={cn}]"),
        None => base,
    };
    dispatch(route, &req.head.method, query, &req.body, client, peer, state)
}

/// 客户端名：去控制字符、压空白、截断 64 字符（同 MCP 的 `sanitize_client`）
fn sanitize_client(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
    cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(64)
        .collect()
}

fn dispatch(
    route: Route,
    method: &str,
    q: Query,
    body: &[u8],
    client: String,
    peer: &PeerInfo,
    state: &ServerState,
) -> Response {
    match route {
        Route::Health => Response::json(&json!({
            "status": "ok",
            "version": crate::changelog::VERSION,
            "pid": std::process::id(),
            "uptimeSecs": state.started.elapsed().as_secs(),
            "listen": state.listen,
        })),
        Route::Status => status(state),
        Route::Tools => match crate::core::mcp::tool_list() {
            list => Response::json(&Value::Array(list)),
        },
        Route::ToolCall(name) => tool_call(name, body, &client, peer, state),
        Route::ConfigList => config_list(),
        Route::ConfigValidate => config_validate(),
        Route::ConfigSection(section) => {
            if !CONFIG_SECTIONS.contains(&section.as_str()) {
                return error_response(
                    404,
                    "not_found",
                    &format!(
                        "未知配置段：{section}（可用：{}）",
                        CONFIG_SECTIONS.join("、")
                    ),
                );
            }
            if method == "GET" {
                config_get(section)
            } else {
                config_patch(section, body, state)
            }
        }
        Route::Logs => logs(q),
        Route::LogsAccess => logs_access(q),
        Route::Certs => certs(q),
        Route::MonitorCurrent => Response::json(&crate::monitor::current_json()),
        Route::MonitorHistory => monitor_history(q),
        Route::MonitorExport => monitor_export(q),
        Route::Shutdown => {
            if !peer.addr.ip().is_loopback() {
                return error_response(403, "forbidden", "只允许回环地址调用 /api/v1/shutdown");
            }
            let _ = state.shutdown.send(true);
            Response::json(&json!({ "ok": true, "message": "daemon 正在停止" }))
        }
    }
}

// ---------------------------------------------------------------------------
// 各路由的实现
// ---------------------------------------------------------------------------

/// `GET /api/v1/status`：MCP `get_overview` + daemon 信息 + 监控摘要
fn status(state: &ServerState) -> Response {
    let uptime = state.started.elapsed().as_secs();
    let listen = state.listen.clone();
    let pid = std::process::id();
    let mut v = crate::core::mcp::answers_overview();
    if let Some(o) = v.as_object_mut() {
        o.insert(
            "daemon".to_string(),
            json!({ "pid": pid, "uptimeSecs": uptime, "listen": listen }),
        );
        o.insert("monitor".to_string(), monitor_brief());
    }
    Response::json(&v)
}

/// 监控摘要：`{cpuPct, memPct, rxBps, txBps}`（监控未启用时各字段为 null）
fn monitor_brief() -> Value {
    let cur = crate::monitor::current_json();
    let cpu = cur.pointer("/cpu/usage_pct").and_then(Value::as_f64);
    let mem = cur.pointer("/mem/used_pct").and_then(Value::as_f64);
    let mut rx = 0f64;
    let mut tx = 0f64;
    let mut any = false;
    if let Some(nets) = cur.get("nets").and_then(Value::as_array) {
        for n in nets {
            if let Some(x) = n.get("rx_bps").and_then(Value::as_f64) {
                rx += x;
                any = true;
            }
            if let Some(x) = n.get("tx_bps").and_then(Value::as_f64) {
                tx += x;
                any = true;
            }
        }
    }
    json!({
        "cpuPct": cpu,
        "memPct": mem,
        "rxBps": if any { json!(rx.round() as u64) } else { Value::Null },
        "txBps": if any { json!(tx.round() as u64) } else { Value::Null },
    })
}

/// `POST /api/v1/tools/{name}`：只读工具走 `mcp::call_tool`，写工具走 `EngineHost`，两种都记访问日志
fn tool_call(
    name: String,
    body: &[u8],
    client: &str,
    peer: &PeerInfo,
    state: &ServerState,
) -> Response {
    if !crate::core::mcp::tool_exists(&name) {
        return error_response(404, "not_found", &format!("未知工具：{name}"));
    }
    let started = Instant::now();
    // 参数：空体按 {}，否则必须是 JSON 对象
    let args: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("请求体不是合法 JSON：{e}");
                log_access(
                    client,
                    peer,
                    &name,
                    &String::from_utf8_lossy(body),
                    false,
                    &msg,
                    started,
                );
                return error_response(400, "bad_request", &msg);
            }
        }
    };
    if !args.is_object() {
        let msg = "arguments 必须是 JSON 对象".to_string();
        log_access(client, peer, &name, &args.to_string(), false, &msg, started);
        return error_response(400, "bad_request", &msg);
    }

    let read_only = crate::core::mcp::tool_list().iter().any(|t| {
        t.get("name").and_then(Value::as_str) == Some(name.as_str())
            && t.pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool)
                == Some(true)
    });
    let timeout = tool_timeout(&name, &args);

    let (ok, is_error, text, data) = if read_only {
        match crate::core::mcp::call_tool(&name, &args) {
            Ok(v) => {
                let text = v.to_string();
                (true, false, text, v)
            }
            Err(e) => (false, true, e.to_string(), Value::Null),
        }
    } else {
        match state.host.call(&name, &args, timeout) {
            Ok(res) => (
                res.ok,
                !res.ok,
                res.message,
                if res.data.is_null() {
                    Value::Null
                } else {
                    res.data
                },
            ),
            Err(e) => (false, true, e, Value::Null),
        }
    };

    log_access(client, peer, &name, &args.to_string(), !is_error, &text, started);
    Response::json(&json!({
        "ok": ok,
        "isError": is_error,
        "text": text,
        "data": data,
    }))
}

/// 写工具超时口径：与 `core::mcp::tools::action` 完全一致
fn tool_timeout(name: &str, args: &Value) -> Duration {
    if name == "generate_cert" {
        // 引擎侧生成上限 120 秒 + 余量
        Duration::from_secs(150)
    } else if name == "snmp_query" {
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

/// 访问日志：追加一行到 `data/config/mcp_access.jsonl`（与 MCP 同一套脱敏/截断）
fn log_access(
    client: &str,
    peer: &PeerInfo,
    tool: &str,
    args: &str,
    ok: bool,
    detail: &str,
    started: Instant,
) {
    crate::core::mcp::record_tool_access(
        client,
        &peer.addr.ip().to_string(),
        tool,
        args,
        ok,
        detail,
        started.elapsed().as_millis() as u64,
    );
}

/// `GET /api/v1/config`：各配置段文件的存在性与可解析性
fn config_list() -> Response {
    let sections: Vec<Value> = CONFIG_SECTIONS
        .iter()
        .map(|name| {
            let path = crate::core::util::config_path(&format!("{name}.json"));
            let exists = path.is_file();
            let ok = if exists {
                read_json_result(&path).is_ok()
            } else {
                true
            };
            json!({ "name": name, "exists": exists, "ok": ok })
        })
        .collect();
    Response::json(&json!({ "sections": sections }))
}

/// `POST /api/v1/config/validate`：逐段校验，返回第一处解析错误
fn config_validate() -> Response {
    let mut all = true;
    let mut sections: Vec<Value> = Vec::new();
    for name in CONFIG_SECTIONS {
        let path = crate::core::util::config_path(&format!("{name}.json"));
        if !path.is_file() {
            sections.push(json!({ "name": name, "exists": false, "ok": true }));
            continue;
        }
        match read_json_result(&path) {
            Ok(_) => sections.push(json!({ "name": name, "exists": true, "ok": true })),
            Err(e) => {
                all = false;
                sections.push(json!({
                    "name": name,
                    "exists": true,
                    "ok": false,
                    "error": e,
                }));
            }
        }
    }
    Response::json(&json!({ "ok": all, "sections": sections }))
}

fn read_json_result(path: &std::path::Path) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取失败：{e}"))?;
    serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("JSON 解析失败：{e}"))
}

/// `GET /api/v1/config/{section}`：等价 MCP `get_config`（敏感字段已打码）
fn config_get(section: String) -> Response {
    match crate::core::mcp::call_tool("get_config", &json!({ "section": section })) {
        Ok(v) => Response::json(&v),
        Err(e) => error_response(400, "bad_request", &format!("读取配置失败：{e}")),
    }
}

/// `PATCH /api/v1/config/{section}`：等价 MCP `patch_config`
fn config_patch(section: String, body: &[u8], state: &ServerState) -> Response {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return error_response(400, "bad_request", "请求体不能为空：需要一个 JSON 对象");
    }
    let patch: Value = match serde_json::from_slice::<Value>(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, "bad_request", &format!("请求体不是合法 JSON：{e}")),
    };
    if !patch.is_object() {
        return error_response(400, "bad_request", "`patch` 必须是 JSON 对象");
    }
    let args = json!({ "section": section, "patch": patch });
    match state.host.call("patch_config", &args, Duration::from_secs(10)) {
        Ok(res) => Response::json(&json!({
            "ok": res.ok,
            "isError": !res.ok,
            "text": res.message,
            "data": res.data,
        })),
        Err(e) => error_response(500, "internal", &e),
    }
}

/// `GET /api/v1/logs?limit=&level=&contains=`：等价 MCP `list_logs`
fn logs(q: Query) -> Response {
    let limit = match q_int(&q, "limit", 30, 1, 200) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let mut args = json!({ "limit": limit });
    if let Some(level) = q_get(&q, "level") {
        if !["all", "info", "ok", "warn", "error"].contains(&level) {
            return error_response(
                400,
                "bad_request",
                "level 只能是 all / info / ok / warn / error",
            );
        }
        if !level.is_empty() {
            args["level"] = json!(level);
        }
    }
    if let Some(c) = q_get(&q, "contains") {
        if c.len() > 64 * 1024 {
            return error_response(400, "bad_request", "contains 太长（上限 64 KiB）");
        }
        if !c.is_empty() {
            args["contains"] = json!(c);
        }
    }
    match crate::core::mcp::call_tool("list_logs", &args) {
        Ok(v) => Response::json(&v),
        Err(e) => error_response(400, "bad_request", &format!("读取日志失败：{e}")),
    }
}

/// `GET /api/v1/logs/access?limit=`：访问日志（`data/config/mcp_access.jsonl`）的最近若干条。
///
/// `tools.rs` 里没有「读访问日志」的独立只读工具（MCP 只有 `list_logs` 读 runtime.log），
/// 因此这里直接读访问日志文件（`settings::recent_accesses`，与界面「AI 访问」页同源）。
fn logs_access(q: Query) -> Response {
    let limit = match q_int(&q, "limit", 30, 1, 200) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let recs = crate::core::settings::recent_accesses(limit as usize);
    Response::json(&json!({
        "limit": limit,
        "returned": recs.len(),
        "records": recs,
    }))
}

/// `GET /api/v1/certs?limit=`：等价 MCP `list_certs`（不返回私钥）
fn certs(q: Query) -> Response {
    let limit = match q_int(&q, "limit", 50, 1, 200) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    match crate::core::mcp::call_tool("list_certs", &json!({ "limit": limit })) {
        Ok(v) => Response::json(&v),
        Err(e) => error_response(400, "bad_request", &format!("读取证书失败：{e}")),
    }
}

/// `GET /api/v1/monitor/history?minutes=&interval=&metric=`
fn monitor_history(q: Query) -> Response {
    let minutes = match q_int(&q, "minutes", 15, 1, 1440) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let interval = match q_int(&q, "interval", 5, 1, 3600) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let metric = match q_get(&q, "metric") {
        None => "cpu".to_string(),
        Some(m) => {
            let m = m.trim().to_ascii_lowercase();
            if !["cpu", "mem", "disk", "net"].contains(&m.as_str()) {
                return error_response(400, "bad_request", "metric 只能是 cpu / mem / disk / net");
            }
            m
        }
    };
    Response::json(&crate::monitor::history_json(minutes, interval, &metric))
}

/// `GET /api/v1/monitor/export?minutes=60&format=csv`
fn monitor_export(q: Query) -> Response {
    let minutes = match q_int(&q, "minutes", 60, 1, 1440) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    if let Some(f) = q_get(&q, "format") {
        if !f.is_empty() && !f.eq_ignore_ascii_case("csv") {
            return error_response(400, "bad_request", "format 只支持 csv");
        }
    }
    Response::text(
        200,
        "text/csv; charset=utf-8",
        crate::monitor::export_csv(minutes),
    )
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    const TOKEN: &str = "s3cret-token";

    fn head(raw: &str) -> Head {
        parse_head(&format!("{raw}\r\n\r\n")).unwrap()
    }

    fn local() -> IpAddr {
        "127.0.0.1".parse().unwrap()
    }

    fn remote() -> IpAddr {
        "10.0.0.9".parse().unwrap()
    }

    #[test]
    fn request_line_and_headers() {
        let h = head("GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:18765\r\nAuthorization: Bearer xyz\r\nX-DataSim-Client: datasim-cli");
        assert_eq!(h.method, "GET");
        assert_eq!(h.target, "/api/v1/status");
        assert_eq!(h.header("authorization"), Some("Bearer xyz"));
        assert_eq!(h.header("X-DATASIM-CLIENT"), Some("datasim-cli"));
        assert!(parse_head("garbage\r\n\r\n").is_err());
        assert!(parse_head("GET / HTTP/1.1\r\nbroken-header\r\n\r\n").is_err());
        assert!(parse_head("GET / HTTP/2.0\r\n\r\n").is_err());
    }

    #[test]
    fn health_needs_no_token() {
        let h = head("GET /health HTTP/1.1");
        let (r, _) = precheck(&h, local(), TOKEN, false).unwrap();
        assert!(matches!(r, Route::Health));
        // 方法不对 → 405
        let h = head("POST /health HTTP/1.1");
        assert_eq!(precheck(&h, local(), TOKEN, false).err().unwrap().code, 405);
    }

    #[test]
    fn auth_and_gate() {
        // 缺 token → 401
        let h = head("GET /api/v1/status HTTP/1.1");
        assert_eq!(
            precheck(&h, local(), TOKEN, false).err().unwrap().code,
            401
        );
        // 错 token → 401
        let h = head("GET /api/v1/status HTTP/1.1\r\nAuthorization: Bearer wrong");
        assert_eq!(
            precheck(&h, local(), TOKEN, false).err().unwrap().code,
            401
        );
        // 非 Bearer 方案 → 401
        let h = head("GET /api/v1/status HTTP/1.1\r\nAuthorization: Basic s3cret-token");
        assert_eq!(
            precheck(&h, local(), TOKEN, false).err().unwrap().code,
            401
        );
        // 正确 token → 200 路由
        let h = head("GET /api/v1/status HTTP/1.1\r\nAuthorization: Bearer s3cret-token");
        let (r, _) = precheck(&h, local(), TOKEN, false).unwrap();
        assert!(matches!(r, Route::Status));
        // 非回环来源 + allow_remote=false → 403（先于鉴权）
        assert_eq!(
            precheck(&h, remote(), TOKEN, false).err().unwrap().code,
            403
        );
        // allow_remote=true 时非回环来源放行
        assert!(precheck(&h, remote(), TOKEN, true).is_ok());
        // daemon 没配 token → 401
        assert_eq!(
            precheck(&h, local(), "", false).err().unwrap().code,
            401
        );
    }

    #[test]
    fn route_and_method_errors() {
        let auth = "Authorization: Bearer s3cret-token";
        let h = head(&format!("GET /api/v1/nope HTTP/1.1\r\n{auth}"));
        assert_eq!(precheck(&h, local(), TOKEN, false).err().unwrap().code, 404);

        let h = head(&format!("POST /api/v1/status HTTP/1.1\r\n{auth}"));
        assert_eq!(precheck(&h, local(), TOKEN, false).err().unwrap().code, 405);

        let h = head(&format!("GET /api/v1/tools HTTP/1.1\r\n{auth}"));
        assert!(precheck(&h, local(), TOKEN, false).is_ok());

        let h = head(&format!("GET /api/v1/tools/patch_config HTTP/1.1\r\n{auth}"));
        assert_eq!(precheck(&h, local(), TOKEN, false).err().unwrap().code, 405);

        let h = head(&format!("POST /api/v1/tools/patch_config HTTP/1.1\r\n{auth}"));
        match precheck(&h, local(), TOKEN, false).unwrap().0 {
            Route::ToolCall(n) => assert_eq!(n, "patch_config"),
            _ => panic!("应路由到 ToolCall"),
        }

        let h = head(&format!("PATCH /api/v1/config/api HTTP/1.1\r\n{auth}"));
        match precheck(&h, local(), TOKEN, false).unwrap().0 {
            Route::ConfigSection(s) => assert_eq!(s, "api"),
            _ => panic!("应路由到 ConfigSection"),
        }

        // /api/v1/config/validate 是动作（POST），不是配置段
        let h = head(&format!("GET /api/v1/config/validate HTTP/1.1\r\n{auth}"));
        assert_eq!(precheck(&h, local(), TOKEN, false).err().unwrap().code, 405);

        // 尾部斜杠与 absolute-form 都能路由
        let h = head(&format!("GET /api/v1/status/ HTTP/1.1\r\n{auth}"));
        assert!(matches!(
            precheck(&h, local(), TOKEN, false).unwrap().0,
            Route::Status
        ));
        let h = head(&format!(
            "GET http://127.0.0.1:18765/api/v1/status HTTP/1.1\r\n{auth}"
        ));
        assert!(matches!(
            precheck(&h, local(), TOKEN, false).unwrap().0,
            Route::Status
        ));
    }

    #[test]
    fn query_parsing_and_limits() {
        let q = parse_query("limit=10&level=error&contains=a%20b%2Bc&flag");
        assert_eq!(q_get(&q, "limit"), Some("10"));
        assert_eq!(q_get(&q, "level"), Some("error"));
        assert_eq!(q_get(&q, "contains"), Some("a b+c"));
        assert_eq!(q_get(&q, "flag"), Some(""));
        assert_eq!(q_get(&q, "missing"), None);

        assert_eq!(q_int(&q, "limit", 30, 1, 200).unwrap(), 10);
        assert_eq!(q_int(&q, "missing", 30, 1, 200).unwrap(), 30);
        let q2 = parse_query("limit=0");
        assert_eq!(q_int(&q2, "limit", 30, 1, 200).err().unwrap().code, 400);
        let q3 = parse_query("limit=abc");
        assert_eq!(q_int(&q3, "limit", 30, 1, 200).err().unwrap().code, 400);
        let q4 = parse_query("limit=201");
        assert_eq!(q_int(&q4, "limit", 30, 1, 200).err().unwrap().code, 400);
        let q5 = parse_query("limit=");
        assert_eq!(q_int(&q5, "limit", 30, 1, 200).unwrap(), 30);
    }

    #[test]
    fn secure_eq_and_responses() {
        assert!(secure_eq(b"abc", b"abc"));
        assert!(!secure_eq(b"abc", b"abd"));
        assert!(!secure_eq(b"abc", b"abcd"));

        let r = error_response(401, "unauthorized", "缺少或错误的 Bearer Token");
        let text = String::from_utf8(r.to_bytes()).unwrap();
        assert!(text.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{text}");
        assert!(text.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        assert!(text.contains("\"code\":\"unauthorized\""));
        assert!(text.contains("\"message\":\"缺少或错误的 Bearer Token\""));

        let csv = Response::text(200, "text/csv; charset=utf-8", "a,b\n1,2\n".to_string());
        let text = String::from_utf8(csv.to_bytes()).unwrap();
        assert!(text.contains("Content-Type: text/csv; charset=utf-8\r\n"));
        assert!(text.contains("Content-Length: 8\r\n"));
        assert!(text.ends_with("a,b\n1,2\n"));
    }

    #[test]
    fn tool_timeout_matches_mcp_rules() {
        assert_eq!(tool_timeout("generate_cert", &json!({})), Duration::from_secs(150));
        // 2000ms × (1+1) / 1000 + 15 = 19 → clamp 30
        assert_eq!(tool_timeout("snmp_query", &json!({})), Duration::from_secs(30));
        // 30000ms × (2+1) / 1000 + 15 = 105
        assert_eq!(
            tool_timeout("snmp_query", &json!({"timeoutMs": 30000, "retries": 2})),
            Duration::from_secs(105)
        );
        assert_eq!(tool_timeout("probe_tls", &json!({})), Duration::from_secs(60));
        assert_eq!(tool_timeout("probe_ssh", &json!({})), Duration::from_secs(60));
        assert_eq!(tool_timeout("start_syslog", &json!({})), Duration::from_secs(10));
    }

    #[test]
    fn client_name_is_sanitized() {
        assert_eq!(sanitize_client("  datasim-cli\t v2  "), "datasim-cli v2");
        assert_eq!(sanitize_client("a\r\nb"), "ab");
        assert_eq!(sanitize_client(&"x".repeat(100)).chars().count(), 64);
    }

    #[test]
    fn monitor_brief_has_fixed_shape() {
        let v = monitor_brief();
        assert!(v.get("cpuPct").is_some());
        assert!(v.get("memPct").is_some());
        assert!(v.get("rxBps").is_some());
        assert!(v.get("txBps").is_some());
    }

    #[test]
    fn request_read_timeout_is_408_with_envelope() {
        let e = request_timeout();
        assert_eq!(e.code, 408);
        assert_eq!(e.kind, "request_timeout");
        let text = String::from_utf8(e.into_response().to_bytes()).unwrap();
        assert!(text.starts_with("HTTP/1.1 408 Request Timeout\r\n"), "{text}");
        assert!(text.contains("\"code\":\"request_timeout\""), "{text}");
    }

    #[test]
    fn sync_request_read_parses_head_and_body_before_deadline() {
        let raw = b"POST /api/v1/tools/patch_config HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let mut io = Cursor::new(raw.to_vec());
        let deadline = Instant::now() + Duration::from_secs(1);
        let req = read_request_sync_until(&mut io, deadline)
            .unwrap()
            .unwrap();
        assert_eq!(req.head.method, "POST");
        assert_eq!(req.body, b"hello");
        assert_eq!(io.position(), raw.len() as u64);
    }

    /// 模拟阻塞 socket 设置了短轮询读超时后一直没有数据：read 反复返回 WouldBlock
    struct AlwaysWouldBlock;

    impl std::io::Read for AlwaysWouldBlock {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "轮询超时"))
        }
    }

    #[test]
    fn sync_head_read_times_out_when_no_data_arrives() {
        let mut io = AlwaysWouldBlock;
        let started = Instant::now();
        let err = match read_request_sync_until(&mut io, started + Duration::from_millis(30)) {
            Ok(_) => panic!("应当超时"),
            Err(e) => e,
        };
        assert_eq!(err.code, 408);
        assert_eq!(err.kind, "request_timeout");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// 每次 read 只给 1 字节、且字节之间有延迟：模拟慢速滴流客户端
    struct SlowDrip {
        data: &'static [u8],
        pos: usize,
        delay: Duration,
    }

    impl std::io::Read for SlowDrip {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            std::thread::sleep(self.delay);
            if buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn sync_head_deadline_caps_slow_trickle() {
        // 字节始终在到达，但总时长超过截止时间也必须 408，不能被逐字节到达“续命”
        let data = b"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
        let mut io = SlowDrip {
            data,
            pos: 0,
            delay: Duration::from_millis(5),
        };
        let deadline = Instant::now() + Duration::from_millis(40);
        let err = match read_request_sync_until(&mut io, deadline) {
            Ok(_) => panic!("应当在慢速滴流下超时"),
            Err(e) => e,
        };
        assert_eq!(err.code, 408);
        assert_eq!(err.kind, "request_timeout");
        assert!(
            io.pos < data.len(),
            "应在读完请求头之前超时，实际读到 {}/{} 字节",
            io.pos,
            data.len()
        );
    }

    /// 先一次给完请求头（含部分请求体），之后一直返回 TimedOut：覆盖请求体阶段的超时
    struct HeaderThenStall {
        header: Vec<u8>,
        sent: bool,
    }

    impl std::io::Read for HeaderThenStall {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.sent {
                self.sent = true;
                let n = self.header.len().min(buf.len());
                buf[..n].copy_from_slice(&self.header[..n]);
                Ok(n)
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "读取超时"))
            }
        }
    }

    #[test]
    fn sync_body_read_shares_total_deadline() {
        let header = b"POST /api/v1/tools/patch_config HTTP/1.1\r\nContent-Length: 64\r\n\r\nabc".to_vec();
        let mut io = HeaderThenStall {
            header,
            sent: false,
        };
        let err = match read_request_sync_until(&mut io, Instant::now() + Duration::from_millis(30)) {
            Ok(_) => panic!("应当在请求体读取阶段超时"),
            Err(e) => e,
        };
        assert_eq!(err.code, 408);
        assert_eq!(err.kind, "request_timeout");
    }

    #[tokio::test]
    async fn async_request_read_parses_before_deadline() {
        let raw = b"POST /api/v1/tools/patch_config HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let mut io: &[u8] = raw;
        let req = read_request_async_timeout(&mut io, Duration::from_millis(100))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(req.head.method, "POST");
        assert_eq!(req.body, b"hello");
    }

    #[tokio::test]
    async fn async_head_read_times_out_when_client_stalls() {
        // 保持 _client 存活且不写入：服务端读一直 Pending，直到总时限返回 408
        let (_client, mut server) = tokio::io::duplex(64);
        let started = Instant::now();
        let err = match read_request_async_timeout(&mut server, Duration::from_millis(30)).await {
            Ok(_) => panic!("应当超时"),
            Err(e) => e,
        };
        assert_eq!(err.code, 408);
        assert_eq!(err.kind, "request_timeout");
        assert!(started.elapsed() >= Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn async_head_deadline_caps_slow_trickle() {
        let (mut client, mut server) = tokio::io::duplex(16);
        let writer = tokio::spawn(async move {
            let data = b"GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n\r\n";
            for b in data {
                if client.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let err = match read_request_async_timeout(&mut server, Duration::from_millis(35)).await {
            Ok(_) => panic!("应当在慢速滴流下超时"),
            Err(e) => e,
        };
        writer.abort();
        let _ = writer.await;
        assert_eq!(err.code, 408);
        assert_eq!(err.kind, "request_timeout");
    }
}
