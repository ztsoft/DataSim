use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::Value;

use crate::api::client::{ApiClient, HttpBackend};
use crate::core::mcp::backend::Backend;
use crate::core::mcp::bridge::CommandResult;
use crate::headless::local::{EngineHost, InProcBackend};

use super::output::out_err;

// ---------------------------------------------------------------------------
// 进程内 Engine 宿主 + 写操作后端
// ---------------------------------------------------------------------------

pub(crate) static HOST: OnceLock<EngineHost> = OnceLock::new();
/// `--timeout <秒>` 的覆盖值（0 = 用 tools.rs 的默认口径）
pub(crate) static TIMEOUT_OVERRIDE_SECS: AtomicU64 = AtomicU64::new(0);

/// 把 `tools::action` 算出的超时替换为 `--timeout` 指定值的薄包装后端
pub(crate) struct CliBackend {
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
pub(crate) fn host() -> &'static EngineHost {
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
pub(crate) fn host_ready() {
    if !local_mode() {
        return;
    }
    let _ = host();
    std::thread::sleep(Duration::from_millis(250));
}

/// 启动宿主并等监控采样就绪（有采样则等下一拍；监控关闭/超时时兜底 sleep 400ms）。仅 `--local`。
pub(crate) fn monitor_ready() {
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
pub(crate) static LOCAL_MODE: AtomicBool = AtomicBool::new(false);
/// 全局连接选项（`ctx_of` 首次解析时写入）
pub(crate) static CONN_OPTS: OnceLock<ConnOpts> = OnceLock::new();

/// `--url` / `--token` / `--cacert` / `--insecure` / `--client-cert` + `--client-key`
#[derive(Debug, Default)]
pub(crate) struct ConnOpts {
    pub(crate) url: Option<String>,
    pub(crate) token: Option<String>,
    pub(crate) cacert: Option<PathBuf>,
    pub(crate) insecure: bool,
    pub(crate) client_cert: Option<(PathBuf, PathBuf)>,
}

pub(crate) fn local_mode() -> bool {
    LOCAL_MODE.load(Ordering::Relaxed)
}

pub(crate) fn conn_opts() -> &'static ConnOpts {
    CONN_OPTS.get_or_init(ConnOpts::default)
}

/// `--timeout <秒>` 覆盖后的 HTTP 超时（默认 10s，与 tools.rs 默认口径一致）
pub(crate) fn http_timeout() -> Duration {
    let secs = TIMEOUT_OVERRIDE_SECS.load(Ordering::Relaxed);
    Duration::from_secs(if secs > 0 { secs } else { 10 })
}

/// daemon 模式的 REST 客户端（懒构造一次），并把写操作后端设为 `HttpBackend`
pub(crate) fn daemon_client() -> Result<&'static ApiClient, String> {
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
pub(crate) fn daemon_unavailable(e: &str) -> i32 {
    eprintln!("✗ 连不上 datasim daemon / 未发现 $DATASIM_HOME/run/daemon.json：{e}");
    eprintln!("  请先 `datasim daemon --detach` 启动 daemon，或用 --local 进程内执行");
    3
}

/// daemon 模式发一个 HTTP 请求；连接 / IO 失败 → `✗ {e}` + 退出码 2
pub(crate) fn rest_raw(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Vec<u8>, String), i32> {
    let client = match daemon_client() {
        Ok(c) => c,
        Err(e) => return Err(daemon_unavailable(&e)),
    };
    client
        .request(method, path, body, http_timeout())
        .map_err(|e| out_err(2, &e))
}

/// daemon 模式发请求并解析 JSON 响应体（非 200 → `✗ HTTP {status} …` + 退出码 2）
pub(crate) fn rest_json(method: &str, path: &str, body: Option<&Value>) -> Result<Value, i32> {
    let (status, bytes, _ct) = rest_raw(method, path, body)?;
    if status != 200 {
        return Err(out_err(2, &crate::api::client::error_message(status, &bytes)));
    }
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|e| out_err(2, &format!("daemon 响应不是合法 JSON：{e}")))
}

/// 查询串取值编码（只保留 RFC 3986 unreserved 字符）
pub(crate) fn url_encode(s: &str) -> String {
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
