//! `datasim mcp [--local]`：stdio MCP 服务（NDJSON JSON-RPC，协议层复用 `core::mcp::serve`）。
//!
//! - 默认：写工具经 HTTPS REST 送到运行中的 `datasim daemon`（`ApiClient` + `HttpBackend`），
//!   由 `$DATASIM_HOME/run/daemon.json` 自动发现地址、令牌与信任锚；任务跨进程存活。
//! - `--local`：进程内 Engine 宿主（`EngineHost` + `InProcBackend`），任务随本进程退出而结束。
//!
//! 选项：`--url U`（默认读 daemon.json）、`--token T`（默认读 daemon.json 的 tokenFile）、
//! `--cacert F`（信任锚）、`--insecure`（跳过服务端证书校验，仅本机调试）、
//! `--client-cert F --client-key F`（mTLS 客户端证书）、`--client-name S`（默认 `datasim-mcp`）。

use std::path::{Path, PathBuf};

use super::local::{EngineHost, InProcBackend};
use crate::api::client::{ApiClient, HttpBackend};

const DEFAULT_CLIENT_NAME: &str = "datasim-mcp";

#[derive(Default)]
struct McpOpts {
    local: bool,
    url: Option<String>,
    token: Option<String>,
    cacert: Option<String>,
    insecure: bool,
    client_cert: Option<String>,
    client_key: Option<String>,
    client_name: Option<String>,
}

fn split_opt(a: &str) -> (&str, Option<&str>) {
    if a.starts_with("--") {
        if let Some((k, v)) = a.split_once('=') {
            return (k, Some(v));
        }
    }
    (a, None)
}

fn opt_val(
    args: &[String],
    i: &mut usize,
    key: &str,
    inline: Option<&str>,
) -> Result<String, String> {
    if let Some(v) = inline {
        *i += 1;
        return Ok(v.to_string());
    }
    match args.get(*i + 1) {
        Some(v) => {
            *i += 2;
            Ok(v.clone())
        }
        None => Err(format!("{key} 缺少参数值")),
    }
}

fn parse_opts(args: &[String]) -> Result<McpOpts, String> {
    let mut o = McpOpts::default();
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = split_opt(&args[i]);
        match key {
            "--local" => {
                o.local = true;
                i += 1;
            }
            "--insecure" => {
                o.insecure = true;
                i += 1;
            }
            "--url" => o.url = Some(opt_val(args, &mut i, key, inline)?),
            "--token" => o.token = Some(opt_val(args, &mut i, key, inline)?),
            "--cacert" => o.cacert = Some(opt_val(args, &mut i, key, inline)?),
            "--client-cert" => o.client_cert = Some(opt_val(args, &mut i, key, inline)?),
            "--client-key" => o.client_key = Some(opt_val(args, &mut i, key, inline)?),
            "--client-name" => o.client_name = Some(opt_val(args, &mut i, key, inline)?),
            other => {
                return Err(format!(
                    "未知选项：{other}（可用：--local / --url U / --token T / --cacert F / --insecure / --client-cert F --client-key F / --client-name S）"
                ))
            }
        }
    }
    if o.client_cert.is_some() != o.client_key.is_some() {
        return Err("--client-cert 与 --client-key 必须同时给出".to_string());
    }
    Ok(o)
}

pub fn run(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("datasim mcp：{e}");
            return 2;
        }
    };

    // `--local`：进程内 Engine 宿主（原有模式，不变）
    if o.local {
        let host = EngineHost::start();
        let backend: InProcBackend = host.backend.clone();
        let _ = crate::core::mcp::backend::set(Box::new(backend));
        return serve_stdio();
    }

    // 默认：走 daemon 的 HTTPS REST
    // 没给 --url 时先看 daemon.json，读不到就是「daemon 没运行」→ 退出码 3（让 AI 客户端能区分）
    if o.url.is_none() {
        if let Err(e) = ApiClient::daemon_info() {
            eprintln!(
                "未发现运行中的 datasim daemon（run/daemon.json 不存在或不可读：{e}）。请先启动 `datasim daemon --detach`，或使用 `datasim mcp --local`（任务随本进程退出而停止）"
            );
            return 3;
        }
    }
    let ca: Option<&Path> = o
        .cacert
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new);
    let client_cert: Option<(PathBuf, PathBuf)> = match (o.client_cert.as_deref(), o.client_key.as_deref()) {
        (Some(c), Some(k)) => Some((PathBuf::from(c.trim()), PathBuf::from(k.trim()))),
        _ => None,
    };
    let mut client = match ApiClient::from_options(
        o.url.as_deref(),
        o.token.as_deref(),
        ca,
        o.insecure,
        client_cert
            .as_ref()
            .map(|(c, k)| (c.as_path(), k.as_path())),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("datasim mcp：{e}");
            return 2;
        }
    };
    client.client_name = o
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CLIENT_NAME)
        .to_string();
    let _ = crate::core::mcp::backend::set(Box::new(HttpBackend {
        client,
        timeout: None,
    }));
    // 远程模式：读工具也送 daemon（运行态/监控与写操作同一视图）
    crate::core::mcp::backend::set_remote_all(true);
    serve_stdio()
}

fn serve_stdio() -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match crate::core::mcp::serve(stdin.lock(), stdout.lock()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("datasim mcp: {e}");
            1
        }
    }
}
