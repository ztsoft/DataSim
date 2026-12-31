//! `datasim daemon`：常驻 REST API 服务端（HTTPS / HTTP + Bearer Token），以及 `datasim api …` 运维子命令。
//!
//! - 前台 `datasim daemon [--foreground]`（systemd 用）；后台 `--detach` 重新拉起自身并等 `run/daemon.json` 就绪；
//! - 单实例：`run/datasim.lock`（flock LOCK_EX|LOCK_NB），抢不到锁时读 `run/datasim.pid` 报「已有 daemon 在运行」；
//! - 访问令牌：`--token` > `DATASIM_API_TOKEN` > `run/api_token`（不存在则生成 32 字节随机 hex，0600）；
//! - TLS：`cert_source=auto` 用 `$HOME/pki/api-server.{crt,key}`（缺失则调 openssl / 铜锁自签，引擎缺失直接报错不降级），
//!   `store` / `file` 读已有 PEM；`SIGHUP` 热重载证书与 mTLS 配置（失败保留旧材料）；`tls_mode=off` 仅回环可用（除非 `--allow-remote`）；
//! - TLCP（国密）：`tls_mode=tlcp` 用 `gm_tlcp::TlcpAcceptor` + SM2 双证书（`cert_source=auto` 自签
//!   `pki/api-server{,-enc}.{crt,key}`，或 `store` 的 `cert_id` + `enc_cert_id`（缺省 `<cert_id>-enc`）；
//!   `client_auth != none` 时 `client_ca_file` 作为客户端证书锚点）；`daemon.json` 仍以 sign 证书为信任锚；
//! - mTLS：`client_auth=optional|require` 在 Linux 上用 OpenSSL `SslAcceptor` 校验客户端证书（信任锚 = `client_ca_file`），
//!   握手阶段校验失败直接断开；客户端证书 CN 写入访问日志（`{client}[cn=…]`）；非 unix 平台告警降级为 none；
//! - `run/daemon.json` 字段：`{pid, version, url, listen, tls:{mode, certFile, spkiSha256}, tokenFile}`（0600，tmp+rename）。
//!
//! 平台差异（flock / kill / SIGHUP / 文件权限）全部 `#[cfg(unix)]` 门控，Windows 上只做编译校验。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::api::client::{daemon_info_path, ApiClient, DaemonInfo, DaemonTls};
use crate::api::config::{home_dir, load_api_config, validate_api_cfg, ApiConfig, DEFAULT_LISTEN};
use crate::api::server::ServerState;
use crate::core::logbus::{bus, Level};
use crate::headless::local::EngineHost;

mod api_cmd;
mod tls;

use api_cmd::abs_path;
pub use api_cmd::api_command;
pub use tls::{ensure_self_signed, ensure_self_signed_tlcp};
use tls::{build_tls_setup, peer_cert_cn, warn_plaintext_if_needed, ApiAcceptor, TlsSetup};
/// 握手超时：明文打 TLS 端口 / 客户端不完成握手时不长期占着任务
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// `--detach` 等 `run/daemon.json` 就绪的上限
const DETACH_WAIT: Duration = Duration::from_secs(6);

// ---------------------------------------------------------------------------
// 路径与权限
// ---------------------------------------------------------------------------

fn run_dir() -> PathBuf {
    home_dir().join("run")
}
fn pki_dir() -> PathBuf {
    home_dir().join("pki")
}
fn logs_dir() -> PathBuf {
    home_dir().join("logs")
}
fn daemon_log() -> PathBuf {
    logs_dir().join("daemon.log")
}
fn pid_file() -> PathBuf {
    run_dir().join("datasim.pid")
}
fn lock_file() -> PathBuf {
    run_dir().join("datasim.lock")
}
fn token_file_path() -> PathBuf {
    run_dir().join("api_token")
}

/// 收紧权限（unix：设成指定 mode；其它平台无操作）
#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_p: &Path, _mode: u32) {}

// ---------------------------------------------------------------------------
// 入口：`datasim daemon …`
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RunOpts {
    foreground: bool,
    detach: bool,
    listen: Option<String>,
    token: Option<String>,
    allow_remote: bool,
    tls: Option<String>,
    tls_cert_id: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
}

const RUN_USAGE: &str = "用法：datasim daemon [--foreground] [--detach] [--listen ADDR] [--token TOKEN] [--allow-remote] [--tls tls|off|tlcp] [--tls-cert-id ID | --tls-cert FILE --tls-key FILE]";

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

fn parse_run_opts(args: &[String]) -> Result<RunOpts, String> {
    let mut o = RunOpts::default();
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = split_opt(&args[i]);
        match key {
            "--foreground" => {
                o.foreground = true;
                i += 1;
            }
            "--detach" => {
                o.detach = true;
                i += 1;
            }
            "--allow-remote" => {
                o.allow_remote = true;
                i += 1;
            }
            "--listen" => o.listen = Some(opt_val(args, &mut i, key, inline)?),
            "--token" => o.token = Some(opt_val(args, &mut i, key, inline)?),
            "--tls" => o.tls = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-cert-id" => o.tls_cert_id = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-cert" => o.tls_cert = Some(opt_val(args, &mut i, key, inline)?),
            "--tls-key" => o.tls_key = Some(opt_val(args, &mut i, key, inline)?),
            other => {
                return Err(format!(
                    "未知选项：{other}\n{RUN_USAGE}"
                ))
            }
        }
    }
    if o.tls_cert.is_some() != o.tls_key.is_some() {
        return Err("--tls-cert 与 --tls-key 必须同时给出".to_string());
    }
    if o.tls_cert_id.is_some() && o.tls_cert.is_some() {
        return Err("--tls-cert-id 与 --tls-cert/--tls-key 不能同时给出".to_string());
    }
    Ok(o)
}

/// 有效配置 = `api.json`（`load_api_config`）叠加 CLI 覆盖与环境变量
fn effective_config(o: &RunOpts) -> ApiConfig {
    let mut cfg = load_api_config();
    // listen：--listen > DATASIM_LISTEN > api.json > DEFAULT_LISTEN
    if let Some(l) = o.listen.as_ref() {
        cfg.listen = l.clone();
    } else if let Ok(l) = std::env::var("DATASIM_LISTEN") {
        let l = l.trim();
        if !l.is_empty() {
            cfg.listen = l.to_string();
        }
    }
    if cfg.listen.trim().is_empty() {
        cfg.listen = DEFAULT_LISTEN.to_string();
    }
    // tls_mode：--tls > api.json > tls
    if let Some(t) = o.tls.as_ref() {
        cfg.tls_mode = t.clone();
    }
    if cfg.tls_mode.trim().is_empty() {
        cfg.tls_mode = "tls".to_string();
    }
    // 证书来源覆盖（相对路径按当前目录转绝对，便于 validate 的 pki 目录约束检查）
    if let (Some(c), Some(k)) = (o.tls_cert.as_ref(), o.tls_key.as_ref()) {
        cfg.cert_source = "file".to_string();
        cfg.cert_file = abs_path(c);
        cfg.key_file = abs_path(k);
    }
    if let Some(id) = o.tls_cert_id.as_ref() {
        cfg.cert_source = "store".to_string();
        cfg.cert_id = id.clone();
    }
    cfg
}

/// `datasim daemon …` 入口：返回进程退出码
pub fn run(args: &[String]) -> i32 {
    let o = match parse_run_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("datasim daemon：{e}");
            return 2;
        }
    };
    if o.detach && o.foreground {
        eprintln!("--detach 与 --foreground 不能同时给出");
        return 2;
    }
    let cfg = effective_config(&o);
    if let Err(e) = validate_api_cfg(&cfg) {
        eprintln!("配置不合法：{e}");
        return 2;
    }
    if o.detach {
        detach(args)
    } else {
        foreground(cfg, &o)
    }
}

// ---------------------------------------------------------------------------
// --detach：重新拉起自身（--foreground），等 run/daemon.json 就绪
// ---------------------------------------------------------------------------

fn detach(args: &[String]) -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("无法确定当前可执行文件路径：{e}");
            return 1;
        }
    };
    let mut child_args: Vec<String> = vec!["daemon".to_string(), "--foreground".to_string()];
    for a in args {
        if a == "--detach" {
            continue;
        }
        child_args.push(a.clone());
    }
    let log_path = daemon_log();
    if let Some(d) = log_path.parent() {
        if let Err(e) = std::fs::create_dir_all(d) {
            eprintln!("无法创建日志目录 {}：{e}", d.display());
            return 1;
        }
    }
    let logf = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("无法打开日志文件 {}：{e}", log_path.display());
            return 1;
        }
    };
    let logf_err = match logf.try_clone() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("无法复制日志文件句柄 {}：{e}", log_path.display());
            return 1;
        }
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&child_args);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::from(logf));
    cmd.stderr(std::process::Stdio::from(logf_err));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("拉起后台 daemon 失败：{e}");
            return 1;
        }
    };
    let child_pid = child.id();
    let deadline = Instant::now() + DETACH_WAIT;
    loop {
        if let Ok(info) = ApiClient::daemon_info() {
            if info.pid == child_pid {
                println!(
                    "datasim daemon 已在后台启动：{}（pid {}）",
                    info.url, info.pid
                );
                if info.token_file.is_empty() {
                    println!("Token：由 --token / DATASIM_API_TOKEN 提供（未落盘）");
                } else {
                    println!("Token 文件：{}", info.token_file);
                }
                return 0;
            }
        }
        if let Ok(Some(st)) = child.try_wait() {
            eprintln!(
                "后台 daemon 启动失败（进程已退出：{st}），请查看日志 {}",
                log_path.display()
            );
            return 1;
        }
        if Instant::now() >= deadline {
            eprintln!(
                "等待后台 daemon 就绪超时（{} 秒），请查看日志 {}",
                DETACH_WAIT.as_secs(),
                log_path.display()
            );
            return 1;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// 单实例锁 / pid 文件 / 令牌
// ---------------------------------------------------------------------------

#[cfg_attr(not(unix), allow(dead_code))]
enum LockError {
    Busy,
    Io(String),
}

#[cfg(unix)]
fn acquire_lock(path: &Path) -> Result<std::fs::File, LockError> {
    use std::os::unix::io::AsRawFd;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| LockError::Io(format!("{}：{e}", path.display())))?;
    // File 由调用方持有到 daemon 退出（进程结束内核自动释放）
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(f)
    } else {
        Err(LockError::Busy)
    }
}

#[cfg(not(unix))]
fn acquire_lock(path: &Path) -> Result<std::fs::File, LockError> {
    std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| LockError::Io(format!("{}：{e}", path.display())))
}

/// `run/datasim.pid` 与 `run/daemon.json` 的 RAII 清理（异常返回也不留脏文件）
struct RunFiles;

impl RunFiles {
    fn write_pid() -> Result<Self, String> {
        let p = pid_file();
        std::fs::write(&p, std::process::id().to_string())
            .map_err(|e| format!("写入 {} 失败：{e}", p.display()))?;
        set_mode(&p, 0o600);
        Ok(RunFiles)
    }
}

impl Drop for RunFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(pid_file());
        let _ = std::fs::remove_file(daemon_info_path());
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// 把令牌写进 `run/api_token`（0600，目录 0700）；内容已经是 `t` 时不重写
fn write_token_file(p: &Path, t: &str) -> Result<(), String> {
    if let Ok(raw) = std::fs::read_to_string(p) {
        if raw.trim().trim_start_matches('\u{feff}') == t {
            return Ok(());
        }
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("无法创建 {}：{e}", d.display()))?;
        set_mode(d, 0o700);
    }
    std::fs::write(p, format!("{t}\n")).map_err(|e| format!("写入令牌文件 {} 失败：{e}", p.display()))?;
    set_mode(p, 0o600);
    Ok(())
}

/// 访问令牌：`--token` > `DATASIM_API_TOKEN` > `run/api_token`（不存在则生成 32 字节随机 hex）。
/// 无论来源如何，最终令牌都会落到 `run/api_token`（0600）并在 `daemon.json` 的 `tokenFile`
/// 里给出路径——`ApiClient::discover()` 只从 tokenFile 读令牌，否则内联令牌起的 daemon 客户端全都发现不了。
fn resolve_token(arg: Option<&str>) -> Result<(String, String), String> {
    let p = token_file_path();
    let explicit = arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| {
            std::env::var("DATASIM_API_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(t) = explicit {
        write_token_file(&p, &t)?;
        return Ok((t, p.display().to_string()));
    }
    if let Ok(raw) = std::fs::read_to_string(&p) {
        let t = raw.trim().trim_start_matches('\u{feff}').to_string();
        if !t.is_empty() {
            return Ok((t, p.display().to_string()));
        }
    }
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let t = hex_lower(&buf);
    write_token_file(&p, &t)?;
    println!("已生成访问令牌：{}", p.display());
    Ok((t, p.display().to_string()))
}

// ---------------------------------------------------------------------------
// daemon.json
// ---------------------------------------------------------------------------

fn write_daemon_info(info: &DaemonInfo) -> Result<(), String> {
    let p = daemon_info_path();
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("无法创建 {}：{e}", d.display()))?;
        set_mode(d, 0o700);
    }
    let text = serde_json::to_string_pretty(info)
        .map_err(|e| format!("daemon.json 序列化失败：{e}"))?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, format!("{text}\n"))
        .map_err(|e| format!("写入 {} 失败：{e}", tmp.display()))?;
    set_mode(&tmp, 0o600);
    std::fs::rename(&tmp, &p).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("写入 {} 失败：{e}", p.display())
    })
}

// ---------------------------------------------------------------------------
// 前台：锁 → token → 监听 → TLS → 服务循环（信号 / 热重载 / accept）
// ---------------------------------------------------------------------------

fn foreground(cfg: ApiConfig, o: &RunOpts) -> i32 {
    // 1) run/ 目录与单实例锁
    let run = run_dir();
    if let Err(e) = std::fs::create_dir_all(&run) {
        eprintln!("无法创建 {}：{e}", run.display());
        return 1;
    }
    set_mode(&run, 0o700);
    let lock_path = lock_file();
    let _lock = match acquire_lock(&lock_path) {
        Ok(f) => f,
        Err(LockError::Busy) => {
            let pid = std::fs::read_to_string(pid_file())
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "未知".to_string());
            eprintln!("已有 daemon 在运行（pid {pid}）");
            return 1;
        }
        Err(LockError::Io(e)) => {
            eprintln!("无法锁定 {lock_path:?}：{e}");
            return 1;
        }
    };
    set_mode(&lock_path, 0o600);
    // 2) pid 文件（Drop 时清理 pid 与 daemon.json）
    let _files = match RunFiles::write_pid() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    // 3) 访问令牌
    let (token, token_file) = match resolve_token(o.token.as_deref()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    // 4) 监听地址预检（validate 已查格式；这里查非回环必须显式 --allow-remote）
    let listen_eff = cfg.listen.trim().to_string();
    let addr: SocketAddr = match listen_eff.parse() {
        Ok(a) => a,
        Err(_) => {
            eprintln!("listen 必须形如 127.0.0.1:18765（当前 {listen_eff:?}）");
            return 2;
        }
    };
    if !addr.ip().is_loopback() && !o.allow_remote {
        eprintln!("非回环监听必须同时给 --allow-remote（默认只监听 127.0.0.1）");
        return 2;
    }
    // 5) TLS 材料（auto 时生成 / 复用自签证书；失败直接报错，不静默降级）
    let tls = match build_tls_setup(&cfg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    warn_plaintext_if_needed(&tls.mode, o.allow_remote);
    // 6) 进 tokio 运行时
    crate::engine::tokiort().block_on(serve(o, token, token_file, listen_eff, tls))
}

async fn serve(
    o: &RunOpts,
    token: String,
    token_file: String,
    listen_eff: String,
    tls: TlsSetup,
) -> i32 {
    let listener = match tokio::net::TcpListener::bind(&listen_eff).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "监听 {listen_eff} 失败：{e}（换个端口试试：--listen 127.0.0.1:18766，或让系统分配：--listen 127.0.0.1:0）"
            );
            return 2;
        }
    };
    let actual = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| listen_eff.clone());
    let scheme = if tls.mode == "tls" || tls.mode == "tlcp" {
        "https"
    } else {
        "http"
    };
    let url = format!("{scheme}://{actual}");
    let pid = std::process::id();
    let mut info = DaemonInfo {
        pid,
        version: crate::changelog::VERSION.to_string(),
        url: url.clone(),
        listen: actual.clone(),
        tls: DaemonTls {
            mode: tls.mode.clone(),
            cert_file: tls.cert_file.clone(),
            spki_sha256: tls.spki_sha256.clone(),
        },
        token_file: token_file.clone(),
    };
    if let Err(e) = write_daemon_info(&info) {
        eprintln!("{e}");
        return 1;
    }
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let state = Arc::new(ServerState {
        host: Arc::new(EngineHost::start()),
        token,
        listen: actual.clone(),
        allow_remote: o.allow_remote,
        started: Instant::now(),
        shutdown: shutdown_tx,
    });
    let acceptor: Arc<RwLock<ApiAcceptor>> = Arc::new(RwLock::new(tls.acceptor));

    let start_msg = if tls.mode == "tlcp" {
        format!(
            "daemon 已启动：{url}（pid {pid}，TLS:tlcp 双证书：sign={} enc={}）",
            tls.cert_file, tls.enc_cert_file
        )
    } else {
        format!("daemon 已启动：{url}（pid {pid}，TLS:{}）", tls.mode)
    };
    bus().push(Level::Ok, "daemon", start_msg.clone());
    eprintln!("{start_msg}");
    if token_file.is_empty() {
        eprintln!("访问令牌由 --token / DATASIM_API_TOKEN 提供（未落盘 run/api_token）");
    } else {
        eprintln!("Token 文件：{token_file}");
    }

    let mut sig_rx = spawn_signals();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            sig = wait_signal(&mut sig_rx) => match sig {
                Sig::Hup => reload_tls(o, &mut info, &acceptor),
                Sig::Term | Sig::Int => break,
                Sig::None => {}
            },
            res = listener.accept() => match res {
                Ok((tcp, peer)) => {
                    let acc: ApiAcceptor = match acceptor.read() {
                        Ok(g) => g.clone(),
                        Err(e) => e.into_inner().clone(),
                    };
                    let st = state.clone();
                    match acc {
                        ApiAcceptor::Native(a) => {
                            tokio::spawn(async move {
                                match tokio::time::timeout(HANDSHAKE_TIMEOUT, a.accept(tcp)).await {
                                    Ok(Ok(s)) => crate::api::server::serve_conn(s, peer, st).await,
                                    // 握手失败（明文打 TLS 端口 / 不受信客户端 / 超时）：忽略
                                    _ => {}
                                }
                            });
                        }
                        ApiAcceptor::Off => {
                            tokio::spawn(async move {
                                crate::api::server::serve_conn(tcp, peer, st).await;
                            });
                        }
                        ApiAcceptor::Tlcp(a) => {
                            // TLCP（国密双证书）握手：gm-tlcp 自带握手超时（HANDSHAKE_TIMEOUT）；
                            // 握手失败（明文打 TLCP 端口 / 不受信客户端 / mTLS 校验失败）直接断开
                            tokio::spawn(async move {
                                match a.accept(tcp).await {
                                    Ok(s) => crate::api::server::serve_conn(s, peer, st).await,
                                    Err(_) => {}
                                }
                            });
                        }
                        #[cfg(unix)]
                        ApiAcceptor::OpenSsl(a) => {
                            // 阻塞握手 + 阻塞请求处理放阻塞线程池，避免占住 reactor
                            let std_stream = match tcp.into_std() {
                                Ok(s) => s,
                                Err(_) => continue,
                            };
                            // tokio TcpStream::into_std 仍是 nonblocking，必须切回阻塞模式
                            if std_stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let _ = std_stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                            let _ = std_stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                            tokio::task::spawn_blocking(move || {
                                // 握手：client_auth=require 时无证书 / 不受信证书 / 超时都在这里失败
                                // → 直接断开连接（对端看到 TLS 握手失败），不写 HTTP 响应
                                let mut ssl = match a.accept(std_stream) {
                                    Ok(s) => s,
                                    Err(_) => return,
                                };
                                // 握手完成：写超时清掉，避免长工具调用（generate_cert 150s）与大响应被误伤；
                                // 读超时改成短轮询，由 serve_conn_sync_with 按总截止时间判 408；
                                // 请求读取结束后立即恢复读超时为 None，后续工具执行 / 写响应不受影响
                                let _ = ssl.get_ref().set_write_timeout(None);
                                let _ = ssl.get_ref().set_read_timeout(Some(
                                    crate::api::server::SYNC_READ_POLL_INTERVAL,
                                ));
                                let cn = ssl.ssl().peer_certificate().and_then(|c| peer_cert_cn(&c));
                                crate::api::server::serve_conn_sync_with(
                                    &mut ssl,
                                    peer,
                                    cn,
                                    &st,
                                    |ssl| {
                                        let _ = ssl.get_ref().set_read_timeout(None);
                                    },
                                );
                                // ssl drop → 发送 close_notify
                            });
                        }
                    }
                }
                Err(_) => {}
            },
        }
    }

    // 给在途连接一点收尾时间：`POST /api/v1/shutdown` 的响应由连接任务写回，
    // 主循环收到退出信号后若立刻返回，进程退出可能把还没写完的响应掐断（对端 RemoteDisconnected）
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 优雅退出清理
    let _ = std::fs::remove_file(daemon_info_path());
    drop(state);
    let stop_msg = "daemon 已停止";
    bus().push(Level::Ok, "daemon", stop_msg);
    eprintln!("{stop_msg}");
    0
}

/// SIGHUP：按当前配置（含 CLI 覆盖）重建 TLS 材料（含 client_auth / client_ca_file）与 spki，
/// 成功才替换；失败保留旧材料
fn reload_tls(
    o: &RunOpts,
    info: &mut DaemonInfo,
    acceptor: &Arc<RwLock<ApiAcceptor>>,
) {
    let cfg = effective_config(o);
    match build_tls_setup(&cfg) {
        Ok(setup) => {
            match acceptor.write() {
                Ok(mut g) => *g = setup.acceptor,
                Err(e) => *e.into_inner() = setup.acceptor,
            }
            info.tls.mode = setup.mode.clone();
            info.tls.cert_file = setup.cert_file.clone();
            info.tls.spki_sha256 = setup.spki_sha256.clone();
            if let Err(e) = write_daemon_info(info) {
                let msg = format!("TLS 证书热重载：写 daemon.json 失败：{e}");
                bus().push(Level::Error, "daemon", msg.clone());
                eprintln!("{msg}");
            }
            warn_plaintext_if_needed(&setup.mode, o.allow_remote);
            let msg = if setup.spki_sha256.is_empty() {
                format!("TLS 配置已热重载（TLS:{}）", setup.mode)
            } else {
                format!("TLS 证书已热重载（spki {}）", setup.spki_sha256)
            };
            bus().push(Level::Ok, "daemon", msg.clone());
            eprintln!("{msg}");
        }
        Err(e) => {
            let msg = format!("TLS 证书热重载失败：{e}（继续使用旧证书）");
            bus().push(Level::Error, "daemon", msg.clone());
            eprintln!("{msg}");
        }
    }
}

// ---------------------------------------------------------------------------
// 信号：SIGTERM / SIGINT 退出，SIGHUP 热重载
// ---------------------------------------------------------------------------

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Sig {
    Term,
    Int,
    Hup,
    None,
}

/// 拉起信号监听的独立任务（unix）；其它平台返回 None（信号分支永不触发）
#[cfg(unix)]
fn spawn_signals() -> Option<tokio::sync::mpsc::Receiver<Sig>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = tokio::sync::mpsc::channel::<Sig>(16);
    tokio::spawn(async move {
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGTERM 失败：{e}");
                None
            }
        };
        let mut int = match signal(SignalKind::interrupt()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGINT 失败：{e}");
                None
            }
        };
        let mut hup = match signal(SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("监听 SIGHUP 失败：{e}");
                None
            }
        };
        loop {
            tokio::select! {
                _ = recv_opt(&mut term) => {
                    if tx.send(Sig::Term).await.is_err() { break; }
                }
                _ = recv_opt(&mut int) => {
                    if tx.send(Sig::Int).await.is_err() { break; }
                }
                _ = recv_opt(&mut hup) => {
                    if tx.send(Sig::Hup).await.is_err() { break; }
                }
            }
        }
    });
    Some(rx)
}

#[cfg(not(unix))]
fn spawn_signals() -> Option<tokio::sync::mpsc::Receiver<Sig>> {
    None
}

#[cfg(unix)]
async fn recv_opt(s: &mut Option<tokio::signal::unix::Signal>) {
    let Some(sig) = s.as_mut() else {
        return std::future::pending::<()>().await;
    };
    let got = sig.recv().await;
    if got.is_none() {
        // 流已关闭（正常不会发生）：不再轮询该分支，避免 select! 空转
        *s = None;
    }
}

/// 等下一个信号；信号通道关闭后永久挂起（避免 select! 空转）
async fn wait_signal(rx: &mut Option<tokio::sync::mpsc::Receiver<Sig>>) -> Sig {
    let Some(r) = rx.as_mut() else {
        return std::future::pending::<Sig>().await;
    };
    let got = r.recv().await;
    match got {
        Some(s) => s,
        None => {
            *rx = None;
            Sig::None
        }
    }
}
