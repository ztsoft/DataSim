//! Syslog 发送实现。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::SeedableRng;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::core::generator::{GenParams, Generator};
use crate::core::logbus::{log_err, log_info, log_ok, log_warn};
use crate::core::rate::TokenBucket;
use crate::core::stats::Stats;

use super::{Framing, SyslogConfig, Transport};

fn gen_params<'a>(cfg: &'a SyslogConfig, preloaded: Option<&'a [String]>) -> GenParams<'a> {
    GenParams {
        template: &cfg.template,
        hostname: &cfg.hostname,
        app: &cfg.app,
        proc_id: &cfg.proc_id,
        msgid: &cfg.msgid,
        severity: cfg.severity,
        facility: cfg.facility,
        src_ip: &cfg.source_ip,
        body_source: cfg.body_source,
        log_file: cfg.log_file.as_deref(),
        file_loop: cfg.file_loop,
        file_shuffle: cfg.file_shuffle,
        encoding: cfg.encoding,
        file_encoding: cfg.file_encoding,
        fields: &cfg.fields,
        avro: None,
        preloaded_lines: preloaded,
    }
}

fn frame(msg: &[u8], framing: Framing, pad_to: usize) -> Vec<u8> {
    // 防御：即使配置校验被绕过，也把补齐长度限制在 UDP 载荷上限内
    let pad_to = pad_to.min(65_507);
    let mut payload = msg.to_vec();
    if pad_to > payload.len() {
        payload.resize(pad_to, b' ');
    }
    match framing {
        Framing::Newline => {
            payload.push(b'\n');
            payload
        }
        Framing::OctetCounting => {
            let mut out = format!("{} ", payload.len()).into_bytes();
            out.extend(payload);
            out
        }
    }
}

pub async fn run(
    cfg: SyslogConfig,
    stats: Arc<Stats>,
    cancel: Arc<AtomicBool>,
    body_lines: Option<Vec<String>>,
) -> Result<()> {
    if cfg.encoding.risky_for_ascii() {
        log_warn!(
            "SYSLOG",
            "报文编码为 {}：纯英文报文的每个字符会变成 2 字节并插入 0x00，多数 syslog 接收端无法解析",
            cfg.encoding.label()
        );
    }

    let host = cfg.target_ip.trim().to_string();
    let target = tokio::net::lookup_host((host.as_str(), cfg.target_port))
        .await
        .with_context(|| format!("解析目标地址失败: {}:{}", host, cfg.target_port))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("目标地址无可用结果"))?;

    let bind_ip = if cfg.source_ip.trim().is_empty() {
        "0.0.0.0".to_string()
    } else {
        cfg.source_ip.clone()
    };

    match cfg.transport {
        Transport::Udp => run_udp(cfg, target, bind_ip, stats, cancel, body_lines).await,
        Transport::Tcp | Transport::Tls | Transport::Tlcp => {
            run_stream(cfg, target, bind_ip, stats, cancel, body_lines).await
        }
    }
}

async fn run_udp(
    cfg: SyslogConfig,
    target: SocketAddr,
    bind_ip: String,
    stats: Arc<Stats>,
    cancel: Arc<AtomicBool>,
    body_lines: Option<Vec<String>>,
) -> Result<()> {
    let mut gen = Generator::new(&gen_params(&cfg, body_lines.as_deref()))?;
    let bind: SocketAddr = format!("{bind_ip}:0")
        .parse()
        .map_err(|_| anyhow::anyhow!("源地址非法: {bind_ip}"))?;
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| anyhow::anyhow!("绑定源地址 {bind} 失败: {e}"))?;

    log_ok!(
        "SYSLOG",
        "UDP 发送启动：{} → {}，目标速率 {:.0} 条/秒",
        bind_ip,
        target,
        cfg.eps
    );

    stats.begin();
    let mut bucket = TokenBucket::new(cfg.eps);
    let start = Instant::now();
    let mut rng = rand::rngs::StdRng::from_entropy();
    let mut last_report = Instant::now();
    let limit = cfg.total_limit;
    let duration = cfg.duration_secs;
    let mut err_logged = 0u32;

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if duration > 0 && start.elapsed().as_secs() >= duration {
            log_info!("SYSLOG", "达到设定持续时间 {duration}s，停止发送");
            break;
        }
        let current = stats.sent.load(Ordering::Relaxed);
        if limit > 0 && current >= limit {
            log_info!("SYSLOG", "达到设定条数上限 {limit}，停止发送");
            break;
        }

        let want = if limit > 0 {
            (limit - current).min(128).max(1) as u32
        } else {
            128
        };
        let n = bucket.take(want);
        if n == 0 {
            let d = bucket.wait_time();
            tokio::time::sleep(if d.is_zero() {
                Duration::from_millis(1)
            } else {
                d
            })
            .await;
            continue;
        }

        for _ in 0..n {
            let msg = match gen.next_msg(&mut rng) {
                Some(m) => m,
                None => {
                    log_info!("SYSLOG", "文件数据已发送完毕（未启用循环）");
                    return Ok(());
                }
            };
            match sock.send_to(&msg, target).await {
                Ok(b) => stats.add_sent(b as u64),
                Err(e) => {
                    stats.add_failed();
                    err_logged += 1;
                    if err_logged <= 5 {
                        log_warn!("SYSLOG", "UDP 发送失败: {e}");
                    }
                }
            }
        }

        if last_report.elapsed() >= Duration::from_secs(5) {
            let snap = stats.snapshot();
            log_info!(
                "SYSLOG",
                "已发送 {} 条，当前 {:.1} 条/秒，失败 {} 次",
                snap.sent,
                snap.instant_eps,
                snap.failed
            );
            last_report = Instant::now();
        }
    }

    let snap = stats.snapshot();
    log_info!(
        "SYSLOG",
        "UDP 发送结束：成功 {} 条，失败 {} 次，共 {}",
        snap.sent,
        snap.failed,
        crate::core::util::fmt_bytes(snap.bytes)
    );
    Ok(())
}

async fn run_stream(
    cfg: SyslogConfig,
    target: SocketAddr,
    bind_ip: String,
    stats: Arc<Stats>,
    cancel: Arc<AtomicBool>,
    body_lines: Option<Vec<String>>,
) -> Result<()> {
    let gen = Arc::new(Mutex::new(Generator::new(&gen_params(
        &cfg,
        body_lines.as_deref(),
    ))?));
    let bucket = Arc::new(Mutex::new(TokenBucket::new(cfg.eps)));
    let finished = Arc::new(AtomicBool::new(false));

    let conns = cfg.connections.clamp(1, 64);

    let tls_conn: Option<Arc<tokio_native_tls::TlsConnector>> = if cfg.transport == Transport::Tls {
        let c = super::tlsutil::build(&cfg.tls)?;
        Some(Arc::new(tokio_native_tls::TlsConnector::from(c)))
    } else {
        None
    };
    let tlcp_conn: Option<Arc<super::tlsutil::TlcpClient>> = if cfg.transport == Transport::Tlcp {
        Some(Arc::new(super::tlsutil::build_tlcp(&cfg.tls)?))
    } else {
        None
    };
    let sni: Option<String> = if cfg.transport == Transport::Tls {
        let name = cfg.tls.server_name.trim();
        Some(if name.is_empty() {
            cfg.target_ip.clone()
        } else {
            name.to_string()
        })
    } else {
        None
    };

    log_ok!(
        "SYSLOG",
        "{} 发送启动：{} → {}，速率 {:.0} 条/秒，连接数 {}",
        cfg.transport.label(),
        bind_ip,
        target,
        cfg.eps,
        conns
    );

    stats.begin();
    let start = Instant::now();
    let mut tasks = Vec::new();

    for i in 0..conns {
        let cfg = cfg.clone();
        let gen = gen.clone();
        let bucket = bucket.clone();
        let stats = stats.clone();
        let cancel = cancel.clone();
        let finished = finished.clone();
        let tls_conn = tls_conn.clone();
        let tlcp_conn = tlcp_conn.clone();
        let sni = sni.clone();
        let bind_ip = bind_ip.clone();

        let handle = tokio::spawn(async move {
            let mut backoff = Duration::from_millis(500);
            loop {
                if cancel.load(Ordering::Relaxed) || finished.load(Ordering::Relaxed) {
                    return;
                }
                if cfg.duration_secs > 0 && start.elapsed().as_secs() >= cfg.duration_secs {
                    return;
                }

                let mut writer = match connect_stream(&cfg, target, &bind_ip, tls_conn.clone(), tlcp_conn.clone(), sni.clone()).await {
                    Ok(w) => {
                        log_info!("SYSLOG", "[连接{i}] 已建立 → {target}");
                        backoff = Duration::from_millis(500);
                        w
                    }
                    Err(e) => {
                        log_err!(
                            "SYSLOG",
                            "[连接{i}] 连接失败: {e}，{} 毫秒后重试",
                            backoff.as_millis()
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                        continue;
                    }
                };

                loop {
                    if cancel.load(Ordering::Relaxed) || finished.load(Ordering::Relaxed) {
                        let _ = writer.shutdown().await;
                        return;
                    }
                    if cfg.duration_secs > 0 && start.elapsed().as_secs() >= cfg.duration_secs {
                        let _ = writer.shutdown().await;
                        return;
                    }
                    let current = stats.sent.load(Ordering::Relaxed);
                    if cfg.total_limit > 0 && current >= cfg.total_limit {
                        finished.store(true, Ordering::Relaxed);
                        let _ = writer.shutdown().await;
                        return;
                    }

                    let want = if cfg.total_limit > 0 {
                        (cfg.total_limit - current).min(256).max(1) as u32
                    } else {
                        256
                    };
                    let n = bucket.lock().unwrap_or_else(|e| e.into_inner()).take(want);
                    if n == 0 {
                        let d = bucket.lock().unwrap_or_else(|e| e.into_inner()).wait_time();
                        tokio::time::sleep(if d.is_zero() {
                            Duration::from_millis(1)
                        } else {
                            d
                        })
                        .await;
                        continue;
                    }

                    let mut buf: Vec<u8> = Vec::with_capacity(n as usize * 128);
                    let mut cnt: u64 = 0;
                    {
                        let mut g = gen.lock().unwrap_or_else(|e| e.into_inner());
                        let mut rng = rand::rngs::StdRng::from_entropy();
                        for _ in 0..n {
                            match g.next_msg(&mut rng) {
                                Some(m) => {
                                    buf.extend(frame(&m, cfg.framing, cfg.pad_to));
                                    cnt += 1;
                                }
                                None => {
                                    finished.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }

                    if buf.is_empty() {
                        log_info!("SYSLOG", "[连接{i}] 数据源已耗尽，结束发送");
                        let _ = writer.shutdown().await;
                        return;
                    }

                    match writer.write_all(&buf).await {
                        Ok(_) => {
                            for _ in 0..cnt {
                                stats.sent.fetch_add(1, Ordering::Relaxed);
                            }
                            stats.bytes.fetch_add(buf.len() as u64, Ordering::Relaxed);
                            if let Err(e) = writer.flush().await {
                                log_warn!("SYSLOG", "[连接{i}] 刷新失败: {e}，重连中");
                                break;
                            }
                        }
                        Err(e) => {
                            stats.add_failed();
                            log_warn!("SYSLOG", "[连接{i}] 写入失败: {e}，重连中");
                            break;
                        }
                    }
                }

                let _ = writer.shutdown().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });
        tasks.push(handle);
    }

    for t in tasks {
        let _ = t.await;
    }

    let snap = stats.snapshot();
    log_info!(
        "SYSLOG",
        "{} 发送结束：成功 {} 条，失败 {} 次，共 {}",
        cfg.transport.label(),
        snap.sent,
        snap.failed,
        crate::core::util::fmt_bytes(snap.bytes)
    );
    Ok(())
}

async fn connect_stream(
    _cfg: &SyslogConfig,
    target: SocketAddr,
    bind_ip: &str,
    tls_conn: Option<Arc<tokio_native_tls::TlsConnector>>,
    tlcp_conn: Option<Arc<super::tlsutil::TlcpClient>>,
    sni: Option<String>,
) -> Result<Box<dyn tokio::io::AsyncWrite + Unpin + Send>> {
    let socket: TcpStream = if bind_ip == "0.0.0.0" || bind_ip.is_empty() {
        TcpStream::connect(target).await?
    } else {
        let local: SocketAddr = format!("{bind_ip}:0")
            .parse()
            .map_err(|_| anyhow::anyhow!("源地址非法: {bind_ip}"))?;
        let sock = if target.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        sock.set_reuseaddr(true)?;
        sock.bind(local)?;
        sock.connect(target).await?
    };

    socket.set_nodelay(true).ok();

    // 国密 TLCP：SM2 双证书 + SM4/SM3
    if let Some(conn) = tlcp_conn {
        let stream = conn.connect(socket).await?;
        return Ok(Box::new(stream));
    }

    match (tls_conn, sni) {
        (Some(conn), Some(domain)) => {
            let stream = conn
                .connect(&domain, socket)
                .await
                .context("TLS 握手失败")?;
            Ok(Box::new(stream))
        }
        _ => Ok(Box::new(socket)),
    }
}
