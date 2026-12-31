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

/// IPv4/UDP 数据报最大载荷（字节）。
const UDP_MAX_DATAGRAM: usize = 65_507;

/// UDP 成帧后留给原始报文的字节上限（必须扣除帧头/分隔符）：
/// - Newline 追加 1 字节 `\n` → 65_506；
/// - OctetCounting 前缀为 `<载荷长度> `，最大载荷 65_501 为 5 位数字，前缀占 6 字节 → 65_501。
fn udp_max_payload(framing: Framing) -> usize {
    match framing {
        Framing::Newline => UDP_MAX_DATAGRAM - 1,
        Framing::OctetCounting => UDP_MAX_DATAGRAM - 6,
    }
}

/// UDP 发包前的成帧：应用与流式相同的 Newline / OctetCounting 与 `pad_to` 语义，
/// 并保证返回的数据报不超过 65_507 字节。
/// - `pad_to` 先按帧格式可用空间封顶（Newline 最多补到 65_506，OctetCounting 最多补到 65_501），
///   因此 `pad_to = 65_507` 时两种帧格式都恰好得到 65_507 字节数据报；
/// - 报文本身超过该帧格式最大载荷时返回 `Err`，不截断、不发送超长包。
fn frame_udp(msg: &[u8], framing: Framing, pad_to: usize) -> Result<Vec<u8>, String> {
    let max_payload = udp_max_payload(framing);
    if msg.len() > max_payload {
        return Err(format!(
            "报文 {} 字节超过 UDP {} 帧格式的最大载荷 {} 字节（数据报上限 {} 字节）",
            msg.len(),
            framing.label(),
            max_payload,
            UDP_MAX_DATAGRAM
        ));
    }
    // OctetCounting 的前缀长度由补齐后的最终载荷长度决定，frame() 会按最终载荷重算前缀
    let framed = frame(msg, framing, pad_to.min(max_payload));
    if framed.len() > UDP_MAX_DATAGRAM {
        // 防御：若 frame 语义未来变化导致超限，宁可报错也不发超长包
        return Err(format!(
            "成帧后 {} 字节超过 UDP 数据报上限 {} 字节",
            framed.len(),
            UDP_MAX_DATAGRAM
        ));
    }
    Ok(framed)
}

/// UDP 单批发送的计数暂存：把逐条 `send_to` 结果累计后一次性写入原子统计，
/// 计数与逐条更新完全一致，仅合并原子操作次数。
#[derive(Default)]
struct PendingStats {
    sent: u64,
    bytes: u64,
    failed: u64,
}

impl PendingStats {
    fn record_sent(&mut self, bytes: usize) {
        self.sent += 1;
        self.bytes += bytes as u64;
    }

    fn record_failed(&mut self) {
        self.failed += 1;
    }

    fn flush(&mut self, stats: &Stats) {
        if self.sent > 0 {
            stats.sent.fetch_add(self.sent, Ordering::Relaxed);
            stats.bytes.fetch_add(self.bytes, Ordering::Relaxed);
        }
        if self.failed > 0 {
            stats.failed.fetch_add(self.failed, Ordering::Relaxed);
        }
        self.sent = 0;
        self.bytes = 0;
        self.failed = 0;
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
    let mut frame_err_logged = 0u32;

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

        let mut batch = PendingStats::default();
        for _ in 0..n {
            let msg = match gen.next_msg(&mut rng) {
                Some(m) => m,
                None => {
                    // 先把本批已发送/已失败的计数落账，再结束任务
                    batch.flush(&stats);
                    log_info!("SYSLOG", "文件数据已发送完毕（未启用循环）");
                    return Ok(());
                }
            };
            let datagram = match frame_udp(&msg, cfg.framing, cfg.pad_to) {
                Ok(d) => d,
                Err(e) => {
                    // 报文无法在不超 65507 字节的前提下成帧：明确报错并计入失败，不截断、不发送
                    batch.record_failed();
                    frame_err_logged += 1;
                    if frame_err_logged <= 5 {
                        log_warn!("SYSLOG", "UDP 报文无法成帧，已跳过: {e}");
                    }
                    continue;
                }
            };
            match sock.send_to(&datagram, target).await {
                Ok(b) => batch.record_sent(b),
                Err(e) => {
                    batch.record_failed();
                    err_logged += 1;
                    if err_logged <= 5 {
                        log_warn!("SYSLOG", "UDP 发送失败: {e}");
                    }
                }
            }
        }
        // 批量写入统计：sent/bytes 只累计成功发送，failed 保留逐条失败次数
        batch.flush(&stats);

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
            // 每条连接只初始化一次随机数发生器，避免每批都从系统熵重建 StdRng
            let mut rng = rand::rngs::StdRng::from_entropy();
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
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    fn make_cfg(target_port: u16) -> SyslogConfig {
        SyslogConfig {
            transport: Transport::Udp,
            target_ip: "127.0.0.1".into(),
            target_port,
            source_ip: "127.0.0.1".into(),
            eps: 100_000.0,
            template: "hello {{seq}}".into(),
            total_limit: 5,
            framing: Framing::Newline,
            pad_to: 0,
            ..SyslogConfig::default()
        }
    }
    #[test]
    fn frame_newline_appends_lf() {
        assert_eq!(frame(b"abc", Framing::Newline, 0), b"abc\n");
    }
    #[test]
    fn frame_octet_counting_prefixes_payload_len() {
        assert_eq!(frame(b"abc", Framing::OctetCounting, 0), b"3 abc");
    }
    #[test]
    fn frame_pads_before_framing() {
        let nl = frame(b"abc", Framing::Newline, 10);
        assert_eq!(nl.len(), 11);
        assert_eq!(&nl[..3], b"abc");
        assert_eq!(&nl[3..10], b"       ");
        assert_eq!(nl[10], b'\n');
        let oc = frame(b"abc", Framing::OctetCounting, 10);
        assert_eq!(oc, b"10 abc       ");
        // 报文已达到或超过 pad_to 时不再填充
        assert_eq!(frame(b"abcdef", Framing::Newline, 3), b"abcdef\n");
    }
    #[test]
    fn frame_empty_message() {
        assert_eq!(frame(b"", Framing::Newline, 0), b"\n");
        assert_eq!(frame(b"", Framing::OctetCounting, 0), b"0 ");
        assert_eq!(frame(b"", Framing::OctetCounting, 4), b"4     ");
    }
    #[test]
    fn frame_udp_applies_framing_and_padding() {
        assert_eq!(frame_udp(b"abc", Framing::Newline, 0).unwrap(), b"abc\n");
        assert_eq!(frame_udp(b"abc", Framing::OctetCounting, 0).unwrap(), b"3 abc");
        assert_eq!(frame_udp(b"abc", Framing::Newline, 10).unwrap(), b"abc       \n");
        assert_eq!(frame_udp(b"abc", Framing::OctetCounting, 10).unwrap(), b"10 abc       ");
    }
    #[test]
    fn frame_udp_newline_max_datagram_boundary() {
        let payload = vec![b'x'; 65_506];
        let out = frame_udp(&payload, Framing::Newline, 0).unwrap();
        assert_eq!(out.len(), 65_507);
        assert_eq!(out.last(), Some(&b'\n'));
        // pad_to=65507：补齐目标封顶到 65506 后加换行，恰好 65507 字节
        let out = frame_udp(b"x", Framing::Newline, 65_507).unwrap();
        assert_eq!(out.len(), 65_507);
        assert_eq!(out[0], b'x');
        assert!(out[1..65_506].iter().all(|&b| b == b' '));
        assert_eq!(out[65_506], b'\n');
        // 65507 字节报文加换行会超过上限 → 明确报错，不截断
        let too_long = vec![b'x'; 65_507];
        let err = frame_udp(&too_long, Framing::Newline, 0).unwrap_err();
        assert!(err.contains("65507") && err.contains("65506"), "{err}");
    }
    #[test]
    fn frame_udp_octet_counting_max_datagram_boundary() {
        // 65501 是 5 位数，前缀 "65501 " 占 6 字节 → 合计 65507
        let payload = vec![b'x'; 65_501];
        let out = frame_udp(&payload, Framing::OctetCounting, 0).unwrap();
        assert_eq!(out.len(), 65_507);
        assert!(out.starts_with(b"65501 "));
        assert_eq!(&out[6..], &payload[..]);
        // pad_to=65507：载荷封顶到 65501，前缀按最终载荷长度重新计算
        let out = frame_udp(b"x", Framing::OctetCounting, 65_507).unwrap();
        assert_eq!(out.len(), 65_507);
        assert!(out.starts_with(b"65501 "));
        // 65502 字节载荷 "65502 " + 载荷 = 65508 > 65507 → 报错
        let too_long = vec![b'x'; 65_502];
        let err = frame_udp(&too_long, Framing::OctetCounting, 0).unwrap_err();
        assert!(err.contains("65501"), "{err}");
        // 位数跃迁（9999 → 10000）时前缀长度按最终长度计算
        let out = frame_udp(b"x", Framing::OctetCounting, 10_000).unwrap();
        assert_eq!(out.len(), 10_006);
        assert!(out.starts_with(b"10000 "));
    }
    #[test]
    fn frame_udp_empty_message() {
        assert_eq!(frame_udp(b"", Framing::Newline, 0).unwrap(), b"\n");
        assert_eq!(frame_udp(b"", Framing::OctetCounting, 0).unwrap(), b"0 ");
    }
    #[test]
    fn pending_stats_flushes_exact_counts() {
        let stats = Stats::default();
        let mut batch = PendingStats::default();
        batch.record_sent(10);
        batch.record_sent(7);
        batch.record_failed();
        batch.record_failed();
        batch.record_failed();
        // 未 flush 前不写 stats
        assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
        batch.flush(&stats);
        assert_eq!(stats.sent.load(Ordering::Relaxed), 2);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), 17);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 3);
        // flush 后清零，重复 flush 不重复计数
        batch.flush(&stats);
        assert_eq!(stats.sent.load(Ordering::Relaxed), 2);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), 17);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 3);
    }
    async fn recv_datagrams(sock: &UdpSocket, n: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        let mut buf = vec![0u8; 70_000];
        while out.len() < n {
            let (len, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
                .await
                .expect("等待 UDP 数据报超时")
                .expect("接收 UDP 数据报失败");
            out.push(buf[..len].to_vec());
        }
        out
    }
    #[tokio::test]
    async fn run_udp_applies_newline_framing_and_batches_stats() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let cfg = make_cfg(target.port());
        let stats = Arc::new(Stats::default());
        let cancel = Arc::new(AtomicBool::new(false));
        run_udp(cfg, target, "127.0.0.1".into(), stats.clone(), cancel, None)
            .await
            .unwrap();
        let packets = recv_datagrams(&receiver, 5).await;
        let got: Vec<String> = packets
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect();
        assert_eq!(
            got,
            vec![
                "hello 1\n",
                "hello 2\n",
                "hello 3\n",
                "hello 4\n",
                "hello 5\n"
            ]
        );
        let total: u64 = packets.iter().map(|p| p.len() as u64).sum();
        assert_eq!(stats.sent.load(Ordering::Relaxed), 5);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), total);
        assert_eq!(stats.failed.load(Ordering::Relaxed), 0);
    }
    #[tokio::test]
    async fn run_udp_applies_octet_counting_and_padding() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let mut cfg = make_cfg(target.port());
        cfg.template = "abc{{seq}}".into();
        cfg.framing = Framing::OctetCounting;
        cfg.pad_to = 16;
        cfg.total_limit = 3;
        let stats = Arc::new(Stats::default());
        let cancel = Arc::new(AtomicBool::new(false));
        run_udp(cfg, target, "127.0.0.1".into(), stats.clone(), cancel, None)
            .await
            .unwrap();
        let packets = recv_datagrams(&receiver, 3).await;
        for (i, p) in packets.iter().enumerate() {
            assert_eq!(p.len(), 19, "前缀 + 16 字节载荷");
            let head = format!("16 abc{}", i + 1);
            assert!(p.starts_with(head.as_bytes()), "got {:?}", String::from_utf8_lossy(p));
            assert!(p[head.len()..].iter().all(|&b| b == b' '));
        }
        assert_eq!(stats.sent.load(Ordering::Relaxed), 3);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), 3 * 19);
    }
    #[tokio::test]
    async fn run_udp_rejects_oversize_datagram_without_sending() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let mut cfg = make_cfg(target.port());
        cfg.template = "x".repeat(65_507); // 加换行后 65508 字节，无法容纳
        cfg.total_limit = 0;
        cfg.eps = 200.0;
        cfg.framing = Framing::Newline;
        let stats = Arc::new(Stats::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let st = stats.clone();
        let task = tokio::spawn(async move {
            run_udp(cfg, target, "127.0.0.1".into(), st, c, None).await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel.store(true, Ordering::Relaxed);
        task.await.unwrap().unwrap();
        assert_eq!(stats.sent.load(Ordering::Relaxed), 0);
        assert_eq!(stats.bytes.load(Ordering::Relaxed), 0);
        assert!(stats.failed.load(Ordering::Relaxed) >= 1);
        // 超长报文没有被截断发送
        let mut buf = vec![0u8; 70_000];
        assert!(tokio::time::timeout(Duration::from_millis(50), receiver.recv_from(&mut buf))
            .await
            .is_err());
    }
}
