//! TLS / SSL / TLCP（NTLS）原始 ClientHello 主动探测。
//!
//! 做法：每探测一项只发一个最小 ClientHello（单套件或少量套件），读取服务端
//! ServerHello / Alert，判定协议版本与套件是否被服务端接受。所有探测并发执行，
//! 不依赖外部命令行程序。

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{
    eval_tls, evaluate_tls_alarms, normalize_concurrency, PqcHit, ProbeMode, SuiteHit, TlsReport, Verdict,
    VersionProbe, MAX_CONCURRENCY, SUITES,
};

const V_SSL3: u16 = 0x0300;
const V_TLS10: u16 = 0x0301;
const V_TLS11: u16 = 0x0302;
const V_TLS12: u16 = 0x0303;
const V_TLS13: u16 = 0x0304;
const V_NTLS: u16 = 0x0101;

/// HelloRetryRequest 的固定 random（RFC 8446 §4.1.3）
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// TLS 1.2 及以下与常规 TLS 1.3 探测使用的签名算法列表。
/// 末尾附带 ML-DSA-44/65/87，使仅部署抗量子证书的服务端也能完成常规套件/版本枚举。
const STD_SIGS: [u16; 17] = [
    0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0201,
    0x0203, 0x0708, 0x0904, 0x0905, 0x0906,
];

/// 纯 PQC 签名算法（ML-DSA-44/65/87，IANA TLS SignatureScheme 0x0904-0x0906）
const PQC_SIG_ALGS: [(u16, &str); 3] = [
    (0x0904, "ML-DSA-44"),
    (0x0905, "ML-DSA-65"),
    (0x0906, "ML-DSA-87"),
];

/// PQC 密钥交换组（经铜锁 Tongsuo 8.5 / OpenSSL 3.5 实测校准 wire id）
const PQC_GROUPS: [(u16, &str, &str); 7] = [
    (0x11EC, "X25519MLKEM768", "ML-KEM-768 + X25519 混合（IETF 标准，OpenSSL/铜锁默认优先）"),
    (0x11EB, "SecP256r1MLKEM768", "ML-KEM-768 + P-256 混合"),
    (0x11ED, "SecP384r1MLKEM1024", "ML-KEM-1024 + P-384 混合"),
    (0x0201, "MLKEM768", "纯 ML-KEM-768（FIPS 203）"),
    (0x0202, "MLKEM1024", "纯 ML-KEM-1024（FIPS 203）"),
    (0x0200, "MLKEM512", "纯 ML-KEM-512（FIPS 203）"),
    (0x6399, "X25519Kyber768Draft00", "Kyber-768 + X25519（早期草案，兼容旧实现）"),
];

const P_SSLV3: &str = "SSL 3.0";
const P_TLS10: &str = "TLS 1.0";
const P_TLS11: &str = "TLS 1.1";
const P_TLS12: &str = "TLS 1.2";
const P_TLS13: &str = "TLS 1.3";
const P_TLCP: &str = "TLCP";

#[derive(Clone)]
struct Task {
    protocol: &'static str,
    expected_ver: u16,
    suite: u16,
    kind: TaskKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TaskKind {
    Tls12,
    Legacy11,
    Legacy10,
    Ssl3,
    Tls13,
    Ntls,
}

/// 标准档精选任务表：(协议名, 期望版本, 套件 id, 任务类型)。
/// 选取依据：
/// - 每个现代协议版本（TLS 1.3 / TLS 1.2 / TLCP）保留可代表主流实现的套件（ECDHE-RSA / ECDHE-ECDSA / RSA /
///   DHE-RSA / DHE-DSS / 国密 SM2·SM4 套件），保证仍能识别协议版本并保留关键合规项（国密、DSA 套件、弱项）；
/// - 旧 SSL 3.0 / TLS 1.0 / TLS 1.1 保留必要探测（经典 AES-CBC / 3DES / RC4 套件），避免漏掉弱协议；
/// - PQC 抗量子探测（7 组 + 1 签名）与证书抓取不因档位缩减，独立执行。
const STANDARD_PLAN: &[(&str, u16, u16, TaskKind)] = &[
    // TLS 1.3：AES-128-GCM（最常见）/ AES-256-GCM / 国密 SM4-GCM
    (P_TLS13, V_TLS13, 0x1301, TaskKind::Tls13),
    (P_TLS13, V_TLS13, 0x1302, TaskKind::Tls13),
    (P_TLS13, V_TLS13, 0x00C6, TaskKind::Tls13),
    // TLCP：SM2 GCM（ECC / ECDHE）与 RSA-SM4-GCM
    (P_TLCP, V_NTLS, 0xE053, TaskKind::Ntls),
    (P_TLCP, V_NTLS, 0xE051, TaskKind::Ntls),
    (P_TLCP, V_NTLS, 0xE059, TaskKind::Ntls),
    // TLS 1.2：ECDHE-RSA/ECDSA GCM、CHACHA20、ECDHE-RSA-CBC、DHE-RSA/DHE-DSS GCM、RSA GCM/CBC
    (P_TLS12, V_TLS12, 0xC02F, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0xC030, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0xC02B, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0xC02C, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0xC013, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0xCCA8, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0x009E, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0x00A2, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0x009C, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0x009D, TaskKind::Tls12),
    (P_TLS12, V_TLS12, 0x003C, TaskKind::Tls12),
    // TLS 1.1：AES-CBC / ECDHE / DHE / 3DES
    (P_TLS11, V_TLS11, 0x002F, TaskKind::Legacy11),
    (P_TLS11, V_TLS11, 0x0035, TaskKind::Legacy11),
    (P_TLS11, V_TLS11, 0xC013, TaskKind::Legacy11),
    (P_TLS11, V_TLS11, 0x0033, TaskKind::Legacy11),
    (P_TLS11, V_TLS11, 0x000A, TaskKind::Legacy11),
    // TLS 1.0
    (P_TLS10, V_TLS10, 0x002F, TaskKind::Legacy10),
    (P_TLS10, V_TLS10, 0x0035, TaskKind::Legacy10),
    (P_TLS10, V_TLS10, 0xC013, TaskKind::Legacy10),
    (P_TLS10, V_TLS10, 0x0033, TaskKind::Legacy10),
    (P_TLS10, V_TLS10, 0x000A, TaskKind::Legacy10),
    // SSL 3.0：3DES / RC4
    (P_SSLV3, V_SSL3, 0x000A, TaskKind::Ssl3),
    (P_SSLV3, V_SSL3, 0x0005, TaskKind::Ssl3),
];

fn mk_task(protocol: &'static str, expected_ver: u16, suite: u16, kind: TaskKind, tasks: &mut Vec<Task>) {
    tasks.push(Task {
        protocol,
        expected_ver,
        suite,
        kind,
    });
}

/// 纯函数任务规划（可单测）：full = 现有全量 SUITES 逐套件枚举；standard = 每个协议版本精选代表套件。
fn plan_tasks(mode: ProbeMode) -> Vec<Task> {
    let mut tasks: Vec<Task> = Vec::new();
    match mode {
        ProbeMode::Full => {
            for s in SUITES.iter().filter(|s| s.is_tls12_family()) {
                mk_task(P_TLS12, V_TLS12, s.id, TaskKind::Tls12, &mut tasks);
            }
            for s in SUITES.iter().filter(|s| s.is_legacy()) {
                mk_task(P_TLS11, V_TLS11, s.id, TaskKind::Legacy11, &mut tasks);
                mk_task(P_TLS10, V_TLS10, s.id, TaskKind::Legacy10, &mut tasks);
            }
            // SSL 3.0：仅用经典套件试水，不作为枚举重点（与历史行为一致）
            for id in [0x000Au16, 0x0005, 0x0004, 0x0009] {
                mk_task(P_SSLV3, V_SSL3, id, TaskKind::Ssl3, &mut tasks);
            }
            for s in SUITES.iter().filter(|s| s.is_tls13()) {
                mk_task(P_TLS13, V_TLS13, s.id, TaskKind::Tls13, &mut tasks);
            }
            for s in SUITES.iter().filter(|s| s.is_ntls()) {
                mk_task(P_TLCP, V_NTLS, s.id, TaskKind::Ntls, &mut tasks);
            }
        }
        ProbeMode::Standard => {
            for &(protocol, ver, suite, kind) in STANDARD_PLAN {
                mk_task(protocol, ver, suite, kind, &mut tasks);
            }
        }
    }
    tasks
}

/// PQC 并发工作线程数：受并发上限约束，且不超过任务总数（7 组 + 1 签名 = 8）
fn pqc_workers(max_workers: usize, jobs: usize) -> usize {
    max_workers.clamp(1, MAX_CONCURRENCY).min(jobs.max(1))
}

#[derive(Clone)]
struct Hit {
    protocol: &'static str,
    suite: u16,
}

enum Reply {
    Selected {
        version: u16,
        suite: u16,
        cert: Option<Vec<u8>>,
        /// HelloRetryRequest（TLS 1.3）
        hrr: bool,
        /// HRR 的 key_share.selected_group
        selected_group: Option<u16>,
    },
    Alert { level: u8, desc: u8 },
    Timeout,
    Closed(String),
    Err(String),
}

struct ServerHelloInfo {
    version: u16,
    suite: u16,
    hrr: bool,
    selected_group: Option<u16>,
}

fn norm_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let h = norm_host(host);
    (h, port)
        .to_socket_addrs()
        .map(|it| it.collect::<Vec<_>>())
        .map_err(|e| format!("解析主机 {h} 失败：{e}"))
}

/// 读取恰好 buf.len() 字节；超时返回 Timeout，EOF 返回 Closed
fn read_exact(sock: &mut TcpStream, buf: &mut [u8]) -> Result<(), Reply> {
    let mut got = 0usize;
    while got < buf.len() {
        match sock.read(&mut buf[got..]) {
            Ok(0) => return Err(Reply::Closed("服务端关闭连接（EOF）".into())),
            Ok(n) => got += n,
            Err(e) => {
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                    return Err(Reply::Timeout);
                }
                if e.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(Reply::Closed(format!("读取失败：{e}")));
            }
        }
    }
    Ok(())
}

fn parse_server_hello(body: &[u8]) -> Option<ServerHelloInfo> {
    if body.len() < 38 {
        return None;
    }
    let legacy = u16::from_be_bytes([body[0], body[1]]);
    let hrr = body[2..34] == HRR_RANDOM;
    let mut pos = 34usize;
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 3 > body.len() {
        return None;
    }
    let cipher = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // cipher(2) + compression(1)
    let mut selected = legacy;
    let mut selected_group = None;
    if pos + 2 <= body.len() {
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = (pos + ext_total).min(body.len());
        while pos + 4 <= end {
            let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > end {
                break;
            }
            if etype == 0x002b && elen >= 2 {
                selected = u16::from_be_bytes([body[pos], body[pos + 1]]);
            }
            // HRR 的 key_share 扩展只有 2 字节 selected_group；正常 ServerHello 为 2 字节长度 + 公钥
            if hrr && etype == 0x0033 && elen == 2 {
                selected_group = Some(u16::from_be_bytes([body[pos], body[pos + 1]]));
            }
            pos += elen;
        }
    }
    Some(ServerHelloInfo {
        version: selected,
        suite: cipher,
        hrr,
        selected_group,
    })
}

fn parse_first_cert(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < 6 {
        return None;
    }
    let total = ((body[0] as usize) << 16) | ((body[1] as usize) << 8) | body[2] as usize;
    if total < 3 || body.len() < 3 + total {
        return None;
    }
    let clen = ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | body[5] as usize;
    if clen == 0 || body.len() < 6 + clen {
        return None;
    }
    Some(body[6..6 + clen].to_vec())
}

fn do_handshake(addr: SocketAddr, timeout: Duration, hello: &[u8], want_cert: bool) -> Reply {
    let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return Reply::Err(format!("TCP 连接失败：{e}")),
    };
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    if let Err(e) = sock.write_all(hello) {
        return Reply::Err(format!("发送 ClientHello 失败：{e}"));
    }
    let deadline = Instant::now() + timeout;
    let mut hs_buf: Vec<u8> = Vec::new();
    let mut hs_off: usize = 0;
    let mut pending: Option<(u16, u16)> = None;
    loop {
        if Instant::now() >= deadline {
            return Reply::Timeout;
        }
        let mut hdr = [0u8; 5];
        match read_exact(&mut sock, &mut hdr) {
            Ok(()) => {}
            Err(Reply::Timeout) => return Reply::Timeout,
            Err(Reply::Closed(e)) => return Reply::Closed(e),
            Err(other) => return other,
        }
        let ct = hdr[0];
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len > 18432 + 2048 {
            return Reply::Err(format!("记录长度非法：{len}"));
        }
        let mut payload = vec![0u8; len];
        if !payload.is_empty() {
            match read_exact(&mut sock, &mut payload) {
                Ok(()) => {}
                Err(e) => return e,
            }
        }
        match ct {
            21 => {
                if payload.len() >= 2 {
                    return Reply::Alert {
                        level: payload[0],
                        desc: payload[1],
                    };
                }
                return Reply::Closed("收到空告警记录".into());
            }
            22 => {
                hs_buf.extend_from_slice(&payload);
                // 握手缓冲上限 4 MiB：防止对端用超长握手消息叠加 32 路并发探测耗尽内存
                if hs_buf.len().saturating_sub(hs_off) > 4 * 1024 * 1024 {
                    return Reply::Err("握手消息过长（超过 4 MiB）".into());
                }
                loop {
                    let avail = &hs_buf[hs_off..];
                    if avail.len() < 4 {
                        break;
                    }
                    let ht = avail[0];
                    let blen =
                        ((avail[1] as usize) << 16) | ((avail[2] as usize) << 8) | avail[3] as usize;
                    if blen > 4 * 1024 * 1024 {
                        return Reply::Err(format!("握手消息长度非法：{blen}"));
                    }
                    if avail.len() < 4 + blen {
                        break;
                    }
                    let body = avail[4..4 + blen].to_vec();
                    hs_off += 4 + blen;
                    if ht == 2 {
                        if let Some(sh) = parse_server_hello(&body) {
                            if sh.hrr {
                                // HelloRetryRequest：仅用于 PQC 组探测（selected_group 表明服务端接受该组）
                                return Reply::Selected {
                                    version: sh.version,
                                    suite: sh.suite,
                                    cert: None,
                                    hrr: true,
                                    selected_group: sh.selected_group,
                                };
                            }
                            if !want_cert {
                                return Reply::Selected {
                                    version: sh.version,
                                    suite: sh.suite,
                                    cert: None,
                                    hrr: false,
                                    selected_group: None,
                                };
                            }
                            pending = Some((sh.version, sh.suite));
                        }
                    } else if ht == 11 {
                        if let Some(der) = parse_first_cert(&body) {
                            if let Some((ver, suite)) = pending {
                                return Reply::Selected {
                                    version: ver,
                                    suite,
                                    cert: Some(der),
                                    hrr: false,
                                    selected_group: None,
                                };
                            }
                        }
                    } else if ht == 14 {
                        // ServerHelloDone：后续不再有明文证书
                        if let Some((ver, suite)) = pending.take() {
                            return Reply::Selected {
                                version: ver,
                                suite,
                                cert: None,
                                hrr: false,
                                selected_group: None,
                            };
                        }
                    }
                }
                // 消费掉的前缀：全部消费完就清空；否则到 64 KiB 再整体压缩（避免 drain 造成 O(n²)）
                if hs_off >= hs_buf.len() {
                    hs_buf.clear();
                    hs_off = 0;
                } else if hs_off >= 64 * 1024 {
                    hs_buf.drain(..hs_off);
                    hs_off = 0;
                }
            }
            _ => {}
        }
    }
}

fn push_ext(out: &mut Vec<u8>, etype: u16, data: &[u8]) {
    out.extend_from_slice(&etype.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyShareMode {
    X25519,
    /// key_share 扩展为空列表（用于触发服务端 HelloRetryRequest 选择 PQC 组）
    Empty,
}

fn build_hello(
    legacy: u16,
    record_ver: u16,
    suites: &[u16],
    sni: Option<&str>,
    tls13: bool,
) -> Vec<u8> {
    let groups: &[u16] = if tls13 {
        &[0x001d, 0x0017, 0x0018]
    } else {
        &[0x001d, 0x0017, 0x0018, 0x0019]
    };
    build_hello_with(
        legacy,
        record_ver,
        suites,
        sni,
        tls13,
        groups,
        KeyShareMode::X25519,
        &STD_SIGS,
    )
}


fn build_hello_with(
    legacy: u16,
    record_ver: u16,
    suites: &[u16],
    sni: Option<&str>,
    tls13: bool,
    groups: &[u16],
    key_share: KeyShareMode,
    sigs: &[u16],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&legacy.to_be_bytes());
    let mut rnd = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    body.extend_from_slice(&rnd);
    body.push(0); // session_id 长度 0
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression_methods = [null]

    let with_ext = legacy != V_SSL3 && legacy != V_NTLS;
    if with_ext {
        let mut exts = Vec::new();
        // SNI：主机名才发（IP 字面量按 RFC 6066 不发）
        if let Some(host) = sni {
            let h = host.trim();
            if !h.is_empty() && !is_ip_literal(h) && h.len() <= 253 {
                let hb = h.as_bytes();
                let mut item = Vec::new();
                item.push(0u8); // host_name
                item.extend_from_slice(&(hb.len() as u16).to_be_bytes());
                item.extend_from_slice(hb);
                let mut data = Vec::new();
                data.extend_from_slice(&(item.len() as u16).to_be_bytes());
                data.extend_from_slice(&item);
                push_ext(&mut exts, 0x0000, &data);
            }
        }
        // supported_groups / ec_point_formats
        let mut data = Vec::new();
        data.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
        for g in groups {
            data.extend_from_slice(&g.to_be_bytes());
        }
        push_ext(&mut exts, 0x000a, &data);
        if !tls13 {
            push_ext(&mut exts, 0x000b, &[1, 0]);
        }
        // signature_algorithms
        let mut data = Vec::new();
        data.extend_from_slice(&((sigs.len() * 2) as u16).to_be_bytes());
        for sg in sigs {
            data.extend_from_slice(&sg.to_be_bytes());
        }
        push_ext(&mut exts, 0x000d, &data);
        if tls13 {
            // supported_versions = [TLS 1.3]
            push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);
            // key_share: x25519 或空列表（触发 HRR）
            match key_share {
                KeyShareMode::X25519 => {
                    let mut share = [0u8; 32];
                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut share);
                    if share.iter().all(|b| *b == 0) {
                        share[0] = 1;
                    }
                    let mut ks = Vec::new();
                    ks.extend_from_slice(&(4u16 + 32).to_be_bytes());
                    ks.extend_from_slice(&0x001du16.to_be_bytes());
                    ks.extend_from_slice(&32u16.to_be_bytes());
                    ks.extend_from_slice(&share);
                    push_ext(&mut exts, 0x0033, &ks);
                }
                KeyShareMode::Empty => {
                    // client_shares<0..2^16-1> 长度 0
                    push_ext(&mut exts, 0x0033, &[0, 0]);
                }
            }
            // psk_key_exchange_modes: psk_dhe_ke
            push_ext(&mut exts, 0x002d, &[1, 1]);
        } else {
            push_ext(&mut exts, 0x0017, &[]);
            push_ext(&mut exts, 0xff01, &[0]);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(1u8);
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16u8);
    rec.extend_from_slice(&record_ver.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn hello_for_task(task: &Task, sni: &str) -> Vec<u8> {
    match task.kind {
        TaskKind::Tls12 => build_hello(V_TLS12, V_TLS10, &[task.suite], Some(sni), false),
        TaskKind::Legacy11 => build_hello(V_TLS11, V_TLS10, &[task.suite], Some(sni), false),
        TaskKind::Legacy10 => build_hello(V_TLS10, V_TLS10, &[task.suite], Some(sni), false),
        TaskKind::Ssl3 => build_hello(V_SSL3, V_SSL3, &[task.suite], None, false),
        TaskKind::Tls13 => build_hello(V_TLS12, V_TLS10, &[task.suite], Some(sni), true),
        TaskKind::Ntls => build_hello(V_NTLS, V_NTLS, &[task.suite], None, false),
    }
}

fn hello_for_hit(protocol: &str, suite: u16, sni: &str) -> Vec<u8> {
    match protocol {
        P_TLCP => build_hello(V_NTLS, V_NTLS, &[suite], None, false),
        P_TLS13 => build_hello(V_TLS12, V_TLS10, &[suite], Some(sni), true),
        P_TLS12 => build_hello(V_TLS12, V_TLS10, &[suite], Some(sni), false),
        P_TLS11 => build_hello(V_TLS11, V_TLS10, &[suite], Some(sni), false),
        P_TLS10 => build_hello(V_TLS10, V_TLS10, &[suite], Some(sni), false),
        _ => build_hello(V_SSL3, V_SSL3, &[suite], None, false),
    }
}

fn alert_desc_name(d: u8) -> &'static str {
    match d {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        90 => "user_canceled",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        113 => "bad_certificate_status_response",
        116 => "certificate_required",
        _ => "其他告警",
    }
}

fn reply_reason(r: &Reply) -> String {
    match r {
        Reply::Selected { .. } => "服务端返回了 ServerHello".into(),
        Reply::Alert { level, desc } => {
            let lv = if *level == 2 { "致命" } else { "警告" };
            format!("TLS 告警 {}（{} 级，desc={}）", alert_desc_name(*desc), lv, desc)
        }
        Reply::Timeout => "无响应（超时）".into(),
        Reply::Closed(s) => format!("连接被关闭：{s}"),
        Reply::Err(s) => s.clone(),
    }
}

/// 用系统 TLS 栈（SChannel）取一次服务端证书，作为 TLS 1.3 / 仅加密证书场景的兜底
fn native_cert(addr: SocketAddr, host: &str, sni: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("连接失败：{e}"))?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let connector = native_tls::TlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .build()
        .map_err(|e| format!("创建 TLS 连接器失败：{e}"))?;
    let domain = if sni.trim().is_empty() {
        norm_host(host)
    } else {
        sni.trim()
    };
    let stream = connector
        .connect(domain, sock)
        .map_err(|e| format!("TLS 连接失败：{e}"))?;
    let cert = stream
        .peer_certificate()
        .map_err(|e| format!("读取服务端证书失败：{e}"))?
        .ok_or_else(|| "服务端未提供证书".to_string())?;
    cert.to_der().map_err(|e| format!("证书编码失败：{e}"))
}

/// PQC 抗量子能力探测：
/// 1) 对每个 PQC 群单独发起 TLS 1.3 ClientHello（supported_groups 只列该组、key_share 为空），
///    支持该组的服务端会回 HelloRetryRequest 并在 key_share.selected_group 回选该组；
/// 2) 用只含 ML-DSA（0x0904-0x0906）的 signature_algorithms 发起 TLS 1.3 握手，
///    服务端仍返回 ServerHello 说明其具备 ML-DSA / SLH-DSA 抗量子证书。
fn probe_pqc(addr: SocketAddr, sni: &str, timeout: Duration, max_workers: usize) -> (Vec<PqcHit>, usize, usize) {
    let group_hits: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    let sig_ok = AtomicBool::new(false);
    let total = PQC_GROUPS.len() + 1;
    // 7 个 PQC 群 + 1 个 ML-DSA 签名探测作为统一任务池，由受并发上限约束的工作线程领取
    let next = AtomicUsize::new(0);
    let workers = pqc_workers(max_workers, total);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let group_hits = &group_hits;
            let sig_ok = &sig_ok;
            let next = &next;
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                if i < PQC_GROUPS.len() {
                    let (gid, _, _) = PQC_GROUPS[i];
                    let hello = build_hello_with(
                        V_TLS12,
                        V_TLS10,
                        &[0x1301],
                        Some(sni),
                        true,
                        &[gid],
                        KeyShareMode::Empty,
                        &STD_SIGS,
                    );
                    if let Reply::Selected {
                        hrr: true,
                        selected_group: Some(g),
                        ..
                    } = do_handshake(addr, timeout, &hello, false)
                    {
                        if g == gid {
                            group_hits.lock().unwrap_or_else(|e| e.into_inner()).push(gid);
                        }
                    }
                } else {
                    let sig_ids: Vec<u16> = PQC_SIG_ALGS.iter().map(|x| x.0).collect();
                    let hello = build_hello_with(
                        V_TLS12,
                        V_TLS10,
                        &[0x1301],
                        Some(sni),
                        true,
                        &[0x001d, 0x0017, 0x0018],
                        KeyShareMode::X25519,
                        &sig_ids,
                    );
                    if let Reply::Selected { hrr: false, .. } = do_handshake(addr, timeout, &hello, false) {
                        sig_ok.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    let found = group_hits.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut hits = Vec::new();
    for &(gid, name, note) in PQC_GROUPS.iter() {
        if found.contains(&gid) {
            hits.push(PqcHit {
                kind: "kex",
                name: name.to_string(),
                id: Some(gid),
                note,
            });
        }
    }
    if sig_ok.load(Ordering::Relaxed) {
        hits.push(PqcHit {
            kind: "sig",
            name: "ML-DSA".to_string(),
            id: None,
            note: "服务端接受仅 ML-DSA（44/65/87）的签名算法列表，具备 ML-DSA / SLH-DSA 抗量子证书",
        });
    }
    let hit_n = hits.len();
    (hits, total, hit_n)
}

pub fn probe_all(
    host: &str,
    port: u16,
    sni: &str,
    timeout: Duration,
) -> Result<(TlsReport, Verdict), String> {
    probe_all_with(host, port, sni, timeout, ProbeMode::Full, super::DEFAULT_CONCURRENCY)
}

/// 带探测档位与并发上限的 TLS 探测入口（full 档 + 默认并发 32 与历史 `probe_all` 行为一致）。
pub fn probe_all_with(
    host: &str,
    port: u16,
    sni: &str,
    timeout: Duration,
    mode: ProbeMode,
    concurrency: usize,
) -> Result<(TlsReport, Verdict), String> {
    let addrs = resolve(host, port)?;
    if addrs.is_empty() {
        return Err("主机没有可用地址".into());
    }
    // 先找一个能建立 TCP 连接的地址；全失败直接返回错误（避免对不可达目标逐套件超时）
    let mut addr: Option<SocketAddr> = None;
    let mut last_err = String::new();
    for a in &addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(s) => {
                drop(s);
                addr = Some(*a);
                break;
            }
            Err(e) => last_err = format!("{e}"),
        }
    }
    let addr = addr.ok_or_else(|| format!("无法连接 {host}:{port}：{last_err}"))?;

    let sni_host = sni.trim();
    let tasks = plan_tasks(mode);
    let total = tasks.len();
    let tasks = Arc::new(tasks);
    let next = Arc::new(AtomicUsize::new(0));
    let hits: Arc<Mutex<Vec<Hit>>> = Arc::new(Mutex::new(Vec::new()));
    let failures: Arc<Mutex<HashMap<&'static str, String>>> = Arc::new(Mutex::new(HashMap::new()));
    // 并发上限：默认 32（与历史硬编码一致），可配置 1..=64；超过任务数时按任务数开线程
    let concurrency = normalize_concurrency(concurrency);
    let workers = concurrency.min(total.max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let tasks = tasks.clone();
            let next = next.clone();
            let hits = hits.clone();
            let failures = failures.clone();
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= tasks.len() {
                    break;
                }
                let task = &tasks[i];
                let hello = hello_for_task(task, sni_host);
                let reply = do_handshake(addr, timeout, &hello, false);
                match &reply {
                    Reply::Selected {
                        version,
                        suite,
                        hrr: false,
                        ..
                    } if *version == task.expected_ver
                        && (*suite == task.suite || task.kind == TaskKind::Ssl3) =>
                    {
                        hits.lock().unwrap_or_else(|e| e.into_inner()).push(Hit {
                            protocol: task.protocol,
                            suite: task.suite,
                        });
                    }
                    _ => {
                        let mut map = failures.lock().unwrap_or_else(|e| e.into_inner());
                        map.entry(task.protocol)
                            .or_insert_with(|| reply_reason(&reply));
                    }
                }
            });
        }
    });

    let mut hits = hits.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let failures = failures.lock().unwrap_or_else(|e| e.into_inner()).clone();

    let proto_order = |p: &str| -> u8 {
        match p {
            P_TLCP => 0,
            P_TLS13 => 1,
            P_TLS12 => 2,
            P_TLS11 => 3,
            P_TLS10 => 4,
            _ => 5,
        }
    };
    hits.sort_by(|a, b| {
        proto_order(a.protocol)
            .cmp(&proto_order(b.protocol))
            .then(a.suite.cmp(&b.suite))
    });
    hits.dedup_by(|a, b| a.protocol == b.protocol && a.suite == b.suite);

    let mut suites: Vec<SuiteHit> = Vec::new();
    for h in &hits {
        if let Some(def) = SUITES.iter().find(|s| s.id == h.suite) {
            suites.push(SuiteHit {
                protocol: h.protocol,
                id: def.id,
                name: def.name,
                kx: def.kx,
                au: def.au,
                enc: def.enc,
                mac: def.mac,
                gm: def.gm,
                weak: def.weak,
                note: def.note,
            });
        }
    }

    let versions_spec: [(&'static str, &'static str, &'static str); 6] = [
        ("sslv3", "SSL 3.0", P_SSLV3),
        ("tls10", "TLS 1.0", P_TLS10),
        ("tls11", "TLS 1.1", P_TLS11),
        ("tls12", "TLS 1.2", P_TLS12),
        ("tls13", "TLS 1.3", P_TLS13),
        ("tlcp", "TLCP（国密 NTLS 1.1）", P_TLCP),
    ];
    let mut versions = Vec::new();
    for (key, label, proto) in versions_spec {
        let hit = suites.iter().find(|s| s.protocol == proto);
        let (supported, detail) = match hit {
            Some(s) => (
                true,
                format!(
                    "协商成功：{}（0x{:04X}）",
                    s.name, s.id
                ),
            ),
            None => (
                false,
                failures
                    .get(proto)
                    .cloned()
                    .unwrap_or_else(|| "未响应".to_string()),
            ),
        };
        versions.push(VersionProbe {
            key,
            label,
            supported,
            detail,
        });
    }

    // —— 证书抓取 ——
    let mut cert: Option<crate::certs::CertInfo> = None;
    let mut cert_source = String::new();
    let mut cert_error: Option<String> = None;
    if let Some(first) = suites
        .iter()
        .find(|s| s.protocol != P_TLS13)
        .or_else(|| suites.first())
    {
        let hello = hello_for_hit(first.protocol, first.id, sni_host);
        if let Reply::Selected {
            cert: Some(der), ..
        } = do_handshake(addr, timeout, &hello, true)
        {
            match crate::certs::parse_cert(&der) {
                Ok(info) => {
                    cert = Some(info);
                    cert_source = format!("{} 握手捕获", first.protocol);
                }
                Err(e) => cert_error = Some(format!("证书解析失败：{e}")),
            }
        }
    }
    if cert.is_none() {
        // TLS 1.3 证书加密，或 TLS 1.2 抓取因需客户端证书等原因失败：用系统 TLS 栈再试一次
        match native_cert(addr, host, sni_host, timeout) {
            Ok(der) => match crate::certs::parse_cert(&der) {
                Ok(info) => {
                    cert = Some(info);
                    cert_source = "系统 TLS 栈（SChannel）".into();
                    cert_error = None;
                }
                Err(e) => {
                    if cert_error.is_none() {
                        cert_error = Some(format!("证书解析失败：{e}"));
                    }
                }
            },
            Err(e) => {
                if cert_error.is_none() {
                    cert_error = Some(e);
                }
            }
        }
    }

    // —— PQC 抗量子能力探测（ML-KEM / Kyber 混合组 + ML-DSA 签名）——
    let (mut pqc, pqc_total, pqc_hit) = probe_pqc(addr, sni_host, timeout, concurrency);
    if let Some(c) = &cert {
        let low = c.pk_alg.to_ascii_lowercase();
        if low.contains("ml-dsa")
            || low.contains("mldsa")
            || low.contains("slh-dsa")
            || low.contains("slhdsa")
        {
            pqc.push(PqcHit {
                kind: "cert",
                name: c.pk_alg.clone(),
                id: None,
                note: "服务端证书公钥为抗量子算法（ML-DSA / SLH-DSA）",
            });
        }
    }

    let mut notes = vec![
        "已跳过 PSK / SRP / KRB5 / GOST 等无法匿名握手的套件；TLS 1.3 与 TLCP 的套件按各自协议单独探测".to_string(),
    ];
    if !suites.is_empty() && !suites.iter().any(|s| s.protocol == P_TLCP) {
        notes.push("未检测到 TLCP（国密 NTLS 1.1）响应".into());
    }
    if !suites.iter().any(|s| s.protocol == P_TLS13) {
        notes.push("未检测到 TLS 1.3 协商成功".into());
    }
    if pqc.is_empty() {
        notes.push("未检测到 PQC 抗量子能力（ML-KEM / Kyber 混合密钥交换与 ML-DSA / SLH-DSA 签名）".into());
    }

    let probes_hit = hits.len() + pqc_hit;
    let alarms = evaluate_tls_alarms(&suites, cert.as_ref());
    let report = TlsReport {
        sni: sni_host.to_string(),
        mode,
        versions,
        suites,
        cert,
        cert_source,
        cert_error,
        probes_total: total + pqc_total,
        probes_hit,
        notes,
        pqc,
        alarms,
    };
    let verdict = eval_tls(&report);
    Ok((report, verdict))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_full_is_legacy_enumeration_and_standard_is_strictly_smaller() {
        let full = plan_tasks(ProbeMode::Full);
        let standard = plan_tasks(ProbeMode::Standard);
        assert!(standard.len() < full.len(), "standard({}) 应明显少于 full({})", standard.len(), full.len());
        assert_eq!(standard.len(), STANDARD_PLAN.len());
        assert!(standard.len() * 2 <= full.len(), "标准档握手数应约为完整档一半或更少");

        // full = 历史全量：TLS1.2 家族 + 旧版 ×2 + SSL3 四个 + TLS1.3 + TLCP 全量
        let n12 = SUITES.iter().filter(|s| s.is_tls12_family()).count();
        let nleg = SUITES.iter().filter(|s| s.is_legacy()).count();
        let n13 = SUITES.iter().filter(|s| s.is_tls13()).count();
        let nntls = SUITES.iter().filter(|s| s.is_ntls()).count();
        assert_eq!(full.len(), n12 + nleg * 2 + 4 + n13 + nntls);

        // 标准档仍覆盖每个协议版本，且每个版本至少一个任务：不会漏掉协议版本识别
        for proto in [P_TLS13, P_TLCP, P_TLS12, P_TLS11, P_TLS10, P_SSLV3] {
            assert!(standard.iter().any(|t| t.protocol == proto), "标准档缺少协议版本 {proto}");
            assert!(full.iter().any(|t| t.protocol == proto));
        }
        // 标准档每个套件都是 SUITES 中已知套件，避免拼写错误导致永远协商失败
        for t in &standard {
            assert!(SUITES.iter().any(|s| s.id == t.suite), "未知套件 id 0x{:04X}", t.suite);
        }
        // 标准档保留现代协议代表套件（TLS1.3 AES-128-GCM、TLS1.2 ECDHE-RSA-GCM、TLCP 国密）
        assert!(standard.iter().any(|t| t.protocol == P_TLS13 && t.suite == 0x1301));
        assert!(standard.iter().any(|t| t.protocol == P_TLS12 && t.suite == 0xC02F));
        assert!(standard.iter().any(|t| t.protocol == P_TLCP && t.suite == 0xE053));
        // 标准档保留旧协议必要探测（TLS1.0/1.1/SSL3）
        assert!(standard.iter().any(|t| t.protocol == P_SSLV3));
        assert!(standard.iter().any(|t| t.protocol == P_TLS10));
        assert!(standard.iter().any(|t| t.protocol == P_TLS11));
        // 纯函数：重复调用结果稳定
        assert_eq!(plan_tasks(ProbeMode::Standard).len(), standard.len());
        assert_eq!(plan_tasks(ProbeMode::Full).len(), full.len());
    }

    #[test]
    fn pqc_workers_respect_configured_cap_and_job_count() {
        // 7 组 + 1 签名 = 8 个任务；默认并发 32 时每任务一个线程（≤8）
        assert_eq!(pqc_workers(32, 8), 8);
        assert_eq!(pqc_workers(0, 8), 1, "非法并发回退最小值，不无限并发");
        assert_eq!(pqc_workers(1, 8), 1);
        assert_eq!(pqc_workers(2, 8), 2);
        assert_eq!(pqc_workers(64, 8), 8);
        assert_eq!(pqc_workers(1000, 100), 64, "超过上限 64 必须被夹住");
        assert_eq!(pqc_workers(64, 0), 1);
    }
}
