//! SNMP Agent 模拟器：监听 UDP 端口，响应 GetRequest / GetNextRequest / GetBulkRequest。

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rand::thread_rng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::core::logbus::{log_err, log_info, log_ok, log_warn};
use crate::core::stats::Stats;

use super::ber::{self, Message, Oid, Pdu, Value, VarBind};
use super::oidgen::OidEntry;
use super::usm::{self, AuthProto, PrivProto};
use super::v3::{self, ScopedPdu, UsmParams, V3Data, V3Message};

/// GETBULK 单条响应最多返回的 varbind 数（限幅防 UDP 反射放大）
const MAX_BULK_VARBINDS: usize = 24;

/// SNMPv3 用户（Agent 侧）
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct V3User {
    pub name: String,
    pub auth_proto: AuthProto,
    /// 认证口令：落盘经 Windows DPAPI（当前用户）加密
    #[serde(with = "crate::core::secret::serde_str")]
    pub auth_pass: String,
    pub priv_proto: PrivProto,
    /// 加密口令：落盘经 Windows DPAPI 加密
    #[serde(with = "crate::core::secret::serde_str")]
    pub priv_pass: String,
}

impl V3User {
    pub fn new(name: &str, auth: AuthProto, apass: &str, priv_p: PrivProto, ppass: &str) -> Self {
        Self {
            name: name.into(),
            auth_proto: auth,
            auth_pass: apass.into(),
            priv_proto: priv_p,
            priv_pass: ppass.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentConfig {
    pub bind_ip: String,
    pub port: u16,
    /// 团体名：落盘经 Windows DPAPI（当前用户）加密
    #[serde(with = "crate::core::secret::serde_str")]
    pub community: String,
    /// 1 = SNMPv1, 2 = SNMPv2c
    pub version: u8,
    pub entries: Vec<OidEntry>,
    /// SNMPv3 引擎 ID（十六进制，留空则按端口自动生成）
    #[serde(default)]
    pub engine_id: String,
    /// SNMPv3 用户表
    #[serde(default)]
    pub v3_users: Vec<V3User>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            bind_ip: "0.0.0.0".into(),
            port: 161,
            // 默认不留弱口令：团体名与 SNMPv3 用户由用户自行配置
            community: String::new(),
            version: 2,
            entries: super::oidgen::default_mib(),
            engine_id: String::new(),
            v3_users: Vec::new(),
        }
    }
}

pub struct AgentHandle {
    pub cancel: Arc<AtomicBool>,
    pub stats: Arc<Stats>,
    /// 任务是否还活着（到达上限或异常退出时置 false）
    pub alive: Arc<AtomicBool>,
}

impl AgentHandle {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn is_running(&self) -> bool {
        !self.cancel.load(Ordering::Relaxed) && self.alive.load(Ordering::Relaxed)
    }
}

pub fn start(cfg: AgentConfig, stats: Arc<Stats>) -> AgentHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let c2 = cancel.clone();
    let st = stats.clone();

    crate::core::task::spawn_guarded("SNMP", alive.clone(), async move {
        if let Err(e) = run(cfg, st, c2).await {
            log_err!("SNMP", "Agent 启动失败: {e}");
        }
    });

    AgentHandle {
        cancel,
        stats,
        alive,
    }
}

/// 引擎启动次数（snmpEngineBoots）：落盘递增（每次启动 +1），避免重启后 boots 不变导致旧报文在时间窗内被重放。
/// 落盘失败时退回「当前 Unix 秒数」，仍然随重启增长而不是恒为 1。
fn next_boots() -> i32 {
    use std::io::Write;
    let p = crate::core::util::config_path("snmp_boots.txt");
    let cur = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0);
    let next = if cur >= i32::MAX as i64 - 1 {
        1
    } else {
        (cur + 1).max(1) as i32
    };
    let fallback = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| ((d.as_secs() % 2_000_000_000) as i32).max(1))
        .unwrap_or(1);
    let wrote = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&p)
        .and_then(|mut f| f.write_all(next.to_string().as_bytes()));
    if wrote.is_ok() {
        next
    } else {
        fallback
    }
}

async fn run(cfg: AgentConfig, stats: Arc<Stats>, cancel: Arc<AtomicBool>) -> anyhow::Result<()> {
    let addr: SocketAddr = format!("{}:{}", cfg.bind_ip, cfg.port).parse()?;
    let sock = UdpSocket::bind(addr).await.map_err(|e| {
        anyhow::anyhow!(
            "绑定 {addr} 失败: {e}（端口 161 可能已被占用，或需要管理员权限）"
        )
    })?;

    let mut mib: BTreeMap<Oid, OidEntry> = BTreeMap::new();
    for e in &cfg.entries {
        if let Some(o) = e.parsed_oid() {
            mib.insert(o, e.clone());
        }
    }

    // —— SNMPv3 上下文 ——
    let engine_id = build_engine_id(&cfg.engine_id, cfg.port);
    let boot_time = std::time::Instant::now();
    let boots = next_boots();
    let mut users: Vec<(V3User, Vec<u8>, Vec<u8>)> = Vec::with_capacity(cfg.v3_users.len());
    for u in &cfg.v3_users {
        let ka = usm::password_to_key(u.auth_proto, &u.auth_pass)
            .map_err(|e| anyhow::anyhow!("SNMPv3 用户 {} 认证口令无效：{e}", u.name))?;
        let auth_key = usm::localize_key(u.auth_proto, &ka, &engine_id);
        // 只在启用加密（priv_proto != None）时才派生隐私密钥；不加密用户的加密口令可以为空
        let priv_key = if u.priv_proto.needs_key() {
            let kp = usm::password_to_key(u.auth_proto, &u.priv_pass)
                .map_err(|e| anyhow::anyhow!("SNMPv3 用户 {} 加密口令无效：{e}", u.name))?;
            usm::localize_key(u.auth_proto, &kp, &engine_id)
        } else {
            Vec::new()
        };
        users.push((u.clone(), auth_key, priv_key));
    }

    log_ok!(
        "SNMP",
        "Agent 已启动，监听 {}:{}，v{}，MIB 条目 {} 条（团体名/口令不回显）",
        cfg.bind_ip,
        cfg.port,
        cfg.version,
        mib.len()
    );

    stats.begin();
    let mut buf = vec![0u8; 65535];
    let mut req_count: u64 = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let recv = tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await;
        let (n, peer) = match recv {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                log_warn!("SNMP", "接收失败: {e}");
                continue;
            }
            Err(_) => continue,
        };

        // 优先按 SNMPv3 解析
        if let Ok(m3) = v3::decode(&buf[..n]) {
            req_count += 1;
            let t = boot_time.elapsed().as_secs() as i32;
            if let Some(resp) = handle_v3(&m3, &engine_id, boots, t, &users, &mib, peer) {
                match sock.send_to(&resp, peer).await {
                    Ok(sent) => {
                        stats.add_sent(sent as u64);
                        if req_count <= 20 || req_count % 50 == 0 {
                            log_info!(
                                "SNMP",
                                "响应 {peer} v3 请求 #{}（auth={} priv={}）{} 字节",
                                req_count,
                                m3.has_auth(),
                                m3.has_priv(),
                                sent
                            );
                        }
                    }
                    Err(e) => {
                        stats.add_failed();
                        log_err!("SNMP", "v3 回包失败 {peer}: {e}");
                    }
                }
            }
            continue;
        }

        let msg = match ber::decode_message(&buf[..n]) {
            Ok(m) => m,
            Err(e) => {
                log_warn!("SNMP", "来自 {peer} 的报文无法解析: {e}");
                continue;
            }
        };

        if !usm::constant_time_eq(&msg.community, cfg.community.as_bytes()) {
            // 对端给的 community 原样进日志会被用来伪造日志行：清洗控制字符并截断
            let got: String = String::from_utf8_lossy(&msg.community)
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .take(32)
                .collect();
            log_warn!("SNMP", "来自 {peer} 的 community 不匹配（收到 {got}），已丢弃");
            continue;
        }

        req_count += 1;
        let resp_pdu = handle_pdu(&msg.pdu, &mib, msg.version, peer);

        if let Some(pdu) = resp_pdu {
            let resp = Message {
                version: msg.version,
                community: msg.community.clone(),
                pdu,
            };
            let bytes = resp.encode();
            match sock.send_to(&bytes, peer).await {
                Ok(sent) => {
                    stats.add_sent(sent as u64);
                    if req_count <= 20 || req_count % 50 == 0 {
                        log_info!(
                            "SNMP",
                            "响应 {peer} 请求 #{} ({})  {} 字节",
                            req_count,
                            describe_pdu(&msg.pdu),
                            sent
                        );
                    }
                }
                Err(e) => {
                    stats.add_failed();
                    log_err!("SNMP", "回包失败 {peer}: {e}");
                }
            }
        }
    }

    log_info!("SNMP", "Agent 已停止，累计处理 {req_count} 个请求");
    Ok(())
}

fn describe_pdu(p: &Pdu) -> &'static str {
    match p {
        Pdu::GetRequest { .. } => "GET",
        Pdu::GetNextRequest { .. } => "GETNEXT",
        Pdu::GetBulkRequest { .. } => "GETBULK",
        Pdu::SetRequest { .. } => "SET",
        Pdu::TrapV1 { .. } => "TRAPv1",
        Pdu::TrapV2 { .. } => "TRAPv2",
        Pdu::Inform { .. } => "INFORM",
        Pdu::Response { .. } => "RESPONSE",
        Pdu::Report { .. } => "REPORT",
    }
}

fn handle_pdu(
    pdu: &Pdu,
    mib: &BTreeMap<Oid, OidEntry>,
    version: i32,
    peer: SocketAddr,
) -> Option<Pdu> {
    let mut rng = thread_rng();
    match pdu {
        Pdu::GetRequest { req_id, varbinds } => {
            // SNMPv1 没有 noSuchObject 异常：只要有一个 OID 不存在，整体返回 noSuchName(2) 并指出位置
            if version == 0 {
                if let Some((idx, _)) = varbinds
                    .iter()
                    .enumerate()
                    .find(|(_, vb)| !mib.contains_key(&vb.oid))
                {
                    return Some(Pdu::Response {
                        req_id: *req_id,
                        error_status: 2,
                        error_index: (idx + 1) as i32,
                        varbinds: varbinds.clone(),
                    });
                }
            }
            let out: Vec<VarBind> = varbinds
                .iter()
                .map(|vb| {
                    let value = match mib.get(&vb.oid) {
                        Some(entry) => entry.generate(&mut rng),
                        None => Value::NoSuchObject,
                    };
                    VarBind {
                        oid: vb.oid.clone(),
                        value,
                    }
                })
                .collect();
            Some(Pdu::Response {
                req_id: *req_id,
                error_status: 0,
                error_index: 0,
                varbinds: out,
            })
        }
        Pdu::GetNextRequest { req_id, varbinds } => {
            let out: Vec<VarBind> = varbinds
                .iter()
                .map(|vb| {
                    let next = mib
                        .range((std::ops::Bound::Excluded(vb.oid.clone()), std::ops::Bound::Unbounded))
                        .next();
                    match next {
                        Some((oid, entry)) => VarBind {
                            oid: oid.clone(),
                            value: entry.generate(&mut rng),
                        },
                        None => VarBind {
                            oid: vb.oid.clone(),
                            value: Value::EndOfMibView,
                        },
                    }
                })
                .collect();
            Some(Pdu::Response {
                req_id: *req_id,
                error_status: 0,
                error_index: 0,
                varbinds: out,
            })
        }
        Pdu::GetBulkRequest {
            req_id,
            non_repeaters,
            max_repetitions,
            varbinds,
        } => {
            // 限幅：non_repeaters ≤ 64，且整条响应最多 MAX_BULK_VARBINDS 个 varbind，
            // 防止 GETBULK 被用作 UDP 反射放大（约 1.5 KB 请求 → 数十 KB 响应）
            let nr = (*non_repeaters).clamp(0, 64) as usize;
            let reps = (*max_repetitions).clamp(0, 64) as usize;
            let mut out: Vec<VarBind> = Vec::new();

            for vb in varbinds.iter().take(nr) {
                let next = mib
                    .range((std::ops::Bound::Excluded(vb.oid.clone()), std::ops::Bound::Unbounded))
                    .next();
                match next {
                    Some((oid, entry)) => out.push(VarBind {
                        oid: oid.clone(),
                        value: entry.generate(&mut rng),
                    }),
                    None => out.push(VarBind {
                        oid: vb.oid.clone(),
                        value: Value::EndOfMibView,
                    }),
                }
            }

            let repeaters: Vec<&VarBind> = varbinds.iter().skip(nr).collect();
            let mut cursors: Vec<Oid> = repeaters.iter().map(|vb| vb.oid.clone()).collect();
            let room = MAX_BULK_VARBINDS.saturating_sub(out.len());
            let reps = if repeaters.is_empty() {
                0
            } else {
                reps.min(room / repeaters.len())
            };
            for _ in 0..reps {
                for (i, _vb) in repeaters.iter().enumerate() {
                    let cur = cursors[i].clone();
                    let next = mib
                        .range((std::ops::Bound::Excluded(cur.clone()), std::ops::Bound::Unbounded))
                        .next();
                    match next {
                        Some((oid, entry)) => {
                            out.push(VarBind {
                                oid: oid.clone(),
                                value: entry.generate(&mut rng),
                            });
                            cursors[i] = oid.clone();
                        }
                        None => {
                            out.push(VarBind {
                                oid: cur,
                                value: Value::EndOfMibView,
                            });
                        }
                    }
                }
            }

            Some(Pdu::Response {
                req_id: *req_id,
                error_status: 0,
                error_index: 0,
                varbinds: out,
            })
        }
        Pdu::SetRequest { req_id, varbinds } => {
            // 只读模拟：返回 notWritable(17) 并指向第一个 varbind
            let _ = peer;
            Some(Pdu::Response {
                req_id: *req_id,
                error_status: 17,
                error_index: if varbinds.is_empty() { 0 } else { 1 },
                varbinds: varbinds.clone(),
            })
        }
        _ => None,
    }
}

// ---------------- SNMPv3 支持 ----------------

/// 生成/解析引擎 ID：留空时按端口构造私有企业号引擎 ID
fn build_engine_id(custom: &str, port: u16) -> Vec<u8> {
    let t = custom.trim();
    if !t.is_empty() {
        let hex: String = t.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() >= 10 && hex.len() % 2 == 0 {
            let mut out = Vec::with_capacity(hex.len() / 2);
            let bytes = hex.as_bytes();
            let mut i = 0;
            while i + 1 < bytes.len() {
                if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
                    out.push(b);
                }
                i += 2;
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    // 默认：80 00 13 84 (企业私有) + 端口 + 随机 6 字节
    let mut id = vec![0x80, 0x00, 0x13, 0x84];
    id.extend_from_slice(&port.to_be_bytes());
    let mut rng = thread_rng();
    for _ in 0..6 {
        id.push(rng.gen::<u8>());
    }
    id
}

/// 处理 SNMPv3 请求，返回应答字节
fn handle_v3(
    m: &V3Message,
    engine_id: &[u8],
    boots: i32,
    time: i32,
    users: &[(V3User, Vec<u8>, Vec<u8>)],
    mib: &BTreeMap<Oid, OidEntry>,
    peer: SocketAddr,
) -> Option<Vec<u8>> {
    // 1) 引擎 ID 不匹配（含发现请求）→ 告知对端引擎与时间
    if m.usm.engine_id != engine_id {
        return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.4.0"));
    }

    // 2) 用户校验
    let found = users
        .iter()
        .find(|(u, _, _)| u.name.as_bytes() == m.usm.user.as_slice());
    let Some((user, auth_key, priv_key)) = found else {
        return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.3.0"));
    };

    // 3) 安全级别校验：请求的 auth/priv 级别必须与用户配置一致（RFC 3414 §3.2）
    //    不允许「配置了认证口令的用户被 noAuthNoPriv 请求跳过 MAC」，也不接受 priv 无 auth
    let user_has_auth = !user.auth_pass.is_empty();
    let user_has_priv = user.priv_proto.needs_key();
    if m.has_auth() != user_has_auth || m.has_priv() != user_has_priv {
        log_warn!(
            "SNMP",
            "用户 {} 请求安全级别不符（请求 auth={} priv={}，配置 auth={} priv={}，来自 {peer}）→ usmStatsUnsupportedSecLevels",
            user.name,
            m.has_auth(),
            m.has_priv(),
            user_has_auth,
            user_has_priv
        );
        return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.1.0"));
    }

    // 4) 认证校验
    if m.has_auth() {
        let recv = m.usm.auth_params.clone();
        let zeroed = m.zeroed_auth(recv.len()).encode();
        match user.auth_proto.auth_param(auth_key, &zeroed) {
            Ok(expect) if usm::constant_time_eq(&expect, &recv) => {}
            _ => {
                log_warn!("SNMP", "用户 {} 认证校验失败（来自 {peer}）", user.name);
                return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.5.0"));
            }
        }
    }

    // 4) 时间窗口（±150 秒）
    if m.usm.boots != boots || (m.usm.time - time).abs() > 150 {
        log_warn!(
            "SNMP",
            "时间窗口不合法（对端 boots={} time={}，本地 {} / {}）",
            m.usm.boots,
            m.usm.time,
            boots,
            time
        );
        return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.2.0"));
    }

    // 5) 解密
    let scoped = if m.has_priv() {
        let ct = match &m.data {
            V3Data::Encrypted(c) => c,
            _ => {
                return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.6.0"));
            }
        };
        match usm::decrypt(
            user.priv_proto,
            user.auth_proto,
            priv_key,
            boots as u32,
            time as u32,
            &m.usm.priv_params,
            ct,
        ) {
            Ok(pt) => match v3::decode_scoped_plain(&pt) {
                Ok(s) => s,
                Err(e) => {
                    log_warn!("SNMP", "v3 解密后解析失败: {e}");
                    return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.6.0"));
                }
            },
            Err(e) => {
                log_warn!("SNMP", "v3 解密失败: {e}");
                return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.6.0"));
            }
        }
    } else {
        match &m.data {
            V3Data::Plain(s) => s.clone(),
            _ => return Some(build_report(m, engine_id, boots, time, "1.3.6.1.6.3.15.1.1.1.0")),
        }
    };

    // 6) 处理 PDU（v3 语义按 v2c 处理）
    let resp_pdu = handle_pdu(&scoped.pdu, mib, 1, peer)?;

    // 7) 组响应
    let out = ScopedPdu {
        context_engine_id: engine_id.to_vec(),
        context_name: scoped.context_name.clone(),
        pdu: resp_pdu,
    };
    Some(build_v3_response(
        m, engine_id, boots, time, user, auth_key, priv_key, out,
    ))
}

/// 组 Report（noAuthNoPriv，用于引擎发现与安全错误告知）
fn build_report(
    m: &V3Message,
    engine_id: &[u8],
    boots: i32,
    time: i32,
    stat_oid: &str,
) -> Vec<u8> {
    let vb = VarBind {
        oid: ber::parse_oid_string(stat_oid).unwrap_or_else(|_| vec![1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0]),
        value: Value::Counter32(1),
    };
    let scoped = ScopedPdu {
        context_engine_id: engine_id.to_vec(),
        context_name: Vec::new(),
        pdu: Pdu::Report {
            req_id: m.msg_id,
            varbinds: vec![vb],
        },
    };
    let usm = UsmParams {
        engine_id: engine_id.to_vec(),
        boots,
        time,
        user: Vec::new(),
        auth_params: Vec::new(),
        priv_params: Vec::new(),
    };
    V3Message::new(m.msg_id, 0, usm, V3Data::Plain(scoped)).encode()
}

/// 组正常响应（按请求的安全级别认证/加密）
fn build_v3_response(
    m: &V3Message,
    engine_id: &[u8],
    boots: i32,
    time: i32,
    user: &V3User,
    auth_key: &[u8],
    priv_key: &[u8],
    scoped: ScopedPdu,
) -> Vec<u8> {
    let mut flags = 0u8;
    if m.has_auth() {
        flags |= v3::FLAG_AUTH;
    }
    if m.has_priv() {
        flags |= v3::FLAG_PRIV;
    }

    let mut priv_params = Vec::new();
    let data = if flags & v3::FLAG_PRIV != 0 {
        let plain = v3::encode_scoped(&scoped);
        let salt = thread_rng().gen::<u64>();
        match usm::encrypt(
            user.priv_proto,
            user.auth_proto,
            priv_key,
            boots as u32,
            time as u32,
            salt,
            &plain,
        ) {
            Ok((ct, pp)) => {
                priv_params = pp;
                V3Data::Encrypted(ct)
            }
            Err(e) => {
                log_warn!("SNMP", "v3 响应加密失败: {e}");
                return Vec::new();
            }
        }
    } else {
        V3Data::Plain(scoped)
    };

    let mac_len = if flags & v3::FLAG_AUTH != 0 {
        user.auth_proto.mac_len()
    } else {
        0
    };
    let usm = UsmParams {
        engine_id: engine_id.to_vec(),
        boots,
        time,
        user: user.name.as_bytes().to_vec(),
        auth_params: vec![0u8; mac_len],
        priv_params,
    };
    let mut msg = V3Message::new(m.msg_id, flags, usm, data);
    if mac_len > 0 {
        let b0 = msg.encode();
        if let Ok(mac) = user.auth_proto.auth_param(auth_key, &b0) {
            msg.usm.auth_params = mac;
        }
    }
    msg.encode()
}
