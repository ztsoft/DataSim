//! SNMP Trap / Inform 发送器。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::core::logbus::{log_err, log_info, log_ok, log_warn};
use crate::core::stats::Stats;

use super::ber::{self, Message, Oid, Pdu, Value, VarBind};
use super::oidgen::{parse_ipv4, OidEntry};

/// sysUpTime.0
pub const OID_SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
/// snmpTrapOID.0
pub const OID_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrapConfig {
    pub source_ip: String,
    pub target_ip: String,
    pub target_port: u16,
    /// 团体名：落盘经 Windows DPAPI（当前用户）加密
    #[serde(with = "crate::core::secret::serde_str")]
    pub community: String,
    pub version: u8,
    pub trap_oid: String,
    pub send_inform: bool,
    pub interval_ms: u64,
    /// 0 表示不限条数
    pub count: u64,
    pub varbinds: Vec<OidEntry>,
}

impl Default for TrapConfig {
    fn default() -> Self {
        Self {
            source_ip: "0.0.0.0".into(),
            target_ip: "127.0.0.1".into(),
            target_port: 162,
            community: String::new(),
            version: 2,
            trap_oid: "1.3.6.1.6.3.1.1.5.1".into(),
            send_inform: false,
            interval_ms: 1000,
            count: 0,
            varbinds: vec![OidEntry::new(
                "1.3.6.1.2.1.2.2.1.1.1",
                super::oidgen::ValueKind::Integer,
                super::oidgen::ValueMode::Fixed,
                "1",
                "",
            )],
        }
    }
}

pub struct TrapHandle {
    pub cancel: Arc<AtomicBool>,
    pub stats: Arc<Stats>,
    /// 任务是否还活着（发满条数或异常退出时置 false）
    pub alive: Arc<AtomicBool>,
}

impl TrapHandle {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn is_running(&self) -> bool {
        !self.cancel.load(Ordering::Relaxed) && self.alive.load(Ordering::Relaxed)
    }
}

pub fn start(cfg: TrapConfig, stats: Arc<Stats>) -> TrapHandle {
    let cancel = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let c2 = cancel.clone();
    let st = stats.clone();
    crate::core::task::spawn_guarded("SNMP-TRAP", alive.clone(), async move {
        if let Err(e) = run(cfg, st, c2).await {
            log_err!("SNMP-TRAP", "发送任务异常: {e}");
        }
    });
    TrapHandle {
        cancel,
        stats,
        alive,
    }
}

async fn run(cfg: TrapConfig, stats: Arc<Stats>, cancel: Arc<AtomicBool>) -> anyhow::Result<()> {
    let bind: std::net::SocketAddr = format!("{}:0", cfg.source_ip).parse()?;
    let sock = UdpSocket::bind(bind)
        .await
        .map_err(|e| anyhow::anyhow!("绑定源地址 {bind} 失败: {e}"))?;

    let target: std::net::SocketAddr = format!("{}:{}", cfg.target_ip, cfg.target_port).parse()?;

    let trap_oid = ber::parse_oid_string(&cfg.trap_oid)?;
    let extra: Vec<(Oid, OidEntry)> = cfg
        .varbinds
        .iter()
        .filter_map(|e| e.parsed_oid().map(|o| (o, e.clone())))
        .collect();

    log_ok!(
        "SNMP-TRAP",
        "开始发送 {} → {}，trap={}，间隔 {}ms，条数 {}，v{}",
        cfg.source_ip,
        target,
        cfg.trap_oid,
        cfg.interval_ms,
        if cfg.count == 0 {
            "不限".to_string()
        } else {
            cfg.count.to_string()
        },
        cfg.version
    );

    stats.begin();
    let mut sent: u64 = 0;
    let mut rng = rand::rngs::StdRng::from_entropy();
    let mut uptime: u32 = rng.gen_range(1000..1_000_000);

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if cfg.count > 0 && sent >= cfg.count {
            break;
        }

        uptime = uptime.wrapping_add(rng.gen_range(50..500));
        let req_id = rng.gen_range(1i32..2_000_000_000);

        let pdu = if cfg.version == 1 {
            let (enterprise, generic, specific) = to_v1_trap(&trap_oid);
            let agent_addr = match parse_ipv4(&cfg.source_ip) {
                Some(ip) => ip,
                None => [127, 0, 0, 1],
            };
            Pdu::TrapV1 {
                enterprise,
                agent_addr,
                generic,
                specific,
                time_stamp: uptime,
                varbinds: extra
                    .iter()
                    .map(|(o, e)| VarBind {
                        oid: o.clone(),
                        value: e.generate(&mut rng),
                    })
                    .collect(),
            }
        } else {
            let mut vbs = vec![
                VarBind {
                    oid: ber::parse_oid_string(OID_SYS_UPTIME)?,
                    value: Value::TimeTicks(uptime),
                },
                VarBind {
                    oid: ber::parse_oid_string(OID_TRAP_OID)?,
                    value: Value::Oid(trap_oid.clone()),
                },
            ];
            for (o, e) in &extra {
                vbs.push(VarBind {
                    oid: o.clone(),
                    value: e.generate(&mut rng),
                });
            }
            if cfg.send_inform {
                Pdu::Inform {
                    req_id,
                    varbinds: vbs,
                }
            } else {
                Pdu::TrapV2 {
                    req_id,
                    varbinds: vbs,
                }
            }
        };

        let msg = Message {
            version: if cfg.version == 1 { 0 } else { 1 },
            community: cfg.community.as_bytes().to_vec(),
            pdu,
        };
        let bytes = msg.encode();

        match sock.send_to(&bytes, target).await {
            Ok(n) => {
                stats.add_sent(n as u64);
                sent += 1;
                if sent <= 10 || sent % 100 == 0 {
                    log_info!(
                        "SNMP-TRAP",
                        "已发送第 {sent} 条 Trap（{n} 字节）→ {target}"
                    );
                }
            }
            Err(e) => {
                stats.add_failed();
                log_warn!("SNMP-TRAP", "发送失败: {e}");
            }
        }

        if cfg.send_inform {
            // Inform 需要接收确认，等待 3 秒
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) => {
                    if ber::decode_message(&buf[..n]).is_ok() {
                        log_info!("SNMP-TRAP", "收到 Inform 响应 {from}");
                    }
                }
                Ok(Err(e)) => log_warn!("SNMP-TRAP", "等待响应出错: {e}"),
                Err(_) => log_warn!("SNMP-TRAP", "Inform 等待响应超时"),
            }
        }

        let sleep_ms = cfg.interval_ms.max(1);
        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
    }

    log_info!("SNMP-TRAP", "Trap 发送结束，共 {sent} 条");
    Ok(())
}

/// 把 v2c trap OID 转成 v1 的 enterprise / generic / specific
fn to_v1_trap(oid: &[u32]) -> (Oid, i32, i32) {
    const STD: &[&str] = &[
        "1.3.6.1.6.3.1.1.5.1",
        "1.3.6.1.6.3.1.1.5.2",
        "1.3.6.1.6.3.1.1.5.3",
        "1.3.6.1.6.3.1.1.5.4",
        "1.3.6.1.6.3.1.1.5.5",
        "1.3.6.1.6.3.1.1.5.6",
    ];
    let s = ber::oid_to_string(oid);
    if let Some(idx) = STD.iter().position(|x| *x == s) {
        return (vec![1, 3, 6, 1, 4, 1, 99999], idx as i32, 0);
    }
    let mut enterprise = oid.to_vec();
    let specific = enterprise.pop().unwrap_or(0) as i32;
    enterprise.pop();
    if enterprise.is_empty() {
        enterprise = vec![1, 3, 6, 1, 4, 1, 99999];
    }
    (enterprise, 6, specific)
}
