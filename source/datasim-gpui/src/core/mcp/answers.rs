//! MCP 工具的答案生成：只读 `data/` 下的配置、证书库与运行日志，以及界面进程写出的运行快照。
//!
//! 脱敏原则（同 Argus）：
//! - 不返回私钥、SASL 密码、SNMP 团体名与 USM 口令（`get_config` 等打码为 `***`）；
//! - 证书列表不返回私钥与证书文件绝对路径；`get_config` 的配置原文按保存值返回（含 `log_file`、`engine_path` 等路径字段）；
//! - 运行统计来自 `runtime_status.json`（界面 500ms 采样、1s 节流写盘），
//!   带 `updatedAt` 与 `ageSeconds`，界面没开时数据是旧的，模型能据 `live` 判断。

use serde_json::{json, Value};

use crate::certs::CertStore;
use crate::core::config;
use crate::core::settings::{self, TaskStat};
use crate::core::template::{Preset, KAFKA_PRESETS, SYSLOG_PRESETS};
use crate::core::util;
use crate::kafka::consumer::ConsumeConfig;
use crate::kafka::KafkaConfig;
use crate::snmp::agent::AgentConfig;
use crate::snmp::trap::TrapConfig;
use crate::engine::{CertFile, ProbeFile, SnmpGetFile};
use crate::syslog::SyslogConfig;

/// 可读取/保存的模块配置段（与 data/config/<section>.json 一一对应）
///
/// 无头版（headless）额外多一段 `monitor`（Linux 持续监控配置），因此这里按 feature 给出
/// 两份 const：`tools.rs` 里 `const SECTIONS: &[&str] = answers::CONFIG_SECTIONS;` 要求它是 const。
#[cfg(not(feature = "headless"))]
pub const CONFIG_SECTIONS: &[&str] = &[
    "syslog",
    "snmp_agent",
    "snmp_trap",
    "snmp_get",
    "kafka",
    "kafka_consume",
    "probe",
    "certs",
];

#[cfg(feature = "headless")]
pub const CONFIG_SECTIONS: &[&str] = &[
    "syslog",
    "snmp_agent",
    "snmp_trap",
    "snmp_get",
    "kafka",
    "kafka_consume",
    "probe",
    "certs",
    "monitor",
    // 无头版 REST API 服务端配置（listen / TLS / 证书来源 / 客户端鉴权）
    "api",
];

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn now_iso() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn iso_from_ms(ms: i64) -> Option<String> {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// 任务统计：界面没跑过时字段全 0 并标 known=false
fn task(t: Option<&TaskStat>) -> Value {
    match t {
        Some(t) => json!({
            "known": true,
            "running": t.running,
            "sent": t.sent,
            "failed": t.failed,
            "bytes": t.bytes,
            "instantEps": round1(t.instant_eps),
            "avgEps": round1(t.avg_eps),
            "elapsedSeconds": round1(t.elapsed_secs),
        }),
        None => json!({ "known": false, "running": false }),
    }
}

pub fn overview() -> Value {
    let rt = settings::read_runtime();
    let now_ms = chrono::Utc::now().timestamp_millis();
    let (age, live): (Value, bool) = match &rt {
        Some(r) => {
            let age = ((now_ms - r.updated_at).max(0) as f64) / 1000.0;
            (json!(round1(age)), age < 5.0)
        }
        None => (Value::Null, false),
    };
    let store = CertStore::load();
    let total = store.entries.len();
    let expired = store.entries.iter().filter(|e| e.info.expired).count();
    let soon = store
        .entries
        .iter()
        .filter(|e| !e.info.expired && e.info.days_left <= 30)
        .count();
    let log_bytes = std::fs::metadata(util::log_path("runtime.log"))
        .map(|m| m.len())
        .unwrap_or(0);
    let st = settings::load();
    json!({
        "now": now_iso(),
        "app": "DataSim",
        "version": crate::changelog::VERSION,
        "aiAccess": st.ai_access,
        "aiAccessDefault": st.ai_access_default,
        "runtime": {
            "updatedAt": rt.as_ref().and_then(|r| iso_from_ms(r.updated_at)),
            "ageSeconds": age,
            "live": live,
        },
        "tasks": {
            "syslog": task(rt.as_ref().map(|r| &r.syslog)),
            "snmpAgent": task(rt.as_ref().map(|r| &r.agent)),
            "snmpTrap": task(rt.as_ref().map(|r| &r.trap)),
            "kafka": task(rt.as_ref().map(|r| &r.kafka)),
        },
        "certs": {
            "total": total,
            "expired": expired,
            "expiringWithin30Days": soon,
        },
        "runtimeLogBytes": log_bytes,
        "samples": {
            "syslog": SYSLOG_PRESETS.len(),
            "kafka": KAFKA_PRESETS.len(),
        },
    })
}

pub fn syslog_status() -> Value {
    let cfg: SyslogConfig = config::load("syslog");
    let rt = settings::read_runtime();
    json!({
        "running": rt.as_ref().map(|r| r.syslog.running).unwrap_or(false),
        "config": {
            "transport": cfg.transport.label(),
            "targetIp": cfg.target_ip,
            "targetPort": cfg.target_port,
            "sourceIp": if cfg.source_ip.is_empty() { "0.0.0.0".to_string() } else { cfg.source_ip.clone() },
            "rateEps": cfg.eps,
            "connections": cfg.connections,
            "durationSeconds": cfg.duration_secs,
            "totalLimit": cfg.total_limit,
            "hostname": cfg.hostname,
            "app": cfg.app,
            "severity": cfg.severity,
            "facility": cfg.facility,
            "template": cfg.template,
        },
        "stats": task(rt.as_ref().map(|r| &r.syslog)),
    })
}

pub fn kafka_status() -> Value {
    let cfg: KafkaConfig = config::load("kafka");
    let rt = settings::read_runtime();
    json!({
        "running": rt.as_ref().map(|r| r.kafka.running).unwrap_or(false),
        "config": {
            "brokers": cfg.brokers,
            "topic": cfg.topic,
            "partition": cfg.partition,
            "clientId": cfg.client_id,
            "rateEps": cfg.eps,
            "batchSize": cfg.batch_size,
            "keyMode": format!("{:?}", cfg.key_mode),
            "compression": format!("{:?}", cfg.compression),
            "saslMode": format!("{:?}", cfg.sasl.mode),
            "template": cfg.template,
        },
        "stats": task(rt.as_ref().map(|r| &r.kafka)),
    })
}

pub fn snmp_status() -> Value {
    let agent: AgentConfig = config::load("snmp_agent");
    let trap: TrapConfig = config::load("snmp_trap");
    let rt = settings::read_runtime();
    json!({
        "agent": {
            "running": rt.as_ref().map(|r| r.agent.running).unwrap_or(false),
            "bindIp": agent.bind_ip,
            "port": agent.port,
            "version": agent.version,
            "oidEntries": agent.entries.len(),
            "v3Users": agent.v3_users.len(),
            "stats": task(rt.as_ref().map(|r| &r.agent)),
        },
        "trap": {
            "running": rt.as_ref().map(|r| r.trap.running).unwrap_or(false),
            "targetIp": trap.target_ip,
            "targetPort": trap.target_port,
            "version": trap.version,
            "trapOid": trap.trap_oid,
            "sendInform": trap.send_inform,
            "intervalMs": trap.interval_ms,
            "count": trap.count,
            "varbinds": trap.varbinds.len(),
            "stats": task(rt.as_ref().map(|r| &r.trap)),
        },
    })
}

/// 读文件末尾最多 `max` 字节（跨块时丢掉半截行）
fn read_tail(path: &std::path::Path, max: u64) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return String::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let cut = len > max;
    if cut {
        let _ = f.seek(SeekFrom::Start(len - max));
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    if cut {
        if let Some(pos) = text.find('\n') {
            return text[pos + 1..].to_string();
        }
        return String::new();
    }
    text
}

pub fn logs(limit: usize, level: &str, contains: Option<&str>) -> Value {
    let path = util::log_path("runtime.log");
    let text = read_tail(&path, 256 * 1024);
    let tag = match level {
        "info" => Some("[信息]"),
        "ok" => Some("[成功]"),
        "warn" => Some("[警告]"),
        "error" => Some("[错误]"),
        _ => None,
    };
    let needle = contains.map(|c| c.to_lowercase());
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| tag.map(|t| l.contains(t)).unwrap_or(true))
        .filter(|l| {
            needle
                .as_deref()
                .map(|n| l.to_lowercase().contains(n))
                .unwrap_or(true)
        })
        .collect();
    let matched = lines.len();
    let skip = matched.saturating_sub(limit);
    let tail = lines.split_off(skip);
    // 出口脱敏：历史日志里可能残留 community=xxx / pass:xxx 之类的明文，返回前统一掩码
    let safe_lines: Vec<String> = tail
        .iter()
        .map(|l| super::redact_text(l))
        .collect();
    json!({
        "source": "logs/runtime.log",
        "level": level,
        "matched": matched,
        "lines": safe_lines,
    })
}

pub fn certs(limit: usize) -> Value {
    let store = CertStore::load();
    let total = store.entries.len();
    let items: Vec<Value> = store
        .entries
        .iter()
        .take(limit)
        .map(|e| {
            json!({
                "id": e.id,
                "name": e.name,
                "subject": e.info.subject,
                "issuer": e.info.issuer,
                "signatureAlgorithm": e.info.sig_alg,
                "publicKeyAlgorithm": e.info.pk_alg,
                "publicKeyBits": e.info.pk_bits,
                "notBefore": e.info.not_before,
                "notAfter": e.info.not_after,
                "daysLeft": e.info.days_left,
                "expired": e.info.expired,
                "selfSigned": e.info.self_signed,
                "isCa": e.info.is_ca,
                "keyPresent": e.key.present,
                // 这张证书在库里的状态文本（正常 / 即将过期 / 已过期 / ...）
                "status": e.status_text().0,
            })
        })
        .collect();
    json!({ "total": total, "returned": items.len(), "certs": items })
}

pub fn samples(protocol: &str, category: Option<&str>, limit: usize) -> Value {
    let (list, label): (&[Preset], &str) = if protocol == "kafka" {
        (KAFKA_PRESETS, "kafka")
    } else {
        (SYSLOG_PRESETS, "syslog")
    };
    let needle = category.map(|c| c.to_lowercase());
    let matched: Vec<&Preset> = list
        .iter()
        .filter(|p| {
            needle
                .as_deref()
                .map(|n| {
                    p.category.to_lowercase().contains(n) || p.name.to_lowercase().contains(n)
                })
                .unwrap_or(true)
        })
        .collect();
    let count = matched.len();
    let items: Vec<Value> = matched
        .iter()
        .take(limit)
        .map(|p| {
            json!({
                "category": p.category,
                "name": p.name,
                "description": p.desc,
                "template": p.template,
            })
        })
        .collect();
    json!({
        "protocol": label,
        "total": list.len(),
        "matched": count,
        "samples": items,
    })
}

/// 递归隐去配置中的口令类字段（团体名、SASL 密码、USM 认证/加密口令、PKCS#12 口令）
fn mask_secrets(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                // 与 MCP 访问记录的 redact 共用同一套敏感键判定（子串匹配：password/pass/secret/community/token/...）
                if super::is_sensitive_key(k) {
                    if let Some(s) = val.as_str() {
                        if !s.is_empty() {
                            *val = json!("***");
                        }
                        continue;
                    }
                }
                mask_secrets(val);
            }
        }
        Value::Array(items) => {
            for it in items {
                mask_secrets(it);
            }
        }
        _ => {}
    }
}

/// 读取某个模块的保存配置（文件不存在时返回内置默认值）；口令类字段打码
pub fn config_section(section: &str) -> Value {
    let exists = util::config_path(&format!("{section}.json")).exists();
    let mut val: Value = if exists {
        config::load::<Value>(section)
    } else {
        let default = match section {
            "syslog" => serde_json::to_value(SyslogConfig::default()).ok(),
            "snmp_agent" => serde_json::to_value(AgentConfig::default()).ok(),
            "snmp_trap" => serde_json::to_value(TrapConfig::default()).ok(),
            "snmp_get" => serde_json::to_value(SnmpGetFile::default()).ok(),
            "kafka" => serde_json::to_value(KafkaConfig::default()).ok(),
            "kafka_consume" => serde_json::to_value(ConsumeConfig::default()).ok(),
            "probe" => serde_json::to_value(ProbeFile::default()).ok(),
            "certs" => serde_json::to_value(CertFile::default()).ok(),
            // 仅无头版：持续监控配置
            #[cfg(feature = "headless")]
            "monitor" => serde_json::to_value(crate::monitor::MonitorConfig::default()).ok(),
            // 仅无头版：REST API 配置（key_password 默认为空串，mask_secrets 不会改成 ***）
            #[cfg(feature = "headless")]
            "api" => serde_json::to_value(crate::api::config::ApiConfig::default()).ok(),
            _ => None,
        };
        default.unwrap_or(Value::Null)
    };
    mask_secrets(&mut val);
    // snmp_agent：entries 可能很大（历史上可被导入/随机生成撑到几万条），只回前 100 条并逐条截断 min/max
    if section == "snmp_agent" {
        if let Some(arr) = val.get_mut("entries").and_then(Value::as_array_mut) {
            let total = arr.len();
            for e in arr.iter_mut() {
                for k in ["min", "max"] {
                    if let Some(s) = e.get(k).and_then(Value::as_str) {
                        let clipped = clip(s, 64);
                        if clipped != s {
                            e[k] = json!(clipped);
                        }
                    }
                }
            }
            if total > 100 {
                arr.truncate(100);
                if let Some(o) = val.as_object_mut() {
                    o.insert("entriesTotal".into(), json!(total));
                    o.insert("entriesTruncated".into(), json!(true));
                }
            }
        }
    }
    json!({
        "section": section,
        "source": if exists { format!("data/config/{section}.json") } else { "builtin-default".to_string() },
        "config": val,
    })
}

/// Kafka 订阅页状态：运行状态、最近消息快照与配置摘要（不含 SASL 凭据）
pub fn kafka_consume(limit: usize) -> Value {
    let cfg: ConsumeConfig = config::load("kafka_consume");
    let snap = settings::read_consume();
    let now_ms = chrono::Utc::now().timestamp_millis();
    let (updated, live) = match &snap {
        Some(s) => {
            let age = ((now_ms - s.updated_at).max(0) as f64) / 1000.0;
            (iso_from_ms(s.updated_at), age < 5.0)
        }
        None => (None, false),
    };
    let msgs: Vec<Value> = match &snap {
        Some(s) => {
            let skip = s.messages.len().saturating_sub(limit);
            s.messages[skip..]
                .iter()
                .map(|m| {
                    json!({
                        "partition": m.partition,
                        "offset": m.offset,
                        "ts": m.ts,
                        "key": m.key,
                        "value": m.value,
                        "headers": m.headers,
                        "bytes": m.bytes,
                        "encoding": m.encoding,
                        "valueIsText": m.value_is_text,
                    })
                })
                .collect()
        }
        None => Vec::new(),
    };
    json!({
        "running": snap.as_ref().map(|s| s.running).unwrap_or(false),
        "fetched": snap.as_ref().map(|s| s.fetched).unwrap_or(0),
        "cached": snap.as_ref().map(|s| s.total_cached).unwrap_or(0),
        "returned": msgs.len(),
        "updatedAt": updated,
        "live": live,
        "config": {
            "brokers": cfg.brokers,
            "topic": cfg.topic,
            "partition": cfg.partition,
            "clientId": cfg.client_id,
            "follow": cfg.follow,
            "maxMessages": cfg.max_messages,
            "keyword": cfg.keyword,
            "saslMode": format!("{:?}", cfg.sasl.mode),
        },
        "messages": msgs,
    })
}

/// 截断到不超过 `max` 字节（不切断 UTF-8 字符），超出时以 … 收尾
fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// MIB 条目分页返回：limit 最多返回多少条、offset 跳过多少条；单条 min/max 截断到 64 字节
pub fn mib(limit: usize, offset: usize) -> Value {
    let from_config = util::config_path("snmp_agent.json").exists();
    let cfg: AgentConfig = config::load("snmp_agent");
    let total = cfg.entries.len();
    let items: Vec<Value> = cfg
        .entries
        .iter()
        .skip(offset)
        .take(limit)
        .map(|e| {
            json!({
                "oid": e.oid,
                "kind": serde_json::to_value(&e.kind).unwrap_or(Value::Null),
                "mode": serde_json::to_value(&e.mode).unwrap_or(Value::Null),
                "min": clip(&e.min, 64),
                "max": clip(&e.max, 64),
            })
        })
        .collect();
    let returned = items.len();
    json!({
        "source": if from_config { "snmp_agent.json" } else { "builtin-default" },
        "count": total,
        "returned": returned,
        "offset": offset,
        "truncated": offset + returned < total,
        "entries": items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_has_stable_shape() {
        let v = overview();
        assert_eq!(v["app"], "DataSim");
        assert!(v["now"].is_string());
        for key in ["syslog", "snmpAgent", "snmpTrap", "kafka"] {
            assert!(v["tasks"][key].is_object(), "missing task {key}");
        }
        assert!(v["samples"]["syslog"].as_u64().unwrap() >= 30);
        assert!(v["samples"]["kafka"].as_u64().unwrap() >= 27);
    }

    #[test]
    fn samples_filter_and_limit() {
        let v = samples("syslog", Some("国内厂商"), 60);
        assert_eq!(v["matched"], 8);
        let v = samples("kafka", None, 5);
        assert_eq!(v["samples"].as_array().unwrap().len(), 5);
        assert!(v["total"].as_u64().unwrap() >= 27);
    }

    #[test]
    fn no_secrets_in_answers() {
        // 配置里的敏感字段（SASL 密码、SNMP 团体名）不应出现在任何回答里
        let text = serde_json::to_string(&json!([
            syslog_status(),
            kafka_status(),
            snmp_status(),
            mib(200, 0),
        ]))
        .unwrap();
        let lower = text.to_lowercase();
        for banned in ["password", "community", "authpass", "privpass", "saslpassword"] {
            assert!(!lower.contains(banned), "answer leaks {banned}");
        }
    }
}
