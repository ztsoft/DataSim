//! `patch_config` 命令：配置段补丁校验、归一化、深合并与保存。

use serde_json::{json, Value};

use super::super::paths::*;
use super::super::Engine;
use super::{fail, ok};
use crate::core::logbus::{bus, Level};
use crate::core::mcp::bridge::CommandResult;

/// patch_config 未知字段检查：patch 的顶层键必须是目标配置结构已有的键（否则模型会误以为字段已生效）
fn reject_unknown_keys(patch: &Value, current: &Value) -> Result<(), String> {
    let (Some(p), Some(c)) = (patch.as_object(), current.as_object()) else {
        return Ok(());
    };
    let unknown: Vec<&str> = p.keys().filter(|k| !c.contains_key(*k)).map(String::as_str).collect();
    if !unknown.is_empty() {
        return Err(format!(
            "未知字段：{}（该配置段没有这些键，可先调用 get_config 查看现有字段）",
            unknown.join(", ")
        ));
    }
    Ok(())
}

/// 深合并：对象递归，数组与标量整体替换
fn merge_value(base: &mut Value, patch: &Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        merge_value(existing, v)
                    }
                    _ => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, p) => *b = p.clone(),
    }
}

/// syslog.transport 接受大小写不敏感的 udp / tcp / tls / tlcp
fn normalize_patch(section: &str, patch: &Value) -> Result<Value, String> {
    let mut p = patch.clone();
    if section == "syslog" {
        if let Some(v) = p.get("transport").cloned() {
            if let Some(s) = v.as_str() {
                let norm = match s.to_ascii_lowercase().as_str() {
                    "udp" => "Udp",
                    "tcp" => "Tcp",
                    "tls" => "Tls",
                    "tlcp" => "Tlcp",
                    other => {
                        return Err(format!(
                            "未知的 transport：{other}（可用 udp / tcp / tls / tlcp）"
                        ))
                    }
                };
                if let Some(obj) = p.as_object_mut() {
                    obj.insert("transport".to_string(), json!(norm));
                }
            }
        }
    }
    Ok(p)
}

/// SNMP 查询配置补丁归一化：op 与 query.v3.auth_proto / priv_proto 接受小写名称
fn normalize_snmp_get_patch(patch: &Value) -> Result<Value, String> {
    let mut p = patch.clone();
    if let Some(op) = p.get("op").and_then(Value::as_str) {
        let norm = match op.to_ascii_lowercase().as_str() {
            "get" => "Get",
            "getnext" => "GetNext",
            "walk" => "Walk",
            other => return Err(format!("未知的 op：{other}（可用 get / getnext / walk）")),
        };
        if let Some(o) = p.as_object_mut() {
            o.insert("op".into(), json!(norm));
        }
    }
    if let Some(a) = p.pointer("/query/v3/auth_proto").and_then(Value::as_str) {
        let norm = match a.to_ascii_lowercase().as_str() {
            "md5" => "Md5",
            "sha1" => "Sha1",
            "sha224" => "Sha224",
            "sha256" => "Sha256",
            "sha384" => "Sha384",
            "sha512" => "Sha512",
            other => return Err(format!("未知的 auth_proto：{other}")),
        };
        if let Some(o) = p.pointer_mut("/query/v3").and_then(Value::as_object_mut) {
            o.insert("auth_proto".into(), json!(norm));
        }
    }
    if let Some(pr) = p.pointer("/query/v3/priv_proto").and_then(Value::as_str) {
        let norm = match pr.to_ascii_lowercase().as_str() {
            "none" => "None",
            "des" => "Des",
            "aes128" => "Aes128",
            "aes192" => "Aes192",
            "aes256" => "Aes256",
            other => return Err(format!("未知的 priv_proto：{other}")),
        };
        if let Some(o) = p.pointer_mut("/query/v3").and_then(Value::as_object_mut) {
            o.insert("priv_proto".into(), json!(norm));
        }
    }
    Ok(p)
}

impl Engine {
    pub(super) fn cmd_patch_config(&mut self, id: &str, args: &Value) -> CommandResult {
        let Some(section) = args.get("section").and_then(Value::as_str) else {
            return fail(id, "缺少 section".into());
        };
        let raw = args.get("patch").cloned().unwrap_or(Value::Null);
        if !raw.is_object() {
            return fail(id, "`patch` 必须是 JSON 对象".into());
        }
        let patch = match normalize_patch(section, &raw) {
            Ok(p) => p,
            Err(e) => return fail(id, e),
        };
        let keys: Vec<String> = patch
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();

        let saved: Result<(), String> = match section {
            "syslog" => {
                let mut value = match serde_json::to_value(&self.syslog.cfg) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::syslog::SyslogConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::engine::validate_syslog_cfg(&next, &self.syslog.local_ips) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        // 只在本次补丁触及文件数据源字段时校验（界面里已选的外部 log_file 不应阻塞无关补丁）
                        if patch.get("body_source").is_some() || patch.get("log_file").is_some() {
                            if let Err(e) = check_mcp_log_file(
                                next.body_source,
                                next.log_file.as_deref(),
                                "syslog",
                            ) {
                                return fail(id, e);
                            }
                        }
                        match crate::core::config::save("syslog", &next) {
                            Ok(_) => {
                                self.syslog.cfg = next;
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            "snmp_agent" => {
                let mut value = match serde_json::to_value(&self.agent.cfg) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::snmp::agent::AgentConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::engine::validate_agent_cfg(&next) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        match crate::core::config::save("snmp_agent", &next) {
                            Ok(_) => {
                                self.agent.cfg = next;
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            "snmp_trap" => {
                let mut value = match serde_json::to_value(&self.trap.cfg) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::snmp::trap::TrapConfig>(value) {
                    Ok(next) => {
                        if let Err(e) =
                            crate::engine::validate_trap_cfg(&next, &self.trap.local_ips)
                        {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        match crate::core::config::save("snmp_trap", &next) {
                            Ok(_) => {
                                self.trap.cfg = next;
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            "kafka" => {
                let mut value = match serde_json::to_value(&self.kafka.cfg) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::kafka::KafkaConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::engine::validate_kafka_cfg(&next) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        if patch.get("body_source").is_some() || patch.get("log_file").is_some() {
                            if let Err(e) = check_mcp_log_file(
                                next.body_source,
                                next.log_file.as_deref(),
                                "kafka",
                            ) {
                                return fail(id, e);
                            }
                        }
                        let mut saved_cfg = next.clone();
                        saved_cfg.sasl.password.clear();
                        match crate::core::config::save("kafka", &saved_cfg) {
                            Ok(_) => {
                                self.kafka.cfg = next;
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            "kafka_consume" => {
                let mut value = match serde_json::to_value(&self.consume.cfg) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::kafka::consumer::ConsumeConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::engine::validate_consume_cfg(&next) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        let mut saved_cfg = next.clone();
                        saved_cfg.sasl.password.clear();
                        match crate::core::config::save("kafka_consume", &saved_cfg) {
                            Ok(_) => {
                                self.consume.cfg = next;
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            "snmp_get" => {
                let patch = match normalize_snmp_get_patch(&patch) {
                    Ok(p) => p,
                    Err(e) => return fail(id, e),
                };
                let cur = crate::engine::SnmpGetFile {
                    query: self.snmp_get.cfg.clone(),
                    op: self.snmp_get.op,
                    oid_text: self.snmp_get.oid_text.clone(),
                };
                let mut value = match serde_json::to_value(&cur) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                let next = match serde_json::from_value::<crate::engine::SnmpGetFile>(value) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("配置字段不合法：{e}")),
                };
                if let Err(e) = next.validate() {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                match crate::core::config::save("snmp_get", &next) {
                    Ok(_) => {
                        self.snmp_get.cfg = next.query;
                        self.snmp_get.op = next.op;
                        self.snmp_get.oid_text = next.oid_text;
                        Ok(())
                    }
                    Err(e) => Err(format!("保存失败：{e}")),
                }
            }
            "probe" => {
                let cur = crate::engine::ProbeFile::from_state(&self.probe);
                let mut value = match serde_json::to_value(&cur) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                let mut p2 = patch.clone();
                if let Some(obj) = p2.as_object_mut() {
                    if let Some(v) = obj.remove("timeoutMs") {
                        obj.entry("timeout_ms").or_insert(v);
                    }
                    if let Some(t) = obj.get("tab").cloned() {
                        if let Some(s) = t.as_str() {
                            let n = match s.to_ascii_lowercase().as_str() {
                                "https" | "tls" | "tlcp" | "0" => 0u8,
                                "ssh" | "1" => 1u8,
                                other => {
                                    return fail(
                                        id,
                                        format!("未知的 tab：{other}（可用 0 / 1，或 https / ssh）"),
                                    )
                                }
                            };
                            obj.insert("tab".into(), json!(n));
                        }
                    }
                }
                if let Err(e) = reject_unknown_keys(&p2, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &p2);
                let mut next: crate::engine::ProbeFile = match serde_json::from_value(value) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("配置字段不合法：{e}")),
                };
                let host = next.host.trim().to_string();
                if host.is_empty() {
                    return fail(id, "目标主机不能为空".into());
                }
                if next.port == 0 {
                    return fail(id, "端口范围 1-65535".into());
                }
                if next.tab > 1 {
                    return fail(id, "tab 只能是 0（HTTPS/TLS）或 1（SSH）".into());
                }
                if !(200..=30000).contains(&next.timeout_ms) {
                    return fail(
                        id,
                        format!("timeout_ms 不在 200–30000 范围内（当前 {}）", next.timeout_ms),
                    );
                }
                if let Some(v) = p2.get("mode") {
                    if v.as_str().and_then(crate::probe::ProbeMode::parse).is_none() {
                        return fail(id, "mode 只能是 full 或 standard".into());
                    }
                }
                if let Some(v) = p2.get("concurrency") {
                    match v.as_u64() {
                        Some(n) if (1..=crate::probe::MAX_CONCURRENCY as u64).contains(&n) => {}
                        _ => {
                            return fail(
                                id,
                                format!(
                                    "concurrency 必须是 1–{} 的整数",
                                    crate::probe::MAX_CONCURRENCY
                                ),
                            )
                        }
                    }
                }
                next.host = host;
                match crate::core::config::save("probe", &next) {
                    Ok(_) => {
                        self.probe.tab = next.tab;
                        self.probe.host = next.host;
                        self.probe.port = next.port;
                        self.probe.sni = next.sni;
                        self.probe.timeout_ms = next.timeout_ms;
                        self.probe.mode = crate::probe::ProbeMode::from_config(&next.mode);
                        self.probe.concurrency =
                            crate::probe::normalize_concurrency(next.concurrency);
                        Ok(())
                    }
                    Err(e) => Err(format!("保存失败：{e}")),
                }
            }
            "certs" => {
                let cur = crate::engine::CertFile::from_state(&self.certs);
                let mut value = match serde_json::to_value(&cur) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                // 只改 kind 未显式给 dual_cert 时：切到非 SM2 自动关闭双证书（与界面语义一致）
                if patch.get("kind").is_some() && patch.get("dual_cert").is_none() {
                    if let Some(k) = patch.get("kind").and_then(Value::as_str) {
                        if k != "sm2" {
                            if let Some(o) = value.as_object_mut() {
                                o.insert("dual_cert".into(), json!(false));
                            }
                        }
                    }
                }
                merge_value(&mut value, &patch);
                let next = match serde_json::from_value::<crate::engine::CertFile>(value) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("配置字段不合法：{e}")),
                };
                if let Some(ep) = patch.get("engine_path").and_then(Value::as_str) {
                    let ep = ep.trim();
                    if !ep.is_empty() {
                        if let Err(e) = check_mcp_engine_path(ep) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                    }
                }
                self.certs.ensure_engines();
                if let Err(e) = self.certs.apply_engine_path(&next.engine_path) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                if let Err(e) = self.certs.apply_file(&next) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                let saved_file = crate::engine::CertFile::from_state(&self.certs);
                match crate::core::config::save("certs", &saved_file) {
                    Ok(_) => Ok(()),
                    Err(e) => Err(format!("保存失败：{e}")),
                }
            }
            // 持续监控配置（仅 Linux 无头版；Windows GUI 走 `other => 未知的配置段`）
            #[cfg(feature = "headless")]
            "monitor" => {
                let mut value = match serde_json::to_value(self.monitor.config()) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::monitor::MonitorConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::monitor::validate_monitor_cfg(&next) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        match crate::core::config::save("monitor", &next) {
                            Ok(_) => {
                                self.monitor.reload_config();
                                Ok(())
                            }
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            // REST API 配置（仅 Linux 无头版）；get_config 打码回传的 key_password="***" 视为「不修改」
            #[cfg(feature = "headless")]
            "api" => {
                let mut patch = patch.clone();
                if let Some(o) = patch.as_object_mut() {
                    if o.get("key_password").and_then(Value::as_str) == Some("***") {
                        o.remove("key_password");
                    }
                }
                let mut value = match serde_json::to_value(crate::api::config::load_api_config()) {
                    Ok(v) => v,
                    Err(e) => return fail(id, format!("序列化当前配置失败：{e}")),
                };
                if let Err(e) = reject_unknown_keys(&patch, &value) {
                    return fail(id, format!("配置字段不合法：{e}"));
                }
                merge_value(&mut value, &patch);
                match serde_json::from_value::<crate::api::config::ApiConfig>(value) {
                    Ok(next) => {
                        if let Err(e) = crate::api::config::validate_api_cfg(&next) {
                            return fail(id, format!("配置字段不合法：{e}"));
                        }
                        match crate::core::config::save("api", &next) {
                            Ok(_) => Ok(()),
                            Err(e) => Err(format!("保存失败：{e}")),
                        }
                    }
                    Err(e) => Err(format!("配置字段不合法：{e}")),
                }
            }
            other => Err(format!("未知的配置段：{other}")),
        };
        match saved {
            Ok(()) => {
                // MCP 保存也补一条与界面保存同格式的「配置」日志，按配置维度核对时两条链路一致
                let summary = match section {
                    "syslog" => format!(
                        "Syslog 配置已保存：{} 条/秒 → {}:{}（{}）（来自 MCP patch_config）",
                        self.syslog.cfg.eps as u64,
                        self.syslog.cfg.target_ip,
                        self.syslog.cfg.target_port,
                        self.syslog.cfg.transport.label()
                    ),
                    "snmp_agent" => "SNMP Agent 配置已保存（来自 MCP patch_config）".to_string(),
                    "snmp_trap" => "SNMP Trap 配置已保存（来自 MCP patch_config）".to_string(),
                    "kafka" => {
                        "Kafka 配置已保存（密码不落盘，需重新输入）（来自 MCP patch_config）"
                            .to_string()
                    }
                    "kafka_consume" => {
                        "Kafka 订阅配置已保存（密码不落盘）（来自 MCP patch_config）".to_string()
                    }
                    "snmp_get" => {
                        let ver = match self.snmp_get.cfg.version {
                            1 => "v1",
                            2 => "v2c",
                            3 => "v3",
                            _ => "?",
                        };
                        format!(
                            "SNMP 查询配置已保存：{}:{}（{}）（来自 MCP patch_config）",
                            self.snmp_get.cfg.target_ip, self.snmp_get.cfg.target_port, ver
                        )
                    }
                    "probe" => format!(
                        "算法探测配置已保存：{} · {}:{} · 超时 {} ms（来自 MCP patch_config）",
                        if self.probe.tab == 1 { "SSH" } else { "HTTPS" },
                        self.probe.host,
                        self.probe.port,
                        self.probe.timeout_ms
                    ),
                    "certs" => format!(
                        "证书配置已保存：引擎 {} · 算法 {} · 名称 {}（PKCS#12 密码不落盘）（来自 MCP patch_config）",
                        self.certs.engine_label(),
                        self.certs.gen.algo.label(),
                        self.certs.gen.name
                    ),
                    // 持续监控（仅 Linux 无头版）
                    #[cfg(feature = "headless")]
                    "monitor" => {
                        let c = self.monitor.config();
                        format!(
                            "监控配置已保存：{} · 采样间隔 {} ms · 保留 {} 秒 · 阈值连续 {} 次告警（冷却 {} 秒）· 落盘{}（每 {} ms，保留 {} 天）（来自 MCP patch_config）",
                            if c.enabled { "启用" } else { "停用" },
                            c.interval_ms,
                            c.retention_secs,
                            c.thresholds.consecutive,
                            c.thresholds.cooldown_secs,
                            if c.persist.enabled { "开" } else { "关" },
                            c.persist.interval_ms,
                            c.persist.keep_days
                        )
                    }
                    // REST API 配置（仅 Linux 无头版）
                    #[cfg(feature = "headless")]
                    "api" => {
                        let c = crate::api::config::load_api_config();
                        format!(
                            "API 配置已保存：{} · TLS {} · 证书来源 {}（重启 datasim daemon 后生效）（来自 MCP patch_config）",
                            c.listen, c.tls_mode, c.cert_source
                        )
                    }
                    other => format!("{other} 配置已保存（来自 MCP patch_config）"),
                };
                bus().push(Level::Ok, "配置", summary);
                // syslog 正在发送时，保存后立即按新配置重启，否则改了目的地址也不生效
                let restarted = if section == "syslog" {
                    self.reapply_syslog_if_running()
                } else {
                    false
                };
                let mut data = json!({ "section": section, "keys": keys });
                if restarted {
                    data["restarted"] = json!(true);
                }
                let mut text = format!("{section} 配置已更新并保存（{}）", keys.join(", "));
                if restarted {
                    text.push_str("；正在发送，已按新配置重启发送");
                }
                ok(id, text, data)
            }
            Err(e) => fail(id, e),
        }
    }
}
