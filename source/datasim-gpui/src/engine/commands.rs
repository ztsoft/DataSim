//! Engine 的 MCP / 命令执行层（自 mcp_host.rs 的 `impl App` 迁入）：
//! `handle_command` 分发单条命令（同步命令直接执行、异步命令登记 `PendingOp`），
//! `poll_pending_op` 回收异步结果（由 `Engine::tick` 调用）。
//! 不再自己写回文件桥 / 触发重绘：GUI 的 `App::poll_mcp_host` 负责把返回值写回 `mcp_result.json`，
//! Linux 无头版（REST / local）直接把返回值回给调用方。

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::paths::*;
use super::types::*;
use super::Engine;
use crate::core::logbus::{bus, Level};
use crate::core::mcp::bridge::{self, CommandResult};
use crate::core::settings::{self, AccessRecord};
use crate::snmp::client::QueryOp;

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

fn ok(id: &str, message: String, data: Value) -> CommandResult {
    CommandResult {
        id: id.to_string(),
        ok: true,
        message,
        data,
    }
}

fn fail(id: &str, message: String) -> CommandResult {
    CommandResult {
        id: id.to_string(),
        ok: false,
        message,
        data: Value::Null,
    }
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

/// generate_cert 的 algo 串 → CertState 的算法选择字段
fn apply_cert_algo(certs: &mut crate::engine::CertState, algo: &str) -> Result<(), String> {
    use crate::certs::gen::SlhVariant;
    use crate::engine::GenKind;
    match algo {
        "rsa2048" => {
            certs.kind = GenKind::Rsa;
            certs.bits = 2048;
        }
        "rsa3072" => {
            certs.kind = GenKind::Rsa;
            certs.bits = 3072;
        }
        "rsa4096" => {
            certs.kind = GenKind::Rsa;
            certs.bits = 4096;
        }
        "ec-p256" => {
            certs.kind = GenKind::Ec;
            certs.curve = crate::certs::gen::EcCurve::P256;
        }
        "ec-p384" => {
            certs.kind = GenKind::Ec;
            certs.curve = crate::certs::gen::EcCurve::P384;
        }
        "ec-p521" => {
            certs.kind = GenKind::Ec;
            certs.curve = crate::certs::gen::EcCurve::P521;
        }
        "ed25519" => certs.kind = GenKind::Ed25519,
        "sm2" => certs.kind = GenKind::Sm2,
        "ml-dsa-44" => {
            certs.kind = GenKind::MlDsa;
            certs.pqc_level = 44;
        }
        "ml-dsa-65" => {
            certs.kind = GenKind::MlDsa;
            certs.pqc_level = 65;
        }
        "ml-dsa-87" => {
            certs.kind = GenKind::MlDsa;
            certs.pqc_level = 87;
        }
        other => {
            let variant = match other {
                "slh-dsa-sha2-128s" => SlhVariant::Sha2_128s,
                "slh-dsa-sha2-128f" => SlhVariant::Sha2_128f,
                "slh-dsa-sha2-192s" => SlhVariant::Sha2_192s,
                "slh-dsa-sha2-192f" => SlhVariant::Sha2_192f,
                "slh-dsa-sha2-256s" => SlhVariant::Sha2_256s,
                "slh-dsa-sha2-256f" => SlhVariant::Sha2_256f,
                "slh-dsa-shake-128s" => SlhVariant::Shake_128s,
                "slh-dsa-shake-128f" => SlhVariant::Shake_128f,
                "slh-dsa-shake-192s" => SlhVariant::Shake_192s,
                "slh-dsa-shake-192f" => SlhVariant::Shake_192f,
                "slh-dsa-shake-256s" => SlhVariant::Shake_256s,
                "slh-dsa-shake-256f" => SlhVariant::Shake_256f,
                _ => return Err(format!("未知算法：{other}")),
            };
            certs.kind = GenKind::SlhDsa;
            certs.slh_variant = variant;
        }
    }
    Ok(())
}

impl Engine {

    // ------------------------------------------------------------------
    // 访问记录 → 运行日志
    // ------------------------------------------------------------------

    pub fn drain_access_log(&mut self) {
        let (next, records) = settings::tail_accesses(self.mcp_log_pos, 64);
        self.mcp_log_pos = next;
        for rec in &records {
            self.log_access_record(rec);
        }
    }

    fn log_access_record(&mut self, rec: &AccessRecord) {
        let client = if rec.client.is_empty() {
            "AI 客户端"
        } else {
            rec.client.as_str()
        };
        // 客户端名后带上调用端 IP（历史记录没有 ip 字段时只显示客户端名）
        let who = if rec.ip.is_empty() {
            client.to_string()
        } else {
            format!("{client}@{}", rec.ip)
        };
        let args = if rec.args.is_empty() {
            String::new()
        } else {
            format!(" {}", rec.args)
        };
        let msg = if rec.tool == "initialize" {
            format!("{who} 接入 MCP（{}）", rec.detail)
        } else if rec.ok {
            // 读工具的成功结果是整段 JSON，不往日志里塞；写操作的结果是一句话，保留
            let tail = if rec.detail.starts_with('{') {
                String::new()
            } else {
                format!("：{}", rec.detail)
            };
            format!(
                "{who} 调用 {}{args}{tail} → 成功（{}ms）",
                rec.tool, rec.ms
            )
        } else {
            format!("{who} 调用 {}{args} → 失败：{}", rec.tool, rec.detail)
        };
        let level = if rec.ok { Level::Info } else { Level::Warn };
        bus().push(level, "MCP", msg);
    }

    // ------------------------------------------------------------------
    // 异步命令的结果回写
    // ------------------------------------------------------------------

    pub fn poll_pending_op(&mut self) -> Option<CommandResult> {
        let p = self.mcp_pending.as_ref()?;
        let id = p.id.clone();
        let tool = p.tool.clone();
        let export_path = p.export_path.clone();
        let timeout_secs = p.timeout_secs;
        let cert_seq = p.cert_seq;
        let timed_out = Instant::now() >= p.deadline;

        let result: Option<CommandResult> = if timed_out {
            Some(fail(&id, format!("{tool} 超时：{timeout_secs} 秒内没有完成")))
        } else if tool == "generate_cert" {
            if !self.certs.busy && self.certs.gen_seq > cert_seq {
                let (ok_flag, msg) = self
                    .certs
                    .status
                    .clone()
                    .unwrap_or((false, "证书生成没有返回结果".into()));
                Some(CommandResult {
                    id,
                    ok: ok_flag,
                    message: msg,
                    data: json!({ "selected": self.certs.selected }),
                })
            } else {
                None
            }
        } else if tool == "generate_kem" {
            if !self.certs.kem_busy {
                let (ok_flag, msg) = self
                    .certs
                    .kem_status
                    .clone()
                    .unwrap_or((false, "ML-KEM 生成没有返回结果".into()));
                if ok_flag {
                    let safe: String = self
                        .certs
                        .kem_name
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .collect();
                    let dir = crate::core::util::data_root().join("keys").join(&safe);
                    Some(CommandResult {
                        id,
                        ok: true,
                        message: msg,
                        data: json!({
                            "name": safe,
                            "algorithm": self.certs.kem_algo.label(),
                            "dir": dir.display().to_string(),
                        }),
                    })
                } else {
                    Some(fail(&id, msg))
                }
            } else {
                None
            }
        } else if tool == "snmp_query" {
            if !self.snmp_get.running {
                let mut ok_flag = self.snmp_get.ok;
                let mut message = self.snmp_get.summary.clone();
                let rows: Vec<Value> = self
                    .snmp_get
                    .rows
                    .iter()
                    .take(200)
                    .map(|r| {
                        json!({
                            "oid": r.oid,
                            "type": r.type_name,
                            "value": r.value,
                            "elapsedMs": r.elapsed_ms,
                            "note": r.note,
                        })
                    })
                    .collect();
                let mut data = json!({
                    "rows": rows,
                    "returned": self.snmp_get.rows.len(),
                    "requests": self.snmp_get.requests,
                    "elapsedMs": self.snmp_get.elapsed_ms,
                });
                if let Some(path) = &export_path {
                    let mut text = String::from("OID,类型,值,耗时(ms),备注\n");
                    for r in &self.snmp_get.rows {
                        text.push_str(&format!(
                            "\"{}\",\"{}\",\"{}\",{},\"{}\"\n",
                            crate::core::util::csv_escape(&r.oid),
                            crate::core::util::csv_escape(&r.type_name),
                            crate::core::util::csv_escape(&r.value),
                            r.elapsed_ms,
                            crate::core::util::csv_escape(&r.note)
                        ));
                    }
                    match write_new_file(std::path::Path::new(path), text.as_bytes()) {
                        Ok(_) => {
                            audit_export("snmp_query", std::path::Path::new(path));
                            data["exported"] = json!(path);
                        }
                        Err(e) => {
                            ok_flag = false;
                            message = format!("{message}；导出失败（{path}）：{e}");
                        }
                    }
                }
                Some(CommandResult {
                    id,
                    ok: ok_flag,
                    message,
                    data,
                })
            } else {
                None
            }
        } else if tool == "probe_tls" || tool == "probe_ssh" {
            if !self.probe.running {
                match self.probe.report.as_ref() {
                    Some(rep) => {
                        let verdict = if !rep.ok {
                            "无法判定".to_string()
                        } else if rep.verdict.compliant {
                            rep.verdict.conclusion.to_string()
                        } else {
                            format!("{}（{} 项差距）", rep.verdict.conclusion, rep.verdict.gaps.len())
                        };
                        let mut ok_flag = rep.ok;
                        let mut message = format!("{} · {}", rep.target, verdict);
                        let mut data = crate::probe::report_json(rep);
                        if let Some(path) = &export_path {
                            match write_new_file(std::path::Path::new(path), crate::probe::report_csv(rep).as_bytes()) {
                                Ok(_) => {
                                    audit_export(&tool, std::path::Path::new(path));
                                    data["exported"] = json!(path);
                                }
                                Err(e) => {
                                    ok_flag = false;
                                    message = format!("{message}；导出失败（{path}）：{e}");
                                }
                            }
                        }
                        Some(CommandResult {
                            id,
                            ok: ok_flag,
                            message,
                            data,
                        })
                    }
                    None => Some(fail(&id, self.probe.summary.clone())),
                }
            } else {
                None
            }
        } else {
            Some(fail(&id, format!("未知的异步命令：{tool}")))
        };

        if result.is_some() {
            self.mcp_pending = None;
        }
        result
    }

    // ------------------------------------------------------------------
    // 命令分发（同步命令在这里直接执行）
    // ------------------------------------------------------------------

    pub fn handle_command(&mut self, cmd: &bridge::Command) -> Option<CommandResult> {
        // 证书引擎后台探测进行中：不阻塞 UI 线程等待，直接让调用方稍后重试
        if matches!(
            cmd.tool.as_str(),
            "generate_cert" | "set_cert_engine" | "generate_kem" | "patch_config"
        ) && self.certs.engine_probing()
            && (cmd.tool != "patch_config"
                || cmd.args.get("section").and_then(Value::as_str) == Some("certs"))
        {
            return Some(fail(
                &cmd.id,
                "证书引擎正在后台探测，请 1~2 秒后重试。".into(),
            ));
        }
        let id = cmd.id.as_str();
        let args = &cmd.args;
        let result: Option<CommandResult> = match cmd.tool.as_str() {
            "start_syslog" => Some(self.cmd_start_syslog(id)),
            "stop_syslog" => Some(self.cmd_stop_syslog(id)),
            "start_snmp_agent" => Some(self.cmd_start_agent(id)),
            "stop_snmp_agent" => Some(self.cmd_stop_agent(id)),
            "start_snmp_trap" => Some(self.cmd_start_trap(id)),
            "stop_snmp_trap" => Some(self.cmd_stop_trap(id)),
            "start_kafka_produce" => Some(self.cmd_start_kafka(id)),
            "stop_kafka_produce" => Some(self.cmd_stop_kafka(id)),
            "start_kafka_consume" => Some(self.cmd_start_consume(id)),
            "stop_kafka_consume" => Some(self.cmd_stop_consume(id)),
            "clear_kafka_consume" => Some(self.cmd_clear_consume(id)),
            "delete_cert" => Some(self.cmd_delete_cert(id, args)),
            "export_cert" => Some(self.cmd_export_cert(id, args)),
            "generate_kem" if self.mcp_pending.is_some() => Some(fail(
                id,
                "界面正忙：正在等待上一项异步任务完成，请稍后重试（generate_kem）".into(),
            )),
            "generate_kem" => self.cmd_generate_kem(id, args),
            "set_cert_engine" => Some(self.cmd_set_cert_engine(id, args)),
            "export_logs" => Some(self.cmd_export_logs(id, args)),
            "patch_config" => Some(self.cmd_patch_config(id, args)),
            "random_oids" => Some(self.cmd_random_oids(id, args)),
            "import_oids" => Some(self.cmd_import_oids(id, args)),
            "export_oids" => Some(self.cmd_export_oids(id, args)),
            "upsert_oid" => Some(self.cmd_upsert_oid(id, args)),
            "delete_oid" => Some(self.cmd_delete_oid(id, args)),
            "clear_oids" => Some(self.cmd_clear_oids(id)),
            // 异步工具在等待上一项异步任务完成期间不接单（同步命令仍可正常执行，互不阻塞）
            "generate_cert" | "snmp_query" | "probe_tls" | "probe_ssh"
                if self.mcp_pending.is_some() =>
            {
                Some(fail(
                    id,
                    format!("界面正忙：正在等待上一项异步任务完成，请稍后重试（{}）", cmd.tool),
                ))
            }
            "generate_cert" => self.cmd_generate_cert(id, "generate_cert", args),
            "snmp_query" => self.cmd_snmp_query(id, "snmp_query", args),
            "probe_tls" => self.cmd_probe(id, "probe_tls", args),
            "probe_ssh" => self.cmd_probe(id, "probe_ssh", args),
            other => Some(fail(id, format!("未知命令：{other}"))),
        };
        result
    }

    // ------------------------------------------------------------------
    // 各操作
    // ------------------------------------------------------------------

    fn cmd_start_syslog(&mut self, id: &str) -> CommandResult {
        if self.running() {
            return ok(
                id,
                "Syslog 已在发送中（未重复启动）".into(),
                json!({ "running": true }),
            );
        }
        if let Err(e) = self.start_sending() {
            return fail(id, e);
        }
        let cfg = &self.syslog.cfg;
        let msg = format!(
            "Syslog 发送已启动 → {}:{}（{} 条/秒，{}）",
            cfg.target_ip,
            cfg.target_port,
            cfg.eps as u64,
            cfg.transport.label()
        );
        ok(id, msg, json!({ "running": true }))
    }

    fn cmd_stop_syslog(&mut self, id: &str) -> CommandResult {
        if !self.running() {
            return ok(
                id,
                "Syslog 未在发送".into(),
                json!({ "running": false, "sent": 0 }),
            );
        }
        let sent = self
            .syslog
            .handle
            .as_ref()
            .map(|h| h.stats.snapshot().sent)
            .unwrap_or(0);
        self.stop_sending();
        ok(
            id,
            format!("Syslog 发送已停止，本轮共发送 {sent} 条"),
            json!({ "running": false, "sent": sent }),
        )
    }

    fn cmd_start_agent(&mut self, id: &str) -> CommandResult {
        if self.agent.running() {
            return ok(
                id,
                "SNMP Agent 已在运行".into(),
                json!({ "running": true }),
            );
        }
        if let Err(e) = self.start_agent() {
            return fail(id, e);
        }
        let c = &self.agent.cfg;
        let msg = format!(
            "SNMP Agent 已启动：{}:{}（v{}，{} 条 MIB）",
            c.bind_ip,
            c.port,
            c.version,
            c.entries.len()
        );
        ok(id, msg, json!({ "running": true }))
    }

    fn cmd_stop_agent(&mut self, id: &str) -> CommandResult {
        if !self.agent.running() && self.agent.handle.is_none() {
            return ok(
                id,
                "SNMP Agent 未在运行".into(),
                json!({ "running": false, "sent": 0 }),
            );
        }
        let sent = self
            .agent
            .handle
            .as_ref()
            .map(|h| h.stats.snapshot().sent)
            .unwrap_or(0);
        self.stop_agent();
        ok(
            id,
            format!("SNMP Agent 已停止，本轮响应 {sent} 次"),
            json!({ "running": false, "sent": sent }),
        )
    }

    fn cmd_start_trap(&mut self, id: &str) -> CommandResult {
        if self.trap.running() {
            return ok(
                id,
                "SNMP Trap 已在发送中（未重复启动）".into(),
                json!({ "running": true }),
            );
        }
        if let Err(e) = self.start_trap() {
            return fail(id, e);
        }
        let c = &self.trap.cfg;
        let count = if c.count == 0 {
            "不限条数".to_string()
        } else {
            format!("共 {} 条", c.count)
        };
        let msg = format!(
            "SNMP Trap 已启动 → {}:{}（每 {}ms 一条，{}）",
            c.target_ip, c.target_port, c.interval_ms, count
        );
        ok(id, msg, json!({ "running": true }))
    }

    fn cmd_stop_trap(&mut self, id: &str) -> CommandResult {
        if !self.trap.running() && self.trap.handle.is_none() {
            return ok(
                id,
                "SNMP Trap 未在发送".into(),
                json!({ "running": false, "sent": 0 }),
            );
        }
        let sent = self
            .trap
            .handle
            .as_ref()
            .map(|h| h.stats.snapshot().sent)
            .unwrap_or(0);
        self.stop_trap();
        ok(
            id,
            format!("SNMP Trap 已停止，本轮共发送 {sent} 条"),
            json!({ "running": false, "sent": sent }),
        )
    }

    fn cmd_start_kafka(&mut self, id: &str) -> CommandResult {
        if self.kafka.running() {
            return ok(
                id,
                "Kafka 生产已在运行".into(),
                json!({ "running": true }),
            );
        }
        if let Err(e) = self.start_kafka() {
            return fail(id, e);
        }
        let c = &self.kafka.cfg;
        let msg = format!(
            "Kafka 生产已启动 → {} / {}（{} 条/秒）",
            c.brokers, c.topic, c.eps as u64
        );
        ok(id, msg, json!({ "running": true }))
    }

    fn cmd_stop_kafka(&mut self, id: &str) -> CommandResult {
        if !self.kafka.running() && self.kafka.handle.is_none() {
            return ok(
                id,
                "Kafka 生产未在运行".into(),
                json!({ "running": false, "sent": 0 }),
            );
        }
        let sent = self
            .kafka
            .handle
            .as_ref()
            .map(|h| h.stats.snapshot().sent)
            .unwrap_or(0);
        self.stop_kafka();
        ok(
            id,
            format!("Kafka 生产已停止，本轮共生产 {sent} 条"),
            json!({ "running": false, "sent": sent }),
        )
    }

    fn cmd_start_consume(&mut self, id: &str) -> CommandResult {
        if self.consume.running() {
            return ok(
                id,
                "Kafka 订阅已在运行".into(),
                json!({ "running": true }),
            );
        }
        if let Err(e) = self.start_consume() {
            return fail(id, e);
        }
        let c = &self.consume.cfg;
        ok(
            id,
            format!("Kafka 订阅已启动 → {} / {}", c.brokers, c.topic),
            json!({ "running": true }),
        )
    }

    fn cmd_stop_consume(&mut self, id: &str) -> CommandResult {
        if !self.consume.running() && self.consume.handle.is_none() {
            return ok(
                id,
                "Kafka 订阅未在运行".into(),
                json!({ "running": false, "total": 0 }),
            );
        }
        let total = self
            .consume
            .handle
            .as_ref()
            .map(|h| h.total.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(0);
        self.stop_consume();
        ok(
            id,
            format!("Kafka 订阅已停止，共收到 {total} 条"),
            json!({ "running": false, "total": total }),
        )
    }

    fn cmd_clear_consume(&mut self, id: &str) -> CommandResult {
        self.clear_consume();
        ok(
            id,
            "已清空 Kafka 订阅消息缓冲区".into(),
            json!({ "cleared": true }),
        )
    }

    fn cmd_set_cert_engine(
        &mut self,
        id: &str,
        args: &Value,
    ) -> CommandResult {
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        self.certs.ensure_engines();
        match path {
            Some(p) => {
                if let Err(e) = check_mcp_engine_path(p) {
                    return fail(id, e);
                }
                if let Err(e) = self.certs.apply_engine_path(p) {
                    return fail(id, e);
                }
                self.certs.manual = p.to_string();
            }
            None => self.certs.redetect(),
        }
        let file = crate::engine::CertFile::from_state(&self.certs);
        if let Err(e) = crate::core::config::save("certs", &file) {
            return fail(id, format!("保存证书配置失败：{e}"));
        }
        let selected = self.certs.engine_label();
        self.certs.status = Some((true, format!("当前生成引擎：{selected}")));
        let engines: Vec<Value> = self
            .certs
            .engines
            .iter()
            .map(|e| {
                json!({
                    "kind": e.kind.label(),
                    "version": e.version,
                    "path": e.path.display().to_string(),
                    "sm": crate::certs::engine::supports_sm(e),
                    "pqc": crate::certs::engine::supports_pqc(e),
                })
            })
            .collect();
        let msg = if path.is_some() {
            format!("已切换生成引擎：{selected}（已保存到 certs.json）")
        } else {
            format!("已重新探测引擎，当前：{selected}（已保存到 certs.json）")
        };
        bus().push(
            Level::Ok,
            "配置",
            format!("{msg}（来自 MCP set_cert_engine）"),
        );
        ok(
            id,
            msg,
            json!({
                "selected": selected,
                "enginePath": self.certs.current_engine_path(),
                "engines": engines,
                "saved": true,
            }),
        )
    }

    fn cmd_export_logs(&mut self, id: &str, args: &Value) -> CommandResult {
        let Some(path) = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return fail(id, "缺少 `path`".into());
        };
        let path = match safe_export_path(path, &["csv"], "日志导出") {
            Ok(p) => p.display().to_string(),
            Err(e) => return fail(id, e),
        };
        let level = args.get("level").and_then(Value::as_str).unwrap_or("all");
        let contains = args
            .get("contains")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_lowercase();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(300)
            .clamp(1, 1000) as usize;
        let rows: Vec<crate::core::logbus::LogItem> = bus()
            .snapshot()
            .into_iter()
            .rev()
            .filter(|item| match level {
                "info" => item.level == Level::Info,
                "ok" => item.level == Level::Ok,
                "warn" => item.level == Level::Warn,
                "error" => item.level == Level::Error,
                _ => true,
            })
            .filter(|item| {
                contains.is_empty()
                    || item.msg.to_lowercase().contains(&contains)
                    || item.source.to_lowercase().contains(&contains)
                    || item.ts.contains(&contains)
            })
            .take(limit)
            .collect();
        if rows.is_empty() {
            return fail(id, "当前筛选条件下没有日志".into());
        }
        let mut text = String::from("\u{feff}时间,级别,来源,消息\n");
        for r in &rows {
            text.push_str(&format!(
                "\"{}\",\"{}\",\"{}\",\"{}\"\n",
                crate::core::util::csv_escape(&r.ts),
                r.level.tag(),
                crate::core::util::csv_escape(&r.source),
                crate::core::util::csv_escape(&r.msg)
            ));
        }
        if let Err(e) = write_new_file(std::path::Path::new(&path), text.as_bytes()) {
            return fail(id, format!("导出失败（{path}）：{e}"));
        }
        audit_export("export_logs", std::path::Path::new(&path));
        let n = rows.len();
        let msg = format!("已导出 {n} 条日志到 {path}");
        ok(id, msg, json!({ "exported": path, "rows": n }))
    }

    fn cmd_delete_cert(&mut self, id: &str, args: &Value) -> CommandResult {
        let Some(cid) = args
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return fail(id, "缺少 `id`".into());
        };
        if !self.certs.store.entries.iter().any(|e| e.id == cid) {
            return fail(id, format!("证书库里没有 id={cid} 的证书"));
        }
        self.certs.store.remove(cid);
        if self.certs.selected.as_deref() == Some(cid) {
            self.certs.selected = None;
        }
        bus().push(
            Level::Warn,
            "证书",
            format!("已删除证书 {cid}（来自 MCP）"),
        );
        ok(id, format!("已删除证书 {cid}"), json!({ "id": cid }))
    }

    fn cmd_patch_config(&mut self, id: &str, args: &Value) -> CommandResult {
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
                next.host = host;
                match crate::core::config::save("probe", &next) {
                    Ok(_) => {
                        self.probe.tab = next.tab;
                        self.probe.host = next.host;
                        self.probe.port = next.port;
                        self.probe.sni = next.sni;
                        self.probe.timeout_ms = next.timeout_ms;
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

    fn cmd_generate_cert(
        &mut self,
        id: &str,
        tool: &str,
        args: &Value,
    ) -> Option<CommandResult> {
        use crate::certs::gen::{Digest, P12Cipher, SymAlgo};
        if self.certs.busy {
            return Some(fail(id, "已有证书生成任务在进行中，请稍后再试".into()));
        }
        let Some(name) = args
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Some(fail(id, "缺少 `name`".into()));
        };
        let name = name.to_string();
        if let Some(algo) = args.get("algo").and_then(Value::as_str) {
            if let Err(e) = apply_cert_algo(&mut self.certs, algo) {
                return Some(fail(id, e));
            }
        }
        // 与界面选中算法时一致：后量子算法自动切到支持 PQC 的引擎
        self.certs.ensure_engines();
        if self.certs.kind.is_pqc() && !self.certs.engine_supports_pqc() {
            if let Some(i) = self
                .certs
                .engines
                .iter()
                .position(crate::certs::engine::supports_pqc)
            {
                self.certs.engine_idx = i + 1;
            }
        }
        self.certs.gen.name = name;
        for (key, slot) in [
            ("cn", &mut self.certs.gen.cn),
            ("org", &mut self.certs.gen.org),
            ("ou", &mut self.certs.gen.ou),
            ("country", &mut self.certs.gen.country),
            ("state", &mut self.certs.gen.state),
            ("locality", &mut self.certs.gen.locality),
            ("sanDns", &mut self.certs.gen.san_dns),
            ("sanIp", &mut self.certs.gen.san_ip),
        ] {
            if let Some(v) = args.get(key).and_then(Value::as_str) {
                *slot = v.to_string();
            }
        }
        if let Some(v) = args.get("days").and_then(Value::as_u64) {
            self.certs.gen.days = v as u32;
        }
        if let Some(v) = args.get("isCa").and_then(Value::as_bool) {
            self.certs.gen.is_ca = v;
        }
        if let Some(v) = args.get("digest").and_then(Value::as_str) {
            self.certs.digest = match v {
                "sha256" => Digest::Sha256,
                "sha384" => Digest::Sha384,
                "sha512" => Digest::Sha512,
                other => return Some(fail(id, format!("未知的 digest：{other}"))),
            };
        }
        if let Some(v) = args.get("bits").and_then(Value::as_u64) {
            self.certs.bits = v as u32;
        }
        if let Some(v) = args.get("symAlgo").and_then(Value::as_str) {
            self.certs.gen.sym_algo = match v {
                "none" => None,
                "aes128" => Some(SymAlgo::Aes128),
                "aes192" => Some(SymAlgo::Aes192),
                "aes256" => Some(SymAlgo::Aes256),
                "sm4" => Some(SymAlgo::Sm4),
                other => return Some(fail(id, format!("未知的 symAlgo：{other}"))),
            };
        }
        if let Some(v) = args.get("embedSym").and_then(Value::as_bool) {
            self.certs.gen.embed_sym = v;
        }
        if let Some(v) = args.get("exportP12").and_then(Value::as_bool) {
            self.certs.gen.export_p12 = v;
        }
        if let Some(v) = args.get("p12Cipher").and_then(Value::as_str) {
            self.certs.gen.p12_cipher = match v {
                "aes128" => P12Cipher::Aes128,
                "aes256" => P12Cipher::Aes256,
                "sm4" => P12Cipher::Sm4,
                other => return Some(fail(id, format!("未知的 p12Cipher：{other}"))),
            };
        }
        if let Some(v) = args.get("p12Password").and_then(Value::as_str) {
            self.certs.gen.p12_password = v.to_string();
        }
        if let Some(v) = args.get("dualCert").and_then(Value::as_bool) {
            self.certs.gen.dual_cert = v;
        }
        // 引擎路径：auto（或空）恢复自动选择；否则与界面「使用此路径」相同
        if let Some(v) = args.get("enginePath").and_then(Value::as_str) {
            let v = v.trim();
            if v.is_empty() || v.eq_ignore_ascii_case("auto") {
                self.certs.engine_idx = 0;
            } else {
                if let Err(e) = check_mcp_engine_path(v) {
                    return Some(fail(id, e));
                }
                self.certs.manual = v.to_string();
                self.certs.adopt_manual();
                let picked = if self.certs.engine_idx == 0 {
                    None
                } else {
                    self.certs.engines.get(self.certs.engine_idx - 1)
                };
                if picked.map(|e| e.path != std::path::Path::new(v)).unwrap_or(true) {
                    return Some(fail(
                        id,
                        format!("该路径不是可用的 Tongsuo / OpenSSL：{v}"),
                    ));
                }
                self.certs.status = None;
            }
        }
        self.certs.ensure_engines();
        let seq0 = self.certs.gen_seq;
        self.generate_cert();
        if self.certs.busy && self.certs.gen_seq > seq0 {
            self.mcp_pending = Some(PendingOp {
                id: id.to_string(),
                tool: tool.to_string(),
                deadline: Instant::now() + Duration::from_secs(150),
                timeout_secs: 150,
                cert_seq: seq0,
                export_path: None,
            });
            None
        } else {
            // 立即失败：没有可用引擎等
            let (ok_flag, msg) = self
                .certs
                .status
                .clone()
                .unwrap_or((false, "证书生成未启动".into()));
            Some(CommandResult {
                id: id.to_string(),
                ok: ok_flag,
                message: msg,
                data: json!({ "selected": self.certs.selected }),
            })
        }
    }

    fn cmd_probe(
        &mut self,
        id: &str,
        tool: &str,
        args: &Value,
    ) -> Option<CommandResult> {
        if self.probe.running {
            return Some(fail(id, "已有探测任务在进行中，请稍后再试".into()));
        }
        let Some(host) = args
            .get("host")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Some(fail(id, "缺少 `host`".into()));
        };
        let is_ssh = tool == "probe_ssh";
        let default_port: u64 = if is_ssh { 22 } else { 443 };
        let port = args.get("port").and_then(Value::as_u64).unwrap_or(default_port);
        if !(1..=65535).contains(&port) {
            return Some(fail(id, "`port` 超出范围".into()));
        }
        let timeout = args
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(2500)
            .clamp(200, 30000);
        self.probe.tab = if is_ssh { 1 } else { 0 };
        self.probe.host = host.to_string();
        self.probe.port = port as u16;
        self.probe.sni = args
            .get("sni")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let export_path = match args
            .get("exportPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match safe_export_path(raw, &["csv"], "探测报告导出") {
                Ok(p) => Some(p.display().to_string()),
                Err(e) => return Some(fail(id, e)),
            },
            None => None,
        };
        self.probe.timeout_ms = timeout;
        self.start_probe();
        self.mcp_pending = Some(PendingOp {
            id: id.to_string(),
            tool: tool.to_string(),
            deadline: Instant::now() + Duration::from_secs(60),
            timeout_secs: 60,
            cert_seq: 0,
            export_path,
        });
        None
    }

    fn cmd_snmp_query(
        &mut self,
        id: &str,
        tool: &str,
        args: &Value,
    ) -> Option<CommandResult> {
        if self.snmp_get.running {
            return Some(fail(id, "已有 SNMP 查询在进行中，请稍后再试".into()));
        }
        let Some(oid) = args
            .get("oid")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Some(fail(id, "缺少 `oid`".into()));
        };
        let oid = oid.to_string();
        let op = match args.get("op").and_then(Value::as_str).unwrap_or("get") {
            "get" => QueryOp::Get,
            "getnext" => QueryOp::GetNext,
            "walk" => QueryOp::Walk,
            other => return Some(fail(id, format!("未知的 op：{other}"))),
        };
        if let Some(ip) = args.get("targetIp").and_then(Value::as_str) {
            self.snmp_get.cfg.target_ip = ip.to_string();
        }
        if let Some(port) = args.get("targetPort").and_then(Value::as_u64) {
            if (1..=65535).contains(&port) {
                self.snmp_get.cfg.target_port = port as u16;
            } else {
                return Some(fail(id, "`targetPort` 超出范围".into()));
            }
        }
        if let Some(c) = args.get("community").and_then(Value::as_str) {
            self.snmp_get.cfg.community = c.to_string();
        }
        if let Some(v) = args.get("version").and_then(Value::as_u64) {
            if (1..=3).contains(&v) {
                self.snmp_get.cfg.version = v as u8;
            } else {
                return Some(fail(id, "`version` 只能是 1 / 2 / 3".into()));
            }
        }
        if let Some(v) = args.get("timeoutMs").and_then(Value::as_u64) {
            self.snmp_get.cfg.timeout_ms = v;
        }
        if let Some(v) = args.get("retries").and_then(Value::as_u64) {
            self.snmp_get.cfg.retries = v as u32;
        }
        if let Some(v) = args.get("maxRows").and_then(Value::as_u64) {
            self.snmp_get.cfg.max_rows = v as usize;
        }
        if let Some(v3) = args.get("v3").and_then(Value::as_object) {
            use crate::snmp::usm::{AuthProto, PrivProto};
            let entry = self.snmp_get.cfg.v3.get_or_insert_with(Default::default);
            if let Some(v) = v3.get("user").and_then(Value::as_str) {
                entry.user = v.to_string();
            }
            if let Some(v) = v3.get("authProto").and_then(Value::as_str) {
                entry.auth_proto = match v {
                    "md5" => AuthProto::Md5,
                    "sha1" => AuthProto::Sha1,
                    "sha224" => AuthProto::Sha224,
                    "sha256" => AuthProto::Sha256,
                    "sha384" => AuthProto::Sha384,
                    "sha512" => AuthProto::Sha512,
                    other => return Some(fail(id, format!("未知的 authProto：{other}"))),
                };
            }
            if let Some(v) = v3.get("authPass").and_then(Value::as_str) {
                entry.auth_pass = v.to_string();
            }
            if let Some(v) = v3.get("privProto").and_then(Value::as_str) {
                entry.priv_proto = match v {
                    "none" => PrivProto::None,
                    "des" => PrivProto::Des,
                    "aes128" => PrivProto::Aes128,
                    "aes192" => PrivProto::Aes192,
                    "aes256" => PrivProto::Aes256,
                    other => return Some(fail(id, format!("未知的 privProto：{other}"))),
                };
            }
            if let Some(v) = v3.get("privPass").and_then(Value::as_str) {
                entry.priv_pass = v.to_string();
            }
            if let Some(v) = v3.get("contextName").and_then(Value::as_str) {
                entry.context_name = v.to_string();
            }
        }
        let export_path = match args
            .get("exportPath")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match safe_export_path(raw, &["csv"], "查询结果导出") {
                Ok(p) => Some(p.display().to_string()),
                Err(e) => return Some(fail(id, e)),
            },
            None => None,
        };
        self.snmp_get.op = op;
        self.snmp_get.oid_text = oid;
        // 等待时长按「单次超时 × (重试+1) + 余量」计算，合法的大超时配置不再必然误报超时
        let wait_ms = self
            .snmp_get
            .cfg
            .timeout_ms
            .saturating_mul(self.snmp_get.cfg.retries as u64 + 1);
        let timeout_secs = ((wait_ms / 1000) + 8).clamp(15, 240);
        self.run_query();
        self.mcp_pending = Some(PendingOp {
            id: id.to_string(),
            tool: tool.to_string(),
            deadline: Instant::now() + Duration::from_secs(timeout_secs),
            timeout_secs,
            cert_seq: 0,
            export_path,
        });
        None
    }

    // ------------------------------------------------------------------
    // 证书导出 / ML-KEM
    // ------------------------------------------------------------------

    /// 导出证书到指定 .crt 路径（同目录同名写出 .key / .p12），与界面每行的导出按钮一致
    fn cmd_export_cert(&mut self, id: &str, args: &Value) -> CommandResult {
        let Some(cid) = args
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return fail(id, "缺少 `id`".into());
        };
        let Some(path) = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return fail(id, "缺少 `path`".into());
        };
        if cid.contains('/') || cid.contains('\\') || cid.contains("..") {
            return fail(id, format!("非法的证书 id：{cid}"));
        }
        if !self.certs.store.entries.iter().any(|e| e.id == cid) {
            return fail(id, format!("证书库里没有 id={cid} 的证书"));
        }
        let path = match safe_export_path(path, &["crt", "pem", "cer"], "证书导出") {
            Ok(p) => p.display().to_string(),
            Err(e) => return fail(id, e),
        };
        let dir = crate::core::util::certs_dir();
        let dst = std::path::PathBuf::from(&path);
        let mut done: Vec<std::path::PathBuf> = Vec::new();
        let src_crt = dir.join(format!("{cid}.crt"));
        // 允许导出的文件集合：证书本体 + 同名私钥/容器（若存在）；任何一个目标已存在都拒绝覆盖
        let mut plan: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        if src_crt.is_file() {
            plan.push((src_crt.clone(), dst.clone()));
        }
        for (ext, name) in [("key", format!("{cid}.key")), ("p12", format!("{cid}.p12"))] {
            let sp = dir.join(&name);
            if sp.is_file() {
                plan.push((sp, dst.with_extension(ext)));
            }
        }
        if plan.is_empty() {
            return fail(id, format!("找不到 {cid} 的证书文件"));
        }
        for (_, p) in &plan {
            if let Err(e) = reject_tricky_path(&p.to_string_lossy(), "证书导出") {
                return fail(id, e);
            }
            if p.exists() {
                return fail(
                    id,
                    format!(
                        "导出失败（{}）：目标文件已存在，拒绝覆盖（请换文件名或先删除旧文件）",
                        p.display()
                    ),
                );
            }
        }
        for (src, out) in &plan {
            if let Err(e) = copy_new_file(src, out) {
                for p in &done {
                    let _ = std::fs::remove_file(p);
                }
                return fail(id, format!("写入失败（{}）：{e}", out.display()));
            }
            done.push(out.clone());
        }
        let done: Vec<String> = done.iter().map(|p| p.display().to_string()).collect();
        audit_export("export_cert", &dst);
        let msg = format!("已导出 {} 个文件：{}", done.len(), done.join("、"));
        self.certs.status = Some((true, msg.clone()));
        ok(
            id,
            msg,
            json!({ "id": cid, "files": done }),
        )
    }

    /// 生成一对 ML-KEM 密钥并自检（对应证书页「PQC 密钥交换（ML-KEM）」）
    fn cmd_generate_kem(
        &mut self,
        id: &str,
        args: &Value,
    ) -> Option<CommandResult> {
        use crate::certs::kem::KemAlgo;
        let Some(name) = args
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Some(fail(id, "缺少 `name`".into()));
        };
        let algo = match args.get("algo").and_then(Value::as_str).unwrap_or("ml-kem-768") {
            "ml-kem-512" => KemAlgo::MlKem512,
            "ml-kem-768" => KemAlgo::MlKem768,
            "ml-kem-1024" => KemAlgo::MlKem1024,
            other => return Some(fail(id, format!("未知的 algo：{other}"))),
        };
        let safe: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        if safe.is_empty() {
            return Some(fail(id, "`name` 只能包含字母、数字、- 和 _".into()));
        }
        self.certs.ensure_engines();
        if self.certs.kem_busy {
            return Some(fail(id, "ML-KEM 生成任务正在进行中，请稍后再试".into()));
        }
        self.certs.kem_name = name.to_string();
        self.certs.kem_algo = algo;
        self.generate_kem();
        if self.certs.kem_busy {
            self.mcp_pending = Some(PendingOp {
                id: id.to_string(),
                tool: "generate_kem".to_string(),
                deadline: Instant::now() + Duration::from_secs(30),
                timeout_secs: 30,
                cert_seq: 0,
                export_path: None,
            });
            None
        } else {
            let (ok_flag, msg) = self
                .certs
                .kem_status
                .clone()
                .unwrap_or((false, "ML-KEM 生成没有返回结果".into()));
            if ok_flag {
                let dir = crate::core::util::data_root().join("keys").join(&safe);
                Some(ok(
                    id,
                    msg,
                    json!({ "name": safe, "algorithm": algo.label(), "dir": dir.display().to_string() }),
                ))
            } else {
                Some(fail(id, msg))
            }
        }
    }

    // ------------------------------------------------------------------
    // SNMP Agent 的 OID 条目（对应 Agent 页按钮）
    // ------------------------------------------------------------------

    fn cmd_random_oids(&mut self, id: &str, args: &Value) -> CommandResult {
        use crate::snmp::oidgen::{ValueKind, ValueMode};
        let parse_kind = |s: &str| -> Option<ValueKind> {
            Some(match s {
                "integer" => ValueKind::Integer,
                "octetstring" => ValueKind::OctetString,
                "counter32" => ValueKind::Counter32,
                "gauge32" => ValueKind::Gauge32,
                "timeticks" => ValueKind::TimeTicks,
                "ipaddress" => ValueKind::IpAddress,
                "oid" => ValueKind::Oid,
                "counter64" => ValueKind::Counter64,
                _ => return None,
            })
        };
        let parse_mode = |s: &str| -> Option<ValueMode> {
            Some(match s {
                "fixed" => ValueMode::Fixed,
                "random" => ValueMode::Random,
                _ => return None,
            })
        };
        // 参数写入界面状态（未传的沿用当前设置），与界面输入框同一份 rand
        if let Some(v) = args.get("prefix").and_then(Value::as_str) {
            self.agent.rand.prefix = v.to_string();
        }
        if let Some(v) = args.get("count").and_then(Value::as_u64) {
            self.agent.rand.count = v as usize;
        }
        if let Some(v) = args.get("depthMin").and_then(Value::as_u64) {
            self.agent.rand.depth_min = v as usize;
        }
        if let Some(v) = args.get("depthMax").and_then(Value::as_u64) {
            self.agent.rand.depth_max = v as usize;
        }
        if let Some(v) = args.get("sequential").and_then(Value::as_bool) {
            self.agent.rand.sequential_index = v;
        }
        if let Some(v) = args.get("kind").and_then(Value::as_str) {
            match parse_kind(v) {
                Some(k) => self.agent.rand.kind = k,
                None => return fail(id, format!("未知的 kind：{v}")),
            }
        }
        if let Some(v) = args.get("mode").and_then(Value::as_str) {
            match parse_mode(v) {
                Some(m) => self.agent.rand.mode = m,
                None => return fail(id, format!("未知的 mode：{v}")),
            }
        }
        if let Some(v) = args.get("min").and_then(Value::as_str) {
            self.agent.rand.min = v.to_string();
        }
        if let Some(v) = args.get("max").and_then(Value::as_str) {
            self.agent.rand.max = v.to_string();
        }
        let replace = args
            .get("replace")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let generated = self.agent.rand.generate();
        let n = generated.len();
        // 先在副本上校验（条数 / OID 合法 / min、max 长度）后再写回状态并落盘
        let next_entries = if replace {
            generated
        } else {
            let mut v = self.agent.cfg.entries.clone();
            v.extend(generated);
            v
        };
        if let Err(e) = crate::engine::validate_agent_entries(&next_entries) {
            return fail(id, format!("配置字段不合法：{e}"));
        }
        self.agent.cfg.entries = next_entries;
        let total = self.agent.cfg.entries.len();
        if let Err(e) = crate::core::config::save("snmp_agent", &self.agent.cfg) {
            return fail(id, format!("保存失败：{e}"));
        }
        let msg = format!(
            "已随机生成 {n} 条 OID 条目（{}），当前共 {total} 条",
            if replace { "替换" } else { "追加" }
        );
        self.agent.msg = Some((true, msg.clone()));
        ok(
            id,
            msg,
            json!({ "generated": n, "total": total, "replace": replace }),
        )
    }

    fn cmd_import_oids(&mut self, id: &str, args: &Value) -> CommandResult {
        use crate::snmp::oidgen::{default_mib, OidEntry};
        let mib = args.get("mib").and_then(Value::as_bool).unwrap_or(false);
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if mib && path.is_some() {
            return fail(id, "`mib` 与 `path` 只能二选一".into());
        }
        if !mib && path.is_none() {
            return fail(id, "缺少 `path`（或传 mib=true 载入标准 MIB）".into());
        }
        let (entries, source) = if mib {
            (default_mib(), "标准 MIB".to_string())
        } else {
            let p = path.unwrap();
            // 只允许导入 .json 且不超过 16 MiB 的文件（对应界面「导入 JSON」）
            let ext_ok = std::path::Path::new(p)
                .extension()
                .map(|e| e.eq_ignore_ascii_case("json"))
                .unwrap_or(false);
            if !ext_ok {
                return fail(id, "`path` 必须指向 .json 文件（OidEntry 数组）".into());
            }
            // 先读后判（最多读 16 MiB + 1 字节）：避免 stat 与读取之间的 TOCTOU 绕过大小限制
            let text = {
                use std::io::Read;
                let f = match std::fs::File::open(p) {
                    Ok(f) => f,
                    Err(e) => return fail(id, format!("读取失败（{p}）：{e}")),
                };
                let mut buf = Vec::new();
                if let Err(e) = f.take(16 * 1024 * 1024 + 1).read_to_end(&mut buf) {
                    return fail(id, format!("读取失败（{p}）：{e}"));
                }
                if buf.len() as u64 > 16 * 1024 * 1024 {
                    return fail(id, "OID 文件过大（超过 16 MiB）".into());
                }
                match String::from_utf8(buf) {
                    Ok(t) => t,
                    Err(_) => return fail(id, "导入失败：文件不是有效的 UTF-8 文本".into()),
                }
            };
            match serde_json::from_str::<Vec<OidEntry>>(&text) {
                Ok(v) => (v, p.to_string()),
                Err(e) => return fail(id, format!("导入失败：不是有效的 OID 列表（{e}）")),
            }
        };
        if let Err(e) = crate::engine::validate_agent_entries(&entries) {
            return fail(id, format!("导入失败：{e}"));
        }
        let n = entries.len();
        self.agent.cfg.entries = entries;
        if let Err(e) = crate::core::config::save("snmp_agent", &self.agent.cfg) {
            return fail(id, format!("保存失败：{e}"));
        }
        let msg = format!("已导入 {n} 条 OID 条目（{source}）");
        self.agent.msg = Some((true, msg.clone()));
        ok(id, msg, json!({ "count": n, "source": source }))
    }

    fn cmd_export_oids(&mut self, id: &str, args: &Value) -> CommandResult {
        let Some(path) = args
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return fail(id, "缺少 `path`".into());
        };
        let path = match safe_export_path(path, &["json"], "OID 导出") {
            Ok(p) => p.display().to_string(),
            Err(e) => return fail(id, e),
        };
        let text = match serde_json::to_string_pretty(&self.agent.cfg.entries) {
            Ok(t) => t,
            Err(e) => return fail(id, format!("序列化失败：{e}")),
        };
        if let Err(e) = write_new_file(std::path::Path::new(&path), text.as_bytes()) {
            return fail(id, format!("写入失败（{path}）：{e}"));
        }
        audit_export("export_oids", std::path::Path::new(&path));
        let n = self.agent.cfg.entries.len();
        let msg = format!("已导出 {n} 条 OID 条目到 {path}");
        self.agent.msg = Some((true, msg.clone()));
        ok(id, msg, json!({ "count": n, "path": path }))
    }

    fn cmd_upsert_oid(&mut self, id: &str, args: &Value) -> CommandResult {
        use crate::snmp::oidgen::{OidEntry, ValueKind, ValueMode};
        let parse_kind = |s: &str| -> Option<ValueKind> {
            Some(match s {
                "integer" => ValueKind::Integer,
                "octetstring" => ValueKind::OctetString,
                "counter32" => ValueKind::Counter32,
                "gauge32" => ValueKind::Gauge32,
                "timeticks" => ValueKind::TimeTicks,
                "ipaddress" => ValueKind::IpAddress,
                "oid" => ValueKind::Oid,
                "counter64" => ValueKind::Counter64,
                _ => return None,
            })
        };
        let parse_mode = |s: &str| -> Option<ValueMode> {
            Some(match s {
                "fixed" => ValueMode::Fixed,
                "random" => ValueMode::Random,
                _ => return None,
            })
        };
        let index = args.get("index").and_then(Value::as_u64).map(|v| v as usize);
        let oid = args
            .get("oid")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let kind = match args.get("kind").and_then(Value::as_str) {
            Some(v) => match parse_kind(v) {
                Some(k) => Some(k),
                None => return fail(id, format!("未知的 kind：{v}")),
            },
            None => None,
        };
        let mode = match args.get("mode").and_then(Value::as_str) {
            Some(v) => match parse_mode(v) {
                Some(m) => Some(m),
                None => return fail(id, format!("未知的 mode：{v}")),
            },
            None => None,
        };
        let min = args.get("min").and_then(Value::as_str);
        let max = args.get("max").and_then(Value::as_str);
        let backup_entries = self.agent.cfg.entries.clone();

        let final_index;
        let entry_value;
        match index {
            Some(i) => {
                let len = self.agent.cfg.entries.len();
                let Some(e) = self.agent.cfg.entries.get_mut(i) else {
                    return fail(id, format!("index {i} 超出范围（当前 {len} 条）"));
                };
                if let Some(v) = oid {
                    e.oid = v.to_string();
                }
                if let Some(k) = kind {
                    e.kind = k;
                }
                if let Some(m) = mode {
                    e.mode = m;
                }
                if let Some(v) = min {
                    e.min = v.to_string();
                }
                if let Some(v) = max {
                    e.max = v.to_string();
                }
                final_index = i;
                entry_value = serde_json::to_value(&*e).unwrap_or(Value::Null);
            }
            None => {
                let Some(oid) = oid else {
                    return fail(id, "新增条目时必须提供 `oid`".into());
                };
                let e = OidEntry::new(
                    oid,
                    kind.unwrap_or(ValueKind::Integer),
                    mode.unwrap_or(ValueMode::Random),
                    min.unwrap_or("0"),
                    max.unwrap_or("100"),
                );
                final_index = self.agent.cfg.entries.len();
                entry_value = serde_json::to_value(&e).unwrap_or(Value::Null);
                self.agent.cfg.entries.push(e);
            }
        }
        if let Err(e) = crate::engine::validate_agent_entries(&self.agent.cfg.entries) {
            self.agent.cfg.entries = backup_entries;
            return fail(id, format!("配置字段不合法：{e}"));
        }
        if let Err(e) = crate::core::config::save("snmp_agent", &self.agent.cfg) {
            return fail(id, format!("保存失败：{e}"));
        }
        let total = self.agent.cfg.entries.len();
        let msg = format!("OID 条目已保存（第 {} 条，当前共 {total} 条）", final_index + 1);
        self.agent.msg = Some((true, msg.clone()));
        ok(
            id,
            msg,
            json!({ "index": final_index, "total": total, "entry": entry_value }),
        )
    }

    fn cmd_delete_oid(&mut self, id: &str, args: &Value) -> CommandResult {
        let index = args.get("index").and_then(Value::as_u64).map(|v| v as usize);
        let oid = args
            .get("oid")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let pos = match (index, oid) {
            (Some(i), _) => {
                if i < self.agent.cfg.entries.len() {
                    i
                } else {
                    return fail(
                        id,
                        format!(
                            "index {i} 超出范围（当前 {} 条）",
                            self.agent.cfg.entries.len()
                        ),
                    );
                }
            }
            (None, Some(o)) => match self.agent.cfg.entries.iter().position(|e| e.oid == o) {
                Some(i) => i,
                None => return fail(id, format!("没有 oid={o} 的条目")),
            },
            (None, None) => return fail(id, "缺少 `index` 或 `oid`".into()),
        };
        let removed = self.agent.cfg.entries.remove(pos);
        if let Err(e) = crate::core::config::save("snmp_agent", &self.agent.cfg) {
            return fail(id, format!("保存失败：{e}"));
        }
        let total = self.agent.cfg.entries.len();
        let msg = format!("已删除 OID 条目 {}（当前共 {total} 条）", removed.oid);
        self.agent.msg = Some((true, msg.clone()));
        ok(
            id,
            msg,
            json!({
                "index": pos,
                "total": total,
                "removed": serde_json::to_value(&removed).unwrap_or(Value::Null),
            }),
        )
    }

    fn cmd_clear_oids(&mut self, id: &str) -> CommandResult {
        let n = self.agent.cfg.entries.len();
        self.agent.cfg.entries.clear();
        if let Err(e) = crate::core::config::save("snmp_agent", &self.agent.cfg) {
            return fail(id, format!("保存失败：{e}"));
        }
        let msg = format!("已清空 {n} 条 OID 条目");
        self.agent.msg = Some((true, msg.clone()));
        ok(id, msg, json!({ "removed": n }))
    }
}

