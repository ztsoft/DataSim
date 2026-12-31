//! Engine 的 MCP / 命令执行层（自 mcp_host.rs 的 `impl App` 迁入）：
//! `handle_command` 分发单条命令（同步命令直接执行、异步命令登记 `PendingOp`），
//! `poll_pending_op` 回收异步结果（由 `Engine::tick` 调用）。
//! 不再自己写回文件桥 / 触发重绘：GUI 的 `App::poll_mcp_host` 负责把返回值写回 `mcp_result.json`，
//! Linux 无头版（REST / local）直接把返回值回给调用方。

use std::time::Instant;

use serde_json::{json, Value};

use super::paths::*;
use super::Engine;
use crate::core::logbus::{bus, Level};
use crate::core::mcp::bridge::{self, CommandResult};
use crate::core::settings::{self, AccessRecord};


mod config;
mod oid;
mod ops;
mod tasks;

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


    // 各操作（cmd_*）按职责分布在 config / oid / ops / tasks 子模块中。
}
