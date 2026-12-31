//! 运行时启停、证书引擎、日志导出与证书删除/导出命令。

use serde_json::{json, Value};

use super::super::paths::*;
use super::super::Engine;
use super::{fail, ok};
use crate::core::logbus::{bus, Level};
use crate::core::mcp::bridge::CommandResult;

impl Engine {
    pub(super) fn cmd_start_syslog(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_stop_syslog(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_start_agent(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_stop_agent(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_start_trap(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_stop_trap(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_start_kafka(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_stop_kafka(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_start_consume(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_stop_consume(&mut self, id: &str) -> CommandResult {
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

    pub(super) fn cmd_clear_consume(&mut self, id: &str) -> CommandResult {
        self.clear_consume();
        ok(
            id,
            "已清空 Kafka 订阅消息缓冲区".into(),
            json!({ "cleared": true }),
        )
    }

    pub(super) fn cmd_set_cert_engine(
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

    pub(super) fn cmd_export_logs(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_delete_cert(&mut self, id: &str, args: &Value) -> CommandResult {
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

    /// 导出证书到指定 .crt 路径（同目录同名写出 .key / .p12），与界面每行的导出按钮一致
    pub(super) fn cmd_export_cert(&mut self, id: &str, args: &Value) -> CommandResult {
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
}
