//! SNMP Agent 的 OID 条目命令（random / import / export / upsert / delete / clear）。

use serde_json::{json, Value};

use super::super::paths::*;
use super::super::Engine;
use super::{fail, ok};
use crate::core::mcp::bridge::CommandResult;

impl Engine {
    pub(super) fn cmd_random_oids(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_import_oids(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_export_oids(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_upsert_oid(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_delete_oid(&mut self, id: &str, args: &Value) -> CommandResult {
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

    pub(super) fn cmd_clear_oids(&mut self, id: &str) -> CommandResult {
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
