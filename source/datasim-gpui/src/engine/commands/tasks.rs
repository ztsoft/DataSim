//! 证书生成算法选择与异步任务命令（generate_cert / probe_tls / probe_ssh / snmp_query / generate_kem）。

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::super::paths::*;
use super::super::types::*;
use super::super::Engine;
use super::{fail, ok};
use crate::core::mcp::bridge::CommandResult;
use crate::snmp::client::QueryOp;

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
    pub(super) fn cmd_generate_cert(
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

    pub(super) fn cmd_probe(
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
        // mode / concurrency：严格校验（非法值直接报错）；缺省用默认 full + 32。
        // SSH 为单连接探测，两项仍接受校验但不影响 SSH 行为与结果。
        let mode = match args.get("mode") {
            None | Some(Value::Null) => crate::probe::ProbeMode::Full,
            Some(Value::String(s)) => match crate::probe::ProbeMode::parse(s.trim()) {
                Some(m) => m,
                None => return Some(fail(id, "mode 只能是 full 或 standard".into())),
            },
            Some(_) => return Some(fail(id, "mode 必须是字符串 full 或 standard".into())),
        };
        let concurrency = match args.get("concurrency") {
            None | Some(Value::Null) => crate::probe::DEFAULT_CONCURRENCY,
            Some(v) => match v.as_u64() {
                Some(n) if (1..=crate::probe::MAX_CONCURRENCY as u64).contains(&n) => n as usize,
                _ => {
                    return Some(fail(
                        id,
                        format!(
                            "concurrency 必须是 1–{} 的整数",
                            crate::probe::MAX_CONCURRENCY
                        ),
                    ))
                }
            },
        };
        self.probe.mode = mode;
        self.probe.concurrency = concurrency;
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

    pub(super) fn cmd_snmp_query(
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

    /// 生成一对 ML-KEM 密钥并自检（对应证书页「PQC 密钥交换（ML-KEM）」）
    pub(super) fn cmd_generate_kem(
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
}
