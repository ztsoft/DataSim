//! 运行态数据类型与状态（自 state.rs / mcp_host.rs / page_ai.rs 迁入）：
//! 各业务运行态（syslog / agent / snmp_get / probe / trap / kafka / consume / certs / ai）
//! 与其配置校验函数。不依赖 UI（gpui），Windows GUI 与 Linux 无头版共用。

use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::certs::engine::{self, EngineInfo};
use crate::certs::gen::{Digest, EcCurve, GenAlgo, GenOutput, GenRequest, SlhVariant};
use crate::certs::CertStore;
use crate::core::config;
use crate::core::logbus::{bus, Level};
use crate::core::settings;
use crate::core::util;
use crate::kafka::consumer::{ConsumeConfig, ConsumeHandle, MsgView};
use crate::kafka::{KafkaConfig, KafkaHandle};
use crate::snmp::agent::{AgentConfig, AgentHandle};
use crate::snmp::client::{QueryConfig, QueryOp, QueryOutcome, QueryRow};
use crate::snmp::oidgen::RandomOidSpec;
use crate::snmp::trap::{TrapConfig, TrapHandle};
use crate::syslog::{SyslogConfig, SyslogHandle};

// ---------------------------------------------------------------------------
// SNMP Agent
// ---------------------------------------------------------------------------

pub struct AgentState {
    pub cfg: AgentConfig,
    pub handle: Option<AgentHandle>,
    pub rand: RandomOidSpec,
    pub local_ips: Vec<String>,
    pub msg: Option<(bool, String)>,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            cfg: config::load("snmp_agent"),
            handle: None,
            rand: RandomOidSpec::default(),
            local_ips: util::local_ipv4_list(),
            msg: None,
        }
    }
}

impl AgentState {
    pub fn running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> crate::core::stats::StatsSnapshot {
        self.handle
            .as_ref()
            .map(|h| h.stats.snapshot())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// SNMP 查询
// ---------------------------------------------------------------------------

const DEFAULT_QUERY_OIDS: &str = "1.3.6.1.2.1.1.1.0\n1.3.6.1.2.1.1.5.0\n1.3.6.1.2.1.1.3.0";

/// SNMP 查询页持久化到 `data/config/snmp_get.json` 的内容：
/// 查询参数（目标 / 端口 / 团体名 / 版本 / 超时 / 重试 / 最大行数 / v3 用户）+ 查询方式 + OID 列表。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpGetFile {
    pub query: QueryConfig,
    pub op: QueryOp,
    pub oid_text: String,
}

impl Default for SnmpGetFile {
    fn default() -> Self {
        Self {
            query: QueryConfig::default(),
            op: QueryOp::Get,
            oid_text: DEFAULT_QUERY_OIDS.into(),
        }
    }
}

impl SnmpGetFile {
    /// SNMP 查询配置校验（界面保存、查询前与 MCP patch_config 共用同一口径）
    pub fn validate(&self) -> Result<(), String> {
        use crate::core::validate::*;
        let cfg = &self.query;
        check_ip(&cfg.target_ip, "目标地址")?;
        check_port(cfg.target_port, "目标端口")?;
        if !matches!(cfg.version, 1 | 2 | 3) {
            return Err("版本必须是 v1 / v2c / v3".into());
        }
        if cfg.version == 3 {
            let Some(v3) = cfg.v3.as_ref() else {
                return Err("SNMPv3 需要填写 v3 用户信息（user / authPass 等）".into());
            };
            if v3.user.trim().is_empty() {
                return Err("SNMPv3 需要填写用户名".into());
            }
            if v3.auth_pass.len() < 8 {
                return Err("SNMPv3 认证口令至少 8 个字符（RFC 3414）".into());
            }
            if v3.priv_proto.needs_key() && v3.priv_pass.len() < 8 {
                return Err("SNMPv3 加密口令至少 8 个字符（RFC 3414）".into());
            }
        }
        if !(100..=60000).contains(&cfg.timeout_ms) {
            return Err(format!("超时 {} ms 不在 100–60000 范围内", cfg.timeout_ms));
        }
        if cfg.retries > 10 {
            return Err(format!("重试次数 {} 过大（0–10）", cfg.retries));
        }
        if cfg.max_rows == 0 {
            return Err("最大行数必须 ≥ 1".into());
        }
        if self.oid_text.lines().all(|l| l.trim().is_empty()) {
            return Err("至少填写一个 OID".into());
        }
        Ok(())
    }
}

pub struct SnmpGetState {
    pub cfg: QueryConfig,
    pub op: QueryOp,
    pub oid_text: String,
    pub rows: Vec<QueryRow>,
    pub running: bool,
    pub slot: Arc<Mutex<Option<Result<QueryOutcome, String>>>>,
    pub summary: String,
    pub ok: bool,
    pub requests: usize,
    pub elapsed_ms: u64,
}

impl Default for SnmpGetState {
    fn default() -> Self {
        // 启动时恢复上次「保存配置」写入的参数（文件不存在或字段缺失时用默认值）
        let file: SnmpGetFile = config::load("snmp_get");
        let mut cfg = file.query;
        if cfg.v3.is_none() {
            cfg.v3 = Some(Default::default());
        }
        Self {
            cfg,
            op: file.op,
            oid_text: file.oid_text,
            rows: Vec::new(),
            running: false,
            slot: Arc::new(Mutex::new(None)),
            summary: String::new(),
            ok: true,
            requests: 0,
            elapsed_ms: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// 算法探测（HTTPS/TLS/TLCP 与 SSH）
// ---------------------------------------------------------------------------

pub struct ProbeState {
    /// 0 = HTTPS / TLS，1 = SSH
    pub tab: u8,
    pub host: String,
    pub port: u16,
    /// 仅 HTTPS：SNI / 主机名（空则用 host）
    pub sni: String,
    pub timeout_ms: u64,
    /// 探测档位：full（完整，默认）/ standard（标准，精选套件）
    pub mode: crate::probe::ProbeMode,
    /// 并发握手上限（1..=64，默认 32）
    pub concurrency: usize,
    pub running: bool,
    pub slot: Arc<Mutex<Option<Result<crate::probe::ProbeReport, String>>>>,
    pub report: Option<crate::probe::ProbeReport>,
    pub summary: String,
}

/// 算法探测页配置（data/config/probe.json）
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeFile {
    /// 0 = HTTPS / TLS，1 = SSH
    pub tab: u8,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub timeout_ms: u64,
    /// 探测档位：full（默认，完整）/ standard（标准，精选套件）
    #[serde(default = "default_probe_mode", deserialize_with = "de_probe_mode")]
    pub mode: String,
    /// 并发握手上限（1..=64，默认 32；0/非法值回退 32，超出上限 clamp 到 64）
    #[serde(default = "default_probe_concurrency", deserialize_with = "de_probe_concurrency")]
    pub concurrency: usize,
}

fn default_probe_mode() -> String {
    "full".to_string()
}

fn default_probe_concurrency() -> usize {
    crate::probe::DEFAULT_CONCURRENCY
}

/// 宽容反序列化：旧 probe.json 缺字段走默认；非法 mode 回退 full（避免整个配置文件反序列化失败）
fn de_probe_mode<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = <serde_json::Value as serde::Deserialize>::deserialize(d)?;
    let raw = v.as_str().unwrap_or("").trim().to_ascii_lowercase();
    Ok(match raw.as_str() {
        "standard" => "standard".to_string(),
        _ => "full".to_string(),
    })
}

/// 宽容反序列化：0 / 负数 / 非数字回退默认 32；超出 1..=64 的值 clamp 到边界
fn de_probe_concurrency<'de, D>(d: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = <serde_json::Value as serde::Deserialize>::deserialize(d)?;
    let n = v
        .as_u64()
        .and_then(|x| usize::try_from(x).ok())
        .unwrap_or(0);
    Ok(crate::probe::normalize_concurrency(n))
}

impl Default for ProbeFile {
    fn default() -> Self {
        Self {
            tab: 0,
            host: "127.0.0.1".into(),
            port: 443,
            sni: String::new(),
            timeout_ms: 2500,
            mode: default_probe_mode(),
            concurrency: default_probe_concurrency(),
        }
    }
}

impl ProbeFile {
    pub fn from_state(s: &ProbeState) -> Self {
        Self {
            tab: if s.tab == 1 { 1 } else { 0 },
            host: s.host.clone(),
            port: s.port,
            sni: s.sni.clone(),
            timeout_ms: s.timeout_ms,
            mode: s.mode.as_str().to_string(),
            concurrency: crate::probe::normalize_concurrency(s.concurrency),
        }
    }
}

impl Default for ProbeState {
    fn default() -> Self {
        let f: ProbeFile = config::load("probe");
        let tab = if f.tab == 1 { 1 } else { 0 };
        let host = if f.host.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            f.host.trim().to_string()
        };
        let port = if f.port == 0 {
            if tab == 1 { 22 } else { 443 }
        } else {
            f.port
        };
        let timeout_ms = if f.timeout_ms == 0 {
            2500
        } else {
            f.timeout_ms.clamp(200, 30000)
        };
        Self {
            tab,
            host,
            port,
            sni: f.sni,
            timeout_ms,
            mode: crate::probe::ProbeMode::from_config(&f.mode),
            concurrency: crate::probe::normalize_concurrency(f.concurrency),
            running: false,
            slot: Arc::new(Mutex::new(None)),
            report: None,
            summary: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// SNMP Trap
// ---------------------------------------------------------------------------

pub struct TrapState {
    pub cfg: TrapConfig,
    pub handle: Option<TrapHandle>,
    pub local_ips: Vec<String>,
    pub msg: Option<(bool, String)>,
}

impl Default for TrapState {
    fn default() -> Self {
        Self {
            cfg: config::load("snmp_trap"),
            handle: None,
            local_ips: util::local_ipv4_list(),
            msg: None,
        }
    }
}

impl TrapState {
    pub fn running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> crate::core::stats::StatsSnapshot {
        self.handle
            .as_ref()
            .map(|h| h.stats.snapshot())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Kafka 生产
// ---------------------------------------------------------------------------

pub struct KafkaState {
    pub cfg: KafkaConfig,
    pub handle: Option<KafkaHandle>,
    pub preview: String,
    pub avro_msg: Option<(bool, String)>,
    pub msg: Option<(bool, String)>,
}

impl Default for KafkaState {
    fn default() -> Self {
        Self {
            cfg: config::load("kafka"),
            handle: None,
            preview: String::new(),
            avro_msg: None,
            msg: None,
        }
    }
}

impl KafkaState {
    pub fn running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    pub fn snapshot(&self) -> crate::core::stats::StatsSnapshot {
        self.handle
            .as_ref()
            .map(|h| h.stats.snapshot())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Kafka 订阅
// ---------------------------------------------------------------------------

pub struct ConsumeState {
    pub cfg: ConsumeConfig,
    pub handle: Option<ConsumeHandle>,
    /// 界面快照：元素为 Arc（与订阅缓冲共享消息本体，克隆只增引用计数）
    pub cache: Vec<Arc<MsgView>>,
    /// 选中的消息 offset（展开看完整内容）
    pub selected: Option<i64>,
    pub last_total: u64,
    pub msg: Option<(bool, String)>,
}

impl Default for ConsumeState {
    fn default() -> Self {
        Self {
            cfg: config::load("kafka_consume"),
            handle: None,
            cache: Vec::new(),
            selected: None,
            last_total: u64::MAX,
            msg: None,
        }
    }
}

impl ConsumeState {
    /// 以消费任务自身的状态为准：拉满条数或读至末尾后自动变回「空闲」
    pub fn running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| h.status().running)
            .unwrap_or(false)
    }
}

// ---------------------------------------------------------------------------
// 证书
// ---------------------------------------------------------------------------

/// 生成算法在界面上的分档（`GenAlgo` 自身不便直接下拉）
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GenKind {
    Rsa,
    Ec,
    Ed25519,
    Sm2,
    /// 后量子签名 ML-DSA（FIPS 204，格基）
    MlDsa,
    /// 后量子签名 SLH-DSA（FIPS 205，哈希签名）
    SlhDsa,
}

impl GenKind {
    pub const ALL: &'static [GenKind] = &[
        GenKind::Rsa,
        GenKind::Ec,
        GenKind::Ed25519,
        GenKind::Sm2,
        GenKind::MlDsa,
        GenKind::SlhDsa,
    ];

    pub fn label(self) -> &'static str {
        match self {
            GenKind::Rsa => "RSA",
            GenKind::Ec => "EC（椭圆曲线）",
            GenKind::Ed25519 => "Ed25519",
            GenKind::Sm2 => "SM2（国密）",
            GenKind::MlDsa => "ML-DSA",
            GenKind::SlhDsa => "SLH-DSA",
        }
    }

    /// 是否属于后量子算法族
    pub fn is_pqc(self) -> bool {
        matches!(self, GenKind::MlDsa | GenKind::SlhDsa)
    }
}

/// 证书管理页配置（data/config/certs.json）；PKCS#12 密码不落盘
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct CertFile {
    /// 选中的生成引擎路径；空 = 自动（铜锁优先）
    pub engine_path: String,
    /// 手动输入框里的引擎路径
    pub manual: String,
    /// rsa / ec / ed25519 / sm2 / ml-dsa / slh-dsa
    pub kind: String,
    pub bits: u32,
    /// sha256 / sha384 / sha512
    pub digest: String,
    /// p256 / p384 / p521
    pub curve: String,
    /// ML-DSA 级别 44 / 65 / 87
    pub pqc_level: u8,
    /// SLH-DSA 参数集：sha2-128s … shake-256f
    pub slh_variant: String,
    pub name: String,
    pub cn: String,
    pub org: String,
    pub ou: String,
    pub country: String,
    pub state: String,
    pub locality: String,
    pub san_dns: String,
    pub san_ip: String,
    pub days: u32,
    pub is_ca: bool,
    /// none / aes128 / aes192 / aes256 / sm4
    pub sym_algo: String,
    pub embed_sym: bool,
    pub export_p12: bool,
    /// aes128 / aes256 / sm4
    pub p12_cipher: String,
    pub dual_cert: bool,
    /// ml-kem-512 / ml-kem-768 / ml-kem-1024
    pub kem_algo: String,
    pub kem_name: String,
}

impl Default for CertFile {
    fn default() -> Self {
        let g = GenRequest::default();
        Self {
            engine_path: String::new(),
            manual: String::new(),
            kind: "rsa".into(),
            bits: 2048,
            digest: "sha256".into(),
            curve: "p256".into(),
            pqc_level: 65,
            slh_variant: "sha2-128s".into(),
            name: g.name,
            cn: g.cn,
            org: g.org,
            ou: g.ou,
            country: g.country,
            state: g.state,
            locality: g.locality,
            san_dns: g.san_dns,
            san_ip: g.san_ip,
            days: g.days,
            is_ca: g.is_ca,
            sym_algo: "none".into(),
            embed_sym: g.embed_sym,
            export_p12: g.export_p12,
            p12_cipher: "aes256".into(),
            dual_cert: g.dual_cert,
            kem_algo: "ml-kem-768".into(),
            kem_name: "mlkem-test".into(),
        }
    }
}

fn cert_kind_from_key(k: &str) -> Option<GenKind> {
    match k {
        "rsa" => Some(GenKind::Rsa),
        "ec" => Some(GenKind::Ec),
        "ed25519" => Some(GenKind::Ed25519),
        "sm2" => Some(GenKind::Sm2),
        "ml-dsa" => Some(GenKind::MlDsa),
        "slh-dsa" => Some(GenKind::SlhDsa),
        _ => None,
    }
}

fn cert_kind_key(k: GenKind) -> &'static str {
    match k {
        GenKind::Rsa => "rsa",
        GenKind::Ec => "ec",
        GenKind::Ed25519 => "ed25519",
        GenKind::Sm2 => "sm2",
        GenKind::MlDsa => "ml-dsa",
        GenKind::SlhDsa => "slh-dsa",
    }
}

fn cert_digest_from_key(k: &str) -> Option<Digest> {
    match k {
        "sha256" => Some(Digest::Sha256),
        "sha384" => Some(Digest::Sha384),
        "sha512" => Some(Digest::Sha512),
        _ => None,
    }
}

fn cert_digest_key(d: Digest) -> &'static str {
    match d {
        Digest::Sha256 => "sha256",
        Digest::Sha384 => "sha384",
        Digest::Sha512 => "sha512",
    }
}

fn cert_curve_from_key(k: &str) -> Option<EcCurve> {
    match k {
        "p256" => Some(EcCurve::P256),
        "p384" => Some(EcCurve::P384),
        "p521" => Some(EcCurve::P521),
        _ => None,
    }
}

fn cert_curve_key(c: EcCurve) -> &'static str {
    match c {
        EcCurve::P256 => "p256",
        EcCurve::P384 => "p384",
        EcCurve::P521 => "p521",
    }
}

fn cert_slh_from_key(k: &str) -> Option<SlhVariant> {
    use SlhVariant::*;
    match k {
        "sha2-128s" => Some(Sha2_128s),
        "sha2-128f" => Some(Sha2_128f),
        "sha2-192s" => Some(Sha2_192s),
        "sha2-192f" => Some(Sha2_192f),
        "sha2-256s" => Some(Sha2_256s),
        "sha2-256f" => Some(Sha2_256f),
        "shake-128s" => Some(Shake_128s),
        "shake-128f" => Some(Shake_128f),
        "shake-192s" => Some(Shake_192s),
        "shake-192f" => Some(Shake_192f),
        "shake-256s" => Some(Shake_256s),
        "shake-256f" => Some(Shake_256f),
        _ => None,
    }
}

fn cert_slh_key(v: SlhVariant) -> &'static str {
    use SlhVariant::*;
    match v {
        Sha2_128s => "sha2-128s",
        Sha2_128f => "sha2-128f",
        Sha2_192s => "sha2-192s",
        Sha2_192f => "sha2-192f",
        Sha2_256s => "sha2-256s",
        Sha2_256f => "sha2-256f",
        Shake_128s => "shake-128s",
        Shake_128f => "shake-128f",
        Shake_192s => "shake-192s",
        Shake_192f => "shake-192f",
        Shake_256s => "shake-256s",
        Shake_256f => "shake-256f",
    }
}

fn cert_sym_from_key(k: &str) -> Option<Option<crate::certs::gen::SymAlgo>> {
    use crate::certs::gen::SymAlgo::*;
    match k {
        "none" => Some(None),
        "aes128" => Some(Some(Aes128)),
        "aes192" => Some(Some(Aes192)),
        "aes256" => Some(Some(Aes256)),
        "sm4" => Some(Some(Sm4)),
        _ => None,
    }
}

fn cert_sym_key(v: Option<crate::certs::gen::SymAlgo>) -> &'static str {
    use crate::certs::gen::SymAlgo::*;
    match v {
        None => "none",
        Some(Aes128) => "aes128",
        Some(Aes192) => "aes192",
        Some(Aes256) => "aes256",
        Some(Sm4) => "sm4",
    }
}

fn cert_p12_from_key(k: &str) -> Option<crate::certs::gen::P12Cipher> {
    use crate::certs::gen::P12Cipher::*;
    match k {
        "aes128" => Some(Aes128),
        "aes256" => Some(Aes256),
        "sm4" => Some(Sm4),
        _ => None,
    }
}

fn cert_p12_key(v: crate::certs::gen::P12Cipher) -> &'static str {
    use crate::certs::gen::P12Cipher::*;
    match v {
        Aes128 => "aes128",
        Aes256 => "aes256",
        Sm4 => "sm4",
    }
}

fn cert_kem_from_key(k: &str) -> Option<crate::certs::kem::KemAlgo> {
    use crate::certs::kem::KemAlgo::*;
    match k {
        "ml-kem-512" => Some(MlKem512),
        "ml-kem-768" => Some(MlKem768),
        "ml-kem-1024" => Some(MlKem1024),
        _ => None,
    }
}

fn cert_kem_key(v: crate::certs::kem::KemAlgo) -> &'static str {
    use crate::certs::kem::KemAlgo::*;
    match v {
        MlKem512 => "ml-kem-512",
        MlKem768 => "ml-kem-768",
        MlKem1024 => "ml-kem-1024",
    }
}

pub struct CertState {
    pub store: CertStore,
    pub gen: GenRequest,
    pub kind: GenKind,
    pub bits: u32,
    pub digest: Digest,
    pub curve: EcCurve,
    /// ML-DSA 安全级别：44 / 65 / 87
    pub pqc_level: u8,
    /// SLH-DSA 参数集
    pub slh_variant: SlhVariant,
    pub engines: Vec<EngineInfo>,
    /// 0 = 自动探测，其余对应 `engines` 下标 + 1
    pub engine_idx: usize,
    pub detected: bool,
    /// 后台探测引擎进行中（渲染路径异步探测）
    pub detecting: bool,
    /// 后台探测引擎的结果槽位
    pub engines_slot: Arc<Mutex<Option<Vec<EngineInfo>>>>,
    pub busy: bool,
    /// 证书生成任务序号（每次 start 自增；MCP 用它确认结果属于自己发起的那一轮）
    pub gen_seq: u64,
    pub slot: Arc<Mutex<Option<Result<GenOutput, String>>>>,
    pub status: Option<(bool, String)>,
    pub selected: Option<String>,
    /// 手动指定的引擎路径（探测失败时可直接指到 tongsuo.exe / openssl.exe）
    pub manual: String,
    /// 配置中记住的引擎路径（空 = 自动）；引擎探测完成后按此路径选择
    pub engine_path: String,
    /// ML-KEM 密钥交换试验：参数、名称与上次结果
    pub kem_algo: crate::certs::kem::KemAlgo,
    pub kem_name: String,
    pub kem_status: Option<(bool, String)>,
    /// ML-KEM 生成在后台线程执行：busy 标志 + 结果槽位（由 poll_pages 回收）
    pub kem_busy: bool,
    pub kem_slot: Arc<Mutex<Option<Result<crate::certs::kem::KemOutput, String>>>>,
}

impl Default for CertState {
    fn default() -> Self {
        let mut st = Self {
            store: CertStore::load(),
            gen: GenRequest::default(),
            kind: GenKind::Rsa,
            bits: 2048,
            digest: Digest::Sha256,
            curve: EcCurve::P256,
            pqc_level: 65,
            slh_variant: SlhVariant::Sha2_128s,
            engines: Vec::new(),
            engine_idx: 0,
            detected: false,
            detecting: false,
            engines_slot: Arc::new(Mutex::new(None)),
            busy: false,
            gen_seq: 0,
            slot: Arc::new(Mutex::new(None)),
            status: None,
            selected: None,
            manual: String::new(),
            engine_path: String::new(),
            kem_algo: crate::certs::kem::KemAlgo::MlKem768,
            kem_name: "mlkem-test".to_string(),
            kem_status: None,
            kem_busy: false,
            kem_slot: Arc::new(Mutex::new(None)),
        };
        // 启动时恢复上次「保存配置」写入的证书页配置（certs.json）
        let file: CertFile = config::load("certs");
        if let Err(e) = st.apply_file(&file) {
            bus().push(Level::Warn, "config", format!("证书配置 certs.json 无法应用：{e}"));
        }
        st
    }
}

impl CertFile {
    /// 从当前界面状态构造配置（不包含 PKCS#12 密码）
    pub fn from_state(s: &CertState) -> Self {
        Self {
            engine_path: s.current_engine_path(),
            manual: s.manual.clone(),
            kind: cert_kind_key(s.kind).to_string(),
            bits: s.bits,
            digest: cert_digest_key(s.digest).to_string(),
            curve: cert_curve_key(s.curve).to_string(),
            pqc_level: s.pqc_level,
            slh_variant: cert_slh_key(s.slh_variant).to_string(),
            name: s.gen.name.clone(),
            cn: s.gen.cn.clone(),
            org: s.gen.org.clone(),
            ou: s.gen.ou.clone(),
            country: s.gen.country.clone(),
            state: s.gen.state.clone(),
            locality: s.gen.locality.clone(),
            san_dns: s.gen.san_dns.clone(),
            san_ip: s.gen.san_ip.clone(),
            days: s.gen.days,
            is_ca: s.gen.is_ca,
            sym_algo: cert_sym_key(s.gen.sym_algo).to_string(),
            embed_sym: s.gen.embed_sym,
            export_p12: s.gen.export_p12,
            p12_cipher: cert_p12_key(s.gen.p12_cipher).to_string(),
            // 国密双证书只对 SM2 有意义；切换到其他算法后按关闭保存，避免重载校验失败
            dual_cert: if s.kind == GenKind::Sm2 {
                s.gen.dual_cert
            } else {
                false
            },
            kem_algo: cert_kem_key(s.kem_algo).to_string(),
            kem_name: s.kem_name.clone(),
        }
    }
}

impl CertState {
    /// 校验并应用一份证书页配置（原子：校验全部通过后才写入状态）
    pub fn apply_file(&mut self, f: &CertFile) -> Result<(), String> {
        let kind = cert_kind_from_key(&f.kind).ok_or_else(|| {
            format!(
                "未知的 kind：{}（可用 rsa / ec / ed25519 / sm2 / ml-dsa / slh-dsa）",
                f.kind
            )
        })?;
        let digest = cert_digest_from_key(&f.digest).ok_or_else(|| {
            format!("未知的 digest：{}（可用 sha256 / sha384 / sha512）", f.digest)
        })?;
        let curve = cert_curve_from_key(&f.curve)
            .ok_or_else(|| format!("未知的 curve：{}（可用 p256 / p384 / p521）", f.curve))?;
        let slh = cert_slh_from_key(&f.slh_variant)
            .ok_or_else(|| format!("未知的 slh_variant：{}", f.slh_variant))?;
        let sym = cert_sym_from_key(&f.sym_algo).ok_or_else(|| {
            format!(
                "未知的 sym_algo：{}（可用 none / aes128 / aes192 / aes256 / sm4）",
                f.sym_algo
            )
        })?;
        let p12 = cert_p12_from_key(&f.p12_cipher).ok_or_else(|| {
            format!("未知的 p12_cipher：{}（可用 aes128 / aes256 / sm4）", f.p12_cipher)
        })?;
        let kem = cert_kem_from_key(&f.kem_algo).ok_or_else(|| {
            format!(
                "未知的 kem_algo：{}（可用 ml-kem-512 / ml-kem-768 / ml-kem-1024）",
                f.kem_algo
            )
        })?;
        if !matches!(f.pqc_level, 44 | 65 | 87) {
            return Err(format!("pqc_level 只能是 44 / 65 / 87（当前 {}）", f.pqc_level));
        }
        if kind == GenKind::Rsa && !(1024..=16384).contains(&f.bits) {
            return Err(format!("bits 不在 1024–16384 范围内（当前 {}）", f.bits));
        }
        if !(1..=3650).contains(&f.days) {
            return Err(format!("days 不在 1–3650 范围内（当前 {}）", f.days));
        }
        if f.name.trim().is_empty() {
            return Err("name（库内名称）不能为空".into());
        }
        if f.dual_cert && kind != GenKind::Sm2 {
            return Err("dual_cert（国密双证书）仅适用于 sm2".into());
        }

        self.kind = kind;
        self.bits = f.bits;
        self.digest = digest;
        self.curve = curve;
        self.pqc_level = f.pqc_level;
        self.slh_variant = slh;
        self.gen.name = f.name.trim().to_string();
        self.gen.cn = f.cn.clone();
        self.gen.org = f.org.clone();
        self.gen.ou = f.ou.clone();
        self.gen.country = f.country.clone();
        self.gen.state = f.state.clone();
        self.gen.locality = f.locality.clone();
        self.gen.san_dns = f.san_dns.clone();
        self.gen.san_ip = f.san_ip.clone();
        self.gen.days = f.days;
        self.gen.is_ca = f.is_ca;
        self.gen.sym_algo = sym;
        self.gen.embed_sym = f.embed_sym;
        self.gen.export_p12 = f.export_p12;
        self.gen.p12_cipher = p12;
        self.gen.dual_cert = f.dual_cert;
        self.manual = f.manual.trim().to_string();
        self.engine_path = f.engine_path.trim().to_string();
        self.kem_algo = kem;
        self.kem_name = f.kem_name.trim().to_string();
        self.sync_request();
        Ok(())
    }

    /// 当前选中的引擎路径（自动 = 空串）
    pub fn current_engine_path(&self) -> String {
        if self.engine_idx == 0 {
            String::new()
        } else {
            self.engines
                .get(self.engine_idx - 1)
                .map(|e| e.path.display().to_string())
                .unwrap_or_default()
        }
    }

    /// 按 `engine_path` 恢复引擎选择（找不到且探测失败时回落到自动）
    pub fn resolve_desired_engine(&mut self) {
        let want = self.engine_path.trim().to_string();
        if want.is_empty() {
            self.engine_idx = 0;
            self.sync_request();
            return;
        }
        if let Some(i) = self
            .engines
            .iter()
            .position(|e| e.path.display().to_string().eq_ignore_ascii_case(&want))
        {
            self.engine_idx = i + 1;
        } else {
            match engine::probe_user(&want) {
                Ok(info) => {
                    self.engines.push(info);
                    self.engine_idx = self.engines.len();
                }
                Err(e) => {
                    bus().push(
                        Level::Warn,
                        "证书",
                        format!("配置中记住的引擎路径不可用，已回退自动选择：{e}"),
                    );
                    self.engine_idx = 0;
                }
            }
        }
        self.sync_request();
    }

    /// 切换到指定引擎路径（空串 = 自动）；失败时返回原因且不改变当前选择
    pub fn apply_engine_path(&mut self, path: &str) -> Result<(), String> {
        self.ensure_engines();
        let p = path.trim();
        if p.is_empty() {
            self.engine_idx = 0;
            self.engine_path.clear();
            self.sync_request();
            return Ok(());
        }
        if let Some(i) = self
            .engines
            .iter()
            .position(|e| e.path.display().to_string().eq_ignore_ascii_case(p))
        {
            self.engine_idx = i + 1;
            self.engine_path = p.to_string();
            self.sync_request();
            return Ok(());
        }
        match engine::probe_user(p) {
            Ok(info) => {
                self.engines.push(info);
                self.engine_idx = self.engines.len();
                self.engine_path = p.to_string();
                self.sync_request();
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 重新探测本机引擎（尽量保留之前选中的引擎路径）
    pub fn redetect(&mut self) {
        let keep = self.current_engine_path();
        self.engines = engine::detect_all();
        self.detected = true;
        let want = if keep.is_empty() {
            self.engine_path.clone()
        } else {
            keep
        };
        self.engine_path = want;
        self.resolve_desired_engine();
    }

    /// 手动指定引擎：探测通过后并入候选表并选中
    pub fn adopt_manual(&mut self) {
        let text = self.manual.trim().to_string();
        if text.is_empty() {
            self.status = Some((false, "请先填写引擎路径".into()));
            return;
        }
        match engine::probe_user(&text) {
            Ok(info) => {
                let label = format!("{} · {}", info.kind.label(), info.version);
                let idx = match self.engines.iter().position(|e| e.path == info.path) {
                    Some(i) => i + 1,
                    None => {
                        self.engines.push(info);
                        self.engines.len()
                    }
                };
                self.engine_idx = idx;
                self.detected = true;
                self.status = Some((true, format!("已启用引擎：{label}")));
            }
            Err(e) => {
                self.status = Some((false, e));
            }
        }
    }
    /// 首次进入证书页时探测可用引擎（会启动若干子进程，只做一次）。
    /// 非渲染路径（MCP 等）调用：若渲染线程已派发后台探测则等待其结果，不重复探测。
    /// 后台探测是否还在进行（结果尚未回收）。MCP 等 UI 线程调用方遇到探测中不要阻塞等待，
    /// 直接返回「探测中，请稍后重试」，由用户/模型下一拍再试。
    pub fn engine_probing(&self) -> bool {
        self.detecting && self.engines.is_empty()
    }

    /// 确保引擎列表可用：已探测过直接返回；后台探测进行中也不等待（绝不在 UI 线程休眠/忙等）；
    /// 尚未探测则同步探测一次（仅用于按钮等非渲染、用户显式触发的路径）。
    pub fn ensure_engines(&mut self) {
        if self.detected || self.detecting {
            return;
        }
        self.detected = true;
        self.engines = engine::detect_all();
        self.resolve_desired_engine();
    }

    /// 渲染路径专用：只派发后台线程探测引擎（不阻塞 UI），结果由 `poll_pages` 收回。
    /// 线程内部 catch_unwind 兜底保证结果槽位一定有值（否则 detecting 永为 true）；派发失败也复位 detecting。
    pub fn ensure_engines_async(&mut self) {
        if self.detected || self.detecting {
            return;
        }
        self.detecting = true;
        let slot = self.engines_slot.clone();
        let spawned = std::thread::Builder::new()
            .name("engine-detect".into())
            .spawn(move || {
                let list = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(engine::detect_all)) {
                    Ok(v) => v,
                    Err(_) => {
                        crate::core::logbus::bus().push(
                            crate::core::logbus::Level::Warn,
                            "证书",
                            "引擎探测线程异常终止，已返回空列表（可点「重新探测」重试）".to_string(),
                        );
                        Vec::new()
                    }
                };
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(list);
            });
        if let Err(e) = spawned {
            self.detecting = false;
            crate::core::logbus::bus().push(
                crate::core::logbus::Level::Warn,
                "证书",
                format!("无法启动引擎探测线程：{e}"),
            );
        }
    }

    pub fn engine_label(&self) -> String {
        if self.engine_idx == 0 {
            match self.engines.first() {
                Some(e) => format!("自动 · {}", e.kind.label()),
                None => "自动（未找到引擎）".into(),
            }
        } else {
            self.engines
                .get(self.engine_idx - 1)
                .map(|e| e.kind.label().to_string())
                .unwrap_or_else(|| "自动".into())
        }
    }

    pub fn engine_detail(&self) -> String {
        let picked = if self.engine_idx == 0 {
            self.engines.first()
        } else {
            self.engines.get(self.engine_idx - 1)
        };
        match picked {
            Some(e) => {
                // 版本串只留「OpenSSL 3.5.7」「Tongsuo 8.5.0」两段。铜锁的输出是
                // "Tongsuo: Tongsuo 8.5.0 (...)"，首段带冒号，要跳过
                let ver = e
                    .version
                    .split_whitespace()
                    .filter(|w| !w.ends_with(':'))
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ");
                let mut caps: Vec<&str> = Vec::new();
                if engine::supports_sm(e) {
                    caps.push("SM2");
                }
                if engine::supports_pqc(e) {
                    caps.push("PQC");
                }
                let tag = if caps.is_empty() {
                    "  [无国密/后量子]".to_string()
                } else {
                    format!("  [{}]", caps.join(" / "))
                };
                let parts: Vec<String> = e
                    .path
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect();
                let short_path = if parts.len() <= 5 {
                    e.path.display().to_string()
                } else {
                    format!("…\\{}", parts[parts.len() - 4..].join("\\"))
                };
                format!("{ver}{tag}  ·  {short_path}")
            }
            None => "未检测到 Tongsuo / OpenSSL 3.x，无法生成证书".into(),
        }
    }

    /// 当前引擎是否支持后量子算法（ML-DSA / SLH-DSA，需 OpenSSL 3.5+）
    pub fn engine_supports_pqc(&self) -> bool {
        let picked = if self.engine_idx == 0 {
            self.engines.first()
        } else {
            self.engines.get(self.engine_idx - 1)
        };
        picked.map(engine::supports_pqc).unwrap_or(false)
    }

    pub fn engine_supports_sm(&self) -> bool {
        let picked = if self.engine_idx == 0 {
            self.engines.first()
        } else {
            self.engines.get(self.engine_idx - 1)
        };
        picked.map(engine::supports_sm).unwrap_or(false)
    }

    /// 把界面上的算法选择写进请求
    pub fn sync_request(&mut self) {
        self.gen.algo = match self.kind {
            GenKind::Rsa => GenAlgo::Rsa {
                bits: self.bits,
                digest: self.digest,
            },
            GenKind::Ec => GenAlgo::Ec {
                curve: self.curve,
                digest: self.digest,
            },
            GenKind::Ed25519 => GenAlgo::Ed25519,
            GenKind::Sm2 => GenAlgo::Sm2,
            GenKind::MlDsa => GenAlgo::MlDsa {
                level: self.pqc_level,
            },
            GenKind::SlhDsa => GenAlgo::SlhDsa {
                variant: self.slh_variant,
            },
        };
        self.gen.engine_path = if self.engine_idx == 0 {
            None
        } else {
            self.engines.get(self.engine_idx - 1).map(|e| e.path.clone())
        };
    }
}

// ---------------------------------------------------------------------------
// 任务控制
// ---------------------------------------------------------------------------

/// SNMP Agent 配置校验（界面保存 / 启动 / MCP patch_config 共用）
pub fn validate_agent_cfg(cfg: &crate::snmp::agent::AgentConfig) -> Result<(), String> {
    use crate::core::validate::*;
    check_ip(&cfg.bind_ip, "监听地址")?;
    check_port(cfg.port, "监听端口")?;
    if !matches!(cfg.version, 1 | 2 | 3) {
        return Err("SNMP 版本必须是 v1 / v2c / v3".into());
    }
    if cfg.version != 3 && cfg.community.trim().is_empty() {
        return Err("SNMP v1 / v2c 必须填写团体名（community 不能为空：空团体名等于任何人都能读）".into());
    }
    if cfg.version == 3 && cfg.v3_users.is_empty() {
        return Err("SNMPv3 至少需要一个 v3 用户（含 ≥ 8 字符认证口令）".into());
    }
    for u in &cfg.v3_users {
        if u.name.trim().is_empty() {
            return Err("SNMPv3 用户名不能为空".into());
        }
        if u.auth_pass.len() < 8 {
            return Err(format!(
                "SNMPv3 用户 {} 的认证口令至少 8 个字符（RFC 3414）",
                u.name
            ));
        }
        if u.priv_proto.needs_key() && u.priv_pass.len() < 8 {
            return Err(format!(
                "SNMPv3 用户 {} 的加密口令至少 8 个字符（RFC 3414）",
                u.name
            ));
        }
        if !u.priv_proto.needs_key() && u.priv_pass.len() > 0 && u.priv_pass.len() < 8 {
            return Err(format!(
                "SNMPv3 用户 {} 填写了加密口令（{} 个字符）但加密协议为「不加密」：请清空加密口令或选择加密协议",
                u.name,
                u.priv_pass.len()
            ));
        }
    }
    validate_agent_entries(&cfg.entries)
}

/// SNMP Agent 的 OID 条目校验：
/// - 每条 OID 必须可解析（否则写进配置后启动 Agent 会静默不响应）；
/// - `min` / `max` 每项不超过 1024 字节（防止 random_oids 把 64 KiB 文本复制进上千条 → 几十 MB 配置 + 界面每帧克隆卡死）；
/// - 条目总数不超过 5000（import_oids 整体替换时同样受限）。
pub fn validate_agent_entries(entries: &[crate::snmp::oidgen::OidEntry]) -> Result<(), String> {
    const MAX_ENTRIES: usize = 5000;
    const MAX_VALUE_LEN: usize = 1024;
    if entries.len() > MAX_ENTRIES {
        return Err(format!(
            "OID 条目数量 {} 超过上限 {MAX_ENTRIES}，请精简后再保存/导入",
            entries.len()
        ));
    }
    for (i, e) in entries.iter().enumerate() {
        if e.parsed_oid().is_none() {
            return Err(format!(
                "第 {} 条 OID 非法：{}（应为如 1.3.6.1.2.1.1.3.0 的点分十进制）",
                i + 1,
                e.oid
            ));
        }
        if e.min.len() > MAX_VALUE_LEN {
            return Err(format!(
                "第 {} 条 OID（{}）的固定值/最小值有 {} 字节，超过上限 {MAX_VALUE_LEN} 字节",
                i + 1,
                e.oid,
                e.min.len()
            ));
        }
        if e.max.len() > MAX_VALUE_LEN {
            return Err(format!(
                "第 {} 条 OID（{}）的最大值有 {} 字节，超过上限 {MAX_VALUE_LEN} 字节",
                i + 1,
                e.oid,
                e.max.len()
            ));
        }
    }
    Ok(())
}

/// SNMP Trap 配置校验
pub fn validate_trap_cfg(
    cfg: &crate::snmp::trap::TrapConfig,
    local_ips: &[String],
) -> Result<(), String> {
    use crate::core::validate::*;
    check_ip(&cfg.target_ip, "目标地址")?;
    check_port(cfg.target_port, "目标端口")?;
    check_source_ip(&cfg.source_ip, local_ips, "源地址")?;
    if cfg.interval_ms == 0 {
        return Err("发送间隔必须 ≥ 1 ms".into());
    }
    Ok(())
}

/// Kafka 生产配置校验；批大小上限 10000（防止 Vec::with_capacity 无界分配）
pub fn validate_kafka_cfg(cfg: &crate::kafka::KafkaConfig) -> Result<(), String> {
    use crate::core::validate::*;
    check_brokers(&cfg.brokers, "Broker 地址")?;
    if cfg.topic.trim().is_empty() {
        return Err("Topic 不能为空".into());
    }
    // 兼容旧配置：eps = 0 / batch_size = 0 在 3.8.0 里表示「用最小速率 / 最小批量」，加载后由运行时归一到最小值，不再报错
    if !cfg.eps.is_finite() || cfg.eps < 0.0 || cfg.eps > 10_000_000.0 {
        return Err("速率必须在 0 到 10000000 之间".into());
    }
    if cfg.batch_size > 10_000 {
        return Err("批大小不能超过 10000".into());
    }
    Ok(())
}

/// Kafka 订阅配置校验（界面保存、开始订阅与 MCP patch_config 共用）：限幅 max_bytes 防单次 fetch 缓冲过大
pub fn validate_consume_cfg(cfg: &crate::kafka::consumer::ConsumeConfig) -> Result<(), String> {
    use crate::core::validate::*;
    check_brokers(&cfg.brokers, "Broker 地址")?;
    if cfg.topic.trim().is_empty() {
        return Err("Topic 不能为空".into());
    }
    if cfg.partition < 0 || cfg.partition > 100_000 {
        return Err(format!("分区号 {} 不在 0–100000 范围内", cfg.partition));
    }
    if !(1024..=16 * 1024 * 1024).contains(&cfg.max_bytes) {
        return Err(format!(
            "单次拉取字节上限 max_bytes={} 不在 1024–16777216（16 MiB）范围内",
            cfg.max_bytes
        ));
    }
    if !(1..=60_000).contains(&cfg.max_wait_ms) {
        return Err(format!("max_wait_ms={} 不在 1–60000 范围内", cfg.max_wait_ms));
    }
    Ok(())
}

/// 已受理、等结果回写的异步命令（生成证书 / SNMP 查询要走后台线程或 tokio）
pub struct PendingOp {
    pub id: String,
    pub tool: String,
    pub deadline: Instant,
    /// 本次等待的秒数（超时文案按它生成，不同工具不再共用「60 秒」）
    pub timeout_secs: u64,
    /// generate_cert：发起时 `CertState.gen_seq` 的基线；仅当序号前进后才读取结果，避免拿到别人的结果
    pub cert_seq: u64,
    /// 可选：结束后把结果导出到该路径（probe_* 写报告 CSV，snmp_query 写结果 CSV）
    pub export_path: Option<String>,
}

pub struct AiState {
    pub settings: settings::AppSettings,
    /// 最近一次点击的复制按钮：prompt / config / command
    pub copied: Option<&'static str>,
}

impl Default for AiState {
    fn default() -> Self {
        Self {
            settings: settings::load(),
            copied: None,
        }
    }
}

impl AiState {
    /// 翻转开关并立即落盘：`--mcp` 进程每次 tools/call 都会读 `settings.json`
    pub fn flip(&mut self) {
        self.settings.ai_access = !self.settings.ai_access;
        settings::save(&self.settings);
        crate::core::logbus::bus().push(
            crate::core::logbus::Level::Ok,
            "配置",
            format!(
                "AI 访问已{}（settings.json）",
                if self.settings.ai_access { "开启" } else { "关闭" }
            ),
        );
    }

    /// 翻转「启动时默认开启」：开启时若当前总开关是关闭的，顺带把本次也打开
    pub fn flip_default(&mut self) {
        self.settings.ai_access_default = !self.settings.ai_access_default;
        let mut msg = format!(
            "AI 访问「启动时默认开启」已{}（settings.json）",
            if self.settings.ai_access_default { "开启" } else { "关闭" }
        );
        if self.settings.ai_access_default && !self.settings.ai_access {
            self.settings.ai_access = true;
            msg.push_str("，并已开启 AI 访问");
        }
        settings::save(&self.settings);
        crate::core::logbus::bus().push(crate::core::logbus::Level::Ok, "配置", msg);
    }
}

// ---------------------------------------------------------------------------
// Syslog（自 main.rs / gui.rs 迁入：无头版也要用）
// ---------------------------------------------------------------------------

pub struct SyslogState {
    pub cfg: SyslogConfig,
    pub handle: Option<SyslogHandle>,
    pub local_ips: Vec<String>,
    /// 实时预览
    pub preview: String,
    /// 证书库条目（id, 显示名），进入 TLS 卡片时加载一次
    pub cert_choices: Vec<(String, String)>,
    pub cert_loaded: bool,
    pub msg: Option<(bool, String)>,
}

impl Default for SyslogState {
    fn default() -> Self {
        Self {
            cfg: crate::core::config::load("syslog"),
            handle: None,
            local_ips: util::local_ipv4_list(),
            preview: String::new(),
            cert_choices: Vec::new(),
            cert_loaded: false,
            msg: None,
        }
    }
}

#[cfg(test)]
mod probe_config_tests {
    use super::*;
    use crate::probe::{ProbeMode, DEFAULT_CONCURRENCY, MAX_CONCURRENCY};

    #[test]
    fn legacy_probe_json_defaults_to_full_and_32() {
        // 旧版 probe.json：没有 mode / concurrency 字段
        let old = r#"{"tab":1,"host":"10.0.0.1","port":22,"sni":"","timeout_ms":3000}"#;
        let f: ProbeFile = serde_json::from_str(old).unwrap();
        assert_eq!(f.tab, 1);
        assert_eq!(f.host, "10.0.0.1");
        assert_eq!(f.port, 22);
        assert_eq!(f.timeout_ms, 3000);
        assert_eq!(f.mode, "full");
        assert_eq!(f.concurrency, DEFAULT_CONCURRENCY);
        assert_eq!(DEFAULT_CONCURRENCY, 32);
        assert_eq!(MAX_CONCURRENCY, 64);
        // 空对象也走默认
        let e: ProbeFile = serde_json::from_str("{}").unwrap();
        assert_eq!(e.mode, "full");
        assert_eq!(e.concurrency, 32);
    }

    #[test]
    fn probe_json_mode_and_concurrency_are_lenient_and_clamped() {
        let s = r#"{"mode":" Standard ","concurrency":1000}"#;
        let f: ProbeFile = serde_json::from_str(s).unwrap();
        assert_eq!(f.mode, "standard");
        assert_eq!(f.concurrency, 64);
        let f: ProbeFile = serde_json::from_str(r#"{"mode":"bogus","concurrency":0}"#).unwrap();
        assert_eq!(f.mode, "full");
        assert_eq!(f.concurrency, DEFAULT_CONCURRENCY);
        let f: ProbeFile = serde_json::from_str(r#"{"mode":123,"concurrency":"8"}"#).unwrap();
        assert_eq!(f.mode, "full");
        assert_eq!(f.concurrency, DEFAULT_CONCURRENCY);
        let f: ProbeFile = serde_json::from_str(r#"{"mode":"standard","concurrency":-5}"#).unwrap();
        assert_eq!(f.mode, "standard");
        assert_eq!(f.concurrency, DEFAULT_CONCURRENCY);
        let f: ProbeFile = serde_json::from_str(r#"{"mode":"full","concurrency":7}"#).unwrap();
        assert_eq!(f.mode, "full");
        assert_eq!(f.concurrency, 7);
        // 序列化字段齐全且可往返
        let text = serde_json::to_string(&f).unwrap();
        assert!(text.contains("\"mode\":\"full\""));
        assert!(text.contains("\"concurrency\":7"));
        let back: ProbeFile = serde_json::from_str(&text).unwrap();
        assert_eq!(back.mode, "full");
        assert_eq!(back.concurrency, 7);
    }

    #[test]
    fn probe_state_from_file_and_from_state_roundtrip() {
        let f: ProbeFile = serde_json::from_str(r#"{"tab":0,"host":"example.com","port":443,"sni":"example.com","timeout_ms":2500,"mode":"standard","concurrency":12}"#).unwrap();
        let st = ProbeState {
            tab: f.tab,
            host: f.host.clone(),
            port: f.port,
            sni: f.sni.clone(),
            timeout_ms: f.timeout_ms,
            mode: ProbeMode::from_config(&f.mode),
            concurrency: crate::probe::normalize_concurrency(f.concurrency),
            running: false,
            slot: Arc::new(Mutex::new(None)),
            report: None,
            summary: String::new(),
        };
        assert_eq!(st.mode, ProbeMode::Standard);
        assert_eq!(st.concurrency, 12);
        let back = ProbeFile::from_state(&st);
        assert_eq!(back.mode, "standard");
        assert_eq!(back.concurrency, 12);
        // 运行态并发非法时保存会 clamp/回退默认
        let mut st2 = ProbeState {
            tab: 0,
            host: "h".into(),
            port: 443,
            sni: String::new(),
            timeout_ms: 2500,
            mode: ProbeMode::Full,
            concurrency: 999,
            running: false,
            slot: Arc::new(Mutex::new(None)),
            report: None,
            summary: String::new(),
        };
        assert_eq!(ProbeFile::from_state(&st2).concurrency, 64);
        st2.concurrency = 0;
        assert_eq!(ProbeFile::from_state(&st2).concurrency, 32);
        // 默认配置为 full / 32
        let d = ProbeFile::default();
        assert_eq!(d.mode, "full");
        assert_eq!(d.concurrency, 32);
    }
}
