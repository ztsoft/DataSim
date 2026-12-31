use super::alarms::LegacyAlarm;

/// 合规判定口径名称（密评/等保口径）
pub const STANDARD: &str = "密评/等保口径（国密必选）";

/// 默认并发握手上限（保持优化前的默认性能：原硬编码 MAX_WORKERS = 32）
pub const DEFAULT_CONCURRENCY: usize = 32;
/// 并发上限（防止对目标主机突发过多连接；配置/入口均按 1..=64 校验或 clamp）
pub const MAX_CONCURRENCY: usize = 64;

/// 归一化并发数：0 / 非法值回退默认 32，其余 clamp 到 1..=64
pub fn normalize_concurrency(n: usize) -> usize {
    if n == 0 {
        DEFAULT_CONCURRENCY
    } else {
        n.clamp(1, MAX_CONCURRENCY)
    }
}

/// 探测档位：
/// - `full`（默认，完整档）：对 SUITES 逐协议版本、逐套件全量枚举握手（与历史行为一致）；
/// - `standard`（标准档）：每个现代协议版本仅选代表套件 / 关键合规项，握手数明显更少，
///   仍保留证书抓取、PQC 抗量子探测与旧 SSL 3.0 / TLS 1.0 / TLS 1.1 的必要探测以免漏掉弱协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProbeMode {
    #[default]
    Full,
    Standard,
}

impl ProbeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Standard => "standard",
        }
    }

    /// 严格解析（配置/入口校验用）：只接受 `full` / `standard`
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "full" => Some(Self::Full),
            "standard" => Some(Self::Standard),
            _ => None,
        }
    }

    /// 旧 probe.json 缺省 / 非法值：回退默认完整档
    pub fn from_config(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Self::Standard,
            _ => Self::Full,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "完整",
            Self::Standard => "标准",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::Full => "逐协议版本、逐套件全量枚举（默认，与历史行为一致）",
            Self::Standard => "每个协议版本精选代表套件 + 关键合规项（握手数明显更少，保留证书抓取与 PQC 探测）",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SuiteDef {
    pub id: u16,
    pub name: &'static str,
    /// OpenSSL 口径的最低协议版本：SSLv3 / TLSv1 / TLSv1.2 / TLSv1.3 / NTLSv1.1
    pub ver: &'static str,
    pub kx: &'static str,
    pub au: &'static str,
    pub enc: &'static str,
    pub mac: &'static str,
    /// 非空表示不安全弱套件及原因（RC4/3DES/DES/EXPORT/NULL/匿名/MD5/IDEA/RC2）
    pub weak: &'static str,
    /// 提示标签（CBC / SHA1）
    pub note: &'static str,
    /// 是否国密套件（SM2/SM4/SM3）
    pub gm: bool,
}

impl SuiteDef {
    pub fn is_tls13(&self) -> bool {
        self.ver == "TLSv1.3"
    }
    pub fn is_ntls(&self) -> bool {
        self.ver == "NTLSv1.1"
    }
    /// TLS 1.2 及以下（非 TLS1.3 / 非 NTLS）的候选套件
    pub fn is_tls12_family(&self) -> bool {
        matches!(self.ver, "SSLv3" | "TLSv1" | "TLSv1.2")
    }
    /// 可在 TLS 1.0 / 1.1 下探测的旧套件
    pub fn is_legacy(&self) -> bool {
        matches!(self.ver, "SSLv3" | "TLSv1")
    }
}

/// 一次探测的完整结果
#[derive(Clone, Debug)]
pub struct ProbeReport {
    /// "tls" 或 "ssh"
    pub kind: &'static str,
    pub target: String,
    pub elapsed_ms: u64,
    pub ok: bool,
    pub error: Option<String>,
    pub tls: Option<TlsReport>,
    pub ssh: Option<SshReport>,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, Default)]
pub struct Verdict {
    pub standard: String,
    /// 密评式总体结论：符合 / 基本符合 / 不符合 / 无法判定
    pub conclusion: &'static str,
    pub compliant: bool,
    pub gaps: Vec<String>,
    pub passes: Vec<String>,
    /// 等保 2.0 / 密评 GB/T 39786-2021 测评项逐条对照
    pub items: Vec<CheckItem>,
}

/// 一条等保/密评测评项对照
#[derive(Clone, Debug)]
pub struct CheckItem {
    /// 依据条款（如「等保 2.0 三级 8.1.2.2 b)」「密评 GB/T 39786-2021 三级 8.2.3」）
    pub basis: &'static str,
    /// 测评项
    pub title: &'static str,
    /// 符合 / 部分符合 / 不符合 / 不适用
    pub status: &'static str,
    /// 实测证据
    pub detail: String,
}

/// 结论适用范围说明（避免把对端探测当成正式测评结论）
pub const DISCLAIMER: &str = "以上为对端服务器密码算法与协议的初步对照分析（对照 GB/T 22239-2019 等保 2.0 三级「安全通信网络-通信传输」与 GB/T 39786-2021 密评三级「网络和通信安全」要求）；正式等保测评/密评还需结合系统定级、密码应用方案、密码产品认证与物理/设备/应用/管理等其他层面测评项综合判定。";

#[derive(Clone, Debug)]
pub struct VersionProbe {
    pub key: &'static str,
    pub label: &'static str,
    pub supported: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct SuiteHit {
    pub protocol: &'static str,
    pub id: u16,
    pub name: &'static str,
    pub kx: &'static str,
    pub au: &'static str,
    pub enc: &'static str,
    pub mac: &'static str,
    pub gm: bool,
    pub weak: &'static str,
    pub note: &'static str,
}

/// 一条 PQC（后量子/抗量子）能力命中
#[derive(Clone, Debug)]
pub struct PqcHit {
    /// kex（TLS 密钥交换）/ sig（TLS 签名算法）/ cert（TLS 证书公钥）/ hostkey（SSH 主机密钥）
    pub kind: &'static str,
    pub name: String,
    /// TLS 组的 wire id / 签名方案 code point（SSH 算法为 None）
    pub id: Option<u16>,
    pub note: &'static str,
}

pub fn pqc_kind_label(kind: &str) -> &'static str {
    match kind {
        "kex" => "密钥交换",
        "sig" => "签名算法",
        "cert" => "证书公钥",
        "hostkey" => "主机密钥",
        _ => "PQC",
    }
}

#[derive(Clone, Debug, Default)]
pub struct TlsReport {
    pub sni: String,
    /// 本次探测所用档位（full 默认 / standard）
    pub mode: ProbeMode,
    pub versions: Vec<VersionProbe>,
    pub suites: Vec<SuiteHit>,
    pub cert: Option<crate::certs::CertInfo>,
    pub cert_source: String,
    pub cert_error: Option<String>,
    pub probes_total: usize,
    pub probes_hit: usize,
    pub notes: Vec<String>,
    /// 探测到的 PQC 抗量子能力（ML-KEM / Kyber 混合组、ML-DSA 签名、PQC 证书）
    pub pqc: Vec<PqcHit>,
    /// 「淘汰算法」告警（附加信息，不参与合规判定）
    pub alarms: Vec<LegacyAlarm>,
}

#[derive(Clone, Debug)]
pub struct SshAlgo {
    pub name: String,
    pub gm: bool,
    pub weak: &'static str,
    pub note: &'static str,
    /// 是否 PQC 抗量子算法（mlkem / sntrup / ml-dsa 等）
    pub pqc: bool,
}

#[derive(Clone, Debug)]
pub struct SshGroup {
    /// kex / hostkey / cipher / mac / comp
    pub role: &'static str,
    pub label: &'static str,
    pub items: Vec<SshAlgo>,
}

#[derive(Clone, Debug, Default)]
pub struct SshReport {
    pub banner: String,
    pub groups: Vec<SshGroup>,
    /// 由 KEXINIT 清单识别出的 PQC 抗量子算法（kex / hostkey）
    pub pqc: Vec<PqcHit>,
    /// 「淘汰算法」告警（附加信息，不参与合规判定）
    pub alarms: Vec<LegacyAlarm>,
}

impl TlsReport {
    pub fn supported(&self, key: &str) -> bool {
        self.versions.iter().any(|v| v.key == key && v.supported)
    }
    pub fn hits(&self) -> impl Iterator<Item = &SuiteHit> {
        self.suites.iter()
    }
}
