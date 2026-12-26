//! SNMP 数据模型：OID 条目、值生成规则、随机 OID 树生成。

use rand::Rng;
use serde::{Deserialize, Serialize};

use super::ber::{oid_to_string, parse_oid_string, Oid, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueKind {
    Integer,
    OctetString,
    Counter32,
    Gauge32,
    TimeTicks,
    IpAddress,
    Oid,
    Counter64,
}

impl ValueKind {
    pub const ALL: &'static [ValueKind] = &[
        ValueKind::Integer,
        ValueKind::OctetString,
        ValueKind::Counter32,
        ValueKind::Gauge32,
        ValueKind::TimeTicks,
        ValueKind::IpAddress,
        ValueKind::Oid,
        ValueKind::Counter64,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            ValueKind::Integer => "Integer (整数)",
            ValueKind::OctetString => "OctetString (字符串)",
            ValueKind::Counter32 => "Counter32 (计数器)",
            ValueKind::Gauge32 => "Gauge32 (计量值)",
            ValueKind::TimeTicks => "TimeTicks (时间计数)",
            ValueKind::IpAddress => "IpAddress (IP地址)",
            ValueKind::Oid => "OID (对象标识)",
            ValueKind::Counter64 => "Counter64 (64位计数)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueMode {
    Fixed,
    Random,
}

/// 单条 OID 定义
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidEntry {
    pub oid: String,
    pub kind: ValueKind,
    pub mode: ValueMode,
    /// 固定值（Fixed 模式）或最小值（Random 模式）
    pub min: String,
    /// Random 模式下的最大值
    pub max: String,
}

impl OidEntry {
    pub fn new(oid: &str, kind: ValueKind, mode: ValueMode, min: &str, max: &str) -> Self {
        Self {
            oid: oid.to_string(),
            kind,
            mode,
            min: min.to_string(),
            max: max.to_string(),
        }
    }

    pub fn parsed_oid(&self) -> Option<Oid> {
        parse_oid_string(&self.oid).ok()
    }

    /// 按规则生成一次取值
    pub fn generate(&self, rng: &mut impl Rng) -> Value {
        match self.kind {
            ValueKind::Integer => {
                let v = self.rand_i64(rng, -2147483648, 2147483647);
                Value::Integer(v)
            }
            ValueKind::OctetString => {
                if self.mode == ValueMode::Fixed {
                    Value::OctetString(self.min.as_bytes().iter().copied().take(1024).collect())
                } else {
                    let lo = self.min.parse::<usize>().unwrap_or(8).clamp(1, 255);
                    let hi = self.max.parse::<usize>().unwrap_or(16).clamp(lo, 255);
                    let n = rng.gen_range(lo..=hi);
                    let s: String = (0..n)
                        .map(|_| char::from(b'a' + rng.gen_range(0u8..26)))
                        .collect();
                    Value::OctetString(s.into_bytes())
                }
            }
            ValueKind::Counter32 => Value::Counter32(self.rand_u32(rng, 0, 4_000_000_000)),
            ValueKind::Gauge32 => Value::Gauge32(self.rand_u32(rng, 0, 100_000)),
            ValueKind::TimeTicks => Value::TimeTicks(self.rand_u32(rng, 0, 4_000_000_000)),
            ValueKind::Counter64 => {
                let v = if self.mode == ValueMode::Fixed {
                    self.min.parse::<u64>().unwrap_or(0)
                } else {
                    let cap = u64::MAX / 2;
                    // lo 也要压到 cap 以内，否则上界小于下界（gen_range 空范围）
                    let lo = self.min.parse::<u64>().unwrap_or(0).min(cap);
                    let hi = self.max.parse::<u64>().unwrap_or(cap).clamp(lo, cap);
                    rng.gen_range(lo..=hi)
                };
                Value::Counter64(v)
            }
            ValueKind::IpAddress => {
                if self.mode == ValueMode::Fixed {
                    match parse_ipv4(&self.min) {
                        Some(ip) => Value::IpAddress(ip),
                        None => Value::IpAddress([10, 0, 0, 1]),
                    }
                } else {
                    Value::IpAddress([
                        rng.gen_range(1u8..224),
                        rng.gen_range(0u8..=255),
                        rng.gen_range(0u8..=255),
                        rng.gen_range(1u8..=254),
                    ])
                }
            }
            ValueKind::Oid => {
                if self.mode == ValueMode::Fixed {
                    match parse_oid_string(&self.min) {
                        Ok(o) => Value::Oid(o),
                        Err(_) => Value::Oid(vec![1, 3, 6, 1, 4, 1, 99999]),
                    }
                } else {
                    Value::Oid(vec![
                        1,
                        3,
                        6,
                        1,
                        4,
                        1,
                        rng.gen_range(1u32..99999),
                        rng.gen_range(1u32..=32),
                    ])
                }
            }
        }
    }

    fn rand_i64(&self, rng: &mut impl Rng, dmin: i64, dmax: i64) -> i64 {
        if self.mode == ValueMode::Fixed {
            return self.min.trim().parse().unwrap_or(0);
        }
        let lo = self.min.trim().parse::<i64>().unwrap_or(dmin);
        let hi = self.max.trim().parse::<i64>().unwrap_or(dmax);
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        rng.gen_range(lo..=hi)
    }

    fn rand_u32(&self, rng: &mut impl Rng, dmin: u32, dmax: u32) -> u32 {
        if self.mode == ValueMode::Fixed {
            return self.min.trim().parse().unwrap_or(0);
        }
        let lo = self.min.trim().parse::<u32>().unwrap_or(dmin);
        let hi = self.max.trim().parse::<u32>().unwrap_or(dmax);
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        rng.gen_range(lo..=hi)
    }

    /// 界面展示用的取值预览
    pub fn preview(&self) -> String {
        let mut rng = rand::thread_rng();
        let s = self.generate(&mut rng).display();
        if s.len() <= 64 {
            s
        } else {
            format!("{}…", truncate_bytes(&s, 64))
        }
    }
}

/// 截断到不超过 max_bytes 字节（按字符边界），防止超长固定值/最大值进入响应与界面预览
fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse().ok()?;
    }
    Some(out)
}

/// 随机 OID 树生成参数
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RandomOidSpec {
    pub prefix: String,
    pub count: usize,
    pub depth_min: usize,
    pub depth_max: usize,
    /// 末段是否使用连续索引（更像真实 MIB 表）
    pub sequential_index: bool,
    pub kind: ValueKind,
    pub mode: ValueMode,
    pub min: String,
    pub max: String,
}

impl Default for RandomOidSpec {
    fn default() -> Self {
        Self {
            prefix: "1.3.6.1.4.1.99999".to_string(),
            count: 20,
            depth_min: 1,
            depth_max: 2,
            sequential_index: true,
            kind: ValueKind::Integer,
            mode: ValueMode::Random,
            min: "0".to_string(),
            max: "100".to_string(),
        }
    }
}

impl RandomOidSpec {
    /// 生成一批 OID 条目（自动去重、按字典序返回）
    pub fn generate(&self) -> Vec<OidEntry> {
        let mut rng = rand::thread_rng();
        let base = match parse_oid_string(&self.prefix) {
            Ok(o) => o,
            Err(_) => vec![1, 3, 6, 1, 4, 1, 99999],
        };
        let dmin = self.depth_min.clamp(0, 12);
        let dmax = self.depth_max.max(dmin).clamp(0, 12);
        let mut set: std::collections::BTreeSet<Vec<u32>> = std::collections::BTreeSet::new();
        let mut guard = 0;
        while set.len() < self.count && guard < self.count * 50 {
            guard += 1;
            let mut oid = base.clone();
            if self.sequential_index {
                let depth = rng.gen_range(dmin..=dmax);
                for _ in 0..depth.saturating_sub(1) {
                    oid.push(rng.gen_range(1u32..=32));
                }
                if depth == 0 {
                    oid.push(set.len() as u32);
                } else {
                    oid.push(set.len() as u32);
                }
            } else {
                let depth = rng.gen_range(dmin..=dmax);
                for _ in 0..depth.max(1) {
                    oid.push(rng.gen_range(1u32..=99999));
                }
            }
            set.insert(oid);
        }

        set.into_iter()
            .map(|oid| {
                OidEntry::new(
                    &oid_to_string(&oid),
                    self.kind,
                    self.mode,
                    &self.default_min(self.kind),
                    &self.default_max(self.kind),
                )
            })
            .collect()
    }

    fn default_min(&self, kind: ValueKind) -> String {
        if !self.min.is_empty() {
            return truncate_bytes(&self.min, 1024);
        }
        match kind {
            ValueKind::OctetString => "8".into(),
            _ => "0".into(),
        }
    }

    fn default_max(&self, kind: ValueKind) -> String {
        if !self.max.is_empty() {
            return truncate_bytes(&self.max, 1024);
        }
        match kind {
            ValueKind::Integer => "100".into(),
            ValueKind::OctetString => "16".into(),
            ValueKind::Counter32 | ValueKind::TimeTicks => "4000000000".into(),
            ValueKind::Gauge32 => "100000".into(),
            ValueKind::Counter64 => "100000000".into(),
            ValueKind::IpAddress => "".into(),
            ValueKind::Oid => "".into(),
        }
    }
}

/// 默认 MIB 预设：标准 system 组，便于被 NMS 直接识别为一台设备
pub fn default_mib() -> Vec<OidEntry> {
    vec![
        OidEntry::new(
            "1.3.6.1.2.1.1.1.0",
            ValueKind::OctetString,
            ValueMode::Fixed,
            "DataSim Network Device Simulator v1.0",
            "",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.1.2.0",
            ValueKind::Oid,
            ValueMode::Fixed,
            "1.3.6.1.4.1.99999.1.1",
            "",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.1.3.0",
            ValueKind::TimeTicks,
            ValueMode::Random,
            "100000",
            "4000000000",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.1.4.0",
            ValueKind::OctetString,
            ValueMode::Fixed,
            "sec-team@example.com",
            "",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.1.5.0",
            ValueKind::OctetString,
            ValueMode::Fixed,
            "sim-device-01",
            "",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.1.6.0",
            ValueKind::OctetString,
            ValueMode::Fixed,
            "IDC-A-Rack-12",
            "",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.2.1.0",
            ValueKind::Integer,
            ValueMode::Random,
            "4",
            "48",
        ),
        OidEntry::new(
            "1.3.6.1.2.1.2.2.1.8.1",
            ValueKind::Integer,
            ValueMode::Fixed,
            "1",
            "",
        ),
    ]
}

/// 常见 Trap 预设
pub struct TrapPreset {
    pub name: &'static str,
    pub trap_oid: &'static str,
    pub extra: &'static [(&'static str, &'static str, ValueKind)],
}

pub const TRAP_PRESETS: &[TrapPreset] = &[
    TrapPreset {
        name: "coldStart（设备冷启动）",
        trap_oid: "1.3.6.1.6.3.1.1.5.1",
        extra: &[],
    },
    TrapPreset {
        name: "warmStart（设备热启动）",
        trap_oid: "1.3.6.1.6.3.1.1.5.2",
        extra: &[],
    },
    TrapPreset {
        name: "linkDown（接口 Down）",
        trap_oid: "1.3.6.1.6.3.1.1.5.3",
        extra: &[("1.3.6.1.2.1.2.2.1.1", "1", ValueKind::Integer)],
    },
    TrapPreset {
        name: "linkUp（接口 Up）",
        trap_oid: "1.3.6.1.6.3.1.1.5.4",
        extra: &[("1.3.6.1.2.1.2.2.1.1", "1", ValueKind::Integer)],
    },
    TrapPreset {
        name: "authenticationFailure（认证失败）",
        trap_oid: "1.3.6.1.6.3.1.1.5.5",
        extra: &[],
    },
    TrapPreset {
        name: "自定义企业 Trap",
        trap_oid: "1.3.6.1.4.1.99999.0.1",
        extra: &[("1.3.6.1.4.1.99999.1.1.0", "1", ValueKind::Integer)],
    },
];
