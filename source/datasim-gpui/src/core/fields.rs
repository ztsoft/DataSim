//! 自定义字段：结构化变量与日志行字段改写。
//!
//! 两个用途：
//! 1. 模板里用 `{{f:字段名}}` 引用，按配置的生成方式产生值（固定 / 列表 / 范围 / 随机 / IP / 时间）；
//! 2. 导入日志文件时，把每一行中同名字段的值就地替换，实现"改字段而不改整行"。
//!
//! 字段改写要兼容常见日志格式，例如：
//! - `src_ip=10.0.0.1`（logfmt）
//! - `"src_ip":"10.0.0.1"`（JSON）
//! - `"src_ip": "10.0.0.1"`（JSON 带空格）
//! - `src_ip: 10.0.0.1`（YAML/键值）
//! 替换后保留原有的引号风格。

use rand::Rng;
use serde::{Deserialize, Serialize};

/// 字段取值方式
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FieldMode {
    /// 固定值
    Fixed,
    /// 列表随机取一，用 `|` 或 `,` 分隔
    List,
    /// 整数范围，如 `1-100`
    Range,
    /// 指定长度的随机字母数字
    Random,
    /// 随机 IPv4，可带前缀，如 `192.168.1.`
    Ip,
    /// 当前时间，value 为格式串（留空用默认）
    Time,
}

impl FieldMode {
    pub const ALL: &'static [FieldMode] = &[
        FieldMode::Fixed,
        FieldMode::List,
        FieldMode::Range,
        FieldMode::Random,
        FieldMode::Ip,
        FieldMode::Time,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            FieldMode::Fixed => "固定值",
            FieldMode::List => "列表随机",
            FieldMode::Range => "整数范围",
            FieldMode::Random => "随机字符串",
            FieldMode::Ip => "随机 IP",
            FieldMode::Time => "当前时间",
        }
    }

    /// value 输入框的提示
    pub fn hint(&self) -> &'static str {
        match self {
            FieldMode::Fixed => "固定不变的值",
            FieldMode::List => "a|b|c 或 a,b,c",
            FieldMode::Range => "1-100",
            FieldMode::Random => "长度，如 8",
            FieldMode::Ip => "前缀，如 192.168.1.",
            FieldMode::Time => "%Y-%m-%d %H:%M:%S",
        }
    }
}

/// 一个自定义字段
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub mode: FieldMode,
    pub value: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl FieldSpec {
    pub fn new(name: &str, mode: FieldMode, value: &str) -> Self {
        Self {
            name: name.into(),
            mode,
            value: value.into(),
            enabled: true,
        }
    }

    /// 按配置产生一个取值
    pub fn sample(&self, rng: &mut impl Rng) -> String {
        match self.mode {
            FieldMode::Fixed => self.value.clone(),
            FieldMode::List => {
                let items: Vec<&str> = self
                    .value
                    .split(['|', ','])
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                if items.is_empty() {
                    return String::new();
                }
                items[rng.gen_range(0..items.len())].to_string()
            }
            FieldMode::Range => {
                let (a, b) = parse_range(&self.value).unwrap_or((0, 100));
                if b <= a {
                    a.to_string()
                } else {
                    rng.gen_range(a..=b).to_string()
                }
            }
            FieldMode::Random => {
                let n = self.value.trim().parse::<usize>().unwrap_or(8).clamp(1, 64);
                const CH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
                (0..n)
                    .map(|_| CH[rng.gen_range(0..CH.len())] as char)
                    .collect()
            }
            FieldMode::Ip => {
                // 前缀给几段就固定几段，剩余段随机补齐，总长度恒为 4 段
                let t = self.value.trim().trim_end_matches('.');
                let parts: Vec<&str> = t
                    .split('.')
                    .filter(|p| !p.is_empty() && p.parse::<u8>().is_ok())
                    .collect();
                let fixed = parts.len().min(3);
                let mut out = parts[..fixed].join(".");
                for i in fixed..4 {
                    // 最后一段避开 0 与广播地址
                    let n = if i == 3 {
                        rng.gen_range(1..=254)
                    } else {
                        rng.gen_range(0..=254)
                    };
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(&n.to_string());
                }
                if out.is_empty() {
                    format!(
                        "192.168.1.{}",
                        rng.gen_range(1..=254)
                    )
                } else {
                    out
                }
            }
            FieldMode::Time => {
                let fmt = if self.value.trim().is_empty() {
                    "%Y-%m-%d %H:%M:%S"
                } else {
                    self.value.trim()
                };
                // chrono 对非法格式串（如结尾裸 % 或 %.2f）返回 fmt::Error，直接 to_string() 会 panic（拖死采样与发送）；
                // 这里用 fmt::write 接收错误并回退默认格式
                let mut s = String::new();
                match std::fmt::write(&mut s, format_args!("{}", chrono::Local::now().format(fmt))) {
                    Ok(()) => s,
                    Err(_) => chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                }
            }
        }
    }
}

fn parse_range(s: &str) -> Option<(i64, i64)> {
    let (a, b) = s.split_once(['-', '~'])?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// 为所有启用的字段生成当次取值（供模板 `{{f:名称}}` 使用）
pub fn sample_all(specs: &[FieldSpec], rng: &mut impl Rng) -> Vec<(String, String)> {
    specs
        .iter()
        .filter(|f| f.enabled && !f.name.trim().is_empty())
        .map(|f| (f.name.trim().to_string(), f.sample(rng)))
        .collect()
}

/// 在日志行中把 `name` 字段的值替换为 `new_val`，保留原有引号风格。
///
/// 支持 `name=v`、`"name":"v"`、`"name": "v"`、`name: v` 四种常见写法。
/// 找不到该字段时原样返回。
pub fn rewrite_line(line: &str, name: &str, new_val: &str) -> String {
    if name.is_empty() || line.is_empty() {
        return line.to_string();
    }
    let bytes = line.as_bytes();
    let nlen = name.len();
    let mut out = String::with_capacity(line.len() + new_val.len());
    let mut i = 0usize;
    let mut last = 0usize;

    while i + nlen <= bytes.len() {
        // 检查此处是否为字段名，且前一个字符是边界
        let is_name = &bytes[i..i + nlen] == name.as_bytes();
        let boundary_ok = i == 0 || {
            let p = bytes[i - 1];
            !(p.is_ascii_alphanumeric() || p == b'_')
        };
        if !is_name || !boundary_ok {
            i += 1;
            continue;
        }

        // 名字后面必须是分隔符（可隔空白）
        let mut j = i + nlen;
        let mut quoted_name = false;
        if j < bytes.len() && bytes[j] == b'"' {
            // "name"
            quoted_name = true;
            j += 1;
        }
        while j < bytes.len() && bytes[j] == b' ' {
            j += 1;
        }
        if j >= bytes.len() || (bytes[j] != b'=' && bytes[j] != b':') {
            i += 1;
            continue;
        }
        let sep = bytes[j];
        j += 1;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            j += 1;
        }

        // 提取旧值范围 [vstart, vend)
        let (vstart, vend, had_quote) = if j < bytes.len() && bytes[j] == b'"' {
            let s = j + 1;
            let mut k = s;
            while k < bytes.len() && bytes[k] != b'"' {
                k += 1;
            }
            (s, k.min(bytes.len()), true)
        } else {
            let s = j;
            let mut k = s;
            while k < bytes.len() {
                let c = bytes[k];
                if c == b' '
                    || c == b','
                    || c == b';'
                    || c == b'"'
                    || c == b'}'
                    || c == b')'
                    || c == b'\n'
                    || c == b'\r'
                    || c == b'\t'
                {
                    break;
                }
                k += 1;
            }
            (s, k, false)
        };
        if vstart > vend {
            i += 1;
            continue;
        }

        // 拼接：原文到旧值前 + 新值 + 旧值后的引号（若有）
        out.push_str(&line[last..vstart]);
        out.push_str(new_val);
        last = vend;
        if had_quote {
            // vend 指向收尾引号，保留它
            last = vend;
        }
        i = vend.max(i + nlen + 1);
        let _ = (sep, quoted_name);
    }

    if last == 0 {
        return line.to_string();
    }
    out.push_str(&line[last..]);
    out
}
