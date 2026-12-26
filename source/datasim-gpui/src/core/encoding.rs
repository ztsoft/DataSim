//! 文本编码转换。
//!
//! Syslog 与 Kafka 的报文最终都是字节流，而现实环境中的设备/采集器未必用 UTF-8：
//! 国内不少设备发 GBK，日志文件也常是 GBK/GB18030。这里统一做「字符串 → 字节」
//! 与「字节 → 字符串」的转换，并按需探测来源编码。

use serde::{Deserialize, Serialize};

/// 支持的文本编码
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TextEncoding {
    /// UTF-8（默认，符合 RFC 5424 对 MSG 的要求）
    Utf8,
    /// 简体中文 Windows 常见编码
    Gbk,
    /// GBK 的超集，覆盖全部 Unicode 基本平面汉字
    Gb18030,
    /// 繁体中文
    Big5,
    /// 带 BOM 的 UTF-16
    Utf16Le,
    Utf16Be,
    /// 西欧单字节（Latin-1）
    Latin1,
}

impl Default for TextEncoding {
    fn default() -> Self {
        TextEncoding::Utf8
    }
}

impl TextEncoding {
    pub const ALL: &'static [TextEncoding] = &[
        TextEncoding::Utf8,
        TextEncoding::Gbk,
        TextEncoding::Gb18030,
        TextEncoding::Big5,
        TextEncoding::Utf16Le,
        TextEncoding::Utf16Be,
        TextEncoding::Latin1,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            TextEncoding::Utf8 => "UTF-8",
            TextEncoding::Gbk => "GBK",
            TextEncoding::Gb18030 => "GB18030",
            TextEncoding::Big5 => "Big5（繁体）",
            TextEncoding::Utf16Le => "UTF-16LE",
            TextEncoding::Utf16Be => "UTF-16BE",
            TextEncoding::Latin1 => "Latin-1",
        }
    }

    fn codec(self) -> Option<&'static encoding_rs::Encoding> {
        use encoding_rs as e;
        match self {
            TextEncoding::Utf8 => None, // 直通，避免多余拷贝
            TextEncoding::Gbk => Some(e::GBK),
            TextEncoding::Gb18030 => Some(e::GB18030),
            TextEncoding::Big5 => Some(e::BIG5),
            TextEncoding::Utf16Le => Some(e::UTF_16LE),
            TextEncoding::Utf16Be => Some(e::UTF_16BE),
            TextEncoding::Latin1 => Some(e::WINDOWS_1252),
        }
    }

    /// 字符串 → 字节。第二个返回值表示是否有字符无法用该编码表示（被替换）。
    pub fn encode(self, s: &str) -> (Vec<u8>, bool) {
        if !self.can_encode() {
            // 第二个返回值 true 表示"未能按该编码输出"，调用方应据此提示
            return (s.as_bytes().to_vec(), true);
        }
        match self.codec() {
            None => (s.as_bytes().to_vec(), false),
            Some(c) => {
                let (cow, _, had_errors) = c.encode(s);
                (cow.into_owned(), had_errors)
            }
        }
    }

    /// 字节 → 字符串。第二个返回值表示是否有非法字节（被替换为 U+FFFD）。
    pub fn decode(self, b: &[u8]) -> (String, bool) {
        match self.codec() {
            None => (String::from_utf8_lossy(b).into_owned(), std::str::from_utf8(b).is_err()),
            Some(c) => {
                let (cow, _, had_errors) = c.decode(b);
                (cow.into_owned(), had_errors)
            }
        }
    }

    /// 是否是多字节编码（用于界面提示与长度估算）
    pub fn is_multibyte(self) -> bool {
        !matches!(self, TextEncoding::Latin1)
    }

    /// 能否作为**输出**编码。
    ///
    /// UTF-16 只用于解码：一是它会让纯英文报文的每个字符变成 2 字节并插入 0x00，
    /// 绝大多数 syslog / kafka 消费端无法处理；二是 `encoding_rs` 本身也拒绝把它
    /// 当输出编码（会直接透传 UTF-8 字节）。
    pub fn can_encode(self) -> bool {
        !matches!(self, TextEncoding::Utf16Le | TextEncoding::Utf16Be)
    }

    /// 纯 ASCII 文本在本编码下是否字节不变。
    ///
    /// GBK / GB18030 / Big5 / Latin-1 都与 ASCII 兼容（0x00-0x7F 原样），
    /// 只有 UTF-16 会把每个字符变成 2 字节并插入 0x00。
    pub fn preserves_ascii(self) -> bool {
        !matches!(self, TextEncoding::Utf16Le | TextEncoding::Utf16Be)
    }

    /// 对纯 ASCII 报文是否危险（会插入 NUL 字节，多数 syslog/kafka 消费端无法处理）
    pub fn risky_for_ascii(self) -> bool {
        !self.preserves_ascii()
    }
}

/// 自动探测字节流的编码。
///
/// 顺序：BOM → 纯 ASCII → 合法 UTF-8 → 回退 GB18030（GBK 的超集）。
pub fn detect(b: &[u8]) -> TextEncoding {
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return TextEncoding::Utf8;
    }
    if b.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le;
    }
    if b.starts_with(&[0xFE, 0xFF]) {
        return TextEncoding::Utf16Be;
    }
    // 纯 ASCII 在 UTF-8 / GBK / GB18030 / Big5 / Latin-1 下字节完全一致，
    // 因此判为 UTF-8 不会造成任何信息损失。
    if b.is_ascii() {
        return TextEncoding::Utf8;
    }

    match std::str::from_utf8(b) {
        Ok(s) => {
            // 关键陷阱：GBK 的双字节汉字常常"恰好"是合法的 UTF-8。
            // 例如「中文」的 GBK 字节 D6 D0 CE C4 会被 UTF-8 解码成希伯来字母 + 希腊字母。
            // 因此 UTF-8 合法还不够，还要看解出来的内容合不合理：
            // 若一个汉字都没有、却出现来自希腊/西里尔/希伯来/阿拉伯/泰文区的大批字符，
            // 基本可以判定是 GBK 被误解码。
            if looks_like_misdecoded_gbk(s) {
                TextEncoding::Gb18030
            } else {
                TextEncoding::Utf8
            }
        }
        Err(_) => TextEncoding::Gb18030,
    }
}

/// 判断一段"合法的 UTF-8"是否更像"被误解码的 GBK"。
fn looks_like_misdecoded_gbk(s: &str) -> bool {
    let mut han = 0usize;
    let mut odd = 0usize;
    for c in s.chars() {
        let u = c as u32;
        if (0x4E00..=0x9FFF).contains(&u) {
            han += 1;
        } else if (0x0370..=0x06FF).contains(&u) || (0x0E00..=0x0E7F).contains(&u) {
            // 希腊/西里尔/希伯来/阿拉伯/泰文
            odd += 1;
        }
    }
    han == 0 && odd >= 2
}

/// 读取文本文件并按指定编码（或自动探测）解码。
///
/// Syslog 的「导入日志文件」用它：Windows 下的日志文件常是 GBK，
/// 直接 `read_to_string` 会整体失败。
pub fn read_text_file(path: &std::path::Path, enc: Option<TextEncoding>) -> anyhow::Result<(String, TextEncoding, bool)> {
    let raw = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("读取文件失败: {} ({e})", path.display()))?;
    let used = match enc {
        Some(e) => e,
        None => detect(&raw),
    };
    // 去掉 BOM，避免首行带不可见字符
    let body: &[u8] = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &raw[3..]
    } else if raw.starts_with(&[0xFF, 0xFE]) || raw.starts_with(&[0xFE, 0xFF]) {
        &raw[2..]
    } else {
        &raw
    };
    let (text, had_errors) = used.decode(body);
    Ok((text, used, had_errors))
}
