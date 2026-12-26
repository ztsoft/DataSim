//! Avro 二进制编解码（零依赖实现）。
//!
//! 覆盖 Avro 1.11 规范里的全部基础类型：`null` / `boolean` / `int` / `long` /
//! `float` / `double` / `bytes` / `string`，以及复合类型 `record` / `enum` /
//! `array` / `map` / `union` / `fixed`。
//!
//! # 为什么自己实现
//!
//! 官方 `apache-avro` crate 依赖较重（zstd、snap、bzip2 等压缩后端），会给
//! 4 MB 的单文件工具增加可观体积；而本工具只需要「按 schema 编码一条 JSON 记录」
//! 与「按 schema 解码看一眼」，用不到 schema 演进、对象容器文件等特性。
//!
//! # 与 Confluent Schema Registry 的关系
//!
//! Confluent 的线格式是：`0x00` + 4 字节大端 schema ID + 裸 Avro 数据。
//! [`Codec`] 通过 `schema_id` 控制是否加这个头；解码时自动识别并剥离。
//!
//! # 已知边界
//!
//! - **不支持具名类型引用**（`{"type": "MyRecord"}`）：schema 必须把 record /
//!   enum / fixed 的定义就地展开。这挡住了自引用结构（链表、树），但覆盖了
//!   日志类消息的绝大多数形态，且能给出明确的错误提示而不是静默出错。
//! - `bytes` / `fixed` 类型的输入按 UTF-8 文本取其字节；二进制场景建议在
//!   JSON 里用可打印字符表达，或改用 `{"$hex": "..."}`（见 [`json_to_bytes`]）。

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use serde_json::Value;

/// Avro schema 的类型模型。
///
/// 与 spec 一一对应，额外记录名称用于报错定位。
#[derive(Clone, Debug, PartialEq)]
pub enum Schema {
    Null,
    Boolean,
    Int,
    Long,
    Float,
    Double,
    Bytes,
    String,
    Record {
        name: String,
        fields: Vec<FieldDef>,
    },
    Enum {
        name: String,
        symbols: Vec<String>,
    },
    Array(Box<Schema>),
    Map(Box<Schema>),
    Union(Vec<Schema>),
    Fixed {
        name: String,
        size: usize,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct FieldDef {
    pub name: String,
    pub schema: Schema,
    /// JSON 里可省略该字段（schema 声明了 default）
    pub has_default: bool,
    pub default: Option<Value>,
}

impl Schema {
    /// 用于报错时展示的类型名
    pub fn type_name(&self) -> String {
        match self {
            Schema::Null => "null".into(),
            Schema::Boolean => "boolean".into(),
            Schema::Int => "int".into(),
            Schema::Long => "long".into(),
            Schema::Float => "float".into(),
            Schema::Double => "double".into(),
            Schema::Bytes => "bytes".into(),
            Schema::String => "string".into(),
            Schema::Record { name, .. } => format!("record {name}"),
            Schema::Enum { name, .. } => format!("enum {name}"),
            Schema::Array(_) => "array".into(),
            Schema::Map(_) => "map".into(),
            Schema::Union(_) => "union".into(),
            Schema::Fixed { name, size } => format!("fixed {name}({size})"),
        }
    }

    /// 是否为 union（union 不能嵌套 union，解析时用于校验）
    fn is_union(&self) -> bool {
        matches!(self, Schema::Union(_))
    }
}

// ---------------------------------------------------------------------------
// schema 解析
// ---------------------------------------------------------------------------

/// 解析 Avro schema（JSON 文本）。
pub fn parse_schema(json: &str) -> Result<Schema> {
    let v: Value =
        serde_json::from_str(json).map_err(|e| anyhow!("schema 不是合法 JSON：{e}"))?;
    // 用 anyhow! 拼前缀而不是 .context()：context 会遮蔽内层原因，
    // 导致「未知类型 MyType」这种关键提示在 to_string() 里看不到
    let s = parse_value(&v).map_err(|e| anyhow!("schema 解析失败：{e}"))?;
    // union 不能直接嵌套 union
    fn check(s: &Schema) -> Result<()> {
        match s {
            Schema::Union(items) => {
                if items.is_empty() {
                    bail!("union 至少需要一个分支");
                }
                for it in items {
                    if it.is_union() {
                        bail!("union 不能直接嵌套 union");
                    }
                    check(it)?;
                }
            }
            Schema::Record { fields, .. } => {
                for f in fields {
                    check(&f.schema)?;
                }
            }
            Schema::Enum { symbols, .. } => {
                if symbols.is_empty() {
                    bail!("enum 至少需要一个 symbol");
                }
                let mut seen = std::collections::HashSet::new();
                for s in symbols {
                    if !seen.insert(s.as_str()) {
                        bail!("enum symbol 重复：{s}");
                    }
                }
            }
            Schema::Fixed { size, .. } => {
                if *size == 0 {
                    bail!("fixed 的 size 必须大于 0");
                }
            }
            _ => {}
        }
        Ok(())
    }
    check(&s)?;
    Ok(s)
}

fn parse_value(v: &Value) -> Result<Schema> {
    match v {
        Value::String(s) => parse_primitive(s),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                out.push(parse_value(it)?);
            }
            Ok(Schema::Union(out))
        }
        Value::Object(map) => {
            let ty = map
                .get("type")
                .ok_or_else(|| anyhow!("缺少 type 字段"))?;
            // {"type": ["null","string"]} 这种需要递归
            match ty {
                Value::Array(_) | Value::Object(_) => parse_value(ty),
                Value::String(t) => parse_complex(t, map),
                _ => bail!("type 字段类型不合法：{ty}"),
            }
        }
        _ => bail!("schema 只能是字符串、数组或对象"),
    }
}

fn parse_primitive(s: &str) -> Result<Schema> {
    Ok(match s {
        "null" => Schema::Null,
        "boolean" => Schema::Boolean,
        "int" => Schema::Int,
        "long" => Schema::Long,
        "float" => Schema::Float,
        "double" => Schema::Double,
        "bytes" => Schema::Bytes,
        "string" => Schema::String,
        other => bail!(
            "未知类型 `{other}`。注意：本工具不支持具名类型引用，\
             请把 record / enum / fixed 的定义直接写在引用处"
        ),
    })
}

fn parse_complex(t: &str, map: &serde_json::Map<String, Value>) -> Result<Schema> {
    match t {
        // {"type":"int"} 这种简单包装
        "null" | "boolean" | "int" | "long" | "float" | "double" | "bytes" | "string" => {
            parse_primitive(t)
        }
        "record" => {
            let name = map
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("anonymous")
                .to_string();
            let arr = map
                .get("fields")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("record `{name}` 缺少 fields 数组"))?;
            let mut fields = Vec::with_capacity(arr.len());
            let mut seen = std::collections::HashSet::new();
            for f in arr {
                let fname = f
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("record `{name}` 里有字段缺少 name"))?
                    .to_string();
                if !seen.insert(fname.clone()) {
                    bail!("record `{name}` 字段重名：{fname}");
                }
                let fty = f
                    .get("type")
                    .ok_or_else(|| anyhow!("record `{name}` 的字段 `{fname}` 缺少 type"))?;
                let schema = parse_value(fty)
                    .map_err(|e| anyhow!("解析 `{name}.{fname}` 失败：{e}"))?;
                let default = f.get("default").cloned();
                fields.push(FieldDef {
                    name: fname,
                    schema,
                    has_default: default.is_some(),
                    default,
                });
            }
            Ok(Schema::Record { name, fields })
        }
        "enum" => {
            let name = map
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("anonymous")
                .to_string();
            let syms = map
                .get("symbols")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("enum `{name}` 缺少 symbols 数组"))?;
            let mut symbols = Vec::with_capacity(syms.len());
            for s in syms {
                symbols.push(
                    s.as_str()
                        .ok_or_else(|| anyhow!("enum `{name}` 的 symbol 必须是字符串"))?
                        .to_string(),
                );
            }
            Ok(Schema::Enum { name, symbols })
        }
        "array" => {
            let items = map
                .get("items")
                .ok_or_else(|| anyhow!("array 缺少 items"))?;
            Ok(Schema::Array(Box::new(parse_value(items)?)))
        }
        "map" => {
            let values = map
                .get("values")
                .ok_or_else(|| anyhow!("map 缺少 values"))?;
            Ok(Schema::Map(Box::new(parse_value(values)?)))
        }
        "fixed" => {
            let name = map
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("anonymous")
                .to_string();
            let size = map
                .get("size")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| anyhow!("fixed `{name}` 缺少 size"))? as usize;
            Ok(Schema::Fixed { name, size })
        }
        other => bail!("未知复合类型 `{other}`"),
    }
}

// ---------------------------------------------------------------------------
// 编码
// ---------------------------------------------------------------------------

/// 编码器：持有已解析的 schema 与可选的 Confluent schema ID。
#[derive(Clone, Debug)]
pub struct Codec {
    schema: Schema,
    /// Some 表示输出 Confluent 线格式（0x00 + 4 字节大端 ID）
    schema_id: Option<u32>,
}

/// Confluent 线格式的魔数
pub const CONFLUENT_MAGIC: u8 = 0x00;

impl Codec {
    /// `schema_id` 为 Some 时输出 Confluent 格式。
    pub fn new(schema_json: &str, schema_id: Option<u32>) -> Result<Self> {
        Ok(Self {
            schema: parse_schema(schema_json)?,
            schema_id,
        })
    }

    #[allow(dead_code)]
    pub fn from_schema(schema: Schema, schema_id: Option<u32>) -> Self {
        Self { schema, schema_id }
    }

    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    pub fn schema_id(&self) -> Option<u32> {
        self.schema_id
    }

    /// 把一条 JSON 记录编码为 Avro 二进制。
    pub fn encode_json(&self, json: &str) -> Result<Vec<u8>> {
        let v: Value =
            serde_json::from_str(json).map_err(|e| anyhow!("记录不是合法 JSON：{e}"))?;
        let mut out = Vec::with_capacity(128);
        if let Some(id) = self.schema_id {
            out.push(CONFLUENT_MAGIC);
            out.extend_from_slice(&id.to_be_bytes());
        }
        encode_value(&self.schema, &v, &mut out)?;
        Ok(out)
    }

    /// 从 Avro 二进制解码回 JSON 值（自动识别 Confluent 头）。
    pub fn decode(&self, bytes: &[u8]) -> Result<Value> {
        let payload = match confluent_payload(bytes) {
            Some((_id, rest)) => rest,
            None => bytes,
        };
        let mut r = Reader::new(payload);
        let v = decode_value(&self.schema, &mut r)?;
        if !r.is_empty() {
            bail!(
                "解码后仍剩余 {} 字节，schema 与实际数据不匹配",
                r.remaining()
            );
        }
        Ok(v)
    }

    /// 从字节里读出 Confluent schema ID（若不是该格式返回 None）。
    pub fn peek_schema_id(bytes: &[u8]) -> Option<u32> {
        confluent_payload(bytes).map(|(id, _)| id)
    }

    /// 校验一段 JSON 能否按当前 schema 编码，供界面「校验」按钮使用。
    #[allow(dead_code)]
    pub fn validate(&self, json: &str) -> Result<usize> {
        Ok(self.encode_json(json)?.len())
    }
}

/// 识别 Confluent 线格式，返回 (schema_id, 裸 Avro 数据)。
///
/// 判据：首字节 0x00 且总长 >= 5。真实 Avro 数据首字节为 0x00 的概率极低
/// （只有 long 的 0 值如此），因此这一判据在实践中足够可靠。
pub fn confluent_payload(bytes: &[u8]) -> Option<(u32, &[u8])> {
    if bytes.len() >= 5 && bytes[0] == CONFLUENT_MAGIC {
        let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        Some((id, &bytes[5..]))
    } else {
        None
    }
}

fn encode_value(s: &Schema, v: &Value, out: &mut Vec<u8>) -> Result<()> {
    match s {
        Schema::Null => {
            if !v.is_null() {
                bail!("期望 null，实际是 {}", json_kind(v));
            }
        }
        Schema::Boolean => {
            let b = v
                .as_bool()
                .ok_or_else(|| anyhow!("期望 boolean，实际是 {}", json_kind(v)))?;
            out.push(if b { 1 } else { 0 });
        }
        Schema::Int => {
            let n = v
                .as_i64()
                .ok_or_else(|| anyhow!("期望 int，实际是 {}", json_kind(v)))?;
            if n < i32::MIN as i64 || n > i32::MAX as i64 {
                bail!("{n} 超出 int 范围");
            }
            write_long(n, out);
        }
        Schema::Long => {
            let n = v
                .as_i64()
                .ok_or_else(|| anyhow!("期望 long，实际是 {}", json_kind(v)))?;
            write_long(n, out);
        }
        Schema::Float => {
            let f = v
                .as_f64()
                .ok_or_else(|| anyhow!("期望 float，实际是 {}", json_kind(v)))?;
            out.extend_from_slice(&(f as f32).to_le_bytes());
        }
        Schema::Double => {
            let f = v
                .as_f64()
                .ok_or_else(|| anyhow!("期望 double，实际是 {}", json_kind(v)))?;
            out.extend_from_slice(&f.to_le_bytes());
        }
        Schema::Bytes => {
            let b = json_to_bytes(v)?;
            write_long(b.len() as i64, out);
            out.extend_from_slice(&b);
        }
        Schema::String => {
            let s = v
                .as_str()
                .ok_or_else(|| anyhow!("期望 string，实际是 {}", json_kind(v)))?;
            write_long(s.len() as i64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Schema::Record { name, fields } => {
            let obj = v
                .as_object()
                .ok_or_else(|| anyhow!("`{name}` 期望 JSON 对象，实际是 {}", json_kind(v)))?;
            for f in fields {
                let fv = match obj.get(&f.name) {
                    Some(x) => x,
                    None => match &f.default {
                        Some(d) => d,
                        None => bail!("record `{name}` 缺少字段 `{}`", f.name),
                    },
                };
                encode_value(&f.schema, fv, out)
                    .map_err(|e| anyhow!("编码 `{name}.{}` 失败：{e}", f.name))?;
            }
        }
        Schema::Enum { name, symbols } => {
            let s = v
                .as_str()
                .ok_or_else(|| anyhow!("enum `{name}` 期望字符串，实际是 {}", json_kind(v)))?;
            let idx = symbols
                .iter()
                .position(|x| x == s)
                .ok_or_else(|| {
                    anyhow!(
                        "enum `{name}` 没有 symbol `{s}`，可选：{}",
                        symbols.join(" / ")
                    )
                })?;
            write_long(idx as i64, out);
        }
        Schema::Array(items) => {
            let arr = v
                .as_array()
                .ok_or_else(|| anyhow!("期望数组，实际是 {}", json_kind(v)))?;
            if !arr.is_empty() {
                write_long(arr.len() as i64, out);
                for (i, it) in arr.iter().enumerate() {
                    encode_value(items, it, out)
                        .map_err(|e| anyhow!("编码数组第 {} 项失败：{e}", i + 1))?;
                }
            }
            // 终止块
            write_long(0, out);
        }
        Schema::Map(values) => {
            let obj = v
                .as_object()
                .ok_or_else(|| anyhow!("期望 JSON 对象（map），实际是 {}", json_kind(v)))?;
            if !obj.is_empty() {
                write_long(obj.len() as i64, out);
                // BTreeMap 保证 key 顺序稳定，便于复现
                let sorted: BTreeMap<&String, &Value> = obj.iter().collect();
                for (k, val) in sorted {
                    write_long(k.len() as i64, out);
                    out.extend_from_slice(k.as_bytes());
                    encode_value(values, val, out)
                        .map_err(|e| anyhow!("编码 map 键 `{k}` 失败：{e}"))?;
                }
            }
            write_long(0, out);
        }
        Schema::Union(branches) => {
            // 按声明顺序尝试，第一个成功即用（Avro 规范语义）
            let mut last_err = None;
            for (i, b) in branches.iter().enumerate() {
                let mut tmp = Vec::new();
                match encode_value(b, v, &mut tmp) {
                    Ok(()) => {
                        write_long(i as i64, out);
                        out.extend_from_slice(&tmp);
                        return Ok(());
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let names: Vec<String> = branches.iter().map(|b| b.type_name()).collect();
            bail!(
                "值 {} 不匹配 union 的任何分支（{}）：{}",
                json_kind(v),
                names.join(" | "),
                last_err.map(|e| e.to_string()).unwrap_or_default()
            );
        }
        Schema::Fixed { name, size } => {
            let b = json_to_bytes(v)?;
            if b.len() != *size {
                bail!("fixed `{name}` 需要 {size} 字节，实际 {} 字节", b.len());
            }
            out.extend_from_slice(&b);
        }
    }
    Ok(())
}

/// bytes / fixed 的 JSON 输入。
///
/// 默认把字符串按 UTF-8 取字节；也支持 `{"$hex": "0a0b0c"}` 表达任意二进制，
/// 以及 `{"$len": 16}` 生成指定长度的填充字节（便于构造定长字段）。
fn json_to_bytes(v: &Value) -> Result<Vec<u8>> {
    if let Some(s) = v.as_str() {
        return Ok(s.as_bytes().to_vec());
    }
    if let Some(obj) = v.as_object() {
        if let Some(h) = obj.get("$hex").and_then(|x| x.as_str()) {
            let clean: String = h.chars().filter(|c| !c.is_whitespace()).collect();
            if clean.len() % 2 != 0 {
                bail!("$hex 长度必须为偶数");
            }
            let mut out = Vec::with_capacity(clean.len() / 2);
            let bytes = clean.as_bytes();
            for i in (0..bytes.len()).step_by(2) {
                let hi = hex_val(bytes[i])?;
                let lo = hex_val(bytes[i + 1])?;
                out.push(hi * 16 + lo);
            }
            return Ok(out);
        }
        if let Some(n) = obj.get("$len").and_then(|x| x.as_u64()) {
            // 上限 1 MiB：避免异常大值触发巨量分配
            if n > (1 << 20) {
                bail!("$len 不能超过 1048576");
            }
            return Ok(vec![0u8; n as usize]);
        }
    }
    bail!("期望字符串或 {{\"$hex\":\"..\"}} / {{\"$len\":N}}，实际是 {}", json_kind(v))
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("$hex 含非法字符 `{}`", b as char),
    }
}

/// zigzag + varint 编码（Avro 的 int / long 都用它）
fn write_long(n: i64, out: &mut Vec<u8>) {
    let mut u = ((n << 1) ^ (n >> 63)) as u64;
    while u >= 0x80 {
        out.push((u as u8) | 0x80);
        u >>= 7;
    }
    out.push(u as u8);
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_f64() => "浮点数",
        Value::Number(_) => "整数",
        Value::String(_) => "string",
        Value::Array(_) => "数组",
        Value::Object(_) => "对象",
    }
}

// ---------------------------------------------------------------------------
// 解码
// ---------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    /// 解码元素预算：每解一个值扣 1，耗尽即报错。
    /// 防止对端用零消耗元素类型（null / 全 null record）配一个巨大的数组计数把内存吃光。
    budget: usize,
    /// 零字节元素（不消耗任何输入字节却产出 Value）的独立计数与硬上限：
    /// 这类元素（null / 全 null record）无论输入多大都最多 10 万个 → 最坏约 3 MB 的 Value，防 256× 内存放大。
    zero_spent: usize,
    zero_cap: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        // 元素预算：随输入规模线性增长（带底数 262144，兼容「全 null 字段 record 数组」等自产数据），
        // 同时设总量上限 200 万（每个 Value 32 字节 → 最坏约 64 MB）
        const BASE: usize = 262_144;
        const MAX_VALUES: usize = 2_000_000;
        const ZERO_BYTE_CAP: usize = 100_000;
        let budget = buf
            .len()
            .saturating_mul(8)
            .saturating_add(BASE)
            .min(MAX_VALUES);
        Self {
            buf,
            pos: 0,
            budget,
            zero_spent: 0,
            zero_cap: ZERO_BYTE_CAP,
        }
    }

    /// 解完一个数组元素 / 映射条目后调用：若该元素没有消耗任何输入字节（零消耗类型），计入零字节上限
    fn note_zero(&mut self, before: usize) -> Result<()> {
        if self.pos == before {
            self.zero_spent += 1;
            if self.zero_spent > self.zero_cap {
                bail!(
                    "解码元素过多：零字节元素超过上限 {}（数据异常）",
                    self.zero_cap
                );
            }
        }
        Ok(())
    }

    fn spend(&mut self) -> Result<()> {
        if self.budget == 0 {
            bail!("解码元素数超出限额（数据异常或嵌套过深）");
        }
        self.budget -= 1;
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            bail!("数据提前结束：需要 {n} 字节，只剩 {}", self.remaining());
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_long(&mut self) -> Result<i64> {
        let mut u: u64 = 0;
        let mut shift = 0;
        loop {
            if shift > 63 {
                bail!("varint 过长（超过 10 字节）");
            }
            let b = self.byte()?;
            u |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        Ok(((u >> 1) as i64) ^ -((u & 1) as i64))
    }

    fn read_len(&mut self) -> Result<usize> {
        let n = self.read_long()?;
        if n < 0 {
            bail!("长度不能为负：{n}");
        }
        Ok(n as usize)
    }
}

fn decode_value(s: &Schema, r: &mut Reader<'_>) -> Result<Value> {
    r.spend()?;
    Ok(match s {
        Schema::Null => Value::Null,
        Schema::Boolean => Value::Bool(r.byte()? != 0),
        Schema::Int => Value::from(r.read_long()? as i64),
        Schema::Long => Value::from(r.read_long()?),
        Schema::Float => {
            let b = r.take(4)?;
            Value::from(f32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f64)
        }
        Schema::Double => {
            let b = r.take(8)?;
            Value::from(f64::from_le_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        Schema::Bytes => {
            let n = r.read_len()?;
            let b = r.take(n)?;
            // 能按 UTF-8 解就输出文本，否则用 $hex
            match std::str::from_utf8(b) {
                Ok(s) if b.iter().all(|c| !c.is_ascii_control() || *c == b'\t') => {
                    Value::String(s.to_string())
                }
                _ => {
                    let hex: String = b.iter().map(|c| format!("{c:02x}")).collect();
                    let mut m = serde_json::Map::new();
                    m.insert("$hex".into(), Value::String(hex));
                    Value::Object(m)
                }
            }
        }
        Schema::String => {
            let n = r.read_len()?;
            let b = r.take(n)?;
            Value::String(String::from_utf8_lossy(b).to_string())
        }
        Schema::Record { fields, .. } => {
            let mut m = serde_json::Map::new();
            for f in fields {
                let v = decode_value(&f.schema, r)
                    .map_err(|e| anyhow!("解码字段 `{}` 失败：{e}", f.name))?;
                m.insert(f.name.clone(), v);
            }
            Value::Object(m)
        }
        Schema::Enum { name, symbols } => {
            let i = r.read_long()?;
            let idx = usize::try_from(i)
                .map_err(|_| anyhow!("enum `{name}` 索引为负：{i}"))?;
            let s = symbols
                .get(idx)
                .ok_or_else(|| anyhow!("enum `{name}` 索引越界：{idx}"))?;
            Value::String(s.clone())
        }
        Schema::Array(items) => {
            let mut arr = Vec::new();
            loop {
                let mut n = r.read_long()?;
                if n == 0 {
                    break;
                }
                // 负值时先读块字节数（我们编码时不产生，但兼容其他实现）
                if n < 0 {
                    n = n
                        .checked_neg()
                        .ok_or_else(|| anyhow!("数组块计数非法：{n}"))?;
                    let _block_size = r.read_long()?;
                }
                // 元素数不能超过剩余预算（零消耗元素类型也无法放大分配）
                if n as u64 > r.budget as u64 {
                    bail!("数组元素数异常：{n}（剩余预算 {}）", r.budget);
                }
                for _ in 0..n {
                    let before = r.pos;
                    arr.push(decode_value(items, r)?);
                    r.note_zero(before)?;
                }
            }
            Value::Array(arr)
        }
        Schema::Map(values) => {
            let mut m = serde_json::Map::new();
            loop {
                let mut n = r.read_long()?;
                if n == 0 {
                    break;
                }
                if n < 0 {
                    n = n
                        .checked_neg()
                        .ok_or_else(|| anyhow!("映射块计数非法：{n}"))?;
                    let _block_size = r.read_long()?;
                }
                if n as u64 > r.budget as u64 {
                    bail!("映射条目数异常：{n}（剩余预算 {}）", r.budget);
                }
                for _ in 0..n {
                    let before = r.pos;
                    let klen = r.read_len()?;
                    let k = String::from_utf8_lossy(r.take(klen)?).to_string();
                    let v = decode_value(values, r)?;
                    m.insert(k, v);
                    r.note_zero(before)?;
                }
            }
            Value::Object(m)
        }
        Schema::Union(branches) => {
            let i = r.read_long()?;
            let idx = usize::try_from(i).map_err(|_| anyhow!("union 索引为负：{i}"))?;
            let b = branches
                .get(idx)
                .ok_or_else(|| anyhow!("union 索引越界：{idx}（共 {} 个分支）", branches.len()))?;
            decode_value(b, r)?
        }
        Schema::Fixed { size, .. } => {
            let b = r.take(*size)?;
            match std::str::from_utf8(b) {
                Ok(s) if s.is_ascii() => Value::String(s.to_string()),
                _ => {
                    let hex: String = b.iter().map(|c| format!("{c:02x}")).collect();
                    let mut m = serde_json::Map::new();
                    m.insert("$hex".into(), Value::String(hex));
                    Value::Object(m)
                }
            }
        }
    })
}

// ---------------------------------------------------------------------------
// 结构摘要（供界面展示）
// ---------------------------------------------------------------------------

/// 把 schema 展开成「字段路径 = 类型」的清单，便于在界面上确认解析结果。
pub fn field_list(schema: &Schema) -> Vec<(String, String)> {
    let mut out = Vec::new();
    walk(schema, "", &mut out);
    out
}

fn walk(s: &Schema, prefix: &str, out: &mut Vec<(String, String)>) {
    match s {
        Schema::Record { fields, .. } => {
            for f in fields {
                let path = if prefix.is_empty() {
                    f.name.clone()
                } else {
                    format!("{prefix}.{}", f.name)
                };
                match &f.schema {
                    Schema::Record { .. } | Schema::Array(_) | Schema::Map(_) => {
                        walk(&f.schema, &path, out);
                    }
                    other => out.push((path, other.type_name())),
                }
            }
        }
        Schema::Array(inner) => walk(inner, &format!("{prefix}[]"), out),
        Schema::Map(inner) => walk(inner, &format!("{prefix}{{}}"), out),
        other if !prefix.is_empty() => out.push((prefix.to_string(), other.type_name())),
        _ => {}
    }
}
