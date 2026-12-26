//! SNMP v1 / v2c 的 BER 编解码（ASN.1 基础编码规则子集）。
//!
//! 同时服务于两个方向：
//! - Agent：解析请求 PDU，编码响应 PDU
//! - Trap：编码 Trap / Inform PDU

use anyhow::{anyhow, bail, Result};

pub type Oid = Vec<u32>;

// ---- ASN.1 标签 ----
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_IPADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;

// ---- PDU 标签 ----
pub const PDU_GET: u8 = 0xA0;
pub const PDU_GETNEXT: u8 = 0xA1;
pub const PDU_RESPONSE: u8 = 0xA2;
pub const PDU_SET: u8 = 0xA3;
pub const PDU_TRAP_V1: u8 = 0xA4;
pub const PDU_GETBULK: u8 = 0xA5;
pub const PDU_INFORM: u8 = 0xA6;
pub const PDU_TRAP_V2: u8 = 0xA7;
pub const PDU_REPORT: u8 = 0xA8;

pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB: u8 = 0x82;

fn enc_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.insert(0, (n & 0xff) as u8);
            n >>= 8;
        }
        let mut out = vec![0x80 | (bytes.len() as u8)];
        out.extend(bytes);
        out
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    out.extend(enc_len(content.len()));
    out.extend_from_slice(content);
    out
}

pub fn enc_int(v: i64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 {
        let redundant = (bytes[0] == 0x00 && bytes[1] & 0x80 == 0)
            || (bytes[0] == 0xFF && bytes[1] & 0x80 != 0);
        if redundant {
            bytes.remove(0);
        } else {
            break;
        }
    }
    tlv(TAG_INTEGER, &bytes)
}

pub fn enc_uint_tagged(tag: u8, v: u64) -> Vec<u8> {
    let mut bytes = v.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(tag, &bytes)
}

pub fn enc_string(s: &[u8]) -> Vec<u8> {
    tlv(TAG_OCTET_STRING, s)
}

pub fn enc_null() -> Vec<u8> {
    tlv(TAG_NULL, &[])
}

fn enc_base128(mut v: u64) -> Vec<u8> {
    let mut stack = vec![(v & 0x7f) as u8];
    v >>= 7;
    while v > 0 {
        stack.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
    stack.reverse();
    stack
}

pub fn enc_oid(oid: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    if oid.len() >= 2 {
        content.extend(enc_base128(oid[0] as u64 * 40 + oid[1] as u64));
        for &n in &oid[2..] {
            content.extend(enc_base128(n as u64));
        }
    } else if oid.len() == 1 {
        content.extend(enc_base128(oid[0] as u64 * 40));
    }
    tlv(TAG_OID, &content)
}

pub fn oid_to_string(oid: &[u32]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

pub fn parse_oid_string(s: &str) -> Result<Oid> {
    let s = s.trim().trim_start_matches('.');
    if s.is_empty() {
        bail!("OID 不能为空");
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 {
        bail!("OID 至少需要两段，例如 1.3.6.1");
    }
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        let n: u32 = p
            .parse()
            .map_err(|_| anyhow!("OID 段 '{p}' 不是合法数字"))?;
        out.push(n);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Value::Integer(v) => enc_int(*v),
            Value::OctetString(v) => enc_string(v),
            Value::Null => enc_null(),
            Value::Oid(o) => enc_oid(o),
            Value::IpAddress(ip) => tlv(TAG_IPADDRESS, ip),
            Value::Counter32(v) => enc_uint_tagged(TAG_COUNTER32, *v as u64),
            Value::Gauge32(v) => enc_uint_tagged(TAG_GAUGE32, *v as u64),
            Value::TimeTicks(v) => enc_uint_tagged(TAG_TIMETICKS, *v as u64),
            Value::Counter64(v) => enc_uint_tagged(TAG_COUNTER64, *v),
            Value::NoSuchObject => tlv(TAG_NO_SUCH_OBJECT, &[]),
            Value::NoSuchInstance => tlv(TAG_NO_SUCH_INSTANCE, &[]),
            Value::EndOfMibView => tlv(TAG_END_OF_MIB, &[]),
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "Integer",
            Value::OctetString(_) => "OctetString",
            Value::Null => "Null",
            Value::Oid(_) => "OID",
            Value::IpAddress(_) => "IpAddress",
            Value::Counter32(_) => "Counter32",
            Value::Gauge32(_) => "Gauge32",
            Value::TimeTicks(_) => "TimeTicks",
            Value::Counter64(_) => "Counter64",
            Value::NoSuchObject => "NoSuchObject",
            Value::NoSuchInstance => "NoSuchInstance",
            Value::EndOfMibView => "EndOfMibView",
        }
    }

    /// 转成便于界面展示的文本
    pub fn display(&self) -> String {
        match self {
            Value::Integer(v) => v.to_string(),
            Value::OctetString(v) => match std::str::from_utf8(v) {
                Ok(s) if s.chars().all(|c| !c.is_control()) => s.to_string(),
                _ => format!("0x{}", hex(v)),
            },
            Value::Null => "NULL".into(),
            Value::Oid(o) => oid_to_string(o),
            Value::IpAddress(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => v.to_string(),
            Value::Counter64(v) => v.to_string(),
            Value::NoSuchObject => "<无此对象>".into(),
            Value::NoSuchInstance => "<无此实例>".into(),
            Value::EndOfMibView => "<MIB 结束>".into(),
        }
    }
}

fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Debug)]
pub struct VarBind {
    pub oid: Oid,
    pub value: Value,
}

impl VarBind {
    pub fn encode(&self) -> Vec<u8> {
        let mut content = enc_oid(&self.oid);
        content.extend(self.value.encode());
        tlv(TAG_SEQUENCE, &content)
    }
}

#[derive(Clone, Debug)]
pub enum Pdu {
    GetRequest {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
    GetNextRequest {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
    GetBulkRequest {
        req_id: i32,
        non_repeaters: i32,
        max_repetitions: i32,
        varbinds: Vec<VarBind>,
    },
    Response {
        req_id: i32,
        error_status: i32,
        error_index: i32,
        varbinds: Vec<VarBind>,
    },
    SetRequest {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
    TrapV1 {
        enterprise: Oid,
        agent_addr: [u8; 4],
        generic: i32,
        specific: i32,
        time_stamp: u32,
        varbinds: Vec<VarBind>,
    },
    TrapV2 {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
    Inform {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
    /// SNMPv3 报告（引擎发现、未知用户、时间窗口错误等）
    Report {
        req_id: i32,
        varbinds: Vec<VarBind>,
    },
}

impl Pdu {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Pdu::GetRequest { req_id, varbinds } => {
                encode_std_pdu(PDU_GET, *req_id, 0, 0, varbinds)
            }
            Pdu::GetNextRequest { req_id, varbinds } => {
                encode_std_pdu(PDU_GETNEXT, *req_id, 0, 0, varbinds)
            }
            Pdu::SetRequest { req_id, varbinds } => {
                encode_std_pdu(PDU_SET, *req_id, 0, 0, varbinds)
            }
            Pdu::Response {
                req_id,
                error_status,
                error_index,
                varbinds,
            } => encode_std_pdu(PDU_RESPONSE, *req_id, *error_status, *error_index, varbinds),
            Pdu::GetBulkRequest {
                req_id,
                non_repeaters,
                max_repetitions,
                varbinds,
            } => encode_std_pdu(
                PDU_GETBULK,
                *req_id,
                *non_repeaters,
                *max_repetitions,
                varbinds,
            ),
            Pdu::TrapV2 { req_id, varbinds } => encode_std_pdu(PDU_TRAP_V2, *req_id, 0, 0, varbinds),
            Pdu::Inform { req_id, varbinds } => encode_std_pdu(PDU_INFORM, *req_id, 0, 0, varbinds),
            Pdu::Report { req_id, varbinds } => encode_std_pdu(PDU_REPORT, *req_id, 0, 0, varbinds),
            Pdu::TrapV1 {
                enterprise,
                agent_addr,
                generic,
                specific,
                time_stamp,
                varbinds,
            } => {
                let mut content = enc_oid(enterprise);
                content.extend(tlv(TAG_IPADDRESS, agent_addr));
                content.extend(enc_int(*generic as i64));
                content.extend(enc_int(*specific as i64));
                content.extend(enc_uint_tagged(TAG_TIMETICKS, *time_stamp as u64));
                content.extend(encode_varbind_list(varbinds));
                tlv(PDU_TRAP_V1, &content)
            }
        }
    }
}

fn encode_varbind_list(varbinds: &[VarBind]) -> Vec<u8> {
    let mut inner = Vec::new();
    for vb in varbinds {
        inner.extend(vb.encode());
    }
    tlv(TAG_SEQUENCE, &inner)
}

fn encode_std_pdu(tag: u8, req_id: i32, f2: i32, f3: i32, varbinds: &[VarBind]) -> Vec<u8> {
    let mut content = enc_int(req_id as i64);
    content.extend(enc_int(f2 as i64));
    content.extend(enc_int(f3 as i64));
    content.extend(encode_varbind_list(varbinds));
    tlv(tag, &content)
}

#[derive(Clone, Debug)]
pub struct Message {
    pub version: i32,
    pub community: Vec<u8>,
    pub pdu: Pdu,
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut content = enc_int(self.version as i64);
        content.extend(enc_string(&self.community));
        content.extend(self.pdu.encode());
        tlv(TAG_SEQUENCE, &content)
    }
}

// ---------------- 解码 ----------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        if self.pos + 2 > self.buf.len() {
            bail!("BER 数据不完整");
        }
        let tag = self.buf[self.pos];
        self.pos += 1;
        let mut len = self.buf[self.pos] as usize;
        self.pos += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            if n == 0 || n > 4 {
                bail!("不支持的 BER 长度字段");
            }
            if self.pos + n > self.buf.len() {
                bail!("BER 长度字段越界");
            }
            len = 0;
            for _ in 0..n {
                len = (len << 8) | self.buf[self.pos] as usize;
                self.pos += 1;
            }
        }
        if self.pos + len > self.buf.len() {
            bail!("BER 内容长度越界");
        }
        let v = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, v))
    }
}

fn decode_int(bytes: &[u8]) -> Result<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        bail!("INTEGER 长度非法");
    }
    let mut v: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in bytes {
        v = (v << 8) | b as i64;
    }
    Ok(v)
}

fn decode_uint(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() || bytes.len() > 9 {
        bail!("无符号整数长度非法");
    }
    // 9 字节仅允许首位是补零（BER 允许无符号数前导 0x00）；取末 8 字节，不能丢掉尾字节
    if bytes.len() == 9 && bytes[0] != 0 {
        bail!("无符号整数溢出（超过 64 位）");
    }
    let mut v: u64 = 0;
    let start = bytes.len().saturating_sub(8);
    for &x in &bytes[start..] {
        v = (v << 8) | x as u64;
    }
    Ok(v)
}

pub fn decode_oid(bytes: &[u8]) -> Result<Oid> {
    if bytes.is_empty() {
        bail!("OID 为空");
    }
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut first = true;
    let mut sub_len = 0usize;
    for &b in bytes {
        // 防止超长子标识导致 u64 回绕（每字节 7 位，超过 9 字节一律视为非法）
        sub_len += 1;
        if sub_len > 9 || acc > (u64::MAX >> 7) {
            bail!("OID 子标识过长");
        }
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            sub_len = 0;
            if acc > u32::MAX as u64 + 80 {
                bail!("OID 子标识超过 32 位：{acc}");
            }
            if first {
                let a = (acc / 40).min(2) as u32;
                let b2 = (acc - a as u64 * 40) as u32;
                out.push(a);
                out.push(b2);
                first = false;
            } else {
                out.push(acc as u32);
            }
            acc = 0;
        }
    }
    Ok(out)
}

/// 32 位无符号整数值（Counter32 / Gauge32 / TimeTicks）：超过 u32::MAX 报错而不是静默截断
fn decode_u32(content: &[u8], what: &str) -> Result<u32> {
    let v = decode_uint(content)?;
    if v > u32::MAX as u64 {
        bail!("{what} 超过 32 位：{v}");
    }
    Ok(v as u32)
}

fn decode_value(tag: u8, content: &[u8]) -> Result<Value> {
    Ok(match tag {
        TAG_INTEGER => Value::Integer(decode_int(content)?),
        TAG_OCTET_STRING => Value::OctetString(content.to_vec()),
        TAG_NULL => Value::Null,
        TAG_OID => Value::Oid(decode_oid(content)?),
        TAG_IPADDRESS => {
            if content.len() != 4 {
                bail!("IpAddress 长度错误");
            }
            Value::IpAddress([content[0], content[1], content[2], content[3]])
        }
        TAG_COUNTER32 => Value::Counter32(decode_u32(content, "Counter32")?),
        TAG_GAUGE32 => Value::Gauge32(decode_u32(content, "Gauge32")?),
        TAG_TIMETICKS => Value::TimeTicks(decode_u32(content, "TimeTicks")?),
        TAG_COUNTER64 => Value::Counter64(decode_uint(content)?),
        TAG_NO_SUCH_OBJECT => Value::NoSuchObject,
        TAG_NO_SUCH_INSTANCE => Value::NoSuchInstance,
        TAG_END_OF_MIB => Value::EndOfMibView,
        TAG_OPAQUE => Value::OctetString(content.to_vec()),
        _ => bail!("不支持的 BER 类型 0x{tag:02X}"),
    })
}

fn decode_varbinds(content: &[u8]) -> Result<Vec<VarBind>> {
    let mut r = Reader::new(content);
    let mut out = Vec::new();
    while !r.eof() {
        let (tag, seq) = r.read_tlv()?;
        if tag != TAG_SEQUENCE {
            bail!("VarBind 不是 SEQUENCE");
        }
        let mut ir = Reader::new(seq);
        let (t1, oid_b) = ir.read_tlv()?;
        if t1 != TAG_OID {
            bail!("VarBind 缺少 OID");
        }
        let oid = decode_oid(oid_b)?;
        let (t2, v_b) = ir.read_tlv()?;
        let value = decode_value(t2, v_b)?;
        out.push(VarBind { oid, value });
    }
    Ok(out)
}

pub fn decode_message(buf: &[u8]) -> Result<Message> {
    let mut r = Reader::new(buf);
    let (tag, content) = r.read_tlv()?;
    if tag != TAG_SEQUENCE {
        bail!("报文不是 SEQUENCE，可能不是 SNMP");
    }
    let mut m = Reader::new(content);
    let (t_ver, ver_b) = m.read_tlv()?;
    if t_ver != TAG_INTEGER {
        bail!("缺少版本字段");
    }
    let version = decode_int(ver_b)? as i32;
    let (t_comm, comm_b) = m.read_tlv()?;
    if t_comm != TAG_OCTET_STRING {
        bail!("缺少 community 字段");
    }
    let community = comm_b.to_vec();
    let (pdu_tag, pdu_b) = m.read_tlv()?;
    let pdu = decode_pdu(pdu_tag, pdu_b)?;
    Ok(Message {
        version,
        community,
        pdu,
    })
}

pub fn decode_pdu(tag: u8, content: &[u8]) -> Result<Pdu> {
    if tag == PDU_TRAP_V1 {
        let mut r = Reader::new(content);
        let (t, ent) = r.read_tlv()?;
        if t != TAG_OID {
            bail!("Trap v1 缺少 enterprise");
        }
        let enterprise = decode_oid(ent)?;
        let (t, addr) = r.read_tlv()?;
        if t != TAG_IPADDRESS || addr.len() != 4 {
            bail!("Trap v1 agent-addr 非法");
        }
        let agent_addr = [addr[0], addr[1], addr[2], addr[3]];
        let (_, g) = r.read_tlv()?;
        let generic = decode_int(g)? as i32;
        let (_, s) = r.read_tlv()?;
        let specific = decode_int(s)? as i32;
        let (_, ts) = r.read_tlv()?;
        let time_stamp = decode_uint(ts)? as u32;
        let (t, vb) = r.read_tlv()?;
        if t != TAG_SEQUENCE {
            bail!("Trap v1 缺少 varbind 列表");
        }
        let varbinds = decode_varbinds(vb)?;
        return Ok(Pdu::TrapV1 {
            enterprise,
            agent_addr,
            generic,
            specific,
            time_stamp,
            varbinds,
        });
    }

    let mut r = Reader::new(content);
    let (_, id_b) = r.read_tlv()?;
    let req_id = decode_int(id_b)? as i32;
    let (_, f2_b) = r.read_tlv()?;
    let f2 = decode_int(f2_b)? as i32;
    let (_, f3_b) = r.read_tlv()?;
    let f3 = decode_int(f3_b)? as i32;
    let (t, vb_b) = r.read_tlv()?;
    if t != TAG_SEQUENCE {
        bail!("PDU 缺少 varbind 列表");
    }
    let varbinds = decode_varbinds(vb_b)?;

    Ok(match tag {
        PDU_GET => Pdu::GetRequest { req_id, varbinds },
        PDU_GETNEXT => Pdu::GetNextRequest { req_id, varbinds },
        PDU_SET => Pdu::SetRequest { req_id, varbinds },
        PDU_RESPONSE => Pdu::Response {
            req_id,
            error_status: f2,
            error_index: f3,
            varbinds,
        },
        PDU_GETBULK => Pdu::GetBulkRequest {
            req_id,
            non_repeaters: f2,
            max_repetitions: f3,
            varbinds,
        },
        PDU_TRAP_V2 => Pdu::TrapV2 { req_id, varbinds },
        PDU_INFORM => Pdu::Inform { req_id, varbinds },
        PDU_REPORT => Pdu::Report { req_id, varbinds },
        _ => bail!("不支持的 PDU 类型 0x{tag:02X}"),
    })
}
