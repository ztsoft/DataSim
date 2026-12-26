//! SNMPv3 消息结构编解码（RFC 3412 / RFC 3414）。
//!
//! 结构：
//! ```text
//! Message ::= SEQUENCE {
//!   msgVersion INTEGER (3),
//!   msgGlobalData SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel },
//!   msgSecurityParameters OCTET STRING,   -- UsmSecurityParameters 的 DER
//!   msgData CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING }
//! }
//! ScopedPDU ::= SEQUENCE { contextEngineID, contextName, data(Pdu) }
//! ```

use anyhow::{bail, Result};

use super::ber::{self, Pdu};

pub const FLAG_AUTH: u8 = 0x01;
pub const FLAG_PRIV: u8 = 0x02;
pub const FLAG_REPORTABLE: u8 = 0x04;
pub const SECURITY_MODEL_USM: i32 = 3;

#[derive(Clone, Debug, Default)]
pub struct UsmParams {
    pub engine_id: Vec<u8>,
    pub boots: i32,
    pub time: i32,
    pub user: Vec<u8>,
    pub auth_params: Vec<u8>,
    pub priv_params: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ScopedPdu {
    pub context_engine_id: Vec<u8>,
    pub context_name: Vec<u8>,
    pub pdu: Pdu,
}

#[derive(Clone, Debug)]
pub enum V3Data {
    Plain(ScopedPdu),
    Encrypted(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct V3Message {
    pub msg_id: i32,
    pub max_size: i32,
    pub flags: u8,
    pub security_model: i32,
    pub usm: UsmParams,
    pub data: V3Data,
}

impl V3Message {
    pub fn new(msg_id: i32, flags: u8, usm: UsmParams, data: V3Data) -> Self {
        Self {
            msg_id,
            max_size: 65507,
            flags,
            security_model: SECURITY_MODEL_USM,
            usm,
            data,
        }
    }

    pub fn has_auth(&self) -> bool {
        self.flags & FLAG_AUTH != 0
    }
    pub fn has_priv(&self) -> bool {
        self.flags & FLAG_PRIV != 0
    }

    /// 把认证参数清零（用于计算/校验 HMAC）
    pub fn zeroed_auth(&self, len: usize) -> Self {
        let mut m = self.clone();
        m.usm.auth_params = vec![0u8; len];
        m
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut global = ber::enc_int(self.msg_id as i64);
        global.extend(ber::enc_int(self.max_size as i64));
        global.extend(ber::enc_string(&[self.flags]));
        global.extend(ber::enc_int(self.security_model as i64));

        let mut usm = ber::enc_string(&self.usm.engine_id);
        usm.extend(ber::enc_int(self.usm.boots as i64));
        usm.extend(ber::enc_int(self.usm.time as i64));
        usm.extend(ber::enc_string(&self.usm.user));
        usm.extend(ber::enc_string(&self.usm.auth_params));
        usm.extend(ber::enc_string(&self.usm.priv_params));
        let usm_der = ber::tlv(ber::TAG_SEQUENCE, &usm);

        let mut content = ber::enc_int(3);
        content.extend(ber::tlv(ber::TAG_SEQUENCE, &global));
        content.extend(ber::enc_string(&usm_der));
        match &self.data {
            V3Data::Plain(s) => {
                let mut sp = ber::enc_string(&s.context_engine_id);
                sp.extend(ber::enc_string(&s.context_name));
                sp.extend(s.pdu.encode());
                content.extend(ber::tlv(ber::TAG_SEQUENCE, &sp));
            }
            V3Data::Encrypted(ct) => content.extend(ber::enc_string(ct)),
        }
        ber::tlv(ber::TAG_SEQUENCE, &content)
    }
}

// ---------------- 解析 ----------------

struct R<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    #[allow(dead_code)]
    fn eof(&self) -> bool {
        self.p >= self.b.len()
    }
    fn tlv(&mut self) -> Result<(u8, &'a [u8])> {
        if self.p + 2 > self.b.len() {
            bail!("SNMPv3 报文不完整");
        }
        let tag = self.b[self.p];
        self.p += 1;
        let mut len = self.b[self.p] as usize;
        self.p += 1;
        if len & 0x80 != 0 {
            let n = len & 0x7f;
            if n == 0 || n > 4 || self.p + n > self.b.len() {
                bail!("SNMPv3 长度字段非法");
            }
            len = 0;
            for _ in 0..n {
                len = (len << 8) | self.b[self.p] as usize;
                self.p += 1;
            }
        }
        if self.p + len > self.b.len() {
            bail!("SNMPv3 内容越界");
        }
        let v = &self.b[self.p..self.p + len];
        self.p += len;
        Ok((tag, v))
    }
}

fn as_int(b: &[u8]) -> Result<i32> {
    if b.is_empty() || b.len() > 4 {
        bail!("INTEGER 长度非法");
    }
    // 用 i64 做符号扩展后再截成 i32，避免 4 字节负数「双重符号扩展」解错
    let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in b {
        v = (v << 8) | x as i64;
    }
    Ok(v as i32)
}

pub fn decode(buf: &[u8]) -> Result<V3Message> {
    let mut outer = R::new(buf);
    let (tag, body) = outer.tlv()?;
    if tag != ber::TAG_SEQUENCE {
        bail!("不是 SNMPv3 报文");
    }
    let mut r = R::new(body);
    let (t, ver_b) = r.tlv()?;
    if t != ber::TAG_INTEGER {
        bail!("缺少版本字段");
    }
    let ver = as_int(ver_b)?;
    if ver != 3 {
        bail!("版本不是 3（实际 {ver}）");
    }

    let (t, g_b) = r.tlv()?;
    if t != ber::TAG_SEQUENCE {
        bail!("缺少 msgGlobalData");
    }
    let mut g = R::new(g_b);
    let (_, id_b) = g.tlv()?;
    let msg_id = as_int(id_b)?;
    let (_, size_b) = g.tlv()?;
    let max_size = as_int(size_b)?;
    let (_, flags_b) = g.tlv()?;
    let flags = *flags_b.first().unwrap_or(&0);
    let (_, model_b) = g.tlv()?;
    let security_model = as_int(model_b)?;

    let (t, sec_b) = r.tlv()?;
    if t != ber::TAG_OCTET_STRING {
        bail!("缺少 msgSecurityParameters");
    }
    // USM 参数本身是 DER SEQUENCE
    let mut s = R::new(sec_b);
    let (st, s_body) = s.tlv()?;
    if st != ber::TAG_SEQUENCE {
        bail!("USM 参数不是 SEQUENCE");
    }
    let mut u = R::new(s_body);
    let (_, eid) = u.tlv()?;
    let (_, boots_b) = u.tlv()?;
    let (_, time_b) = u.tlv()?;
    let (_, user_b) = u.tlv()?;
    let (_, auth_b) = u.tlv()?;
    let (_, priv_b) = u.tlv()?;
    let usm = UsmParams {
        engine_id: eid.to_vec(),
        boots: as_int(boots_b)?,
        time: as_int(time_b)?,
        user: user_b.to_vec(),
        auth_params: auth_b.to_vec(),
        priv_params: priv_b.to_vec(),
    };

    let (dt, d_b) = r.tlv()?;
    let data = match dt {
        ber::TAG_SEQUENCE => {
            let mut sp = R::new(d_b);
            let (_, ctx_eid) = sp.tlv()?;
            let (_, ctx_name) = sp.tlv()?;
            let (pt, p_b) = sp.tlv()?;
            let pdu = ber::decode_pdu(pt, p_b)?;
            V3Data::Plain(ScopedPdu {
                context_engine_id: ctx_eid.to_vec(),
                context_name: ctx_name.to_vec(),
                pdu,
            })
        }
        ber::TAG_OCTET_STRING => V3Data::Encrypted(d_b.to_vec()),
        _ => bail!("msgData 类型非法 0x{dt:02X}"),
    };

    Ok(V3Message {
        msg_id,
        max_size,
        flags,
        security_model,
        usm,
        data,
    })
}

/// 把加密的 msgData 解出明文 ScopedPDU
pub fn decode_scoped_plain(buf: &[u8]) -> Result<ScopedPdu> {
    let mut r = R::new(buf);
    let (tag, body) = r.tlv()?;
    if tag != ber::TAG_SEQUENCE {
        bail!("ScopedPDU 不是 SEQUENCE");
    }
    let mut sp = R::new(body);
    let (_, ctx_eid) = sp.tlv()?;
    let (_, ctx_name) = sp.tlv()?;
    let (pt, p_b) = sp.tlv()?;
    let pdu = ber::decode_pdu(pt, p_b)?;
    Ok(ScopedPdu {
        context_engine_id: ctx_eid.to_vec(),
        context_name: ctx_name.to_vec(),
        pdu,
    })
}

/// 编码 ScopedPDU 为 DER（用于加密前）
pub fn encode_scoped(sp: &ScopedPdu) -> Vec<u8> {
    let mut content = ber::enc_string(&sp.context_engine_id);
    content.extend(ber::enc_string(&sp.context_name));
    content.extend(sp.pdu.encode());
    ber::tlv(ber::TAG_SEQUENCE, &content)
}
