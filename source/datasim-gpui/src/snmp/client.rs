//! SNMP 查询客户端：主动发起 GET / GETNEXT / WALK 获取对端设备数据。
//!
//! 与 `agent`（被动响应）互补，用于验证设备是否可查、抓取实际 MIB 值。

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use super::ber::{self, Message, Oid, Pdu, Value, VarBind};
use super::usm::{self, AuthProto, PrivProto};
use super::v3::{self, ScopedPdu, UsmParams, V3Data, V3Message};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueryOp {
    /// 单次 GET（可一次携带多个 OID）
    Get,
    /// 单步 GETNEXT
    GetNext,
    /// 从起始 OID 连续 GETNEXT 遍历子树
    Walk,
}

impl QueryOp {
    pub const ALL: &'static [QueryOp] = &[QueryOp::Get, QueryOp::GetNext, QueryOp::Walk];
    pub fn label(&self) -> &'static str {
        match self {
            QueryOp::Get => "GET（取值）",
            QueryOp::GetNext => "GETNEXT（下一项）",
            QueryOp::Walk => "WALK（遍历子树）",
        }
    }
}

/// SNMPv3 USM 用户配置
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct V3Auth {
    pub user: String,
    pub auth_proto: AuthProto,
    #[serde(with = "crate::core::secret::serde_str")]
    pub auth_pass: String,
    pub priv_proto: PrivProto,
    #[serde(with = "crate::core::secret::serde_str")]
    pub priv_pass: String,
    pub context_name: String,
}

impl Default for V3Auth {
    fn default() -> Self {
        Self {
            user: "simuser".into(),
            auth_proto: AuthProto::Sha256,
            auth_pass: String::new(),
            priv_proto: PrivProto::None,
            priv_pass: String::new(),
            context_name: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct QueryConfig {
    pub target_ip: String,
    pub target_port: u16,
    #[serde(with = "crate::core::secret::serde_str")]
    pub community: String,
    /// 1 = SNMPv1, 2 = SNMPv2c
    pub version: u8,
    pub timeout_ms: u64,
    pub retries: u32,
    /// WALK 的最大行数，防止无限循环
    pub max_rows: usize,
    /// version == 3 时使用
    pub v3: Option<V3Auth>,
}

impl Default for QueryConfig {
    fn default() -> Self {
        Self {
            target_ip: "127.0.0.1".into(),
            target_port: 161,
            community: String::new(),
            version: 2,
            timeout_ms: 2000,
            retries: 1,
            max_rows: 500,
            v3: Some(V3Auth::default()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryRow {
    pub oid: String,
    pub type_name: String,
    pub value: String,
    pub elapsed_ms: u64,
    /// 为空表示成功；否则是失败原因
    pub note: String,
}

impl QueryRow {
    pub fn ok(&self) -> bool {
        self.note.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryOutcome {
    pub rows: Vec<QueryRow>,
    pub requests: usize,
    pub elapsed_ms: u64,
    pub target: String,
}

/// 把多行文本解析为 OID 列表（支持逗号、空格、换行分隔）
pub fn parse_oids(text: &str) -> Result<Vec<Oid>> {
    let mut out = Vec::new();
    for part in text.split(['\n', '\r', ',', ';', ' ']) {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        let oid = ber::parse_oid_string(s).with_context(|| format!("OID 非法: {s}"))?;
        out.push(oid);
    }
    if out.is_empty() {
        bail!("请至少填写一个 OID");
    }
    Ok(out)
}

fn oid_starts_with(oid: &[u32], prefix: &[u32]) -> bool {
    oid.len() >= prefix.len() && oid[..prefix.len()] == *prefix
}

struct V3Runtime {
    auth: V3Auth,
    engine_id: Vec<u8>,
    boots: i32,
    time: i32,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
    salt: u64,
}

struct Session {
    sock: UdpSocket,
    cfg: QueryConfig,
    req_id: i32,
    v3: Option<V3Runtime>,
}

impl Session {
    async fn open(cfg: QueryConfig, target: SocketAddr) -> Result<Self> {
        let sock = UdpSocket::bind("0.0.0.0:0").await.context("创建本地 UDP 套接字失败")?;
        sock.connect(target)
            .await
            .with_context(|| format!("连接目标 {target} 失败"))?;
        let req_id = rand::thread_rng().gen_range(1i32..2_000_000_000);
        let mut me = Self {
            sock,
            cfg,
            req_id,
            v3: None,
        };
        if me.cfg.version == 3 {
            me.v3_discover().await?;
        }
        Ok(me)
    }

    fn next_id(&mut self) -> i32 {
        self.req_id = self.req_id.wrapping_add(1) & 0x7fff_ffff;
        self.req_id
    }

    /// 发送请求并等待响应（按版本分流）
    async fn request(&mut self, build: impl Fn(i32) -> Pdu) -> Result<(Vec<VarBind>, u64)> {
        if self.cfg.version == 3 {
            let mut rt = self
                .v3
                .take()
                .ok_or_else(|| anyhow::anyhow!("SNMPv3 会话未初始化"))?;
            let res = self.v3_round(&mut rt, build).await;
            self.v3 = Some(rt);
            res
        } else {
            self.v1v2_round(build).await
        }
    }

    /// SNMPv3 引擎发现：空引擎 ID + 空用户的探测请求，从响应中取 engineID/boots/time
    async fn v3_discover(&mut self) -> Result<()> {
        let auth = self
            .cfg
            .v3
            .clone()
            .ok_or_else(|| anyhow::anyhow!("已选择 SNMPv3，但未配置用户"))?;
        if auth.user.trim().is_empty() {
            bail!("SNMPv3 用户名不能为空");
        }

        let msg_id = self.next_id();
        let scoped = ScopedPdu {
            context_engine_id: Vec::new(),
            context_name: Vec::new(),
            pdu: Pdu::GetRequest {
                req_id: msg_id,
                varbinds: Vec::new(),
            },
        };
        let msg = V3Message::new(
            msg_id,
            v3::FLAG_REPORTABLE,
            UsmParams::default(),
            V3Data::Plain(scoped),
        );
        let bytes = msg.encode();
        let timeout = Duration::from_millis(self.cfg.timeout_ms.clamp(100, 60_000));
        let mut buf = vec![0u8; 65535];

        self.sock
            .send(&bytes)
            .await
            .context("发送引擎发现请求失败")?;
        let n = tokio::time::timeout(timeout, self.sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("引擎发现超时（{} 毫秒）", timeout.as_millis()))?
            .context("接收引擎发现响应失败")?;
        let resp = v3::decode(&buf[..n]).context("解析引擎发现响应失败")?;

        let engine_id = resp.usm.engine_id.clone();
        if engine_id.is_empty() {
            bail!("引擎发现失败：对端未返回 engineID（可能不支持 SNMPv3）");
        }
        let boots = resp.usm.boots.max(0);
        let time = resp.usm.time.max(0);

        let ku_auth = usm::password_to_key(auth.auth_proto, &auth.auth_pass)?;
        let auth_key = usm::localize_key(auth.auth_proto, &ku_auth, &engine_id);
        // 只在启用加密时才派生隐私密钥：加密协议=none 时口令可以为空（否则空口令会被误报「至少 8 个字符」）
        let priv_key = if auth.priv_proto.needs_key() {
            let ku_priv = usm::password_to_key(auth.auth_proto, &auth.priv_pass)
                .map_err(|e| anyhow::anyhow!("SNMPv3 加密口令无效：{e}"))?;
            usm::localize_key(auth.auth_proto, &ku_priv, &engine_id)
        } else {
            Vec::new()
        };

        self.v3 = Some(V3Runtime {
            auth,
            engine_id,
            boots,
            time,
            auth_key,
            priv_key,
            salt: rand::thread_rng().gen::<u64>(),
        });
        Ok(())
    }

    /// SNMPv3 请求/响应：认证 + 可选加密
    async fn v3_round(
        &mut self,
        rt: &mut V3Runtime,
        build: impl Fn(i32) -> Pdu,
    ) -> Result<(Vec<VarBind>, u64)> {
        let msg_id = self.next_id();
        let pdu = build(msg_id);
        let scoped = ScopedPdu {
            context_engine_id: rt.engine_id.clone(),
            context_name: rt.auth.context_name.as_bytes().to_vec(),
            pdu,
        };

        let use_priv = rt.auth.priv_proto.needs_key();
        let mut flags = v3::FLAG_REPORTABLE | v3::FLAG_AUTH;
        if use_priv {
            flags |= v3::FLAG_PRIV;
        }

        let (data, priv_params) = if use_priv {
            let plain = v3::encode_scoped(&scoped);
            let (ct, pp) = usm::encrypt(
                rt.auth.priv_proto,
                rt.auth.auth_proto,
                &rt.priv_key,
                rt.boots as u32,
                rt.time as u32,
                rt.salt,
                &plain,
            )?;
            rt.salt = rt.salt.wrapping_add(1);
            (V3Data::Encrypted(ct), pp)
        } else {
            (V3Data::Plain(scoped), Vec::new())
        };

        let mut msg = V3Message::new(
            msg_id,
            flags,
            UsmParams {
                engine_id: rt.engine_id.clone(),
                boots: rt.boots,
                time: rt.time,
                user: rt.auth.user.as_bytes().to_vec(),
                auth_params: vec![0u8; rt.auth.auth_proto.mac_len()],
                priv_params,
            },
            data,
        );

        // 先以 auth 全零编码，计算 HMAC，再回填
        let bytes0 = msg.encode();
        msg.usm.auth_params = rt.auth.auth_proto.auth_param(&rt.auth_key, &bytes0)?;
        let bytes = msg.encode();

        let timeout = Duration::from_millis(self.cfg.timeout_ms.clamp(100, 60_000));
        let mut buf = vec![0u8; 65535];
        let mut last_err = String::from("未收到响应");

        for attempt in 0..=self.cfg.retries {
            let started = Instant::now();
            self.sock.send(&bytes).await.context("发送请求失败")?;
            match tokio::time::timeout(timeout, self.sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let elapsed = started.elapsed().as_millis() as u64;
                    let resp = match v3::decode(&buf[..n]) {
                        Ok(r) => r,
                        Err(e) => {
                            last_err = format!("响应解析失败：{e}");
                            continue;
                        }
                    };
                    // 响应必须对应当前请求（msgID），且安全级别不得低于/偏离请求（防迟到响应错配与降级响应）
                    if resp.msg_id != msg_id {
                        last_err = format!("响应 msgID 不匹配（收到 {}，期望 {msg_id}）", resp.msg_id);
                        continue;
                    }
                    if resp.has_auth() != (flags & v3::FLAG_AUTH != 0)
                        || resp.has_priv() != (flags & v3::FLAG_PRIV != 0)
                    {
                        last_err = format!(
                            "响应安全级别与请求不一致（响应 flags=0x{:02x}，期望 0x{flags:02x}）",
                            resp.flags
                        );
                        continue;
                    }

                    // 认证校验
                    if resp.has_auth() {
                        let recv = resp.usm.auth_params.clone();
                        let zeroed = resp.zeroed_auth(recv.len()).encode();
                        match rt.auth.auth_proto.auth_param(&rt.auth_key, &zeroed) {
                            Ok(expect) => {
                                if !usm::constant_time_eq(&recv, &expect) {
                                    last_err = "认证校验失败（密钥或协议不匹配）".into();
                                    continue;
                                }
                            }
                            Err(e) => {
                                last_err = format!("认证计算失败：{e}");
                                continue;
                            }
                        }
                    }

                    // 时间同步
                    if resp.usm.boots > rt.boots {
                        rt.boots = resp.usm.boots;
                        rt.time = resp.usm.time;
                    } else if resp.usm.time > rt.time {
                        rt.time = resp.usm.time;
                    }

                    // 解密
                    let sp = if resp.has_priv() {
                        let ct = match &resp.data {
                            V3Data::Encrypted(c) => c.clone(),
                            _ => {
                                last_err = "标记为加密但内容不是密文".into();
                                continue;
                            }
                        };
                        match usm::decrypt(
                            rt.auth.priv_proto,
                            rt.auth.auth_proto,
                            &rt.priv_key,
                            resp.usm.boots as u32,
                            resp.usm.time as u32,
                            &resp.usm.priv_params,
                            &ct,
                        ) {
                            Ok(pt) => match v3::decode_scoped_plain(&pt) {
                                Ok(s) => s,
                                Err(e) => {
                                    last_err = format!("解密后解析失败：{e}");
                                    continue;
                                }
                            },
                            Err(e) => {
                                last_err = format!("解密失败：{e}");
                                continue;
                            }
                        }
                    } else {
                        match resp.data {
                            V3Data::Plain(s) => s,
                            _ => {
                                last_err = "响应未加密但内容异常".into();
                                continue;
                            }
                        }
                    };
                    let sp_req = match &sp.pdu {
                        Pdu::Response { req_id, .. }
                        | Pdu::Report { req_id, .. }
                        | Pdu::GetRequest { req_id, .. }
                        | Pdu::GetNextRequest { req_id, .. }
                        | Pdu::GetBulkRequest { req_id, .. }
                        | Pdu::SetRequest { req_id, .. }
                        | Pdu::TrapV2 { req_id, .. }
                        | Pdu::Inform { req_id, .. } => Some(*req_id),
                        _ => None,
                    };
                    if let Some(rid) = sp_req {
                        if rid != msg_id {
                            last_err = format!("响应 reqID 不匹配（收到 {rid}，期望 {msg_id}）");
                            continue;
                        }
                    }

                    match sp.pdu {
                        Pdu::Response {
                            varbinds,
                            error_status,
                            error_index,
                            ..
                        } => {
                            if error_status != 0 {
                                last_err =
                                    format!("设备返回错误状态 {error_status}（索引 {error_index}）");
                            } else {
                                return Ok((varbinds, elapsed));
                            }
                        }
                        Pdu::Report { varbinds, .. } => {
                            let desc = varbinds
                                .first()
                                .map(|v| {
                                    format!("{}={}", ber::oid_to_string(&v.oid), v.value.display())
                                })
                                .unwrap_or_default();
                            last_err = format!("SNMPv3 Report：{desc}");
                        }
                        _ => last_err = "响应 PDU 类型异常".into(),
                    }
                }
                Ok(Err(e)) => last_err = format!("接收失败：{e}"),
                Err(_) => last_err = format!("超时（{} 毫秒）", timeout.as_millis()),
            }
            if attempt < self.cfg.retries {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }
        bail!("{last_err}")
    }

    /// SNMPv1 / v2c 请求
    async fn v1v2_round(&mut self, pdu_builder: impl Fn(i32) -> Pdu) -> Result<(Vec<VarBind>, u64)> {
        let id = self.next_id();
        let msg = Message {
            version: if self.cfg.version == 1 { 0 } else { 1 },
            community: self.cfg.community.as_bytes().to_vec(),
            pdu: pdu_builder(id),
        };
        let bytes = msg.encode();

        let timeout = Duration::from_millis(self.cfg.timeout_ms.clamp(100, 60_000));
        let mut last_err = String::from("未收到响应");

        for attempt in 0..=self.cfg.retries {
            let started = Instant::now();
            self.sock.send(&bytes).await.context("发送请求失败")?;

            let mut buf = vec![0u8; 65535];
            match tokio::time::timeout(timeout, self.sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let elapsed = started.elapsed().as_millis() as u64;
                    match ber::decode_message(&buf[..n]) {
                        Ok(resp) => match resp.pdu {
                            Pdu::Response {
                                req_id,
                                error_status,
                                error_index,
                                varbinds,
                            } => {
                                if req_id != id {
                                    last_err = format!("响应 ID 不匹配（期望 {id}，收到 {req_id}）");
                                } else if error_status != 0 {
                                    last_err = format!("设备返回错误状态 {error_status}（索引 {error_index}）");
                                } else {
                                    return Ok((varbinds, elapsed));
                                }
                            }
                            other => last_err = format!("响应 PDU 类型异常：{other:?}"),
                        },
                        Err(e) => last_err = format!("响应解析失败：{e}"),
                    }
                }
                Ok(Err(e)) => last_err = format!("接收失败：{e}"),
                Err(_) => {
                    last_err = format!("超时（{} 毫秒）", timeout.as_millis());
                }
            }
            if attempt < self.cfg.retries {
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
        }
        bail!("{last_err}")
    }
}

/// 执行查询
pub async fn query(cfg: QueryConfig, op: QueryOp, oids: Vec<Oid>) -> Result<QueryOutcome> {
    if oids.is_empty() {
        bail!("请至少填写一个 OID");
    }
    let target: SocketAddr = format!("{}:{}", cfg.target_ip.trim(), cfg.target_port)
        .parse()
        .with_context(|| format!("目标地址非法：{}:{}", cfg.target_ip, cfg.target_port))?;

    let started = Instant::now();
    let mut session = Session::open(cfg.clone(), target).await?;
    let mut rows: Vec<QueryRow> = Vec::new();
    let mut requests = 0usize;

    match op {
        QueryOp::Get => {
            requests += 1;
            let req_oids = oids.clone();
            let res = session
                .request(|id| Pdu::GetRequest {
                    req_id: id,
                    varbinds: req_oids
                        .iter()
                        .map(|o| VarBind {
                            oid: o.clone(),
                            value: Value::Null,
                        })
                        .collect(),
                })
                .await;
            match res {
                Ok((vbs, ms)) => {
                    for vb in vbs {
                        rows.push(QueryRow {
                            oid: ber::oid_to_string(&vb.oid),
                            type_name: vb.value.type_name().to_string(),
                            value: vb.value.display(),
                            elapsed_ms: ms,
                            note: String::new(),
                        });
                    }
                }
                Err(e) => {
                    for o in &oids {
                        rows.push(QueryRow {
                            oid: ber::oid_to_string(o),
                            type_name: "-".into(),
                            value: "-".into(),
                            elapsed_ms: 0,
                            note: e.to_string(),
                        });
                    }
                }
            }
        }
        QueryOp::GetNext => {
            for o in &oids {
                requests += 1;
                let cur = o.clone();
                let res = session
                    .request(|id| Pdu::GetNextRequest {
                        req_id: id,
                        varbinds: vec![VarBind {
                            oid: cur.clone(),
                            value: Value::Null,
                        }],
                    })
                    .await;
                match res {
                    Ok((vbs, ms)) => {
                        for vb in vbs {
                            let note = match vb.value {
                                Value::EndOfMibView => "已到 MIB 末尾".to_string(),
                                _ => String::new(),
                            };
                            rows.push(QueryRow {
                                oid: ber::oid_to_string(&vb.oid),
                                type_name: vb.value.type_name().to_string(),
                                value: vb.value.display(),
                                elapsed_ms: ms,
                                note,
                            });
                        }
                    }
                    Err(e) => rows.push(QueryRow {
                        oid: ber::oid_to_string(o),
                        type_name: "-".into(),
                        value: "-".into(),
                        elapsed_ms: 0,
                        note: e.to_string(),
                    }),
                }
            }
        }
        QueryOp::Walk => {
            for prefix in &oids {
                let mut cursor = prefix.clone();
                // 首个 GETNEXT 从父节点前一位置开始，保证能取到前缀节点自身
                loop {
                    if rows.len() >= cfg.max_rows {
                        rows.push(QueryRow {
                            oid: ber::oid_to_string(&cursor),
                            type_name: "-".into(),
                            value: "-".into(),
                            elapsed_ms: 0,
                            note: format!("达到行数上限 {}", cfg.max_rows),
                        });
                        break;
                    }
                    requests += 1;
                    let cur = cursor.clone();
                    let res = session
                        .request(|id| Pdu::GetNextRequest {
                            req_id: id,
                            varbinds: vec![VarBind {
                                oid: cur.clone(),
                                value: Value::Null,
                            }],
                        })
                        .await;

                    match res {
                        Ok((vbs, ms)) => {
                            let Some(vb) = vbs.into_iter().next() else {
                                break;
                            };
                            if matches!(vb.value, Value::EndOfMibView) {
                                break;
                            }
                            if !oid_starts_with(&vb.oid, prefix) {
                                break; // 走出子树
                            }
                            rows.push(QueryRow {
                                oid: ber::oid_to_string(&vb.oid),
                                type_name: vb.value.type_name().to_string(),
                                value: vb.value.display(),
                                elapsed_ms: ms,
                                note: String::new(),
                            });
                            // 防止设备返回相同 OID 造成死循环
                            if vb.oid == cursor {
                                break;
                            }
                            cursor = vb.oid;
                        }
                        Err(e) => {
                            rows.push(QueryRow {
                                oid: ber::oid_to_string(&cursor),
                                type_name: "-".into(),
                                value: "-".into(),
                                elapsed_ms: 0,
                                note: e.to_string(),
                            });
                            break;
                        }
                    }
                }
            }
        }
    }

    Ok(QueryOutcome {
        rows,
        requests,
        elapsed_ms: started.elapsed().as_millis() as u64,
        target: target.to_string(),
    })
}
