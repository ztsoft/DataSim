//! SSH 加密算法探测：读取 banner + 发送/解析 `SSH_MSG_KEXINIT`（不登录、不认证）。

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use super::{build_ssh_groups, eval_ssh, evaluate_ssh_alarms, ssh_pqc_hits, SshReport, Verdict};

fn norm_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

struct Buf {
    sock: TcpStream,
    data: Vec<u8>,
    pos: usize,
}

impl Buf {
    fn new(sock: TcpStream) -> Self {
        Self {
            sock,
            data: Vec::new(),
            pos: 0,
        }
    }
    fn fill(&mut self, deadline: Instant) -> Result<bool, String> {
        if self.pos > 0 && self.pos == self.data.len() {
            self.data.clear();
            self.pos = 0;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err("等待服务端响应超时".into());
        }
        let _ = self
            .sock
            .set_read_timeout(Some(deadline.saturating_duration_since(now).max(Duration::from_millis(50))));
        let mut tmp = [0u8; 4096];
        loop {
            match self.sock.read(&mut tmp) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.data.extend_from_slice(&tmp[..n]);
                    return Ok(true);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err("等待服务端响应超时".into())
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("读取失败：{e}")),
            }
        }
    }
    fn avail(&self) -> usize {
        self.data.len() - self.pos
    }
    fn take(&mut self, n: usize, deadline: Instant) -> Result<Vec<u8>, String> {
        while self.avail() < n {
            if !self.fill(deadline)? {
                return Err("服务端提前关闭连接".into());
            }
        }
        let out = self.data[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }
    fn read_line(&mut self, deadline: Instant, max: usize) -> Result<String, String> {
        loop {
            if let Some(idx) = self.data[self.pos..].iter().position(|b| *b == b'\n') {
                let end = self.pos + idx;
                let mut line = self.data[self.pos..end].to_vec();
                self.pos = end + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(String::from_utf8_lossy(&line).to_string());
            }
            if self.avail() > max {
                return Err("banner 过长或不是 SSH 服务".into());
            }
            if !self.fill(deadline)? {
                return Err("连接被关闭，未读到 SSH banner".into());
            }
        }
    }
    fn read_packet(&mut self, deadline: Instant) -> Result<Vec<u8>, String> {
        let hdr = self.take(4, deadline)?;
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if len < 2 || len > 35000 {
            return Err(format!("SSH 报文长度异常：{len}"));
        }
        let body = self.take(len, deadline)?;
        let pad = body[0] as usize;
        if pad + 1 > len {
            return Err("SSH 报文填充长度异常".into());
        }
        Ok(body[1..len - pad].to_vec())
    }
}

fn ssh_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn wrap_packet(payload: &[u8]) -> Vec<u8> {
    let block = 8usize;
    let mut pad = block - ((4 + 1 + payload.len()) % block);
    if pad < 4 {
        pad += block;
    }
    let len = (1 + payload.len() + pad) as u32;
    let mut out = Vec::with_capacity(5 + payload.len() + pad);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(pad as u8);
    out.extend_from_slice(payload);
    let mut rnd = vec![0u8; pad];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rnd);
    out.extend_from_slice(&rnd);
    out
}

fn build_kexinit() -> Vec<u8> {
    let mut p = Vec::new();
    p.push(20u8); // SSH_MSG_KEXINIT
    let mut cookie = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut cookie);
    p.extend_from_slice(&cookie);
    let lists = [
        "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,ext-info-c",
        "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256,ssh-rsa",
        "aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-cbc,aes256-cbc",
        "aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-cbc,aes256-cbc",
        "hmac-sha2-256,hmac-sha2-512,hmac-sha1,hmac-md5",
        "hmac-sha2-256,hmac-sha2-512,hmac-sha1,hmac-md5",
        "none,zlib@openssh.com",
        "none,zlib@openssh.com",
        "",
        "",
    ];
    for l in lists {
        ssh_str(&mut p, l);
    }
    p.push(0); // first_kex_packet_follows = false
    p.extend_from_slice(&0u32.to_be_bytes());
    wrap_packet(&p)
}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let v = self.b.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
    }
    fn ssh_string(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        let v = self.b.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(String::from_utf8_lossy(v).to_string())
    }
}

fn split_names(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string())
        .collect()
}

struct KexInit {
    kex: Vec<String>,
    hostkey: Vec<String>,
    enc_c2s: Vec<String>,
    enc_s2c: Vec<String>,
    mac_c2s: Vec<String>,
    mac_s2c: Vec<String>,
    comp_c2s: Vec<String>,
    comp_s2c: Vec<String>,
}

fn parse_kexinit(payload: &[u8]) -> Result<KexInit, String> {
    if payload.len() < 17 || payload[0] != 20 {
        return Err("不是 SSH_MSG_KEXINIT 报文".into());
    }
    let mut r = Reader {
        b: &payload[17..],
        pos: 0,
    };
    let mut next = |what: &str| -> Result<Vec<String>, String> {
        r.ssh_string()
            .map(|s| split_names(&s))
            .ok_or_else(|| format!("KEXINIT 解析失败（{what}）"))
    };
    Ok(KexInit {
        kex: next("kex_algorithms")?,
        hostkey: next("server_host_key_algorithms")?,
        enc_c2s: next("encryption_algorithms_client_to_server")?,
        enc_s2c: next("encryption_algorithms_server_to_client")?,
        mac_c2s: next("mac_algorithms_client_to_server")?,
        mac_s2c: next("mac_algorithms_server_to_client")?,
        comp_c2s: next("compression_algorithms_client_to_server")?,
        comp_s2c: next("compression_algorithms_server_to_client")?,
    })
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let h = norm_host(host);
    (h, port)
        .to_socket_addrs()
        .map(|it| it.collect::<Vec<_>>())
        .map_err(|e| format!("解析主机 {h} 失败：{e}"))
}

pub fn probe(host: &str, port: u16, timeout: Duration) -> Result<(SshReport, Verdict), String> {
    let addrs = resolve(host, port)?;
    let mut last_err = String::new();
    let mut sock: Option<TcpStream> = None;
    for a in &addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last_err = format!("{e}"),
        }
    }
    let sock = sock.ok_or_else(|| format!("无法连接 {host}:{port}：{last_err}"))?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_write_timeout(Some(timeout));
    let mut buf = Buf::new(sock);
    let deadline = Instant::now() + timeout;

    // 1) 读 banner（允许前置说明行，RFC 4253 允许）
    let mut banner = String::new();
    for _ in 0..8 {
        let line = buf.read_line(deadline, 1024)?;
        if line.starts_with("SSH-") {
            banner = line;
            break;
        }
    }
    if banner.is_empty() {
        return Err("未收到 SSH 版本 banner（目标可能不是 SSH 服务）".into());
    }

    // 1.5) RFC 4253 版本交换：服务端已发 banner，客户端也须先回自己的版本行
    buf.sock
        .write_all(b"SSH-2.0-DataSim_Probe\r\n")
        .map_err(|e| format!("发送客户端 banner 失败：{e}"))?;

    // 2) 发本端 KEXINIT，读服务端 KEXINIT
    let pkt = build_kexinit();
    buf.sock
        .write_all(&pkt)
        .map_err(|e| format!("发送 KEXINIT 失败：{e}"))?;
    let mut kex_payload: Option<Vec<u8>> = None;
    for _ in 0..8 {
        let payload = buf.read_packet(deadline)?;
        if payload.is_empty() {
            continue;
        }
        match payload[0] {
            20 => {
                kex_payload = Some(payload);
                break;
            }
            1..=4 => {
                return Err(format!(
                    "服务端在密钥协商阶段断开（消息类型 {}）",
                    payload[0]
                ))
            }
            _ => continue,
        }
    }
    let payload = kex_payload.ok_or_else(|| "未收到服务端 SSH_MSG_KEXINIT".to_string())?;
    let k = parse_kexinit(&payload)?;

    let groups = build_ssh_groups(
        &k.kex,
        &k.hostkey,
        &k.enc_c2s,
        &k.enc_s2c,
        &k.mac_c2s,
        &k.mac_s2c,
    );
    let _ = (k.comp_c2s, k.comp_s2c);
    let pqc = ssh_pqc_hits(&groups);
    // 「淘汰算法」告警：仅在判定前按用户口径生成，附加到报告，不参与 eval_ssh
    let alarms = evaluate_ssh_alarms(&groups);
    let report = SshReport {
        banner,
        groups,
        pqc,
        alarms,
    };
    let verdict = eval_ssh(&report);
    Ok((report, verdict))
}
