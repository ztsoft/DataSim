//! 无头版 REST 客户端：同步 `std::net::TcpStream` + `native_tls`（与 syslog 客户端同栈），
//! 只实现 `ApiClient` 需要的 HTTP/1.1 子集（GET / POST / PATCH、`Connection: close`）。
//! `daemon.json` 的 `tls.mode=tlcp` 时改走国密 TLCP（`gm_tlcp::TlcpConnector`，信任锚 = 服务端签名证书）。
//!
//! - `ApiClient::discover()`：读 `$DATASIM_HOME/run/daemon.json` 自动发现 daemon 的地址、令牌与证书；
//! - `ApiClient::request()`：带 `Authorization: Bearer <token>` 的基础请求；
//! - `ApiClient::call_tool()`：`POST /api/v1/tools/{name}`，返回 `(ok, isError, text, data)`；
//! - `HttpBackend`：把写工具调用送到 daemon（`crate::core::mcp::backend::Backend` 实现）。

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::config::home_dir;

/// 默认客户端名（写入 `X-DataSim-Client` 请求头与访问记录）
pub const DEFAULT_CLIENT_NAME: &str = "datasim-cli";
/// 响应体上限（防止异常响应把进程内存撑爆）
const MAX_RESPONSE: usize = 32 * 1024 * 1024;

// ---------------------------------------------------------------------------
// daemon.json
// ---------------------------------------------------------------------------

/// `daemon.json` 里的 TLS 信息
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DaemonTls {
    /// `tls` | `off` | `tlcp`
    pub mode: String,
    /// 服务端证书（PEM）路径，同时作为客户端的信任锚
    #[serde(alias = "cert_file")]
    pub cert_file: String,
    /// 服务端证书 SPKI 的 SHA-256（十六进制，供指纹校验用）
    #[serde(alias = "spki_sha256")]
    pub spki_sha256: String,
}

/// `$DATASIM_HOME/run/daemon.json`：daemon 启动后写出的运行信息
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DaemonInfo {
    pub pid: u32,
    pub version: String,
    /// 客户端应使用的基址（`https://127.0.0.1:18765`）
    pub url: String,
    /// 实际监听地址（`127.0.0.1:18765`）
    pub listen: String,
    pub tls: DaemonTls,
    /// 访问令牌文件路径（内容即 Bearer Token）
    #[serde(alias = "token_file")]
    pub token_file: String,
}

/// `$DATASIM_HOME/run/daemon.json` 的路径
pub fn daemon_info_path() -> PathBuf {
    home_dir().join("run").join("daemon.json")
}

// ---------------------------------------------------------------------------
// ApiClient
// ---------------------------------------------------------------------------

/// REST 客户端（CLI / `datasim mcp` 用）
#[derive(Clone, Debug)]
pub struct ApiClient {
    /// 基址：`https://127.0.0.1:18765` 或 `http://127.0.0.1:18765`（不带路径）
    pub url: String,
    /// Bearer Token
    pub token: String,
    /// TLS 信任锚（自签证书或 CA 证书 PEM）
    pub ca_file: Option<PathBuf>,
    /// 跳过服务端证书校验（仅本机调试用）
    pub insecure: bool,
    /// 客户端证书（mTLS）：(cert pem, key pem)
    pub client_cert: Option<(PathBuf, PathBuf)>,
    /// `X-DataSim-Client` 请求头，默认 `datasim-cli`
    pub client_name: String,
    /// 走国密 TLCP（gm-tlcp）握手：`discover()` 读 `daemon.json` 的 `tls.mode == "tlcp"` 时置位
    pub tlcp: bool,
}

impl ApiClient {
    /// 读 `$DATASIM_HOME/run/daemon.json` 自动发现：url、tokenFile（`DATASIM_API_TOKEN` 优先覆盖）、
    /// `ca_file = tls.certFile`（仅 https 且文件存在时）
    pub fn discover() -> Result<Self, String> {
        let info = Self::daemon_info()?;
        let url = info.url.trim().trim_end_matches('/').to_string();
        parse_url(&url)?;
        let token = match std::env::var("DATASIM_API_TOKEN") {
            Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
            _ => read_token(&info.token_file)?,
        };
        let tlcp = info.tls.mode.trim() == "tlcp";
        let ca_file = {
            let p = PathBuf::from(info.tls.cert_file.trim());
            if (url.starts_with("https://") || tlcp)
                && !info.tls.cert_file.trim().is_empty()
                && p.is_file()
            {
                Some(p)
            } else {
                None
            }
        };
        Ok(Self {
            url,
            token,
            ca_file,
            insecure: false,
            client_cert: None,
            client_name: DEFAULT_CLIENT_NAME.to_string(),
            tlcp,
        })
    }

    /// 读 `$DATASIM_HOME/run/daemon.json`
    pub fn daemon_info() -> Result<DaemonInfo, String> {
        let p = daemon_info_path();
        let raw = std::fs::read_to_string(&p).map_err(|e| {
            format!(
                "读不到 {}（datasim daemon 没在运行？）：{e}",
                p.display()
            )
        })?;
        let info: DaemonInfo = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("{} 解析失败：{e}", p.display()))?;
        if info.url.trim().is_empty() {
            return Err(format!("{} 里没有 url 字段", p.display()));
        }
        Ok(info)
    }

    /// 显式参数（优先级高于 discover；空串/None 用默认值）
    pub fn from_options(
        url: Option<&str>,
        token: Option<&str>,
        ca: Option<&Path>,
        insecure: bool,
        client_cert: Option<(&Path, &Path)>,
    ) -> Result<Self, String> {
        let base = Self::discover().ok();
        let explicit_url = url.map(str::trim).filter(|s| !s.is_empty()).is_some();
        // 约定：TLCP 客户端走自动发现（daemon.json 的 tls.mode=tlcp）；显式 --url 不启用 TLCP
        let tlcp = !explicit_url && base.as_ref().map(|b| b.tlcp).unwrap_or(false);
        let url = match url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) => u.trim_end_matches('/').to_string(),
            None => match base.as_ref() {
                Some(b) => b.url.clone(),
                None => {
                    return Err(
                        "没有指定 --url，也读不到 datasim daemon 的运行信息（先启动 `datasim daemon`，或用 --url 指定地址）"
                            .to_string(),
                    )
                }
            },
        };
        parse_url(&url)?;
        let token = match token.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => t.to_string(),
            None => base.as_ref().map(|b| b.token.clone()).unwrap_or_default(),
        };
        if token.is_empty() {
            return Err(
                "缺少访问令牌：用 --token 或环境变量 DATASIM_API_TOKEN 指定（默认读 daemon.json 的 tokenFile）"
                    .to_string(),
            );
        }
        let ca_file = match ca {
            Some(p) if !p.as_os_str().is_empty() => Some(p.to_path_buf()),
            Some(_) => None,
            None => base.as_ref().and_then(|b| b.ca_file.clone()),
        };
        let client_cert = client_cert.map(|(c, k)| (c.to_path_buf(), k.to_path_buf()));
        Ok(Self {
            url,
            token,
            ca_file,
            insecure,
            client_cert,
            client_name: DEFAULT_CLIENT_NAME.to_string(),
            tlcp,
        })
    }

    /// 带鉴权的基础请求：`method` ∈ GET/POST/PATCH；`path` 以 `/` 开头（如 `/api/v1/status`）；
    /// 返回 `(状态码, 响应体字节, Content-Type)`
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>, String), String> {
        if self.tlcp {
            return self.request_tlcp(method, path, body, timeout);
        }
        let ep = parse_url(&self.url)?;
        let method = method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PATCH") {
            return Err(format!("不支持的方法：{method}（只支持 GET / POST / PATCH）"));
        }
        if !path.starts_with('/') {
            return Err(format!("path 必须以 / 开头：{path}"));
        }
        let body_bytes: Vec<u8> = match body {
            Some(v) => serde_json::to_vec(v).map_err(|e| format!("请求体序列化失败：{e}"))?,
            None => Vec::new(),
        };
        let head = self.request_head(&method, path, &ep, body_bytes.len());

        // 连接（连接超时用 connect_timeout，读写超时用 set_*_timeout）
        let addr_text = format!("{}:{}", ep.host, ep.port);
        let sock_addr = addr_text
            .to_socket_addrs()
            .map_err(|e| format!("连不上 datasim daemon（{}）：解析 {addr_text} 失败：{e}", self.url))?
            .next()
            .ok_or_else(|| format!("连不上 datasim daemon（{}）：{addr_text} 无解析结果", self.url))?;
        let tcp = TcpStream::connect_timeout(&sock_addr, timeout)
            .map_err(|e| format!("连不上 datasim daemon（{}）：{e}", self.url))?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        let _ = tcp.set_nodelay(true);

        if ep.tls {
            let connector = self.build_connector()?;
            let tls = connector
                .connect(&ep.host, tcp)
                .map_err(|e| format!("TLS 握手失败（{}）：{e}", self.url))?;
            roundtrip(tls, &head, &body_bytes, &self.url)
        } else {
            roundtrip(tcp, &head, &body_bytes, &self.url)
        }
    }

    /// 组装 HTTP/1.1 请求头（native-tls 与 TLCP 两条路径共用）
    fn request_head(&self, method: &str, path: &str, ep: &Endpoint, body_len: usize) -> String {
        let mut head = String::new();
        head.push_str(&format!("{method} {path} HTTP/1.1\r\n"));
        head.push_str(&format!("Host: {}\r\n", ep.host_header()));
        if !self.token.is_empty() {
            head.push_str(&format!(
                "Authorization: Bearer {}\r\n",
                sanitize_header(&self.token)
            ));
        }
        if body_len > 0 || method != "GET" {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str(&format!("Content-Length: {body_len}\r\n"));
        head.push_str(&format!(
            "X-DataSim-Client: {}\r\n",
            sanitize_header(&self.client_name)
        ));
        head.push_str("Accept: application/json, text/csv\r\n");
        head.push_str("Connection: close\r\n\r\n");
        head
    }

    /// TLCP（国密 TLCP 双证书）请求路径：`gm_tlcp::TlcpConnector` 握手 → 同一套 HTTP/1.1 请求/响应解析。
    ///
    /// 信任锚 = 服务端签名证书（`ca_file`：daemon.json 的 `tls.certFile` 或 `--cacert`）：
    /// 同时用于提取 SKE 验签公钥（SM2 未压缩 65 字节）与证书链校验。
    fn request_tlcp(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<(u16, Vec<u8>, String), String> {
        let ep = parse_url(&self.url)?;
        if !ep.tls {
            return Err(format!("TLCP 需要 https:// 地址（当前 {}）", self.url));
        }
        let method = method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PATCH") {
            return Err(format!("不支持的方法：{method}（只支持 GET / POST / PATCH）"));
        }
        if !path.starts_with('/') {
            return Err(format!("path 必须以 / 开头：{path}"));
        }
        let body_bytes: Vec<u8> = match body {
            Some(v) => serde_json::to_vec(v).map_err(|e| format!("请求体序列化失败：{e}"))?,
            None => Vec::new(),
        };
        let head = self.request_head(&method, path, &ep, body_bytes.len());

        let ca = self.ca_file.as_ref().ok_or_else(|| {
            "TLCP 需要服务端签名证书作为信任锚（daemon.json 的 tls.certFile 或 --cacert）"
                .to_string()
        })?;
        let sign_der = load_tlcp_cert_der(ca)?;
        let pub65 = crate::syslog::tlsutil::sm2_pubkey_from_cert(&sign_der)
            .map_err(|e| format!("TLCP 信任锚不是 SM2 签名证书（{}）：{e}", ca.display()))?;
        // 链校验锚点：ca 文件里的全部证书（服务端签名证书；拼接链时含其 CA）+ 同目录兄弟加密证书
        // （`<stem>-enc.crt`，auto 与缺省 store 均符合此命名）。gm-tlcp 配了锚点会同时校验
        // Certificate 消息里的 sign + enc 两张叶子，自签双证书必须两张各自为锚。
        let mut anchors = load_tlcp_cert_ders(ca)?;
        let mut full_pair = anchors.len() > 1;
        if let Some(enc_path) = tlcp_sibling_enc_cert(ca) {
            if let Ok(enc_ders) = load_tlcp_cert_ders(&enc_path) {
                for d in enc_ders {
                    if !anchors.iter().any(|a| a == &d) {
                        anchors.push(d);
                    }
                }
                full_pair = true;
            }
        }
        let mut conn = gm_tlcp::TlcpConnector::new()
            // openssl 生成的 SM2 证书不带 distid 扩展 → Permissive
            .with_distid_policy(gm_crypto::x509::verify::DistidPolicy::Permissive {
                fallback_distids: vec![String::new()],
                audit_on_fallback: None,
            })
            // 与 syslog 客户端一致：固定 ECDHE-SM2-SM4-CBC-SM3（0xE011）
            .with_cipher_suites(vec![[0xE0, 0x11]])
            .with_handshake_timeout(timeout)
            // SKE 验签公钥 + SM2 用户标识：服务端（TlcpAcceptor）用 GM/T 标准 distid "1234567812345678" 签 SKE
            .with_server_sign_key(pub65, "1234567812345678".to_string());
        if full_pair {
            conn = conn.with_server_ca_chain(anchors);
        }
        // 取不到加密证书（如自定义 enc_cert_id）时退化为仅 pin 服务端签名公钥：
        // gm-tlcp 仍用该公钥校验 SKE 签名，只是不做双证书链校验。

        // 客户端双证书：gm-tlcp 服务端对 ECDHE 套件总会发 CertificateRequest，客户端必须回
        // sign（链 index 0）+ enc（链 index 1）双证书。mTLS 用 --client-cert/--client-key 指定的
        // 用户证书；未指定时用本地自签匿名双证书（client_auth=none 时服务端不校验）。
        let (client_chain, client_sign_pem, client_enc_pem) = match &self.client_cert {
            Some((cert_path, key_path)) => {
                let mut chain = load_tlcp_cert_ders(cert_path)?;
                let sign_pem = read_sm2_key_pem(key_path)?;
                let mut enc_pem: Option<String> = None;
                if let Some(enc_crt_path) = tlcp_sibling_enc_cert(cert_path) {
                    if let Ok(encs) = load_tlcp_cert_ders(&enc_crt_path) {
                        for d in encs {
                            if !chain.iter().any(|c| c == &d) {
                                chain.push(d);
                            }
                        }
                    }
                    if let Some(enc_key_path) = tlcp_sibling_enc_key(&enc_crt_path) {
                        enc_pem = Some(read_sm2_key_pem(&enc_key_path)?);
                    }
                }
                (chain, sign_pem, enc_pem)
            }
            None => {
                let (sc, sk, ec, ek) = ensure_anonymous_client_certs()?;
                let chain = vec![load_tlcp_cert_der(&sc)?, load_tlcp_cert_der(&ec)?];
                (
                    chain,
                    read_sm2_key_pem(&sk)?,
                    Some(read_sm2_key_pem(&ek)?),
                )
            }
        };
        conn = conn.with_client_certs(client_chain, client_sign_pem, client_enc_pem, None);

        let url = self.url.clone();
        let addr_text = format!("{}:{}", ep.host, ep.port);
        let fut = async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let tcp = tokio::net::TcpStream::connect(addr_text.as_str())
                .await
                .map_err(|e| format!("连不上 datasim daemon（{url}）：{e}"))?;
            let _ = tcp.set_nodelay(true);
            let mut io = conn
                .connect(tcp)
                .await
                .map_err(|e| format!("TLCP 握手失败（{url}）：{e}"))?;
            io.write_all(head.as_bytes())
                .await
                .map_err(|e| format!("TLCP 发送请求失败（{url}）：{e}"))?;
            if !body_bytes.is_empty() {
                io.write_all(&body_bytes)
                    .await
                    .map_err(|e| format!("TLCP 发送请求体失败（{url}）：{e}"))?;
            }
            io.flush()
                .await
                .map_err(|e| format!("TLCP 发送请求失败（{url}）：{e}"))?;
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 8192];
            let mut header_end: Option<usize> = None;
            let mut content_length: Option<usize> = None;
            loop {
                let n = io
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("TLCP 读取响应失败（{url}）：{e}"))?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > MAX_RESPONSE {
                    return Err(format!("响应超过 {MAX_RESPONSE} 字节上限（{url}）"));
                }
                if header_end.is_none() {
                    if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
                        let he = pos + 4;
                        header_end = Some(he);
                        let head_text = String::from_utf8_lossy(&buf[..he]).to_string();
                        content_length = header_value(&head_text, "content-length")
                            .and_then(|v| v.trim().parse::<usize>().ok());
                    }
                }
                if let (Some(he), Some(cl)) = (header_end, content_length) {
                    if buf.len() >= he + cl {
                        break;
                    }
                }
            }
            parse_response(&buf, &url)
        };
        match crate::engine::tokiort().block_on(async { tokio::time::timeout(timeout, fut).await }) {
            Ok(r) => r,
            Err(_) => Err(format!(
                "TLCP 请求超时（{}，{} 秒）",
                self.url,
                timeout.as_secs()
            )),
        }
    }

    /// 调一个 MCP 工具（`POST /api/v1/tools/{name}`）：返回 `(ok, isError, text, data)`
    pub fn call_tool(
        &self,
        name: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<(bool, bool, String, Value), String> {
        let path = format!("/api/v1/tools/{}", name);
        let (status, body, _ct) = self.request("POST", &path, Some(args), timeout)?;
        if status != 200 {
            return Err(error_message(status, &body));
        }
        let v: Value =
            serde_json::from_slice(&body).map_err(|e| format!("工具响应不是合法 JSON：{e}"))?;
        let ok = v.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let is_error = v
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(!ok);
        let text = v
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let data = v.get("data").cloned().unwrap_or(Value::Null);
        Ok((ok, is_error, text, data))
    }

    /// 构建 TLS 连接器：信任锚 / mTLS 客户端证书按字段装配（`insecure` 时跳过校验）
    fn build_connector(&self) -> Result<native_tls::TlsConnector, String> {
        let mut b = native_tls::TlsConnector::builder();
        if self.insecure {
            b.danger_accept_invalid_certs(true);
            b.danger_accept_invalid_hostnames(true);
        } else if let Some(ca) = &self.ca_file {
            let pem = std::fs::read(ca)
                .map_err(|e| format!("读取信任锚失败（{}）：{e}", ca.display()))?;
            for one in split_pem_certs(&pem) {
                let cert = native_tls::Certificate::from_pem(&one)
                    .map_err(|e| format!("信任锚证书格式无效（{}）：{e}", ca.display()))?;
                b.add_root_certificate(cert);
            }
        }
        if let Some((cert_path, key_path)) = &self.client_cert {
            let cert_pem = std::fs::read(cert_path)
                .map_err(|e| format!("读取客户端证书失败（{}）：{e}", cert_path.display()))?;
            let key_raw = std::fs::read(key_path)
                .map_err(|e| format!("读取客户端私钥失败（{}）：{e}", key_path.display()))?;
            // Windows SChannel 要求 PKCS#8 PEM；PKCS#1 RSA 私钥复用 syslog 的转换
            let key_pem = crate::syslog::tlsutil::to_pkcs8_pem(&key_raw)
                .map_err(|e| format!("客户端私钥不可用（{}）：{e}", key_path.display()))?;
            let identity = native_tls::Identity::from_pkcs8(&cert_pem, &key_pem)
                .map_err(|e| format!("客户端证书与私钥无法加载：{e}"))?;
            b.identity(identity);
        }
        b.build().map_err(|e| format!("创建 TLS 连接器失败：{e}"))
    }
}

/// 写操作后端：把工具调用送到 `datasim daemon` 的 REST 接口执行
pub struct HttpBackend {
    pub client: ApiClient,
    /// 覆盖单次调用超时（None 时用 `Backend::call` 传入的超时）
    pub timeout: Option<Duration>,
}

impl crate::core::mcp::backend::Backend for HttpBackend {
    fn call(
        &self,
        name: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<crate::core::mcp::bridge::CommandResult, String> {
        let t = self.timeout.unwrap_or(timeout);
        // call_tool 已经把「连不上」与「HTTP 错误（带状态码 + error.message）」分好文案
        let (ok, _is_error, text, data) = self.client.call_tool(name, args, t)?;
        Ok(crate::core::mcp::bridge::CommandResult {
            id: String::new(),
            ok,
            message: text,
            data: if data.is_null() { Value::Null } else { data },
        })
    }
}

/// 非 200 响应 → `HTTP {status} {code}：{message}`（解析 `{"error":{"code","message"}}`）
pub fn error_message(status: u16, body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let code = v.pointer("/error/code").and_then(Value::as_str).unwrap_or("");
    let message = v
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or("");
    let message = if message.is_empty() {
        String::from_utf8_lossy(body)
            .chars()
            .take(200)
            .collect::<String>()
    } else {
        message.to_string()
    };
    if code.is_empty() {
        format!("HTTP {status}：{message}")
    } else {
        format!("HTTP {status} {code}：{message}")
    }
}

// ---------------------------------------------------------------------------
// 内部实现：URL 解析 / 请求响应往返
// ---------------------------------------------------------------------------

struct Endpoint {
    tls: bool,
    host: String,
    port: u16,
    explicit_port: bool,
}

impl Endpoint {
    fn host_header(&self) -> String {
        if self.explicit_port {
            format!("{}:{}", self.host, self.port)
        } else {
            self.host.clone()
        }
    }
}

/// 解析 `协议://主机[:端口]`（不接受路径与查询串，基址由 `request` 的 `path` 给出）
fn parse_url(url: &str) -> Result<Endpoint, String> {
    let u = url.trim().trim_end_matches('/');
    let (scheme, rest) = u
        .split_once("://")
        .ok_or_else(|| format!("URL 必须以 http:// 或 https:// 开头（{url}）"))?;
    let tls = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("不支持的 URL 协议：{other}（只支持 http / https）")),
    };
    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !path_part.is_empty() {
        return Err(format!(
            "URL 不要带路径，只需 协议://主机:端口（{url}）"
        ));
    }
    if authority.is_empty() {
        return Err(format!("URL 缺少主机名（{url}）"));
    }
    let (host, port, explicit) = if let Some(inner) = authority.strip_prefix('[') {
        // [::1]:18765
        let end = inner
            .find(']')
            .ok_or_else(|| format!("URL 的 IPv6 地址缺少 ]（{url}）"))?;
        let host = inner[..end].to_string();
        let tail = &inner[end + 1..];
        let (port, explicit) = match tail.strip_prefix(':') {
            Some(p) => (
                p.parse::<u16>()
                    .map_err(|_| format!("URL 端口不合法（{url}）"))?,
                true,
            ),
            None => (if tls { 443 } else { 80 }, false),
        };
        (host, port, explicit)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("URL 端口不合法（{url}）"))?;
        (h.to_string(), port, true)
    } else {
        (authority.to_string(), if tls { 443 } else { 80 }, false)
    };
    if host.is_empty() {
        return Err(format!("URL 缺少主机名（{url}）"));
    }
    Ok(Endpoint {
        tls,
        host,
        port,
        explicit_port: explicit,
    })
}

/// 发出请求并读回完整响应（`Connection: close`，按 `Content-Length` 或 EOF 收尾）
fn roundtrip<S: Read + Write>(
    mut io: S,
    head: &str,
    body: &[u8],
    url: &str,
) -> Result<(u16, Vec<u8>, String), String> {
    io.write_all(head.as_bytes())
        .map_err(|e| format!("发送请求失败（{url}）：{e}"))?;
    if !body.is_empty() {
        io.write_all(body)
            .map_err(|e| format!("发送请求体失败（{url}）：{e}"))?;
    }
    io.flush()
        .map_err(|e| format!("发送请求失败（{url}）：{e}"))?;

    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    loop {
        let n = io
            .read(&mut tmp)
            .map_err(|e| format!("读取响应失败（{url}）：{e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_RESPONSE {
            return Err(format!("响应超过 {MAX_RESPONSE} 字节上限（{url}）"));
        }
        if header_end.is_none() {
            if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
                let he = pos + 4;
                header_end = Some(he);
                let head_text = String::from_utf8_lossy(&buf[..he]).to_string();
                content_length = header_value(&head_text, "content-length")
                    .and_then(|v| v.trim().parse::<usize>().ok());
            }
        }
        if let (Some(he), Some(cl)) = (header_end, content_length) {
            if buf.len() >= he + cl {
                break;
            }
        }
    }
    parse_response(&buf, url)
}

/// 解析已读全的 HTTP/1.1 响应字节为 `(状态码, 响应体, Content-Type)`（同步 / TLCP 两条路径共用）
fn parse_response(buf: &[u8], url: &str) -> Result<(u16, Vec<u8>, String), String> {
    let pos = find_bytes(buf, b"\r\n\r\n")
        .ok_or_else(|| format!("响应不是合法 HTTP（{url}）：没有响应头结束标记"))?;
    let he = pos + 4;
    let head_text = String::from_utf8_lossy(&buf[..he]).to_string();
    let status_line = head_text.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("响应状态行无法解析（{url}）：{status_line:?}"))?;
    let content_length = header_value(&head_text, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    let ct = header_value(&head_text, "content-type")
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let body_vec = match content_length {
        Some(cl) => {
            let end = (he + cl).min(buf.len());
            buf[he..end].to_vec()
        }
        None => buf[he..].to_vec(),
    };
    Ok((status, body_vec, ct.trim().to_string()))
}

/// 把 PEM（可含多张证书）或 DER 证书文件读成 DER 列表（TLCP 信任锚 / 客户端证书）
fn load_tlcp_cert_ders(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    use rustls_pki_types::pem::PemObject;
    let raw =
        std::fs::read(path).map_err(|e| format!("读取证书失败（{}）：{e}", path.display()))?;
    if raw.windows(10).any(|w| w == b"-----BEGIN") {
        let mut out = Vec::new();
        for c in rustls_pki_types::CertificateDer::pem_slice_iter(&raw) {
            let c = c.map_err(|e| format!("证书 PEM 解析失败（{}）：{e}", path.display()))?;
            out.push(c.as_ref().to_vec());
        }
        if out.is_empty() {
            return Err(format!(
                "证书 PEM 中未找到 CERTIFICATE 段（{}）",
                path.display()
            ));
        }
        Ok(out)
    } else {
        Ok(vec![raw])
    }
}

/// 取文件里第一张证书的 DER
fn load_tlcp_cert_der(path: &Path) -> Result<Vec<u8>, String> {
    let mut ders = load_tlcp_cert_ders(path)?;
    Ok(ders.remove(0))
}

/// TLCP 服务端加密证书的约定路径：同目录 `<stem>-enc.crt`（`api-server.crt` → `api-server-enc.crt`，
/// `data/certs/<id>.crt` → `data/certs/<id>-enc.crt`）；不存在时返回 None
fn tlcp_sibling_enc_cert(sign_cert: &Path) -> Option<PathBuf> {
    let name = sign_cert.file_name()?.to_str()?;
    let stem = name
        .strip_suffix(".crt")
        .or_else(|| name.strip_suffix(".pem"))?;
    let enc = sign_cert.with_file_name(format!("{stem}-enc.crt"));
    if enc.is_file() {
        Some(enc)
    } else {
        None
    }
}

/// 加密证书 `xxx-enc.crt` 对应的私钥 `xxx-enc.key`（存在时）
fn tlcp_sibling_enc_key(enc_cert: &Path) -> Option<PathBuf> {
    let name = enc_cert.file_name()?.to_str()?;
    let stem = name.strip_suffix(".crt")?;
    let key = enc_cert.with_file_name(format!("{stem}.key"));
    if key.is_file() {
        Some(key)
    } else {
        None
    }
}

/// 读 SM2 私钥 PEM（经 `sm2_key_pem_normalized` 规整为 gm-crypto 可解析的 PKCS#8）
fn read_sm2_key_pem(path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("读取客户端私钥失败（{}）：{e}", path.display()))?;
    crate::syslog::tlsutil::sm2_key_pem_normalized(&raw)
        .map_err(|e| format!("客户端私钥不可用（{}）：{e}", path.display()))
}

#[cfg(unix)]
fn set_file_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_file_mode(_p: &Path, _mode: u32) {}

/// TLCP 匿名客户端证书：`$HOME/pki/api-client{,-enc}.{crt,key}`（自签 SM2 双证书，首次用时生成并复用）。
///
/// gm-tlcp 服务端对 ECDHE 套件总会发 CertificateRequest，客户端必须回 sign + enc 双证书；
/// `client_auth=none` 时服务端不校验（未配锚点），这里的自签证书只用于满足握手报文要求。
/// `client_auth=require` 时该证书链过不了 `client_ca_file` 锚点校验，必须改用 `--client-cert`。
fn ensure_anonymous_client_certs() -> Result<(PathBuf, PathBuf, PathBuf, PathBuf), String> {
    let pki = home_dir().join("pki");
    std::fs::create_dir_all(&pki).map_err(|e| format!("无法创建 {}：{e}", pki.display()))?;
    let crt = pki.join("api-client.crt");
    let key = pki.join("api-client.key");
    let enc_crt = pki.join("api-client-enc.crt");
    let enc_key = pki.join("api-client-enc.key");
    if crt.is_file() && key.is_file() && enc_crt.is_file() && enc_key.is_file() {
        return Ok((crt, key, enc_crt, enc_key));
    }
    if crate::certs::engine::detect_all().is_empty() {
        return Err(
            "TLCP 匿名客户端证书生成失败：未找到可用的 OpenSSL/Tongsuo 引擎（请安装 openssl，或用 --client-cert/--client-key 指定 SM2 双证书）"
                .to_string(),
        );
    }
    let req = crate::certs::gen::GenRequest {
        name: "api-client".to_string(),
        algo: crate::certs::gen::GenAlgo::Sm2,
        cn: "DataSim API Client".to_string(),
        org: "DataSim".to_string(),
        country: "CN".to_string(),
        san_dns: "localhost".to_string(),
        san_ip: "127.0.0.1".to_string(),
        days: 825,
        dual_cert: true,
        ..Default::default()
    };
    let out = crate::certs::gen::generate(&req)
        .map_err(|e| format!("生成 TLCP 匿名客户端证书失败：{e}"))?;
    let copied: Result<(), String> = (|| {
        let copy = |src: &Path, dst: &Path, mode: u32| -> Result<(), String> {
            let data = std::fs::read(src)
                .map_err(|e| format!("读取生成的证书/私钥失败（{}）：{e}", src.display()))?;
            std::fs::write(dst, &data).map_err(|e| format!("写入 {} 失败：{e}", dst.display()))?;
            set_file_mode(dst, mode);
            Ok(())
        };
        copy(&out.cert_path, &crt, 0o644)?;
        copy(&out.key_path, &key, 0o600)?;
        let enc = out
            .extra_certs
            .iter()
            .find(|(p, _, _)| *p == crate::certs::gen::KeyPurpose::Encipher)
            .ok_or_else(|| "SM2 双证书生成结果缺少加密证书".to_string())?;
        copy(&enc.1, &enc_crt, 0o644)?;
        copy(&enc.2, &enc_key, 0o600)?;
        Ok(())
    })();
    if let Some(d) = out.cert_path.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
    for d in &out.extra_cleanup {
        if !d.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    copied?;
    Ok((crt, key, enc_crt, enc_key))
}

/// 读令牌文件；为空/不可读时报错（不静默用空令牌发请求）
fn read_token(path: &str) -> Result<String, String> {
    let p = path.trim();
    if p.is_empty() {
        return Err("daemon.json 里没有 tokenFile，也没设环境变量 DATASIM_API_TOKEN".to_string());
    }
    let raw = std::fs::read_to_string(p)
        .map_err(|e| format!("读不到访问令牌文件（{p}）：{e}"))?;
    let token = raw.trim().trim_start_matches('\u{feff}').to_string();
    if token.is_empty() {
        return Err(format!("访问令牌文件 {p} 是空的"));
    }
    Ok(token)
}

/// 去掉请求头里不允许的字符（CR/LF 等控制字符），防头部注入
fn sanitize_header(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// 取某个响应头的值（头名大小写不敏感）
fn header_value(head_text: &str, name: &str) -> Option<String> {
    for line in head_text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// 把 PEM 文件拆成单段证书（`Certificate::from_pem` 只认单段最稳）；非 PEM 时原样返回一段
fn split_pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN") && t.contains("CERTIFICATE") {
            cur = Some(format!("{t}\n"));
        } else if t.starts_with("-----END") && t.contains("CERTIFICATE") {
            if let Some(mut c) = cur.take() {
                c.push_str(t);
                c.push('\n');
                out.push(c.into_bytes());
            }
        } else if let Some(c) = cur.as_mut() {
            c.push_str(t);
            c.push('\n');
        }
    }
    if out.is_empty() {
        out.push(pem.to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        let ep = parse_url("https://127.0.0.1:18765").unwrap();
        assert!(ep.tls);
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 18765);
        assert_eq!(ep.host_header(), "127.0.0.1:18765");

        let ep = parse_url("http://localhost").unwrap();
        assert!(!ep.tls);
        assert_eq!(ep.port, 80);
        assert_eq!(ep.host_header(), "localhost");

        let ep = parse_url("https://[::1]:9443/").unwrap();
        assert_eq!(ep.host, "::1");
        assert_eq!(ep.port, 9443);

        assert!(parse_url("ftp://h:1").is_err());
        assert!(parse_url("127.0.0.1:18765").is_err());
        assert!(parse_url("https://h:1/api/v1").is_err());
    }

    #[test]
    fn pem_split_handles_chain() {
        let pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";
        let parts = split_pem_certs(pem);
        assert_eq!(parts.len(), 2);
        assert!(String::from_utf8_lossy(&parts[0]).contains("AAAA"));
        assert!(String::from_utf8_lossy(&parts[1]).contains("BBBB"));
        // 非 PEM：原样一段
        assert_eq!(split_pem_certs(b"\x30\x82junk").len(), 1);
    }

    #[test]
    fn error_message_reads_envelope() {
        let body = br#"{"error":{"code":"unauthorized","message":"\u7f3a\u5c11\u6216\u9519\u8bef\u7684 Bearer Token"}}"#;
        let m = error_message(401, body);
        assert!(m.contains("401"), "{m}");
        assert!(m.contains("unauthorized"), "{m}");
        assert!(m.contains("Bearer Token"), "{m}");
    }

    #[test]
    fn header_helpers() {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 3\r\n\r\n";
        assert_eq!(
            header_value(head, "content-type").as_deref(),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(header_value(head, "Content-Length").as_deref(), Some("3"));
        assert_eq!(header_value(head, "x-missing"), None);
        assert_eq!(sanitize_header("a\r\nB\tc"), "aBc");
        assert_eq!(find_bytes(b"ab\r\n\r\ncd", b"\r\n\r\n"), Some(2));
    }

    #[test]
    fn daemon_json_accepts_camel_and_snake() {
        let camel = r#"{"pid":7,"version":"3.9.1","url":"https://127.0.0.1:18765","listen":"127.0.0.1:18765","tls":{"mode":"tls","certFile":"/x/srv.crt","spkiSha256":"ab"},"tokenFile":"/x/token"}"#;
        let info: DaemonInfo = serde_json::from_str(camel).unwrap();
        assert_eq!(info.pid, 7);
        assert_eq!(info.tls.cert_file, "/x/srv.crt");
        assert_eq!(info.tls.spki_sha256, "ab");
        assert_eq!(info.token_file, "/x/token");

        let snake = r#"{"pid":8,"url":"http://127.0.0.1:1","tls":{"mode":"off","cert_file":"","spki_sha256":""},"token_file":"/y"}"#;
        let info: DaemonInfo = serde_json::from_str(snake).unwrap();
        assert_eq!(info.pid, 8);
        assert_eq!(info.listen, "");
        assert_eq!(info.token_file, "/y");
        // 缺字段也能解析（全部走 default）
        let tiny: DaemonInfo = serde_json::from_str("{}").unwrap();
        assert_eq!(tiny.pid, 0);
    }
}
