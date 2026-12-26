# gm-tlcp 0.8.1/0.8.2 与 Tongsuo NTLS (8.5.0) 互操作缺陷记录

> 记录时间：2026-12-16 · 记录人：DataSim 维护侧（ztsoft）
> 涉及组件：`gm-tlcp 0.8.1`（DataSim 3.5.6/3.5.7 使用，0.8.2 源码核对未修复） ↔ `Tongsuo 8.5.0`（Tongsuo/OpenSSL 3.5.4，`enable-ntls` 构建，DataSim 随包 `dist\tools\tongsuo`）
> 结论：**不是单一缺陷，而是 4 处协议实现差异**；其中 CertificateVerify 签名约定与套件选择会导致握手/通信失败，DataSim 3.5.8 已用 vendor 补丁 + 套件固定（仅 `ECDHE-SM2-SM4-CBC-SM3`）绕过，上游仍未修复（0.8.2 仅升级 gm-crypto 依赖）。

## 1. 复现环境与证书

- 服务端：`tongsuo.exe s_server -accept 127.0.0.1:5519 -sign_cert srv-sign.crt -sign_key srv-sign.key -enc_cert srv-enc.crt -enc_key srv-enc.key -enable_ntls -rev -Verify 3 -verify_return_error -CAfile ca.crt -state -msg`
  - 运行需设置 `OPENSSL_CONF=<dist>\tools\tongsuo\ssl\openssl.cnf`（随包铜锁 OPENSSLDIR 为编译期 `D:/tmp/tongsuo/install-ntls/ssl`，不存在）。
  - Windows 下 `s_server` 必须带 `-www` / `-rev` 等回调模式，否则默认交互模式在 stdin 为管道时握手会卡住；本次用 `-rev`（回显反向文本）观察服务端是否成功解密应用数据。
- 客户端：DataSim 3.5.6/3.5.7 TLCP 发送（transport=tlcp，verify_server=true，client_auth=true，SM2 双证书），或独立复现程序 `D:\tmp\tlcp-test-server\src\bin\tlcp-client.rs`。
- 测试证书（`D:\tmp\tlcp-e2e`）：SM2 根 CA 签发服务端/客户端各一对「签名 + 加密」证书（签名证书 KU: digitalSignature/nonRepudiation；加密证书 KU: keyEncipherment/dataEncipherment/keyAgreement；SAN IP:127.0.0.1）。证书链双方互验均通过（Tongsuo 日志 `depth=1 CA / depth=0 CN=tlcp-client / verify return:1`）。

## 2. 缺陷清单与实测矩阵

| 套件（客户端 offering） | 现象 | 根因/证据 |
|---|---|---|
| **e051** ECDHE-SM2-SM4-GCM-SM3 | 握手到读服务端 Finished 失败：`GM cipher error: GCM decryption failed: Sm4Error("SM4-GCM authentication failed")` | gm-tlcp 与 Tongsuo 的 TLCP GCM 记录层（explicit nonce / AAD 组成）不一致；同为 ECDHE 的 CBC 套件可互通，说明密钥导出本身一致，差异在 GCM 记录封装 |
| **e053 / e013** ECC-SM2-SM4-GCM/CBC-SM3（静态 ECC） | 服务端报错断开：`tls_process_cke_pms_ntls:length mismatch`（`ntls_statem_srvr.c:1820`） | gm-tlcp 静态 ECC 的 ClientKeyExchange（SM2 加密 PMS）长度前缀/字段与 Tongsuo 解析不一致 |
| **e011** ECDHE-SM2-SM4-CBC-SM3 | 修掉 CertificateVerify 后**完全互通**：Tongsuo `CONNECTION ESTABLISHED / Ciphersuite: ECDHE-SM2-SM4-CBC-SM3 / Verification: OK`，收到客户端 `17 01 01` 应用数据记录并解密（`-rev` 回显 6 条记录），DataSim 实测发送 62 条无连接失败 | 见下节 CertificateVerify |
| 全部套件 | **未打补丁时**：客户端发完 CertificateVerify 后 Tongsuo 报 `EVP_DigestVerifyFinal:provider signature failure` → `tls_process_cert_verify_ntls:bad signature`（`ntls_statem_lib.c:422`） | 见下节 CertificateVerify |

## 3. 根因 1（核心）：CertificateVerify 的 SM2 签名摘要约定不同

- **gm-tlcp 0.8.1 / 0.8.2** `src/tlcp/mod.rs` Step 7.5：直接对 raw transcript 调 `Sm2Signer::sign(&client_hs.transcript)`，而 `Sm2Signer::sign(msg)` 内部计算 `SM3(Z || msg)`，所以最终签名是针对 `SM3(Z || transcript)`。源码注释明确写了这是跟随 GmSSL master 的行为（"Critical: we sign the RAW transcript bytes, not a pre-digest."）。
- **Tongsuo 8.5.0** `ssl/statem_ntls/ntls_statem_lib.c` `tls_process_cert_verify_ntls()`（约 300–425 行）：先 `EVP_DigestUpdate(mctx2, hdata /*transcript*/, ...)` + `DigestFinal` 得到 `out = SM3(transcript)`，再 `EVP_DigestVerify(mctx /*SM2, id=1234567812345678*/, data, len, out, outlen)` → 实际验签目标为 `SM3(Z || SM3(transcript))`，即 TLS 1.2 的"先摘要再签名"约定（Tongsuo 的 `tls_construct_cert_verify_ntls` 也用同一方式签名）。
- 结论：两边的 CertificateVerify 对同一 transcript 算出不同的待签摘要，必然互拒。gm-tlcp 自身 `TlcpAcceptor` 也按 raw transcript 验证，因此 gm-tlcp↔gm-tlcp、Tongsuo↔Tongsuo 互能通过，跨实现必失败。

### 修复建议（gm-tlcp 上游）

1. 客户端 CV 签名改为先 `SM3Hasher::hash(transcript)` 再 `sign(&digest)`（自检同样用 digest）。这也是 RFC 5246/TLS 1.2 `DigitallySigned` 的标准语义，Tongsuo 与 openHiTLS 类实现一致。
2. 服务端 `cv_helper::process_certificate_verify` 同时接受两种约定（先验 digest，再 fallback raw transcript）以兼容旧版客户端，避免升级破坏存量互通。
3. 若要兼顾 GmSSL master 的 raw-transcript 对端，可把它做成连接器选项（例如 `with_cv_hash_mode`），或在握手失败后的 alert 上给出可操作的错误提示。

## 4. 根因 2–3：GCM 记录层与静态 ECC CKE（上游需另查）

- 建议上游用 Tongsuo 8.5.0 `s_server` 作为对端跑 loopback，逐项对齐：
  - e051 GCM 记录层 nonce/AAD 与 Tongsuo `t1_enc.c` / `s3_enc` 的 TLCP 分支；
  - e013/e053 静态 ECC CKE 的密文编码（长度前缀/48 字节 PMS 结构）与 Tongsuo `tls_process_cke_pms_ntls` 的解析。
- 在修复前，消费方可像 DataSim 一样临时限定 `with_cipher_suites(vec![[0xE0, 0x11]])`（ECDHE-SM2-SM4-CBC-SM3），该套件兼容 gm-tlcp 接收端、openHiTLS 风格实现与 Tongsuo NTLS。

## 5. 另一处观察（未深究，供上游参考）

- 握手成功后 Tongsuo 已按请求回显 6 条加密应用数据记录，但 gm-tlcp 客户端 `TlcpStream::read()` 立即返回 `Ok(0)`（未收到任何字节），DataSim 仅发送不读取所以不受影响；若上游要支持 TLCP 双向读，需要复核 CBC 应用数据记录的读取/EOF 处理。

## 6. DataSim 侧处理（3.5.8）

- `datasim-gpui/vendor/gm-tlcp-0.8.1`（`Cargo.toml` 中 `[patch.crates-io]`）：
  - `src/tlcp/mod.rs`：CV 改签 `SM3(transcript)` 摘要；
  - `src/tlcp/cv_helper.rs`：TlcpAcceptor 同时接受 digest 与 raw transcript 两种签名。
- `datasim-gpui/src/syslog/tlsutil.rs` `build_tlcp()`：固定 `with_cipher_suites(vec![[0xE0, 0x11]])`。
- e2e 新增 **G8L**（本地 gm-tlcp 接收端，双向认证、实收明文）与 **G8N**（Tongsuo NTLS `-rev` 真实服务端，`Verification: OK` + 服务端收到并回显加密应用数据记录）。

## 7. 复现脚本/日志（本机 D:\tmp）

- `tcp-test-server\src\bin\tlcp-client.rs`：与 DataSim 相同连接器配置的最小客户端（`TLCP_SUITE=e051|e011|e053|e013` 选套件，`TLCP_GET=1` 发 GET 并尝试读响应）。
- `tlcp_syslog_server.py`：Tongsuo `s_server -enable_ntls [-www] [-Verify 3 ...]` 包装器（保持 stdin 打开、`OPENSSL_CONF` 注入）。
- `tongsuo_rev_test.py`：`-rev -state -msg` 联调脚本（本记录矩阵来源）。
- 关键日志摘录：
  - 未打补丁：`tls_process_cert_verify_ntls:bad signature … EVP_DigestVerifyFinal:provider signature failure`
  - 打补丁 + e051：`read server Finished: … GCM decryption failed: Sm4Error("SM4-GCM authentication failed")`
  - 打补丁 + e013/e053：`tls_process_cke_pms_ntls:length mismatch`
  - 打补丁 + e011：`CONNECTION ESTABLISHED / Ciphersuite: ECDHE-SM2-SM4-CBC-SM3 / Verification: OK`，随后 `<<< … 17 01 01 00 60`（客户端加密应用数据）与 `>>> … 17 01 01 00 40` ×6（服务端回显）
