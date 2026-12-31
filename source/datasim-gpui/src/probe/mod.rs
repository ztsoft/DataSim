//! 对端服务器加密算法/协议探测。
//!
//! - HTTPS/TLS：主动逐协议版本、逐套件握手枚举（含国密 TLCP/NTLS 与 TLS 1.3 国密套件），
//!   抓取服务端证书并按「密评/等保口径（国密必选）」给出结论与差距项。
//! - SSH：读取 banner 与服务端 `SSH_MSG_KEXINIT` 全量算法清单（KEX/主机密钥/加密/MAC），
//!   识别国密算法（SM2/SM3/SM4）与弱算法。SSH 协议本身不使用 TLS/TLCP。
//!
//! 所有探测都是原始 socket 握手，不依赖外部命令行工具。

pub mod ssh;
pub mod tls;
mod alarms;
mod eval;
mod model;
mod report;
mod runner;
mod suites_data;
#[cfg(test)]
mod tests;

pub use suites_data::SUITES;

pub use alarms::{
    evaluate_ssh_alarms, evaluate_tls_alarms, LegacyAlarm, ALARM_CAT_DH, ALARM_CAT_DSA,
    ALARM_CAT_ECC, ALARM_CAT_PAIRING, ALARM_SCOPE_NOTE_SSH, ALARM_SCOPE_NOTE_TLS,
};
pub use eval::{build_ssh_groups, eval_ssh, eval_tls, ssh_is_gm, ssh_is_pqc, ssh_pqc_hits};
pub use model::{
    normalize_concurrency, pqc_kind_label, CheckItem, PqcHit, ProbeMode, ProbeReport, SuiteDef,
    SuiteHit, SshAlgo, SshGroup, SshReport, TlsReport, Verdict, VersionProbe,
    DEFAULT_CONCURRENCY, DISCLAIMER, MAX_CONCURRENCY, STANDARD,
};
pub use report::{cert_json, csv_default_name, report_csv, report_json, report_text};
pub use runner::{failed_report, probe_ssh, probe_ssh_with_options, probe_tls, probe_tls_with_options};
