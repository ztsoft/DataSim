//! 算法探测参数契约（CLI / MCP / 界面使用说明共用）。
//!
//! 三处入口的参数名、默认值、取值范围与说明文字都从这里取值，避免各写一份后漂移；
//! 执行侧默认值（`probe::DEFAULT_CONCURRENCY`、`engine::ProbeFile::default()` 等）
//! 由本模块单测对齐。

use std::sync::OnceLock;

pub const PROBE_PORT_MIN: u16 = 1;
pub const PROBE_PORT_MAX: u16 = 65535;
pub const PROBE_TLS_PORT_DEFAULT: u16 = 443;
pub const PROBE_SSH_PORT_DEFAULT: u16 = 22;

pub const PROBE_TIMEOUT_MS_MIN: u64 = 200;
pub const PROBE_TIMEOUT_MS_MAX: u64 = 30000;
pub const PROBE_TIMEOUT_MS_DEFAULT: u64 = 2500;

pub const PROBE_MODE_FULL: &str = "full";
pub const PROBE_MODE_STANDARD: &str = "standard";
pub const PROBE_MODE_VALUES: &[&str] = &[PROBE_MODE_FULL, PROBE_MODE_STANDARD];
pub const PROBE_MODE_DEFAULT: &str = PROBE_MODE_FULL;

pub const PROBE_CONCURRENCY_MIN: u64 = 1;
pub const PROBE_CONCURRENCY_MAX: u64 = 64;
pub const PROBE_CONCURRENCY_DEFAULT: u64 = 32;

/// host 字段说明（不带句号，由调用方按语境补全）。
pub const PROBE_HOST_DESC: &str = "目标主机 IP 或域名";
/// TLS SNI 字段说明（自带「可选，」前缀）。
pub const PROBE_SNI_DESC: &str = "可选，TLS SNI / 证书主机名；默认使用 host（IP 字面量不发送 SNI）";
/// SSH 的 mode 参数语义：只为与 probe_tls 参数对齐，行为不受影响。
pub const PROBE_SSH_MODE_DESC: &str = "仅与 probe_tls 参数对齐（严格校验）；SSH 为单连接探测（只读 banner 与 KEXINIT），mode 对 SSH 行为与结果无影响";
/// SSH 的 concurrency 参数语义：只为与 probe_tls 参数对齐，行为不受影响。
pub const PROBE_SSH_CONCURRENCY_DESC: &str = "仅与 probe_tls 参数对齐（严格校验）；SSH 为单连接探测（只读 banner 与 KEXINIT），concurrency 对 SSH 行为与结果无影响";
/// CLI 帮助与使用说明共用的 SSH 单连接提示。
pub const PROBE_SSH_MODE_CONCURRENCY_NOTE: &str = "SSH 为单连接探测（只读 banner 与 KEXINIT），mode 与 concurrency 仅为参数对齐而接受并严格校验，仅对 TLS 生效，不影响 SSH 行为与结果";
/// 淘汰算法告警口径：只告警，不改变密评/等保结论；SM9 等配对密码不在探测范围。
pub const PROBE_OBSOLETE_ALARM_POLICY: &str = "淘汰算法告警仅作附加提示，不改变密评/等保测评结论、测评项与得分；配对密码 ECC（SM9 等）无法从对端探测，不在探测与告警范围";
/// MCP exportPath 说明（自带「可选，」前缀）。
pub const PROBE_EXPORT_DESC: &str = "可选，把探测报告导出为 CSV 的文件路径（扩展名必须 .csv；不能写入 data\\config、data\\certs、data\\keys）";

/// CLI `--target` 说明。
pub fn probe_target_desc() -> String {
    format!(
        "目标，形如 10.0.0.5:443 或 example.com；IPv6 用 [::1]:443。不给端口时 tls 默认 {}、ssh 默认 {}",
        PROBE_TLS_PORT_DEFAULT, PROBE_SSH_PORT_DEFAULT
    )
}

/// MCP port 字段说明。
pub fn probe_port_desc(default_port: u16) -> String {
    format!(
        "目标端口（{}~{}），默认 {}。",
        PROBE_PORT_MIN, PROBE_PORT_MAX, default_port
    )
}

/// timeoutMs / --timeout-ms 说明。
pub fn probe_timeout_ms_desc() -> String {
    format!(
        "单次握手超时毫秒（范围 {}~{}，默认 {}）",
        PROBE_TIMEOUT_MS_MIN, PROBE_TIMEOUT_MS_MAX, PROBE_TIMEOUT_MS_DEFAULT
    )
}

/// TLS mode / --mode 说明。
pub fn probe_tls_mode_desc() -> String {
    format!(
        "探测档位：{}（默认，完整档，逐协议版本逐套件枚举）/ {}（标准档，每个协议版本精选代表套件，握手数明显更少，仍保留证书抓取、PQC 探测与旧协议弱项探测）",
        PROBE_MODE_FULL, PROBE_MODE_STANDARD
    )
}

/// TLS concurrency / --concurrency 说明。
pub fn probe_concurrency_desc() -> String {
    format!(
        "并发握手上限（{}~{}，默认 {}）；PQC 探测同受此上限约束",
        PROBE_CONCURRENCY_MIN, PROBE_CONCURRENCY_MAX, PROBE_CONCURRENCY_DEFAULT
    )
}

/// 界面「使用说明 · 算法探测」卡片正文：复用与 CLI / MCP 相同的参数说明和告警口径。
pub fn probe_help_page_desc() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        format!(
            "对端服务器加密能力体检：HTTPS/TLS 逐协议版本（SSL 3.0 / TLS 1.0 / 1.1 / 1.2 / 1.3 / TLCP）与逐套件主动握手枚举，抓取服务端证书，并探测 PQC 抗量子能力（ML-KEM / Kyber 混合密钥交换组、ML-DSA 签名证书）；SSH 读取 banner 与 KEXINIT 全量算法清单（不登录、不认证），识别国密与 mlkem / sntrup / ml-dsa 等抗量子算法。结论按等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输）与密评三级（GB/T 39786-2021 8.2 网络和通信安全）逐条对照测评项（符合 / 部分符合 / 不符合 / 不适用），给出总体结论（符合 / 基本符合 / 不符合）、差距项与通过项，可复制结果或导出 CSV。注意：TLCP 属于 TLS 层的国密协议，SSH 协议不使用 TLS/TLCP；PQC 为能力加分项，不改变合规判定。参数（界面 / CLI / MCP 同一口径）：host 必填（{host}）；port 默认 TLS {tls_port}、SSH {ssh_port}（范围 {port_min}~{port_max}）；sni {sni}；timeoutMs：{timeout}；mode：{mode}；concurrency：{concurrency}；{note}。{policy}。",
            host = PROBE_HOST_DESC,
            tls_port = PROBE_TLS_PORT_DEFAULT,
            ssh_port = PROBE_SSH_PORT_DEFAULT,
            port_min = PROBE_PORT_MIN,
            port_max = PROBE_PORT_MAX,
            sni = PROBE_SNI_DESC,
            timeout = probe_timeout_ms_desc(),
            mode = probe_tls_mode_desc(),
            concurrency = probe_concurrency_desc(),
            note = PROBE_SSH_MODE_CONCURRENCY_NOTE,
            policy = PROBE_OBSOLETE_ALARM_POLICY,
        )
    })
    .as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_contract_pins_documented_values() {
        assert_eq!((PROBE_PORT_MIN, PROBE_PORT_MAX), (1, 65535));
        assert_eq!((PROBE_TLS_PORT_DEFAULT, PROBE_SSH_PORT_DEFAULT), (443, 22));
        assert_eq!(
            (
                PROBE_TIMEOUT_MS_MIN,
                PROBE_TIMEOUT_MS_MAX,
                PROBE_TIMEOUT_MS_DEFAULT
            ),
            (200, 30000, 2500)
        );
        assert_eq!(
            (
                PROBE_CONCURRENCY_MIN,
                PROBE_CONCURRENCY_MAX,
                PROBE_CONCURRENCY_DEFAULT
            ),
            (1, 64, 32)
        );
        assert_eq!(PROBE_MODE_DEFAULT, "full");
        assert_eq!(PROBE_MODE_VALUES, &["full", "standard"]);
    }

    #[test]
    fn numeric_contract_matches_runtime_defaults() {
        assert_eq!(
            PROBE_MODE_DEFAULT,
            crate::probe::ProbeMode::default().as_str()
        );
        for m in PROBE_MODE_VALUES {
            assert!(
                crate::probe::ProbeMode::parse(m).is_some(),
                "ProbeMode 应接受共享档位 {m}"
            );
        }
        assert_eq!(
            PROBE_CONCURRENCY_DEFAULT as usize,
            crate::probe::DEFAULT_CONCURRENCY
        );
        assert_eq!(
            PROBE_CONCURRENCY_MAX as usize,
            crate::probe::MAX_CONCURRENCY
        );
        let cfg = crate::engine::ProbeFile::default();
        assert_eq!(cfg.port, PROBE_TLS_PORT_DEFAULT);
        assert_eq!(cfg.timeout_ms, PROBE_TIMEOUT_MS_DEFAULT);
        assert_eq!(cfg.mode, PROBE_MODE_DEFAULT);
        assert_eq!(cfg.concurrency as u64, PROBE_CONCURRENCY_DEFAULT);
    }

    #[test]
    fn descriptions_expose_bounds_defaults_and_policy() {
        let target = probe_target_desc();
        assert!(target.contains("默认 443") && target.contains("默认 22"));
        assert!(target.contains("[::1]:443"));

        let port_tls = probe_port_desc(PROBE_TLS_PORT_DEFAULT);
        assert!(port_tls.contains("1~65535") && port_tls.contains("443"));
        let port_ssh = probe_port_desc(PROBE_SSH_PORT_DEFAULT);
        assert!(port_ssh.contains("1~65535") && port_ssh.contains("22"));

        let timeout = probe_timeout_ms_desc();
        for piece in ["200~30000", "默认 2500"] {
            assert!(timeout.contains(piece), "timeout 说明缺 {piece}");
        }

        let mode = probe_tls_mode_desc();
        for piece in ["full", "standard", "默认", "完整档", "标准档", "PQC"] {
            assert!(mode.contains(piece), "mode 说明缺 {piece}");
        }

        let conc = probe_concurrency_desc();
        for piece in ["1~64", "默认 32", "PQC"] {
            assert!(conc.contains(piece), "concurrency 说明缺 {piece}");
        }

        for piece in ["单连接", "probe_tls", "banner", "KEXINIT"] {
            assert!(PROBE_SSH_MODE_DESC.contains(piece));
            assert!(PROBE_SSH_CONCURRENCY_DESC.contains(piece));
        }
        assert!(PROBE_SSH_MODE_DESC.contains("mode"));
        assert!(PROBE_SSH_CONCURRENCY_DESC.contains("concurrency"));
        assert!(PROBE_SSH_MODE_CONCURRENCY_NOTE.contains("仅对 TLS 生效"));
        assert!(PROBE_SSH_MODE_CONCURRENCY_NOTE.contains("不影响 SSH"));

        for piece in [
            "淘汰算法告警",
            "附加提示",
            "不改变密评/等保",
            "测评项",
            "得分",
            "SM9",
            "不在探测与告警范围",
        ] {
            assert!(
                PROBE_OBSOLETE_ALARM_POLICY.contains(piece),
                "告警口径缺 {piece}"
            );
        }
        assert!(PROBE_EXPORT_DESC.contains(".csv"));
        assert!(PROBE_EXPORT_DESC.contains("data\\config"));
    }

    #[test]
    fn help_page_desc_reuses_shared_descriptions() {
        let page = probe_help_page_desc();
        for piece in [
            PROBE_HOST_DESC.to_string(),
            PROBE_SNI_DESC.to_string(),
            probe_timeout_ms_desc(),
            probe_tls_mode_desc(),
            probe_concurrency_desc(),
            PROBE_SSH_MODE_CONCURRENCY_NOTE.to_string(),
            PROBE_OBSOLETE_ALARM_POLICY.to_string(),
        ] {
            assert!(page.contains(&piece), "使用说明缺共享片段：{piece}");
        }
        for piece in ["443", "22", "1~65535", "SM9", "PQC", "密评", "等保 2.0"] {
            assert!(page.contains(piece), "使用说明缺 {piece}");
        }
        // OnceLock 缓存：重复调用返回同一块静态文本
        assert!(std::ptr::eq(page, probe_help_page_desc()));
    }
}
