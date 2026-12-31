use super::model::*;
use super::{ssh, tls};

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

pub(super) fn fail_report(kind: &'static str, target: String, error: String, elapsed_ms: u64) -> ProbeReport {
    ProbeReport {
        kind,
        target,
        elapsed_ms,
        ok: false,
        error: Some(error),
        tls: None,
        ssh: None,
        verdict: Verdict {
            standard: STANDARD.to_string(),
            conclusion: "无法判定",
            compliant: false,
            gaps: vec!["探测未完成，无法给出合规结论".into()],
            passes: Vec::new(),
            items: Vec::new(),
        },
    }
}

/// 构造一条探测失败结果（供后台任务异常等场景复用）
pub fn failed_report(kind: &'static str, target: String, error: String, elapsed_ms: u64) -> ProbeReport {
    fail_report(kind, target, error, elapsed_ms)
}

/// 探测 HTTPS/TLS/TLCP 服务端。`sni` 为空时用 host（IP 字面量不发送 SNI）。
pub fn probe_tls(host: &str, port: u16, sni: &str, timeout_ms: u64) -> ProbeReport {
    probe_tls_with_options(host, port, sni, timeout_ms, ProbeMode::Full, DEFAULT_CONCURRENCY)
}

/// 带探测档位与并发上限的 TLS 探测（旧 `probe_tls` 等价于 full + 并发 32）。
pub fn probe_tls_with_options(
    host: &str,
    port: u16,
    sni: &str,
    timeout_ms: u64,
    mode: ProbeMode,
    concurrency: usize,
) -> ProbeReport {
    let host = host.trim();
    let target = format!("{host}:{port}");
    let t0 = std::time::Instant::now();
    if host.is_empty() {
        return fail_report("tls", target, "目标主机不能为空".into(), 0);
    }
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(200, 30000));
    let sni = if sni.trim().is_empty() { host } else { sni.trim() };
    // RFC 6066：主机名上限 253 字节；超长会导致 ClientHello 里的 16 位长度字段截断
    if sni.len() > 253 {
        return fail_report(
            "tls",
            target,
            "SNI / 主机名过长（最多 253 字节）".into(),
            t0.elapsed().as_millis() as u64,
        );
    }
    let concurrency = normalize_concurrency(concurrency);
    match tls::probe_all_with(host, port, sni, timeout, mode, concurrency) {
        Ok((mut report, verdict)) => {
            report.probes_total = report.probes_total.max(1);
            let _ = &mut report;
            ProbeReport {
                kind: "tls",
                target,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                ok: true,
                error: None,
                tls: Some(report),
                ssh: None,
                verdict,
            }
        }
        Err(e) => fail_report("tls", target, e, t0.elapsed().as_millis() as u64),
    }
}

/// 探测 SSH 服务端（仅读取 banner 与 KEXINIT，不登录）。
pub fn probe_ssh(host: &str, port: u16, timeout_ms: u64) -> ProbeReport {
    probe_ssh_with_options(host, port, timeout_ms, ProbeMode::Full, DEFAULT_CONCURRENCY)
}

/// 带选项的 SSH 探测：SSH 为单连接探测（只读 banner 与 KEXINIT），`mode` / `concurrency`
/// 仅对 TLS 探测生效，对 SSH 结果无影响；保留参数是为了入口统一校验与向后兼容。
pub fn probe_ssh_with_options(
    host: &str,
    port: u16,
    timeout_ms: u64,
    _mode: ProbeMode,
    _concurrency: usize,
) -> ProbeReport {
    let host = host.trim();
    let target = format!("{host}:{port}");
    let t0 = std::time::Instant::now();
    if host.is_empty() {
        return fail_report("ssh", target, "目标主机不能为空".into(), 0);
    }
    let timeout = std::time::Duration::from_millis(timeout_ms.clamp(200, 30000));
    match ssh::probe(host, port, timeout) {
        Ok((mut report, verdict)) => {
            let _ = &mut report;
            ProbeReport {
                kind: "ssh",
                target,
                elapsed_ms: t0.elapsed().as_millis() as u64,
                ok: true,
                error: None,
                tls: None,
                ssh: Some(report),
                verdict,
            }
        }
        Err(e) => fail_report("ssh", target, e, t0.elapsed().as_millis() as u64),
    }
}
