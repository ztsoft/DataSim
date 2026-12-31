    use super::*;

    fn suite(
        protocol: &'static str,
        id: u16,
        name: &'static str,
        kx: &'static str,
        au: &'static str,
        gm: bool,
    ) -> SuiteHit {
        SuiteHit {
            protocol,
            id,
            name,
            kx,
            au,
            enc: "AES_128_GCM",
            mac: "SHA256",
            gm,
            weak: "",
            note: "",
        }
    }

    fn ssh_group(role: &'static str, label: &'static str, names: &[(&str, bool)]) -> SshGroup {
        SshGroup {
            role,
            label,
            items: names
                .iter()
                .map(|(n, pqc)| SshAlgo {
                    name: n.to_string(),
                    gm: false,
                    weak: "",
                    note: "",
                    pqc: *pqc,
                })
                .collect(),
        }
    }

    fn assert_same_verdict(a: &Verdict, b: &Verdict) {
        assert_eq!(a.standard, b.standard);
        assert_eq!(a.conclusion, b.conclusion);
        assert_eq!(a.compliant, b.compliant);
        assert_eq!(a.gaps, b.gaps);
        assert_eq!(a.passes, b.passes);
        assert_eq!(a.items.len(), b.items.len());
        for (x, y) in a.items.iter().zip(b.items.iter()) {
            assert_eq!(x.basis, y.basis);
            assert_eq!(x.title, y.title);
            assert_eq!(x.status, y.status);
            assert_eq!(x.detail, y.detail);
        }
    }

    #[test]
    fn concurrency_defaults_and_clamp() {
        assert_eq!(normalize_concurrency(0), DEFAULT_CONCURRENCY);
        assert_eq!(normalize_concurrency(1), 1);
        assert_eq!(normalize_concurrency(32), 32);
        assert_eq!(normalize_concurrency(64), 64);
        assert_eq!(normalize_concurrency(65), 64);
        assert_eq!(normalize_concurrency(usize::MAX), 64);
    }

    #[test]
    fn probe_mode_parse_and_config_fallback() {
        assert_eq!(ProbeMode::default(), ProbeMode::Full);
        assert_eq!(ProbeMode::parse("full"), Some(ProbeMode::Full));
        assert_eq!(ProbeMode::parse("standard"), Some(ProbeMode::Standard));
        assert_eq!(ProbeMode::parse("Standard"), None);
        assert_eq!(ProbeMode::parse(" fast "), None);
        assert_eq!(ProbeMode::parse(""), None);
        assert_eq!(ProbeMode::from_config("standard"), ProbeMode::Standard);
        assert_eq!(ProbeMode::from_config("  Standard "), ProbeMode::Standard);
        assert_eq!(ProbeMode::from_config("bogus"), ProbeMode::Full);
        assert_eq!(ProbeMode::from_config(""), ProbeMode::Full);
        assert_eq!(ProbeMode::Full.as_str(), "full");
        assert_eq!(ProbeMode::Standard.as_str(), "standard");
        assert_eq!(ProbeMode::Full.label(), "完整");
        assert_eq!(ProbeMode::Standard.label(), "标准");
    }

    #[test]
    fn tls_alarm_covers_dsa_dhe_and_ecc_without_sm2_noise() {
        let suites = vec![
            suite("TLS 1.2", 0x00A2, "DHE-DSS-AES128-GCM-SHA256", "DHE", "DSS", false),
            suite("TLS 1.2", 0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "RSA", false),
            suite("TLS 1.3", 0x1301, "TLS_AES_128_GCM_SHA256", "-", "-", false),
            suite("TLCP", 0xE053, "ECDHE-SM4-SM3", "ECDHE", "SM2", true),
        ];
        let alarms = evaluate_tls_alarms(&suites, None);
        // DHE-DSS 套件同时命中 DSA 与已弃用 DH 群；ECDHE 套件命中淘汰 ECC；TLS1.3 匿名与国密 SM2 不告警
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DSA && a.item.contains("DHE-DSS-AES128-GCM-SHA256")));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DH && a.item.contains("DHE-DSS-AES128-GCM-SHA256")));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_ECC && a.item.contains("ECDHE-RSA-AES128-GCM-SHA256")));
        assert!(!alarms.iter().any(|a| a.item.contains("ECDHE-SM4-SM3")), "国密 SM2 套件不计入淘汰 ECC");
        assert!(!alarms.iter().any(|a| a.item.contains("TLS_AES_128_GCM_SHA256")));
        // DHE 套件明确说明无法从握手确认 DH 位长
        let dh = alarms.iter().find(|a| a.category == ALARM_CAT_DH).unwrap();
        assert!(dh.detail.contains("无法") && dh.detail.contains("位长"));
        // 同一输入重复计算不重复告警
        assert_eq!(evaluate_tls_alarms(&suites, None).len(), alarms.len());
    }

    #[test]
    fn tls_cert_alarms_cover_dsa_and_retired_curves_but_keep_p384_p521() {
        let mut cert = crate::certs::CertInfo {
            pk_alg: "DSA".into(),
            sig_alg: "dsaWithSHA256".into(),
            pk_curve: String::new(),
            ..Default::default()
        };
        let a = evaluate_tls_alarms(&[], Some(&cert));
        assert_eq!(a.iter().filter(|x| x.category == ALARM_CAT_DSA).count(), 2);
        assert!(a.iter().all(|x| x.category == ALARM_CAT_DSA));

        cert.pk_alg = "id-ecPublicKey".into();
        cert.sig_alg = "ecdsa-with-SHA256".into();
        cert.pk_curve = "prime256v1".into();
        let b = evaluate_tls_alarms(&[], Some(&cert));
        assert!(b.iter().any(|x| x.category == ALARM_CAT_ECC && x.item.contains("prime256v1") && x.detail.contains("P-256")), "alarms={:?}", b);

        let c = crate::certs::CertInfo {
            pk_alg: "id-ecPublicKey".into(),
            sig_alg: "ecdsa-with-SHA384".into(),
            pk_curve: "secp384r1".into(),
            ..Default::default()
        };
        assert!(evaluate_tls_alarms(&[], Some(&c)).is_empty());
        let d = crate::certs::CertInfo {
            pk_alg: "Ed25519".into(),
            sig_alg: "".into(),
            pk_curve: "".into(),
            ..Default::default()
        };
        assert!(evaluate_tls_alarms(&[], Some(&d)).iter().any(|x| x.category == ALARM_CAT_ECC));
    }

    #[test]
    fn ssh_alarm_covers_dh_groups_dsa_and_ed25519_without_modern_or_pqc_noise() {
        let groups = vec![
            ssh_group(
                "kex",
                "密钥交换",
                &[
                    ("diffie-hellman-group1-sha1", false),
                    ("diffie-hellman-group14-sha1", false),
                    ("diffie-hellman-group14-sha256", false),
                    ("curve25519-sha256", false),
                    ("mlkem768x25519-sha256", true),
                    ("ecdh-sha2-nistp384", false),
                ],
            ),
            ssh_group(
                "hostkey",
                "主机密钥",
                &[
                    ("ssh-dss", false),
                    ("ssh-ed25519", false),
                    ("ecdsa-sha2-nistp256", false),
                    ("ecdsa-sha2-nistp384", false),
                    ("rsa-sha2-512", false),
                ],
            ),
        ];
        let alarms = evaluate_ssh_alarms(&groups);
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DH && a.item == "diffie-hellman-group1-sha1"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DH && a.item == "diffie-hellman-group14-sha1"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DH && a.item == "diffie-hellman-group14-sha256"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_ECC && a.item == "curve25519-sha256"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_DSA && a.item == "ssh-dss"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_ECC && a.item == "ssh-ed25519"));
        assert!(alarms.iter().any(|a| a.category == ALARM_CAT_ECC && a.item == "ecdsa-sha2-nistp256"));
        assert!(!alarms.iter().any(|a| a.item == "mlkem768x25519-sha256"), "PQC 混合算法不应误报淘汰 ECC");
        assert!(!alarms.iter().any(|a| a.item == "ecdh-sha2-nistp384"));
        assert!(!alarms.iter().any(|a| a.item == "ecdsa-sha2-nistp384"));
        assert!(!alarms.iter().any(|a| a.item == "rsa-sha2-512"));
        // 范围说明中明确配对密码 ECC（SM9 等）不可从对端探测
        assert!(ALARM_SCOPE_NOTE_TLS.contains("SM9"));
        assert!(ALARM_SCOPE_NOTE_SSH.contains("SM9"));
    }

    #[test]
    fn alarms_are_additive_and_do_not_change_verdicts() {
        let suites = vec![
            suite("TLS 1.2", 0xC02F, "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "RSA", false),
            suite("TLS 1.2", 0x00A2, "DHE-DSS-AES128-GCM-SHA256", "DHE", "DSS", false),
            suite("TLS 1.3", 0x1301, "TLS_AES_128_GCM_SHA256", "-", "-", false),
        ];
        let mut versions = Vec::new();
        for (key, label) in [("tls12", "TLS 1.2"), ("tls13", "TLS 1.3")] {
            versions.push(VersionProbe {
                key,
                label,
                supported: true,
                detail: "协商成功".into(),
            });
        }
        let cert = crate::certs::CertInfo {
            pk_alg: "id-ecPublicKey".into(),
            sig_alg: "ecdsa-with-SHA256".into(),
            pk_curve: "prime256v1".into(),
            ..Default::default()
        };
        let alarms = evaluate_tls_alarms(&suites, Some(&cert));
        assert!(!alarms.is_empty());
        let mk = |with_alarms: bool| TlsReport {
            sni: "example.com".into(),
            mode: ProbeMode::Full,
            versions: versions.clone(),
            suites: suites.clone(),
            cert: Some(cert.clone()),
            cert_source: "握手".into(),
            cert_error: None,
            probes_total: 4,
            probes_hit: 3,
            notes: vec![],
            pqc: vec![],
            alarms: if with_alarms { alarms.clone() } else { vec![] },
        };
        let r0 = mk(false);
        let r1 = mk(true);
        assert_same_verdict(&eval_tls(&r0), &eval_tls(&r1));

        let groups = vec![
            ssh_group("kex", "密钥交换", &[("curve25519-sha256", false), ("diffie-hellman-group1-sha1", false)]),
            ssh_group("hostkey", "主机密钥", &[("ssh-ed25519", false), ("ssh-rsa", false)]),
        ];
        let ssh_alarms = evaluate_ssh_alarms(&groups);
        assert!(!ssh_alarms.is_empty());
        let s0 = SshReport { banner: "SSH-2.0-OpenSSH_9.0".into(), groups: groups.clone(), pqc: vec![], alarms: vec![] };
        let s1 = SshReport { banner: "SSH-2.0-OpenSSH_9.0".into(), groups, pqc: vec![], alarms: ssh_alarms };
        assert_same_verdict(&eval_ssh(&s0), &eval_ssh(&s1));
    }

    #[test]
    fn reports_include_mode_and_alarms_in_text_json_csv() {
        let suites = vec![suite("TLS 1.2", 0x00A2, "DHE-DSS-AES128-GCM-SHA256", "DHE", "DSS", false)];
        let alarms = evaluate_tls_alarms(&suites, None);
        let tr = TlsReport {
            sni: "example.com".into(),
            mode: ProbeMode::Standard,
            versions: vec![VersionProbe { key: "tls12", label: "TLS 1.2", supported: true, detail: "ok".into() }],
            suites,
            cert: None,
            cert_source: "未抓取".into(),
            cert_error: None,
            probes_total: 1,
            probes_hit: 1,
            notes: vec![],
            pqc: vec![],
            alarms,
        };
        let verdict = eval_tls(&tr);
        let r = ProbeReport {
            kind: "tls",
            target: "example.com:443".into(),
            elapsed_ms: 12,
            ok: true,
            error: None,
            tls: Some(tr),
            ssh: None,
            verdict,
        };
        let j = report_json(&r);
        assert_eq!(j["tls"]["mode"], "standard");
        assert_eq!(j["tls"]["modeLabel"], "标准");
        assert!(j["tls"]["alarms"]["count"].as_u64().unwrap() >= 2);
        assert_eq!(j["tls"]["alarms"]["items"][0]["category"], ALARM_CAT_DSA);
        assert!(j["tls"]["alarmScopeNote"].as_str().unwrap().contains("SM9"));
        let t = report_text(&r);
        assert!(t.contains("探测模式：标准（standard）"));
        assert!(t.contains("淘汰算法告警（附加信息，不影响密评/等保结论）"));
        assert!(t.contains("[DSA] DHE-DSS-AES128-GCM-SHA256"));
        assert!(t.contains("告警范围说明："));
        let c = report_csv(&r);
        assert!(c.contains("探测模式,标准,standard"), "csv={c}");
        assert!(c.contains("淘汰算法告警"));
        assert!(c.contains("[DSA] DHE-DSS-AES128-GCM-SHA256"));

        // SSH 报告
        let groups = vec![
            ssh_group("kex", "密钥交换", &[("diffie-hellman-group1-sha1", false), ("curve25519-sha256", false)]),
            ssh_group("hostkey", "主机密钥", &[("ssh-ed25519", false), ("ssh-dss", false)]),
        ];
        let ssh_alarms = evaluate_ssh_alarms(&groups);
        let sr = SshReport { banner: "SSH-2.0-test".into(), groups, pqc: vec![], alarms: ssh_alarms };
        let verdict = eval_ssh(&sr);
        let rs = ProbeReport {
            kind: "ssh",
            target: "example.com:22".into(),
            elapsed_ms: 8,
            ok: true,
            error: None,
            tls: None,
            ssh: Some(sr),
            verdict,
        };
        let j = report_json(&rs);
        assert_eq!(j["ssh"]["alarms"]["count"], 4);
        assert!(j["ssh"]["alarmScopeNote"].as_str().unwrap().contains("SM9"));
        assert!(j["ssh"]["optionsNote"].as_str().unwrap().contains("仅对 TLS"));
        let t = report_text(&rs);
        assert!(t.contains("[DSA] ssh-dss"));
        assert!(t.contains("[已弃用 DH 群] diffie-hellman-group1-sha1"));
        assert!(t.contains("淘汰算法告警（附加信息，不影响密评/等保结论）"));
        let c = report_csv(&rs);
        assert!(c.contains("淘汰算法告警"));
        assert!(c.contains("[DSA] ssh-dss"));

        // 无告警时也输出「未发现」与范围说明，不出现假告警
        let tr0 = TlsReport { mode: ProbeMode::Full, ..Default::default() };
        let verdict = eval_tls(&tr0);
        let r0 = ProbeReport {
            kind: "tls",
            target: "empty:443".into(),
            elapsed_ms: 0,
            ok: true,
            error: None,
            tls: Some(tr0),
            ssh: None,
            verdict,
        };
        assert_eq!(report_json(&r0)["tls"]["mode"], "full");
        assert_eq!(report_json(&r0)["tls"]["alarms"]["count"], 0);
        let t0 = report_text(&r0);
        assert!(t0.contains("未发现（按本口径覆盖的 DSA / 已弃用 DH 群 / 淘汰 ECC）"));
        assert!(t0.contains("探测模式：完整（full）"));
        let c0 = report_csv(&r0);
        assert!(c0.contains("淘汰算法告警,\"未发现\""));
    }
