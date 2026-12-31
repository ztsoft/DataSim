use super::commands::probe::*;
use super::help::*;
use crate::core::param_specs as ps;

    #[test]
    fn help_probe_uses_shared_param_specs() {
        let help = help_probe();
        for piece in [
            ps::probe_target_desc(),
            ps::PROBE_SNI_DESC.to_string(),
            ps::probe_timeout_ms_desc(),
            ps::probe_tls_mode_desc(),
            ps::probe_concurrency_desc(),
            ps::PROBE_SSH_MODE_CONCURRENCY_NOTE.to_string(),
            ps::PROBE_OBSOLETE_ALARM_POLICY.to_string(),
        ] {
            assert!(help.contains(&piece), "probe 帮助缺共享片段：{piece}");
        }
        // 默认值与范围直接来自共享常量
        for piece in [
            "200~30000",
            "默认 2500",
            "1~64",
            "默认 32",
            "1~65535",
            "full",
            "standard",
            "PQC",
            "SM9",
            "密评",
            "等保",
        ] {
            assert!(help.contains(piece), "probe 帮助缺 {piece}");
        }
    }

    #[test]
    fn split_target_uses_shared_default_ports() {
        assert_eq!(
            split_target("example.com", ps::PROBE_TLS_PORT_DEFAULT).unwrap(),
            ("example.com".to_string(), ps::PROBE_TLS_PORT_DEFAULT)
        );
        assert_eq!(
            split_target("example.com", ps::PROBE_SSH_PORT_DEFAULT).unwrap(),
            ("example.com".to_string(), ps::PROBE_SSH_PORT_DEFAULT)
        );
        assert_eq!(
            split_target("[::1]", ps::PROBE_TLS_PORT_DEFAULT).unwrap(),
            ("::1".to_string(), ps::PROBE_TLS_PORT_DEFAULT)
        );
        assert_eq!(
            split_target("10.0.0.5:8443", ps::PROBE_TLS_PORT_DEFAULT).unwrap(),
            ("10.0.0.5".to_string(), 8443)
        );
        // 显式端口优先于默认端口
        assert_eq!(
            split_target("10.0.0.5:2222", ps::PROBE_SSH_PORT_DEFAULT).unwrap(),
            ("10.0.0.5".to_string(), 2222)
        );
    }

    #[test]
    fn probe_cli_rejects_out_of_range_params_from_specs() {
        let args = |pairs: &[&str]| -> Vec<String> {
            pairs.iter().map(|s| s.to_string()).collect()
        };
        for kind in ["tls", "ssh"] {
            for extra in [
                vec!["--timeout-ms", "199"],
                vec!["--timeout-ms", "30001"],
                vec!["--concurrency", "0"],
                vec!["--concurrency", "65"],
                vec!["--mode", "fast"],
                vec!["--mode", "Full"],
                vec!["--port", "0"],
            ] {
                let mut argv = vec!["--target", "127.0.0.1", "--quiet"];
                argv.extend(extra.iter());
                let code = probe_cmd(&args(&argv), kind);
                assert_eq!(code, 1, "probe {kind} 应拒绝 {extra:?}");
            }
        }
    }
