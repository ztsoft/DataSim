use super::spec::*;
use super::*;
use crate::core::param_specs as ps;
use serde_json::{json, Value};


    #[test]
    fn list_is_consistent() {
        let tools = list();
        assert_eq!(tools.len(), NAMES.len());
        for (t, n) in tools.iter().zip(NAMES.iter()) {
            assert_eq!(t["name"], *n);
            assert!(t["annotations"]["readOnlyHint"].is_boolean());
            // required 必须都在 properties 里
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            for r in t["inputSchema"]["required"].as_array().unwrap() {
                assert!(props.contains_key(r.as_str().unwrap()));
            }
        }
        assert!(GEN_ALGOS.contains(&"rsa2048"));
        assert!(SECTIONS.contains(&"syslog"));
    }

    #[test]
    fn wrong_argument_is_told_to_the_model() {
        let err = call("list_logs", &json!({ "limit": 999 })).unwrap_err();
        assert!(matches!(err, CallError::Arguments(_)));
        let err = call("list_logs", &json!({ "bogus": 1 })).unwrap_err();
        assert!(matches!(err, CallError::Arguments(_)));
        assert!(matches!(
            call("nope", &json!({})),
            Err(CallError::Unknown)
        ));
        assert!(matches!(
            call("patch_config", &json!({ "section": "syslog" })),
            Err(CallError::Arguments(_))
        ));
        assert!(matches!(
            call("patch_config", &json!({ "section": "nope", "patch": {} })),
            Err(CallError::Arguments(_))
        ));
    }

    #[test]
    fn defaults_work_without_arguments() {
        assert!(call("list_samples", &Value::Null).is_ok());
        assert!(call("list_certs", &Value::Null).is_ok());
        assert!(call("list_logs", &json!({})).is_ok());
    }

    #[test]
    fn probe_tools_schema_and_strict_options() {
        let tools = list();
        for name in ["probe_tls", "probe_ssh"] {
            let t = tools.iter().find(|t| t["name"] == name).expect("tool exists");
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            let mode = &props["mode"];
            assert_eq!(mode["type"], "string");
            let en = mode["enum"].as_array().unwrap();
            assert!(en.contains(&json!("full")) && en.contains(&json!("standard")));
            let c = &props["concurrency"];
            assert_eq!(c["type"], "integer");
            assert_eq!(c["minimum"], 1);
            assert_eq!(c["maximum"], 64);
            let desc = t["description"].as_str().unwrap();
            assert!(desc.contains("full") && desc.contains("standard") && desc.contains("64"));
        }
        // 严格校验：非法 mode / 越界或非整数 concurrency 都被拒绝
        for bad in [
            json!({"host":"127.0.0.1","mode":"fast"}),
            json!({"host":"127.0.0.1","mode":"Full"}),
            json!({"host":"127.0.0.1","concurrency":0}),
            json!({"host":"127.0.0.1","concurrency":65}),
            json!({"host":"127.0.0.1","concurrency":"32"}),
            json!({"host":"127.0.0.1","concurrency":1.5}),
            json!({"host":"127.0.0.1","mode":"standard","concurrency":-1}),
        ] {
            for name in ["probe_tls", "probe_ssh"] {
                let err = call(name, &bad).unwrap_err();
                assert!(matches!(err, CallError::Arguments(_)), "{name} {bad} 应被严格拒绝");
            }
        }
    }
    #[test]
    fn probe_schema_matches_shared_param_specs() {
        let tools = list();
        for (name, default_port) in [
            ("probe_tls", ps::PROBE_TLS_PORT_DEFAULT),
            ("probe_ssh", ps::PROBE_SSH_PORT_DEFAULT),
        ] {
            let t = tools.iter().find(|t| t["name"] == name).expect("tool exists");
            let props = t["inputSchema"]["properties"].as_object().unwrap();
            // 枚举、默认值、上下界一律取自共享常量
            assert_eq!(props["mode"]["enum"], json!(ps::PROBE_MODE_VALUES));
            assert_eq!(props["mode"]["default"], json!(ps::PROBE_MODE_DEFAULT));
            assert_eq!(props["concurrency"]["minimum"], json!(ps::PROBE_CONCURRENCY_MIN));
            assert_eq!(props["concurrency"]["maximum"], json!(ps::PROBE_CONCURRENCY_MAX));
            assert_eq!(props["concurrency"]["default"], json!(ps::PROBE_CONCURRENCY_DEFAULT));
            assert_eq!(props["timeoutMs"]["minimum"], json!(ps::PROBE_TIMEOUT_MS_MIN));
            assert_eq!(props["timeoutMs"]["maximum"], json!(ps::PROBE_TIMEOUT_MS_MAX));
            assert_eq!(props["timeoutMs"]["default"], json!(ps::PROBE_TIMEOUT_MS_DEFAULT));
            assert_eq!(props["port"]["minimum"], json!(ps::PROBE_PORT_MIN));
            assert_eq!(props["port"]["maximum"], json!(ps::PROBE_PORT_MAX));
            assert_eq!(props["port"]["default"], json!(default_port));
            // 说明文字复用共享片段
            let field = |k: &str| props[k]["description"].as_str().unwrap();
            assert_eq!(field("host"), format!("{}。", ps::PROBE_HOST_DESC));
            assert_eq!(field("port"), ps::probe_port_desc(default_port));
            assert_eq!(
                field("timeoutMs"),
                format!("可选，{}。", ps::probe_timeout_ms_desc())
            );
            let expected_mode = match name {
                "probe_tls" => format!("可选，{}。", ps::probe_tls_mode_desc()),
                _ => format!("可选，{}。", ps::PROBE_SSH_MODE_DESC),
            };
            assert_eq!(field("mode"), expected_mode);
            let expected_conc = match name {
                "probe_tls" => format!("可选，{}。", ps::probe_concurrency_desc()),
                _ => format!("可选，{}。", ps::PROBE_SSH_CONCURRENCY_DESC),
            };
            assert_eq!(field("concurrency"), expected_conc);
            let desc = t["description"].as_str().unwrap();
            for piece in [
                ps::PROBE_OBSOLETE_ALARM_POLICY.to_string(),
                ps::PROBE_HOST_DESC.to_string(),
                ps::PROBE_EXPORT_DESC.to_string(),
                ps::probe_timeout_ms_desc(),
                default_port.to_string(),
            ] {
                assert!(desc.contains(&piece), "{name} 工具说明缺 {piece}");
            }
            if name == "probe_tls" {
                assert_eq!(field("sni"), format!("{}。", ps::PROBE_SNI_DESC));
                assert!(desc.contains(&ps::probe_tls_mode_desc()));
                assert!(desc.contains(&ps::probe_concurrency_desc()));
            } else {
                assert!(props.get("sni").is_none());
                assert!(desc.contains(&ps::PROBE_SSH_MODE_DESC));
                assert!(desc.contains(&ps::PROBE_SSH_CONCURRENCY_DESC));
                assert!(desc.contains(&ps::PROBE_SSH_MODE_CONCURRENCY_NOTE));
            }
        }
    }

    #[test]
    fn probe_tools_reject_out_of_range_bounds_from_specs() {
        for bad in [
            json!({ "host": "127.0.0.1", "port": ps::PROBE_PORT_MIN - 1 }),
            json!({ "host": "127.0.0.1", "port": ps::PROBE_PORT_MAX as u64 + 1 }),
            json!({ "host": "127.0.0.1", "timeoutMs": ps::PROBE_TIMEOUT_MS_MIN - 1 }),
            json!({ "host": "127.0.0.1", "timeoutMs": ps::PROBE_TIMEOUT_MS_MAX + 1 }),
        ] {
            for name in ["probe_tls", "probe_ssh"] {
                let err = call(name, &bad).unwrap_err();
                assert!(matches!(err, CallError::Arguments(_)), "{name} {bad} 应被拒绝");
            }
        }
    }
