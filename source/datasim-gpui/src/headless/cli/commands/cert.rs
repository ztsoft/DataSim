
use serde_json::{json, Map, Value};


use super::super::{ help::*, output::*, parse::* };

// ---------------------------------------------------------------------------
// cert
// ---------------------------------------------------------------------------

pub(crate) fn cmd_cert(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / generate / delete / export / engine）");
        eprint!("{}", help_cert());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => cert_list(rest),
        "generate" => cert_generate(rest),
        "delete" => cert_delete(rest),
        "export" => cert_export(rest),
        "engine" => cert_engine(rest),
        other => {
            eprintln!("✗ 未知的 cert 子操作：{other}");
            eprint!("{}", help_cert());
            1
        }
    }
}

pub(crate) fn cert_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("cert list 不接受位置参数");
    }
    let limit = match opt_u64(&p, "limit") {
        Ok(v) => v,
        Err(e) => return bad(&e),
    };
    let mut a = Map::new();
    if let Some(n) = limit {
        a.insert("limit".into(), json!(n));
    }
    let v = match read_tool("list_certs", &Value::Object(a)) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let items = v
        .get("certs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!(
        "证书库：共 {} 张，显示 {} 张",
        scalar_text(&v["total"]),
        scalar_text(&v["returned"]),
    );
    if items.is_empty() {
        if !ctx.quiet {
            println!("（证书库为空）");
        }
        return 0;
    }
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|c| {
            let algo = format!(
                "{}{}",
                scalar_text(&c["publicKeyAlgorithm"]),
                c["publicKeyBits"]
                    .as_u64()
                    .map(|b| format!("/{b}"))
                    .unwrap_or_default()
            );
            vec![
                scalar_text(&c["id"]),
                scalar_text(&c["name"]),
                algo,
                scalar_text(&c["daysLeft"]),
                scalar_text(&c["status"]),
            ]
        })
        .collect();
    print!(
        "{}",
        table(&["ID", "名称", "公钥算法", "剩余天数", "状态"], &rows)
    );
    0
}

pub(crate) fn cert_generate(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["name", "algo", "cn", "org", "ou", "country", "state", "locality", "san-dns", "san-ip", "days", "digest", "bits", "sym-algo", "p12-cipher", "p12-password", "engine"], &["is-ca", "embed-sym", "export-p12", "dual-cert"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "cert generate 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    let Some(name) = p.value("name") else {
        return bad("需要 --name <证书名称>");
    };
    let mut a = Map::new();
    a.insert("name".into(), json!(name));
    if let Some(algo) = p.value("algo") {
        a.insert("algo".into(), json!(algo));
    }
    // 字符串字段（CLI 选项名 → 工具参数名）
    for (opt, key) in [
        ("cn", "cn"),
        ("org", "org"),
        ("ou", "ou"),
        ("country", "country"),
        ("state", "state"),
        ("locality", "locality"),
        ("san-dns", "sanDns"),
        ("san-ip", "sanIp"),
        ("digest", "digest"),
        ("sym-algo", "symAlgo"),
        ("p12-cipher", "p12Cipher"),
        ("engine", "enginePath"),
    ] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    if let Some(raw) = p.value("p12-password") {
        match resolve_secret(raw) {
            Ok(s) => {
                a.insert("p12Password".into(), json!(s));
            }
            Err(e) => return bad(&e),
        }
    }
    for (opt, key) in [("days", "days"), ("bits", "bits")] {
        match opt_u64(&p, opt) {
            Ok(Some(v)) => {
                a.insert(key.into(), json!(v));
            }
            Ok(None) => {}
            Err(e) => return bad(&e),
        }
    }
    for (flag, key) in [
        ("is-ca", "isCa"),
        ("embed-sym", "embedSym"),
        ("export-p12", "exportP12"),
        ("dual-cert", "dualCert"),
    ] {
        if p.flag(flag) {
            a.insert(key.into(), json!(true));
        }
    }
    run_write(&ctx, "generate_cert", Value::Object(a))
}

pub(crate) fn cert_delete(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(id) = p.positional(0) else {
        return bad("用法：datasim cert delete <id>");
    };
    if p.pos.len() > 1 {
        return bad("cert delete 只接受一个证书 id");
    }
    run_write(&ctx, "delete_cert", json!({ "id": id }))
}

pub(crate) fn cert_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["out", "password"], &["with-key"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(id) = p.positional(0) else {
        return bad("用法：datasim cert export <id> --out <file>");
    };
    if p.pos.len() > 1 {
        return bad("cert export 只接受一个证书 id");
    }
    let Some(out) = p.value("out") else {
        return bad("需要 --out <文件路径>（.crt / .pem / .cer）");
    };
    if !ctx.quiet {
        if p.flag("with-key") || p.value("password").is_some() {
            println!(
                "  提示：export_cert 会自动同时写出同目录同名的 .key 与 .p12（若在库），--with-key / --password 无需指定"
            );
        }
    }
    run_write(&ctx, "export_cert", json!({ "id": id, "path": out }))
}

pub(crate) fn cert_engine(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / probe / set）");
        eprint!("{}", help_cert());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" | "probe" => cert_engine_list(&rest.to_vec(), sub == "probe"),
        "set" => cert_engine_set(rest),
        other => {
            eprintln!("✗ 未知的 cert engine 子操作：{other}");
            eprint!("{}", help_cert());
            1
        }
    }
}

pub(crate) fn cert_engine_list(args: &[String], probe_mode: bool) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.pos.len() > 1 {
        return bad("cert engine list/probe 最多接受一个引擎路径");
    }
    // 当前配置（certs.engine_path，空串 = 自动选择）
    let configured = read_tool("get_config", &json!({ "section": "certs" }))
        .ok()
        .and_then(|v| {
            v.pointer("/config/engine_path")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();

    // 给了路径：只探测该可执行文件（只读校验）；否则探测本机候选
    let engines: Vec<crate::certs::engine::EngineInfo> = if let Some(path) = p.positional(0) {
        match crate::certs::engine::probe_user(path) {
            Ok(info) => vec![info],
            Err(e) => {
                if ctx.json {
                    print_json(&json!({
                        "configured": configured,
                        "engines": [],
                        "error": e,
                    }));
                } else {
                    eprintln!("✗ {e}");
                }
                return 1;
            }
        }
    } else {
        crate::certs::engine::detect_all()
    };

    if ctx.json {
        let items: Vec<Value> = engines
            .iter()
            .map(|e| {
                json!({
                    "kind": e.kind.label(),
                    "version": e.version,
                    "path": e.path.display().to_string(),
                })
            })
            .collect();
        print_json(&json!({
            "configured": if configured.is_empty() { Value::Null } else { json!(configured) },
            "mode": if configured.is_empty() { "auto" } else { "manual" },
            "engines": items,
        }));
        return 0;
    }
    if !probe_mode || p.positional(0).is_none() {
        println!(
            "当前引擎配置：{}",
            if configured.is_empty() {
                "自动选择（certs.engine_path 为空）".to_string()
            } else {
                format!("手动指定 {configured}")
            }
        );
    }
    if engines.is_empty() {
        println!("未探测到可用的 Tongsuo / OpenSSL 引擎（可放入 tools/tongsuo，或用 cert engine set <path> 指定）");
        return 0;
    }
    println!("探测到 {} 个可用引擎（铜锁优先）：", engines.len());
    for (i, e) in engines.iter().enumerate() {
        println!(
            "  {}) {} · {} → {}",
            i + 1,
            e.kind.label(),
            truncate_chars(e.version.trim(), 60),
            e.path.display()
        );
    }
    0
}

pub(crate) fn cert_engine_set(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(target) = p.positional(0) else {
        return bad("用法：datasim cert engine set <引擎可执行文件路径|auto>");
    };
    if p.pos.len() > 1 {
        return bad("cert engine set 只接受一个参数");
    }
    if target.eq_ignore_ascii_case("auto") {
        // 恢复自动选择：certs.engine_path 写回空串（tools.rs：空串表示自动选择）
        return run_write(
            &ctx,
            "patch_config",
            json!({ "section": "certs", "patch": { "engine_path": "" } }),
        );
    }
    run_write(&ctx, "set_cert_engine", json!({ "path": target }))
}
