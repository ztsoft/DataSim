
use serde_json::{json, Map, Value};


use super::super::{ help::*, output::*, parse::* };

// ---------------------------------------------------------------------------
// oid
// ---------------------------------------------------------------------------

pub(crate) fn cmd_oid(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / random / import / export / upsert / delete / clear）");
        eprint!("{}", help_oid());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => oid_list(rest),
        "random" => oid_random(rest),
        "import" => oid_import(rest),
        "export" => oid_export(rest),
        "upsert" => oid_upsert(rest),
        "delete" => oid_delete(rest),
        "clear" => {
            let (_, ctx) = match prep_checked(rest, &[], &[], &[]) {
                Ok(x) => x,
                Err(e) => return bad(&e),
            };
            run_write(&ctx, "clear_oids", json!({}))
        }
        other => {
            eprintln!("✗ 未知的 oid 子操作：{other}");
            eprint!("{}", help_oid());
            1
        }
    }
}

pub(crate) fn oid_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["limit", "offset"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid list 不接受位置参数");
    }
    let mut a = Map::new();
    match opt_u64(&p, "limit") {
        Ok(Some(n)) => {
            a.insert("limit".into(), json!(n));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    match opt_u64(&p, "offset") {
        Ok(Some(n)) => {
            a.insert("offset".into(), json!(n));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    let v = match read_tool("list_mib", &Value::Object(a)) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    let entries = v
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    println!(
        "MIB 条目：共 {} 条（来源 {}），本次返回 {} 条，偏移 {}{}",
        scalar_text(&v["count"]),
        scalar_text(&v["source"]),
        scalar_text(&v["returned"]),
        scalar_text(&v["offset"]),
        if v.get("truncated").and_then(Value::as_bool) == Some(true) {
            "（还有更多，可用 --offset 翻页）"
        } else {
            ""
        }
    );
    if entries.is_empty() {
        if !ctx.quiet {
            println!("（没有条目）");
        }
        return 0;
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                scalar_text(&e["oid"]),
                scalar_text(&e["kind"]),
                scalar_text(&e["mode"]),
                scalar_text(&e["min"]),
                scalar_text(&e["max"]),
            ]
        })
        .collect();
    print!(
        "{}",
        table(&["OID", "类型", "方式", "固定值/最小值", "最大值"], &rows)
    );
    0
}

pub(crate) fn oid_random(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["count", "prefix", "depth-min", "depth-max", "depth_min", "depth_max", "kind", "mode", "min", "max"], &["sequential", "replace", "save"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid random 不接受位置参数");
    }
    let count = match opt_u64(&p, "count") {
        Ok(Some(n)) => n,
        Ok(None) => return bad("需要 --count <条数>（1~1000）"),
        Err(e) => return bad(&e),
    };
    let mut a = Map::new();
    a.insert("count".into(), json!(count));
    if let Some(v) = p.value("prefix") {
        a.insert("prefix".into(), json!(v));
    }
    for (opt, key) in [
        ("depth-min", "depthMin"),
        ("depth-max", "depthMax"),
        ("depth_min", "depthMin"),
        ("depth_max", "depthMax"),
    ] {
        match opt_u64(&p, opt) {
            Ok(Some(v)) => {
                a.insert(key.into(), json!(v));
            }
            Ok(None) => {}
            Err(e) => return bad(&e),
        }
    }
    if p.flag("sequential") {
        a.insert("sequential".into(), json!(true));
    }
    if p.flag("replace") {
        a.insert("replace".into(), json!(true));
    }
    for (opt, key) in [("kind", "kind"), ("mode", "mode"), ("min", "min"), ("max", "max")] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    run_write(&ctx, "random_oids", Value::Object(a))
}

pub(crate) fn oid_import(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["mib"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.flag("mib") {
        if p.positional(0).is_some() {
            return bad("--mib 与 <file.json> 互斥（二选一）");
        }
        return run_write(&ctx, "import_oids", json!({ "mib": true }));
    }
    let Some(path) = p.positional(0) else {
        return bad("用法：datasim oid import <file.json> | datasim oid import --mib");
    };
    if p.pos.len() > 1 {
        return bad("oid import 只接受一个文件路径");
    }
    run_write(&ctx, "import_oids", json!({ "path": path }))
}

pub(crate) fn oid_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(path) = p.positional(0) else {
        return bad("用法：datasim oid export <file.json>");
    };
    if p.pos.len() > 1 {
        return bad("oid export 只接受一个文件路径");
    }
    run_write(&ctx, "export_oids", json!({ "path": path }))
}

pub(crate) fn oid_upsert(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["index", "oid", "kind", "mode", "min", "max"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("oid upsert 不接受位置参数（用 --index / --oid 指定条目）");
    }
    let mut a = Map::new();
    match opt_u64(&p, "index") {
        Ok(Some(i)) => {
            a.insert("index".into(), json!(i));
        }
        Ok(None) => {}
        Err(e) => return bad(&e),
    }
    for (opt, key) in [
        ("oid", "oid"),
        ("kind", "kind"),
        ("mode", "mode"),
        ("min", "min"),
        ("max", "max"),
    ] {
        if let Some(v) = p.value(opt) {
            a.insert(key.into(), json!(v));
        }
    }
    run_write(&ctx, "upsert_oid", Value::Object(a))
}

pub(crate) fn oid_delete(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &["oid"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if p.pos.len() > 1 {
        return bad("oid delete 只接受一个条目下标（或改用 --oid）");
    }
    let mut a = Map::new();
    if let Some(pos) = p.positional(0) {
        match pos.parse::<u64>() {
            Ok(i) => {
                a.insert("index".into(), json!(i));
            }
            Err(_) => return bad(&format!("条目下标需要非负整数：{pos}（或改用 --oid <OID>）")),
        }
    }
    if let Some(oid) = p.value("oid") {
        a.insert("oid".into(), json!(oid));
    }
    if a.is_empty() {
        return bad("用法：datasim oid delete <index> | datasim oid delete --oid <OID>");
    }
    run_write(&ctx, "delete_oid", Value::Object(a))
}
