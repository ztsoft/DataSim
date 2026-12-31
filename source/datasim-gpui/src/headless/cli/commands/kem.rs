
use serde_json::{json, Map, Value};


use super::super::{ help::*, output::*, parse::* };

// ---------------------------------------------------------------------------
// kem
// ---------------------------------------------------------------------------

pub(crate) fn cmd_kem(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（generate）");
        eprint!("{}", help_kem());
        return 1;
    };
    let rest = &args[1..];
    if sub != "generate" {
        eprintln!("✗ 未知的 kem 子操作：{sub}（仅支持 generate）");
        eprint!("{}", help_kem());
        return 1;
    }
    let (p, ctx) = match prep_checked(rest, &[], &["name", "algo"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad("kem generate 不接受位置参数（用 --name / --algo）");
    }
    let Some(name) = p.value("name") else {
        return bad("需要 --name <名称>（字母、数字、-、_）");
    };
    let mut a = Map::new();
    a.insert("name".into(), json!(name));
    if let Some(algo) = p.value("algo") {
        a.insert("algo".into(), json!(algo));
    }
    run_write(&ctx, "generate_kem", Value::Object(a))
}
