
use serde_json::{json, Map, Value};

use crate::core::util;

use super::super::{ help::*, output::*, parse::* };

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

pub(crate) fn cmd_config(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(String::as_str) else {
        eprintln!("✗ 缺少子操作（list / get / set / validate / export / import）");
        eprint!("{}", help_config());
        return 1;
    };
    let rest = &args[1..];
    match sub {
        "list" => config_list(rest),
        "get" => config_get(rest),
        "set" => config_set(rest),
        "validate" => config_validate(rest),
        "export" => config_export(rest),
        "import" => config_import(rest),
        other => {
            eprintln!("✗ 未知的 config 子操作：{other}");
            eprint!("{}", help_config());
            1
        }
    }
}

pub(crate) fn config_list(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!("config list 不接受位置参数：{}", p.pos.join(" ")));
    }
    let sections = config_sections();
    if sections.is_empty() {
        return out_err(2, "内部错误：工具清单里没有 get_config 的 section 枚举");
    }
    let mut items: Vec<Value> = Vec::new();
    for s in &sections {
        match read_tool("get_config", &json!({ "section": s })) {
            Ok(v) => items.push(v),
            Err(c) => return c,
        }
    }
    if ctx.json {
        print_json(&json!({ "sections": items }));
        return 0;
    }
    println!("配置段（data/config/<段>.json；文件不存在时显示内置默认值）");
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|it| {
            let section = scalar_text(&it["section"]);
            let source = scalar_text(&it["source"]);
            let fields = it
                .get("config")
                .and_then(Value::as_object)
                .map(|m| m.len())
                .unwrap_or(0);
            vec![section, source, format!("{fields} 个字段")]
        })
        .collect();
    print!("{}", table(&["配置段", "来源", "内容"], &rows));
    0
}

pub(crate) fn config_get(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(section) = p.positional(0) else {
        return bad("用法：datasim config get <section> [--json]");
    };
    if p.pos.len() > 1 {
        return bad("config get 只接受一个配置段");
    }
    let v = match read_tool("get_config", &json!({ "section": section })) {
        Ok(v) => v,
        Err(c) => return c,
    };
    if ctx.json {
        print_json(&v);
        return 0;
    }
    println!(
        "配置段：{section}（来源 {}）",
        scalar_text(&v["source"])
    );
    print_json(v.get("config").unwrap_or(&Value::Null));
    0
}

pub(crate) fn config_set(args: &[String]) -> i32 {
    // 注意：本子命令的 `--json` 是「补丁 JSON 字符串」，不是全局输出开关
    let (p, ctx) = match prep_checked(args, &["json"], &["json", "set"], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(section) = p.positional(0) else {
        return bad("用法：datasim config set <section> --json '<patch>' | --set k=v ...");
    };
    if p.pos.len() > 1 {
        return bad("config set 只接受一个配置段");
    }
    let mut patch = Map::new();
    for raw in p.values("json") {
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Object(m)) => {
                for (k, v) in m {
                    patch.insert(k, v);
                }
            }
            Ok(_) => {
                return bad("--json 需要 JSON 对象，例如 --json '{\"eps\":100}'");
            }
            Err(e) => return bad(&format!("--json 解析失败：{e}")),
        }
    }
    for kv in p.values("set") {
        let Some((k, v)) = kv.split_once('=') else {
            return bad(&format!("--set 需要 k=v 形式：{kv}"));
        };
        let key = k.trim();
        if key.is_empty() {
            return bad(&format!("--set 缺少字段名：{kv}"));
        }
        patch.insert(key.to_string(), set_value(v));
    }
    if patch.is_empty() {
        return bad("config set 需要 --json '<patch>' 或 --set k=v（可重复）");
    }
    run_write(
        &ctx,
        "patch_config",
        json!({ "section": section, "patch": Value::Object(patch) }),
    )
}

pub(crate) fn config_validate(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &[]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    if !p.pos.is_empty() {
        return bad(&format!(
            "config validate 不接受位置参数：{}",
            p.pos.join(" ")
        ));
    }
    let sections = config_sections();
    if sections.is_empty() {
        return out_err(2, "内部错误：工具清单里没有 get_config 的 section 枚举");
    }
    let mut report: Vec<(String, bool, String)> = Vec::new();
    for s in &sections {
        let path = util::config_path(&format!("{s}.json"));
        let mut ok = true;
        let mut detail;
        if path.is_file() {
            // 先做纯读的 JSON 语法检查：避免 get_config 在坏文件上走「改名 .json.bad」的恢复流程
            match std::fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
                {
                    Ok(_) => detail = format!("JSON 有效（{}）", path.display()),
                    Err(e) => {
                        ok = false;
                        detail = format!("JSON 解析失败（{}）：{e}", path.display());
                    }
                },
                Err(e) => {
                    ok = false;
                    detail = format!("读取失败（{}）：{e}", path.display());
                }
            }
        } else {
            detail = "文件不存在，使用内置默认值".to_string();
        }
        if ok {
            match read_tool("get_config", &json!({ "section": s })) {
                Ok(v) => {
                    detail = format!("{detail}；get_config 可读（{}）", scalar_text(&v["source"]));
                }
                Err(_) => {
                    ok = false;
                    detail = format!("{detail}；get_config 读取失败");
                }
            }
        }
        report.push((s.clone(), ok, detail));
    }
    let failed = report.iter().filter(|(_, ok, _)| !ok).count();
    if ctx.json {
        let items: Vec<Value> = report
            .iter()
            .map(|(s, ok, detail)| json!({ "section": s, "ok": ok, "detail": detail }))
            .collect();
        print_json(&json!({ "failed": failed, "sections": items }));
    } else {
        for (s, ok, detail) in &report {
            println!("{} {}：{detail}", if *ok { "✓" } else { "✗" }, s);
        }
        println!(
            "{}",
            if failed == 0 {
                "全部配置段校验通过。".to_string()
            } else {
                format!("{failed} 个配置段校验失败。")
            }
        );
    }
    if failed > 0 {
        eprintln!("✗ {failed} 个配置段校验失败");
        1
    } else {
        0
    }
}

/// 目录下的 `*.json` 文件（不递归）
pub(crate) fn copy_config_sections(
    sections: &[String],
    src: &std::path::Path,
    dest: &std::path::Path,
    force: bool,
) -> Result<Vec<String>, (i32, String)> {
    // 先收集要复制的文件
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    for s in sections {
        let p = src.join(format!("{s}.json"));
        if p.is_file() {
            files.push((format!("{s}.json"), p));
        }
    }
    // 冲突检查（目标已存在且没有 --force）
    let mut conflicts: Vec<String> = Vec::new();
    if !force {
        for (name, _) in &files {
            let target = dest.join(name);
            if target.exists() {
                conflicts.push(target.display().to_string());
            }
        }
    }
    if !conflicts.is_empty() {
        return Err((
            1,
            format!(
                "目标已存在（加 --force 覆盖）：{}",
                conflicts.join("、")
            ),
        ));
    }
    if let Err(e) = std::fs::create_dir_all(dest) {
        return Err((2, format!("创建目录失败（{}）：{e}", dest.display())));
    }
    let mut copied: Vec<String> = Vec::new();
    for (name, from) in &files {
        let target = dest.join(name);
        if let Err(e) = std::fs::copy(from, &target) {
            return Err((
                2,
                format!("复制失败（{} → {}）：{e}", from.display(), target.display()),
            ));
        }
        copied.push(name.clone());
    }
    Ok(copied)
}

pub(crate) fn config_export(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["force"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(dest) = p.positional(0) else {
        return bad("用法：datasim config export <目录> [--force]");
    };
    if p.pos.len() > 1 {
        return bad("config export 只接受一个目标目录");
    }
    let sections = config_sections();
    let src = util::data_root().join("config");
    let dest_dir = std::path::PathBuf::from(dest);
    let copied = match copy_config_sections(&sections, &src, &dest_dir, p.flag("force")) {
        Ok(v) => v,
        Err((code, msg)) => return out_err(code, &msg),
    };
    if ctx.json {
        print_json(&json!({
            "source": src.display().to_string(),
            "dest": dest_dir.display().to_string(),
            "files": copied,
        }));
        return 0;
    }
    if copied.is_empty() {
        out_ok(
            &ctx,
            &format!("没有可导出的配置段（{} 下没有 <段>.json）", src.display()),
        );
        return 0;
    }
    out_ok(
        &ctx,
        &format!("已导出 {} 个配置段到 {}", copied.len(), dest_dir.display()),
    );
    if !ctx.quiet {
        for name in &copied {
            println!("  {name}");
        }
    }
    0
}

pub(crate) fn config_import(args: &[String]) -> i32 {
    let (p, ctx) = match prep_checked(args, &[], &[], &["force"]) {
        Ok(x) => x,
        Err(e) => return bad(&e),
    };
    let Some(src_arg) = p.positional(0) else {
        return bad("用法：datasim config import <目录> [--force]");
    };
    if p.pos.len() > 1 {
        return bad("config import 只接受一个源目录");
    }
    let src_dir = std::path::PathBuf::from(src_arg);
    if !src_dir.is_dir() {
        return bad(&format!("导入源不是目录：{}", src_dir.display()));
    }
    let sections = config_sections();
    let dest = util::data_root().join("config");
    let copied = match copy_config_sections(&sections, &src_dir, &dest, p.flag("force")) {
        Ok(v) => v,
        Err((code, msg)) => return out_err(code, &msg),
    };
    if copied.is_empty() {
        return bad(&format!(
            "源目录里没有可导入的配置段文件（需要 {} 之一）",
            sections
                .iter()
                .map(|s| format!("{s}.json"))
                .collect::<Vec<_>>()
                .join("、")
        ));
    }
    if ctx.json {
        print_json(&json!({
            "source": src_dir.display().to_string(),
            "dest": dest.display().to_string(),
            "files": copied,
        }));
        return 0;
    }
    out_ok(
        &ctx,
        &format!(
            "已导入 {} 个配置段到 {}（建议随后运行 `datasim config validate` 复核）",
            copied.len(),
            dest.display()
        ),
    );
    if !ctx.quiet {
        for name in &copied {
            println!("  {name}");
        }
    }
    0
}
