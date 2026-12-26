//! 最小 C 预处理器替身，仅用于让 windres 能编译 .rc。
//!
//! 背景：本机没有任何可用的 C 预处理器（没有 gcc/clang/cpp），
//! 而 windres 编译 .rc 前一定要调一次 `gcc -E`。
//! 我们的 .rc 只有一行资源声明、不含 #include 与宏，
//! 因此这个替身只做「读入 → 原样写出」，把 windres 需要的参数吃掉。
//!
//! 用法（由 windres 调用）：fakepre.exe -E -xc-header -DRC_INVOKED -I<dir> -o<out> <in>

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut out: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-o" {
            if i + 1 < args.len() {
                out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
                continue;
            }
        } else if let Some(rest) = a.strip_prefix("-o") {
            if !rest.is_empty() {
                out = Some(PathBuf::from(rest));
                i += 1;
                continue;
            }
        } else if !a.starts_with('-') {
            input = Some(PathBuf::from(a));
        }
        i += 1;
    }

    let Some(inp) = input else {
        eprintln!("fakepre: 参数里找不到输入（args={args:?}）");
        std::process::exit(1);
    };
    // windres 有两种调用法：给 -o 落盘，或者不给 -o 直接用 stdout 接管
    let data = match fs::read_to_string(&inp) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fakepre: 读取 {} 失败：{e}", inp.display());
            std::process::exit(1);
        }
    };

    // 只处理最简单的一类宏：#define NAME VALUE，其余原样保留
    let mut defines: Vec<(String, String)> = Vec::new();
    let mut body = String::new();
    for line in data.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("#define ") {
            let mut it = rest.splitn(2, char::is_whitespace);
            let name = it.next().unwrap_or("").to_string();
            let val = it.next().unwrap_or("").trim().to_string();
            if !name.is_empty() {
                defines.push((name, val));
            }
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    for (k, v) in &defines {
        if !v.is_empty() {
            body = body.replace(k.as_str(), v.as_str());
        }
    }

    match out {
        Some(o) => {
            if let Err(e) = fs::write(&o, body) {
                eprintln!("fakepre: 写出 {} 失败：{e}", o.display());
                std::process::exit(1);
            }
        }
        None => {
            use std::io::Write;
            let mut so = std::io::stdout();
            if let Err(e) = so.write_all(body.as_bytes()).and_then(|_| so.flush()) {
                eprintln!("fakepre: 写 stdout 失败：{e}");
                std::process::exit(1);
            }
        }
    }
}
