//! `dlltool` 包装层。
//!
//! 背景：`windows-sys` 的 build script 在 GNU 目标下调用 dlltool 生成导入库时，
//! 会传 `--temp-prefix kernel32.dll:`（DLL 名 + 冒号）。dlltool 把前缀直接拼上
//! `.o` 得到 `kernel32.dll:t.o` —— 冒号在 Windows 上是非法文件名字符，
//! 于是 dlltool 报 `error reading kernel32.dll:t.o: No such file or directory`，
//! 整个 windows-sys 编译失败。
//!
//! 本包装层把 `--temp-prefix` 取值里的冒号换成下划线，其余参数原样透传给
//! 同目录下的 `dlltool_real.exe`。

use std::env;
use std::path::PathBuf;
use std::process::{exit, Command};

fn main() {
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("dlltool.exe"));
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    let real = dir.join("dlltool_real.exe");

    if !real.is_file() {
        eprintln!("dlltool 包装层：找不到 {}", real.display());
        exit(1);
    }

    // 处理参数：把 --temp-prefix 的取值清洗掉非法字符
    let raw: Vec<String> = env::args().skip(1).collect();
    let mut args: Vec<String> = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let a = &raw[i];
        if a == "--temp-prefix" {
            args.push(a.clone());
            if let Some(v) = raw.get(i + 1) {
                args.push(sanitize(v));
                i += 2;
                continue;
            }
        } else if let Some(v) = a.strip_prefix("--temp-prefix=") {
            args.push(format!("--temp-prefix={}", sanitize(v)));
            i += 1;
            continue;
        } else {
            args.push(a.clone());
        }
        i += 1;
    }

    let status = Command::new(&real).args(&args).status();

    match status {
        Ok(s) => exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("dlltool 包装层：调用真身失败：{e}");
            exit(1);
        }
    }
}

/// 去掉 Windows 文件名非法字符（: * ? " < > |），并兜底长度
fn sanitize(v: &str) -> String {
    let cleaned: String = v
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' | '/' | '\\' => '_',
            _ => c,
        })
        .collect();
    if cleaned.trim().is_empty() {
        "dt".to_string()
    } else {
        cleaned
    }
}
