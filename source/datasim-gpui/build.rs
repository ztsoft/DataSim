//! 把应用图标（`1 ICON "assets/app.ico"`）嵌进最终 EXE。
//!
//! 应用清单（manifest）不用这里嵌：gpui-kit 1.0 的官方 gpui 0.3.0 已通过
//! `windows-manifest` feature 自带同一份清单（兼容性声明 + PerMonitorV2 DPI +
//! Common-Controls 6.0 依赖），再嵌一份会与 `libgpui.a` 里的资源重复，链接失败。
//! `manifest_test.rc` 因此只剩一行图标（gpui 的 Windows 平台层用
//! `LoadImageW(module, MAKEINTRESOURCE(1), IMAGE_ICON)` 当作窗口类 hIcon）。
//!
//! 为什么不用 `embed-resource` crate：它会走 `windres`，而 `windres` 预处理 .rc
//! 默认要调 gcc；这里用 `fakepre.exe`（本工程自带的最小替身，只做宏替换与原样输出）
//! 顶替预处理器，再把编出来的 .o 作为链接参数塞进 EXE。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=manifest_test.rc");
    println!("cargo:rerun-if-changed=resources/app.manifest.xml");
    println!("cargo:rerun-if-changed=assets/app.ico");

    // 只在 Windows GNU 目标下做（MSVC 目标由链接器自己处理清单）
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") || !target.contains("gnu") {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let _ = &out_dir;

    // 工具路径：优先 WINDRES 环境变量，否则使用 PATH 中的 windres
    let windres = std::env::var("WINDRES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("windres"));
    let fakepre = manifest_dir.join("fakepre").join("fakepre.exe");

    // WINDRES 可能是带目录的路径，也可能是裸命令名（交给 PATH 解析）
    let windres_has_dir = windres.components().count() > 1 || windres.is_absolute();
    if windres_has_dir && !windres.is_file() {
        println!("cargo:warning=找不到 windres（{}），跳过清单嵌入", windres.display());
        return;
    }
    if !fakepre.is_file() {
        println!("cargo:warning=找不到 fakepre（{}），跳过清单嵌入", fakepre.display());
        return;
    }

    // windres 内部是按命令行字符串再解析一次的，路径里带空格会被拆断
    // （路径被拆断时会报 “is not recognized”）。把替身复制到无空格的临时目录。
    let pre = std::env::temp_dir().join("datasim_fakepre.exe");
    if let Err(e) = std::fs::copy(&fakepre, &pre) {
        println!("cargo:warning=复制 fakepre 到临时目录失败：{e}");
        return;
    }

    // 同理，输出对象也放到无空格目录，避免 -o 参数被拆
    let obj = std::env::temp_dir().join("datasim_app_manifest.o");

    let out = Command::new(&windres)
        .current_dir(&manifest_dir)
        .arg("-i")
        .arg(manifest_dir.join("manifest_test.rc"))
        .arg("-o")
        .arg(&obj)
        .arg("-O")
        .arg("coff")
        .arg(format!("--preprocessor={}", pre.display()))
        .output();

    match out {
        Ok(o) if o.status.success() => {
            println!("cargo:rustc-link-arg={}", obj.display());
        }
        Ok(o) => {
            println!(
                "cargo:warning=windres 失败（{:?}）：{}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        Err(e) => println!("cargo:warning=调用 windres 出错：{e}"),
    }
}
