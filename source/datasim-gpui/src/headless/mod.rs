//! 无界面版（Linux）入口模块：`datasim` 二进制 = daemon / mcp / CLI 三形态。
//!
//! - `datasim mcp [--local]`：stdio MCP（默认连 daemon 的 HTTPS REST，`--local` 用进程内 Engine 宿主）
//! - `datasim <子命令>`：参数控制（CLI），与 MCP 工具共用同一套 `tools::call` 校验
//! - `datasim daemon`：常驻 REST API 服务端；`datasim api …`：查看运行态与证书运维
//!
//! 全局选项 `--home <DIR>`（等价环境变量 `DATASIM_HOME`）必须在任何数据目录探测之前生效，
//! 因此在 `main()` 最前面统一解析并写入环境变量（`util` 的 OnceLock 之后不再变）。

pub mod cli;
pub mod daemon;
pub mod local;
pub mod mcp;

use serde_json::json;

/// 返回进程退出码：0 成功 / 1 参数或校验错误 / 2 执行失败
pub fn main() -> i32 {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let a = raw[i].as_str();
        if a == "--home" {
            match raw.get(i + 1) {
                Some(dir) => {
                    std::env::set_var("DATASIM_HOME", dir);
                    i += 2;
                    continue;
                }
                None => {
                    eprintln!("--home 缺少目录参数");
                    return 2;
                }
            }
        }
        if let Some(v) = a.strip_prefix("--home=") {
            std::env::set_var("DATASIM_HOME", v);
            i += 1;
            continue;
        }
        args.push(raw[i].clone());
        i += 1;
    }

    // 运行日志落盘（$DATASIM_HOME/logs/runtime.log），与 GUI 版一致
    crate::core::logbus::bus().attach_file();

    let Some(cmd) = args.first().map(String::as_str) else {
        cli::print_help(None);
        return 2;
    };
    if cmd == "--mcp" {
        // 兼容别名：`datasim --mcp` == `datasim mcp`
        return mcp::run(&args[1..]);
    }
    match cmd {
        "-V" | "--version" => {
            println!("datasim {}", crate::changelog::VERSION);
            0
        }
        "-h" | "--help" | "help" => {
            cli::print_help(args.get(1).map(String::as_str));
            0
        }
        "selftest" => selftest(),
        "mcp" => mcp::run(&args[1..]),
        "daemon" => daemon::run(&args[1..]),
        "api" => daemon::api_command(&args[1..]),
        _ => cli::run(cmd, &args[1..]),
    }
}

/// `datasim selftest`：无界面版自检（数据目录、加密往返、本地引擎、工具清单、监控采样）
fn selftest() -> i32 {
    use crate::core::util;

    let mut failed = 0usize;
    let mut check = |name: &str, ok: bool, detail: &str| {
        if ok {
            println!("PASS {name}");
        } else {
            println!("FAIL {name}  {detail}");
            failed += 1;
        }
    };

    // 1) 数据目录可写
    let probe = util::data_root().join(".selftest_write");
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    check("数据目录可写", ok, &util::data_root().display().to_string());
    let lp = util::logs_dir().join(".selftest_write");
    let ok = std::fs::write(&lp, b"ok").is_ok();
    let _ = std::fs::remove_file(&lp);
    check("日志目录可写", ok, &util::logs_dir().display().to_string());

    // 2) 配置加载不 panic，且无解析错误
    let _ = crate::core::settings::load();
    let errs = crate::core::config::take_load_errors();
    check(
        "配置加载（无损坏配置）",
        errs.is_empty(),
        &errs.join("；"),
    );

    // 3) 敏感字段加密往返
    let sample = "selftest-口令-abc";
    let prefix = if cfg!(unix) { "enc:kf:v1:" } else { "enc:v1:" };
    match crate::core::secret::protect(sample) {
        Ok(enc) => {
            let ok = enc.starts_with(prefix) && crate::core::secret::unprotect(&enc) == sample;
            check("敏感字段加密往返", ok, &format!("cipher={enc:.24}…"));
        }
        Err(e) => check("敏感字段加密往返", false, &format!("加密失败：{e}")),
    }
    // Windows DPAPI 密文在 Linux 上必须判为不可解（绝不原样当明文用）
    if cfg!(unix) {
        let bad = crate::core::secret::unprotect("enc:v1:aabbcc");
        check(
            "DPAPI 密文在 Linux 判为不可解",
            bad == crate::core::secret::DECRYPT_FAILED,
            &bad,
        );
    }

    // 4) 本地 Engine 宿主：启动后 tick 落运行快照，读工具可用
    let host = local::EngineHost::start();
    std::thread::sleep(std::time::Duration::from_millis(350));
    match crate::core::mcp::call_tool("get_overview", &json!({})) {
        Ok(v) => {
            let live = v.pointer("/runtime/live").and_then(|x| x.as_bool());
            check("本地引擎运行态快照", live == Some(true), &v.to_string());
        }
        Err(e) => check("本地引擎运行态快照", false, &format!("{e}")),
    }

    // 5) 写工具经 InProcBackend 走同一套校验（非法参数应被拒，不产生副作用）
    match host.call(
        "patch_config",
        &json!({ "section": "syslog", "patch": { "eps_typo": 1 } }),
        std::time::Duration::from_secs(5),
    ) {
        Ok(res) => check(
            "写工具校验（未知字段被拒）",
            !res.ok && res.message.contains("未知字段"),
            &res.message,
        ),
        Err(e) => check("写工具校验（未知字段被拒）", false, &e),
    }

    // 6) 工具清单
    let n = crate::core::mcp::tool_list().len();
    check("MCP 工具清单数量（37 + 监控 2）", n == 39, &format!("{n} 个"));

    // 7) 监控采样
    match crate::core::mcp::call_tool("monitor_current", &json!({})) {
        Ok(v) => {
            let has_cpu = v
                .pointer("/cpu/usage_pct")
                .map(|x| x.is_number())
                .unwrap_or(false)
                || v.get("enabled").and_then(|x| x.as_bool()) == Some(false);
            check("监控采样（monitor_current）", has_cpu, &v.to_string());
        }
        Err(e) => check("监控采样（monitor_current）", false, &format!("{e}")),
    }

    if failed == 0 {
        println!("selftest: 全部通过");
        0
    } else {
        println!("selftest: {failed} 项失败");
        1
    }
}
