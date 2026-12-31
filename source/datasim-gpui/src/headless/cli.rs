//! 无界面版 CLI 子命令表（`datasim <子命令>`）。
//!
//! 设计要点：
//! - **不另写一套业务逻辑**：每个子命令最终都映射成 `core::mcp::tools` 的工具名与参数，
//!   经 `core::mcp::call_tool` 执行 —— 参数校验（未知键 / 类型 / 枚举）、敏感字段脱敏、
//!   配置保存与访问审计都与 MCP（`datasim mcp`）完全共用同一份实现。
//! - **P4 默认连 `datasim daemon` 的 HTTPS REST**：按 `$DATASIM_HOME/run/daemon.json`
//!   自动发现 url / 证书信任锚 / 令牌文件（或用 `--url/--token/--cacert/--insecure/
//!   --client-cert/--client-key` 显式指定），把 `HttpBackend` 设为全局写操作后端，读写都
//!   打到 daemon（工具调用语义与 MCP 同源）。此模式下**不启动本地 EngineHost**（否则会与
//!   daemon 争抢 `runtime_status.json`）。连不上 daemon（发现失败）→ 退出码 3。
//! - **`--local` 走进程内执行（保留 P3 行为）**：`tools::action` 把写操作交给当前 `backend`；
//!   本模块在第一次需要写操作时启动 `EngineHost`（后台线程独占 `Engine`、每 100ms tick），
//!   并用薄包装 `CliBackend` 把 `InProcBackend` 设为全局后端，因此写工具与
//!   `datasim mcp --local` 走同一条通道（Linux 无头进程里默认的文件桥不可用，绝不能被用到）。
//!   此时 start 类命令启动的任务随进程退出停止。
//! - **超时口径与 tools.rs 一致**（generate_cert 150s / snmp_query 按 timeoutMs×(retries+1)
//!   计算 / probe 60s / 其它 10s），`--timeout <秒>` 经 `CliBackend` / `HttpBackend` 覆盖。
//! - 输出约定：默认中文人读（成功 `✓ <消息>`、失败 stderr `✗ <消息>`）；`--json` 时 stdout
//!   只打纯 JSON；退出码 0 成功 / 1 参数或校验错误 / 2 执行失败 / 3 连不上 daemon。

mod commands;
mod help;
mod output;
mod parse;
mod runtime;
#[cfg(test)]
mod tests;

use commands::{
    cmd_cert, cmd_config, cmd_kafka, cmd_kem, cmd_logs, cmd_monitor, cmd_oid, cmd_probe,
    cmd_snmp, cmd_status, cmd_syslog,
};
use help::help_text;

// ---------------------------------------------------------------------------
// 入口：run / print_help
// ---------------------------------------------------------------------------

/// 执行子命令，返回进程退出码（0 成功 / 1 参数或校验错误 / 2 执行失败）
pub fn run(cmd: &str, rest: &[String]) -> i32 {
    if cmd == "help" {
        print_help(rest.first().map(String::as_str));
        return 0;
    }
    // `datasim <子命令> ... --help`：打印该子命令帮助
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print_help(Some(cmd));
        return 0;
    }
    match cmd {
        "status" => cmd_status(rest),
        "config" => cmd_config(rest),
        "logs" => cmd_logs(rest),
        "syslog" => cmd_syslog(rest),
        "kafka" => cmd_kafka(rest),
        "snmp" => cmd_snmp(rest),
        "cert" => cmd_cert(rest),
        "oid" => cmd_oid(rest),
        "kem" => cmd_kem(rest),
        "probe" => cmd_probe(rest),
        "monitor" => cmd_monitor(rest),
        other => {
            eprintln!("✗ 未知子命令：{other}");
            eprintln!("  运行 `datasim help` 查看全部子命令。");
            1
        }
    }
}

/// 打印中文帮助：`topic = None` 输出总览，`Some(子命令)` 输出该子命令的用法
pub fn print_help(topic: Option<&str>) {
    print!("{}", help_text(topic));
}
