//! 无界面版（Linux）可执行入口：`datasim daemon | mcp | <子命令>`（P2 起逐步填充）。
fn main() {
    std::process::exit(datasim_gpui::headless::main());
}
