//! MCP 写操作在界面侧的执行器（Windows GUI 的「文件桥」适配层）。
//! 真正的命令执行逻辑在 `crate::engine::commands`（`impl Engine`）；
//! 本文件只保留：每 500ms 从 `mcp_command.json` 取一条命令交给 Engine，
//! 把结果写回 `mcp_result.json`，并把 `--mcp` 进程追加的访问记录灌进运行日志。

use gpui_kit::*;

use crate::core::mcp::bridge;
use crate::App;

impl App {
    /// 每 500ms 采样时调用
    pub fn poll_mcp_host(&mut self, cx: &mut Context<Self>) {
        self.engine.drain_access_log();
        let mut changed = false;
        if let Some(res) = self.engine.poll_pending_op() {
            bridge::write_result(&res);
            changed = true;
        }
        if let Some(cmd) = bridge::take_command() {
            if let Some(res) = self.engine.handle_command(&cmd) {
                bridge::write_result(&res);
                changed = true;
            }
        }
        if changed {
            cx.notify();
        }
    }
}
