//! MCP 写操作的后端抽象：`tools::action` 不再直接调用文件桥，而是交给当前进程设置的后端。
//!
//! - Windows GUI 版：默认后端 `BridgeBackend`，走文件桥（`bridge::submit`，行为与 3.9.1 完全相同）；
//! - Linux 无头版：`datasim mcp` 启动时 `set(...)` 为 HTTP 后端（调 daemon 的 REST 接口）或
//!   进程内后端（`--local` 直接驱动 `Engine`）。两种实现都在 `headless` 模块里，不进本文件。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use serde_json::Value;

use super::bridge::CommandResult;

/// 写工具执行后端：把一次工具调用送到能操作运行态的一方去执行。
///
/// 返回 `Ok(CommandResult)` 表示通道正常（业务成功/失败看 `ok` 字段）；
/// `Err(String)` 表示通道失败（超时 / 连不上 daemon / 界面没有响应）。
pub trait Backend: Send + Sync {
    fn call(&self, name: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String>;
}

/// Windows GUI 版后端：写入 `mcp_cmds/` 文件桥，由 GUI 进程每 500ms 取走执行。
pub struct BridgeBackend;

impl Backend for BridgeBackend {
    fn call(&self, name: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String> {
        crate::core::mcp::bridge::submit(name, args, timeout)
    }
}

static BACKEND: OnceLock<Box<dyn Backend>> = OnceLock::new();

/// 设置当前进程的写操作后端（须在第一次 `tools::call` 之前调用；已设置过则返回 false）
pub fn set(backend: Box<dyn Backend>) -> bool {
    BACKEND.set(backend).is_ok()
}

/// 当前后端；未显式设置时默认文件桥（Windows GUI 的 `--mcp` 进程即是如此）
pub fn get() -> &'static dyn Backend {
    BACKEND.get_or_init(|| Box::new(BridgeBackend)).as_ref()
}

static REMOTE_ALL: AtomicBool = AtomicBool::new(false);

/// 读工具是否也全部经后端（远程）执行：`datasim mcp` 连 daemon 时置 true ——
/// 运行态快照、监控等实时状态以 daemon 为准；GUI / `--local` 保持 false（读工具本地直接查）。
pub fn set_remote_all(v: bool) {
    REMOTE_ALL.store(v, Ordering::Relaxed);
}

pub fn remote_all() -> bool {
    REMOTE_ALL.load(Ordering::Relaxed)
}
