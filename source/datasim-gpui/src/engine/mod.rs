//! 运行态内核（Engine）：把原先挂在 `App`（GPUI 界面实体）上的业务运行态与
//! MCP 命令执行逻辑抽出来，与 UI 解耦 —— Windows GUI 与 Linux 无头版
//! （CLI / MCP / daemon）共用同一套代码。
//!
//! - `types`：各业务运行态结构（SyslogState / AgentState / … / CertState / AiState）与配置校验
//! - `runtime`：`impl Engine` 的启停、保存、异步回收（`tick`）、运行快照落盘
//! - `commands`：`impl Engine` 的 `handle_command` / `poll_pending_op` / `cmd_*`
//! - `paths`：MCP / CLI 写操作的路径校验与导出写文件

pub mod commands;
pub mod paths;
pub mod runtime;
pub mod types;

pub use runtime::{tokiort, validate_syslog_cfg};
pub use types::*;

use std::time::Instant;


/// 引擎排给 UI 的提示（原 `toast_save` / `toast_custom` 的参数）：
/// GUI 在每次调用后 drain 成浮动提示；无头版不用。
#[derive(Debug, Clone)]
pub struct EngineToast {
    pub ok: bool,
    pub title: String,
    pub text: String,
    pub hold_ms: u64,
}

pub struct Engine {
    pub syslog: SyslogState,
    pub agent: AgentState,
    pub snmp_get: SnmpGetState,
    pub probe: ProbeState,
    pub trap: TrapState,
    pub kafka: KafkaState,
    pub consume: ConsumeState,
    pub certs: CertState,
    /// AI 访问开关（settings.json 的缓存）+ 复制按钮反馈
    pub ai: AiState,
    /// 待 UI 取走的浮动提示队列（`toast_save` / `toast_custom` 压入）
    pub toasts: Vec<EngineToast>,
    /// 上次把运行快照写到 runtime_status.json 的时刻（节流 1s）
    status_written: Option<Instant>,
    /// MCP 命令桥：进行中的异步操作（生成证书 / SNMP 查询）
    pub mcp_pending: Option<PendingOp>,
    /// 已消费到的 mcp_access.jsonl 字节偏移（新记录灌进运行日志）
    pub mcp_log_pos: u64,
    /// 持续监控（仅 Linux 无头版）：`tick` 按 interval_ms 节流采样、落盘与阈值告警
    #[cfg(feature = "headless")]
    pub monitor: crate::monitor::MonitorState,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            syslog: SyslogState::default(),
            agent: AgentState::default(),
            snmp_get: SnmpGetState::default(),
            probe: ProbeState::default(),
            trap: TrapState::default(),
            kafka: KafkaState::default(),
            consume: ConsumeState::default(),
            certs: CertState::default(),
            ai: AiState::default(),
            toasts: Vec::new(),
            status_written: None,
            mcp_pending: None,
            mcp_log_pos: crate::core::settings::access_log_len(),
            #[cfg(feature = "headless")]
            monitor: crate::monitor::MonitorState::new(),
        }
    }

    /// 原 `App::toast_save`：保存配置后的提示（成功/失败 + 说明，3 秒）
    pub fn toast_save(&mut self, ok: bool, text: impl Into<String>) {
        let title = if ok { "保存成功" } else { "保存失败" };
        self.toast_custom(ok, title, text, 3000);
    }

    /// 原 `App::toast_custom`：自定义标题与停留时长（入队，等 UI 取走）
    pub fn toast_custom(&mut self, ok: bool, title: &str, text: impl Into<String>, hold_ms: u64) {
        self.toasts.push(EngineToast {
            ok,
            title: title.to_string(),
            text: text.into(),
            hold_ms,
        });
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}
