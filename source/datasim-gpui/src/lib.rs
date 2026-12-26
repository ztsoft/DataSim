//! DataSim 核心库：业务模块（core / syslog / kafka / snmp / certs / probe / changelog）、
//! 运行态内核 `engine` 与平台层；界面（`gui` 模块及其页面）与无头版（`headless`：
//! daemon / mcp / CLI）都编译进本库，由 Cargo feature 决定编哪一侧。
//!
//! - `gui`（默认，Windows 桌面版）：`datasim-gpui` 可执行文件（`src/main.rs` 薄壳）
//! - `headless`（Linux 无界面版）：`datasim` 可执行文件（`src/bin/datasim.rs` 薄壳）

pub mod certs;
pub mod changelog;
pub mod core;
pub mod engine;
pub mod kafka;
pub mod probe;
pub mod snmp;
pub mod syslog;

// 运行态内核的运行时入口（界面文件与引擎内部仍以 crate::tokiort() 调用）
pub use engine::runtime::{tokiort, validate_syslog_cfg};

// ---------------------------------------------------------------------------
// 界面（仅 feature = "gui"）：纯 UI 文件 + gui 模块（原 main.rs）
// ---------------------------------------------------------------------------
#[cfg(feature = "gui")]
pub mod assets;
#[cfg(feature = "gui")]
pub mod forms;
#[cfg(feature = "gui")]
pub mod icons;
#[cfg(feature = "gui")]
pub mod mcp_host;
#[cfg(feature = "gui")]
pub mod page_agent;
#[cfg(feature = "gui")]
pub mod page_ai;
#[cfg(feature = "gui")]
pub mod page_certs;
#[cfg(feature = "gui")]
pub mod page_kafka;
#[cfg(feature = "gui")]
pub mod page_probe;
#[cfg(feature = "gui")]
pub mod page_snmp;
#[cfg(feature = "gui")]
pub mod page_syslog;
#[cfg(feature = "gui")]
pub mod pages;
#[cfg(feature = "gui")]
pub mod shell;
#[cfg(feature = "gui")]
pub mod sparkline;
#[cfg(feature = "gui")]
pub mod state;
#[cfg(feature = "gui")]
pub mod style;
#[cfg(feature = "gui")]
pub mod vitals;

#[cfg(feature = "gui")]
pub mod gui;
/// 原 crate 根上的界面类型（App / Page / Toast / fmt_num …）继续以 `crate::X` 可用
#[cfg(feature = "gui")]
pub use gui::*;

// ---------------------------------------------------------------------------
// 无界面版（仅 feature = "headless"，Linux）：daemon / mcp / CLI
// ---------------------------------------------------------------------------
#[cfg(feature = "headless")]
pub mod headless;

// Linux 持续监控子系统（仅无头版：/proc 采集 + 环形缓冲 + 落盘 + 阈值告警）
#[cfg(feature = "headless")]
pub mod monitor;

// 无头版 REST API（仅无头版）：api.json 配置段 + HTTPS 客户端 + 手写 HTTP/1.1 服务端
#[cfg(feature = "headless")]
pub mod api;
