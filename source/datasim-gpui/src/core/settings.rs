//! 应用级设置与 AI 访问的跨进程共享状态。
//!
//! 目录里原有五份按模块的配置（syslog / snmp_agent / snmp_trap / kafka / kafka_consume），
//! 这里补两份/三份「全局」文件：
//! - `settings.json`          —— 界面开关（`ai_access`），`--mcp` 进程读它决定是否放行
//! - `ai_access_last.json`    —— `--mcp` 每次处理 tools/call 时写，界面读来显示「上次访问」
//! - `runtime_status.json`    —— 界面每 500ms 采样后节流 1s 写一次，`--mcp` 读它回答运行状态

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::core::util;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppSettings {
    /// 允许本机 AI 客户端通过 `datasim-gpui.exe --mcp` 查询与操作 DataSim；界面开关即时落盘
    pub ai_access: bool,
    /// 每次启动程序时自动把 `ai_access` 置为 true（默认开启；可在「AI 访问」页关闭 / settings.json 改 false）
    #[serde(default = "default_true")]
    pub ai_access_default: bool,
    /// 额外信任的证书引擎目录（仅 Unix 用：MCP 侧 `check_mcp_engine_path` 的门禁白名单补充）
    #[serde(default)]
    pub engine_trusted_dirs: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            ai_access: false,
            ai_access_default: true,
            engine_trusted_dirs: Vec::new(),
        }
    }
}

/// 启动时应用「默认开启」：选项为真且当前关闭时，置为开启并落盘（`--mcp` 读 settings.json 放行）。
/// 返回是否发生了自动开启。
pub fn apply_ai_access_default() -> bool {
    let mut s = load();
    if s.ai_access_default && !s.ai_access {
        s.ai_access = true;
        save(&s);
        true
    } else {
        false
    }
}

/// `--mcp` 最近一次成功处理工具调用
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LastAccess {
    /// Unix 毫秒
    pub at: i64,
    /// MCP initialize 的 clientInfo.name，可能为空
    pub client: String,
    /// 最近一次调用的工具名
    pub tool: String,
}

/// 单个发送任务的统计快照（`App::sample` 采样后的缓存值）
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct TaskStat {
    pub running: bool,
    pub sent: u64,
    pub failed: u64,
    pub bytes: u64,
    pub instant_eps: f64,
    pub avg_eps: f64,
    pub elapsed_secs: f64,
}

/// 界面进程写到 `runtime_status.json` 的运行状态，`--mcp` 进程只读
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RuntimeStatus {
    /// Unix 毫秒；`--mcp` 用它与当前时间求差判断「是否还在实时”
    pub updated_at: i64,
    /// 写入方版本
    pub version: String,
    pub syslog: TaskStat,
    pub agent: TaskStat,
    pub trap: TaskStat,
    pub kafka: TaskStat,
}

pub fn load() -> AppSettings {
    crate::core::config::load("settings")
}

pub fn save(s: &AppSettings) {
    let _ = crate::core::config::save("settings", s);
}

pub fn write_last_access(client: &str, tool: &str) {
    let last = LastAccess {
        at: chrono::Utc::now().timestamp_millis(),
        client: client.to_string(),
        tool: tool.to_string(),
    };
    let _ = crate::core::config::save("ai_access_last", &last);
}

fn read_json<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    let p: PathBuf = util::config_path(&format!("{name}.json"));
    let text = std::fs::read_to_string(p).ok()?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()
}

#[allow(dead_code)]
pub fn read_last_access() -> Option<LastAccess> {
    read_json("ai_access_last")
}

pub fn write_runtime(r: &RuntimeStatus) {
    let _ = crate::core::config::save("runtime_status", r);
}

pub fn read_runtime() -> Option<RuntimeStatus> {
    read_json("runtime_status")
}

/// Kafka 订阅消息快照（界面采样时写入 `runtime_consume.json`，供 MCP 读取最近消息）
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ConsumeMsgSnapshot {
    pub partition: i32,
    pub offset: i64,
    pub ts: String,
    pub key: String,
    pub value: String,
    pub headers: Vec<(String, String)>,
    pub bytes: usize,
    pub encoding: String,
    pub value_is_text: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ConsumeSnapshot {
    pub updated_at: i64,
    pub version: String,
    pub running: bool,
    pub fetched: u64,
    pub total_cached: usize,
    /// 最近若干条（按到达顺序，最多 50 条）
    pub messages: Vec<ConsumeMsgSnapshot>,
}

pub fn write_consume(r: &ConsumeSnapshot) {
    let _ = crate::core::config::save("runtime_consume", r);
}

pub fn read_consume() -> Option<ConsumeSnapshot> {
    read_json("runtime_consume")
}

// ---------------------------------------------------------------------------
// MCP 访问记录（data/config/mcp_access.jsonl）
// ---------------------------------------------------------------------------

/// 一次 MCP 访问：`--mcp` 进程处理完 initialize / tools/call 后追加一行；
/// 界面采样时把新行灌进运行日志（来源列 MCP），AI 访问页也读最近几条展示。
#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct AccessRecord {
    /// Unix 毫秒
    pub at: i64,
    /// initialize 的 clientInfo.name，可能为空
    pub client: String,
    /// 调用端 IP：本机 stdio 为 127.0.0.1；SSH 会话取客户端地址；可由 DATASIM_MCP_CLIENT_IP 覆盖
    #[serde(default)]
    pub ip: String,
    /// 方法：initialize，或 tools/call 的工具名
    pub tool: String,
    /// 参数摘要（已脱敏、单行、截断）
    pub args: String,
    pub ok: bool,
    /// 结果摘要（成功）或错误原因（失败），单行、截断
    pub detail: String,
    /// 耗时毫秒
    pub ms: u64,
}

fn access_log_path() -> PathBuf {
    util::config_path("mcp_access.jsonl")
}

/// `--mcp` 进程追加一条访问记录；文件超过 2 MB 自动轮转为 `mcp_access.jsonl.1`
pub fn append_access(rec: &AccessRecord) {
    use std::io::Write;
    let path = access_log_path();
    const MAX_LOG: u64 = 2 * 1024 * 1024;
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_LOG {
            let old = util::config_path("mcp_access.jsonl.1");
            let _ = std::fs::remove_file(&old);
            let _ = std::fs::rename(&path, &old);
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        if let Ok(line) = serde_json::to_string(rec) {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// 界面侧：读 `offset` 之后新增的完整行（半行留到下次）；返回（新偏移，记录）
pub fn tail_accesses(offset: u64, limit: usize) -> (u64, Vec<AccessRecord>) {
    use std::io::{Read, Seek, SeekFrom};
    let path = access_log_path();
    let Ok(mut f) = std::fs::File::open(&path) else {
        return (0, Vec::new());
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = if offset > len { 0 } else { offset };
    if start == len {
        return (len, Vec::new());
    }
    if f.seek(SeekFrom::Start(start)).is_err() {
        return (len, Vec::new());
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return (len, Vec::new());
    }
    let Some(last_nl) = buf.iter().rposition(|b| *b == b'\n') else {
        return (start, Vec::new());
    };
    let text = String::from_utf8_lossy(&buf[..=last_nl]);
    let mut out: Vec<AccessRecord> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<AccessRecord>(line) {
            out.push(rec);
        }
    }
    if out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    (start + last_nl as u64 + 1, out)
}

/// 当前文件长度（界面启动时作为起点，避免把历史记录重放进日志）
pub fn access_log_len() -> u64 {
    std::fs::metadata(access_log_path())
        .map(|m| m.len())
        .unwrap_or(0)
}

/// 最近 `limit` 条记录（时间正序；文件过大时只读末尾 256KB）
pub fn recent_accesses(limit: usize) -> Vec<AccessRecord> {
    use std::io::{Read, Seek, SeekFrom};
    let path = access_log_path();
    let Ok(mut f) = std::fs::File::open(&path) else {
        return Vec::new();
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let max = 256 * 1024u64;
    let mut dropped_head = false;
    if len > max {
        let _ = f.seek(SeekFrom::Start(len - max));
        dropped_head = true;
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if dropped_head && !lines.is_empty() {
        lines.remove(0);
    }
    let mut out: Vec<AccessRecord> = lines
        .into_iter()
        .filter_map(|l| serde_json::from_str::<AccessRecord>(l).ok())
        .collect();
    if out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    // 读取出口统一再脱敏一次：≤3.8.0 写入的历史记录（明文口令/团体名）在界面与 MCP 结果里也不再出现
    for r in out.iter_mut() {
        r.args = crate::core::mcp::redact_text(&r.args);
        r.detail = crate::core::mcp::redact_text(&r.detail);
        r.tool = crate::core::mcp::redact_text(&r.tool);
    }
    out
}
