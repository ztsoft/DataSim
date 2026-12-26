//! 界面命令桥：`--mcp` 进程把要执行的操作（启停、改配置、生成证书…）写成
//! `data/config/mcp_cmds/<id>.json`，界面进程在每 500ms 的采样里取走执行，把结果写进
//! `data/config/mcp_results/<id>.json`；`--mcp` 进程轮询自己的结果文件。
//!
//! 只有界面进程能操作真正的运行态（任务句柄、证书状态机），所以写操作不在
//! `--mcp` 进程里直接做；这一层是两者的唯一通道。
//!
//! 可靠性约定：
//! - 命令 / 结果按调用 id 分文件，多个 MCP 客户端并发互不覆盖、互不误删；
//! - 写入一律「临时文件 + rename」原子替换，界面不会读到半截 JSON；
//! - `take_command` 解析成功后才删除文件；超时只删除**自己**的命令文件。

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::util;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Command {
    pub id: String,
    pub tool: String,
    pub args: Value,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CommandResult {
    pub id: String,
    pub ok: bool,
    /// 一句话说明（成功结果或失败原因）
    pub message: String,
    /// 结构化数据（成功时；可为 null）
    pub data: Value,
}

/// 保留旧路径仅用于启动清理（3.8.x 之前版本留下的 `data/config/mcp_command.json` / `mcp_result.json`）
fn legacy_command_path() -> PathBuf {
    util::config_path("mcp_command.json")
}
fn legacy_result_path() -> PathBuf {
    util::config_path("mcp_result.json")
}

fn cmds_dir() -> PathBuf {
    let p = util::config_path("mcp_cmds");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn results_dir() -> PathBuf {
    let p = util::config_path("mcp_results");
    let _ = std::fs::create_dir_all(&p);
    p
}

fn cmd_path(id: &str) -> PathBuf {
    cmds_dir().join(format!("{id}.json"))
}

fn result_path(id: &str) -> PathBuf {
    results_dir().join(format!("{id}.json"))
}

/// 原子写：先写同目录临时文件，再 rename 覆盖目标（Windows 上 rename 不能直接覆盖，先删旧目标）。
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("f"),
        std::process::id()
    ));
    std::fs::write(&tmp, text)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        // 目标已存在时 Windows rename 会失败：删掉旧目标再重试一次
        if path.exists() {
            let _ = std::fs::remove_file(path);
            if std::fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// `--mcp` 侧：提交命令并等待界面执行；超时返回可读错误（只删自己的命令文件）
pub fn submit(tool: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String> {
    let id = uuid::Uuid::new_v4().to_string();
    let cmd = Command {
        id: id.clone(),
        tool: tool.to_string(),
        args: args.clone(),
    };
    let text = serde_json::to_string(&cmd).map_err(|e| format!("命令序列化失败：{e}"))?;
    let cpath = cmd_path(&id);
    write_atomic(&cpath, &text).map_err(|e| format!("写入命令文件失败：{e}"))?;
    let rpath = result_path(&id);
    let started = Instant::now();
    loop {
        if let Ok(txt) = std::fs::read_to_string(&rpath) {
            if let Ok(res) = serde_json::from_str::<CommandResult>(&txt) {
                if res.id == id {
                    let _ = std::fs::remove_file(&rpath);
                    return Ok(res);
                }
            }
        }
        if started.elapsed() >= timeout {
            let _ = std::fs::remove_file(&cpath);
            let _ = std::fs::remove_file(&rpath);
            return Err(format!(
                "DataSim 界面没有响应（等待 {} 秒超时）。请先打开 DataSim 窗口再试。",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// 界面侧：取走一条待执行命令（按文件名排序取最早的一条；解析成功才删除）
pub fn take_command() -> Option<Command> {
    let dir = cmds_dir();
    let rd = std::fs::read_dir(&dir).ok()?;
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .map(|x| x.eq_ignore_ascii_case("json"))
                .unwrap_or(false)
        })
        .collect();
    files.sort();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        match serde_json::from_str::<Command>(&text) {
            Ok(cmd) => {
                // 先原子改名为 .done 再执行：即使删除失败，下一拍也不会把同一命令再执行一次
                let done = path.with_extension("json.done");
                if std::fs::rename(&path, &done).is_err() {
                    let _ = std::fs::remove_file(&path);
                    if path.exists() {
                        continue; // 改名与删除都失败（被占用）：跳过该文件，避免重复执行
                    }
                }
                return Some(cmd);
            }
            Err(_) => {
                // 损坏文件：不立即删除（可能仍被写入？实际写入是原子的），超过 30 秒再丢弃
                let stale = std::fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .map(|d| d.as_secs() > 30)
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
    None
}

/// 界面侧：写回执行结果（按 id 分文件，原子写）
pub fn write_result(res: &CommandResult) {
    if let Ok(text) = serde_json::to_string(res) {
        let _ = write_atomic(&result_path(&res.id), &text);
    }
}

/// 启动清理：
/// - 旧版单文件通道 `mcp_command.json` / `mcp_result.json`（遗留可能含口令参数）直接删除；
/// - `mcp_cmds/`、`mcp_results/` 下超过 10 分钟的文件视为过期残留并删除。
pub fn cleanup_stale() {
    let _ = std::fs::remove_file(legacy_command_path());
    let _ = std::fs::remove_file(legacy_result_path());
    let cutoff = Duration::from_secs(600);
    for dir in [cmds_dir(), results_dir()] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            let old = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .map(|d| d > cutoff)
                .unwrap_or(false);
            if old {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}
