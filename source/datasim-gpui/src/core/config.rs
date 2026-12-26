//! 配置持久化：各模块配置以独立 JSON 文件保存到 data/config/。
//!
//! 写入采用「临时文件 + 原子替换」，替换前把上一份有效配置备份为 `<name>.json.bak`；
//! 读取遇到损坏 JSON 时不再静默回退：坏文件保留为 `<name>.json.bad`，优先从 `.bak` 恢复，
//! 并把原因收进启动提示队列（界面弹红色提示）与运行日志。

use std::path::PathBuf;
use std::sync::Mutex;

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::core::util;

/// 启动/运行期间读配置失败的原因，等界面来取（`take_load_errors`）并弹提示
static LOAD_ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn path_of(name: &str) -> PathBuf {
    util::config_path(&format!("{name}.json"))
}

/// 取出（并清空）累计的配置读取错误
pub fn take_load_errors() -> Vec<String> {
    let mut g = LOAD_ERRORS.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *g)
}

fn note_error(msg: String) {
    crate::core::logbus::bus().push(crate::core::logbus::Level::Error, "config", msg.clone());
    LOAD_ERRORS.lock().unwrap_or_else(|e| e.into_inner()).push(msg);
}

/// 原子保存：写 `<name>.json.tmp` 并刷盘 → 旧的有效配置备份为 `.bak` → rename 覆盖主文件。
pub fn save<T: Serialize>(name: &str, v: &T) -> anyhow::Result<()> {
    let p = path_of(name);
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(v)?;
    let tmp = p.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    // 只有旧文件能解析成 JSON 才做备份，避免把已经损坏的内容覆盖进 .bak；
    // runtime_status / ai_access_last / runtime_consume 每秒或每次调用都在写，不需要 .bak，避免无谓 IO 与垃圾文件
    let keep_backup = !matches!(name, "runtime_status" | "ai_access_last" | "runtime_consume");
    if let Ok(old) = std::fs::read_to_string(&p) {
        if keep_backup
            && serde_json::from_str::<serde_json::Value>(old.trim_start_matches('\u{feff}')).is_ok()
        {
            let bak = p.with_extension("json.bak");
            if text.contains("enc:v1:") && !old.contains("enc:v1:") {
                // 旧文件是 ≤3.8.0 的明文敏感配置：备份直接写新（已加密）内容，避免明文长期滞留在 .bak
                let _ = std::fs::write(&bak, &text);
            } else {
                let _ = std::fs::copy(&p, &bak);
            }
        }
    }
    if let Err(e) = std::fs::rename(&tmp, &p) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// 读取配置。文件不存在返回默认值；JSON 损坏时保留坏文件（改名 `.json.bad`）、
/// 尝试从 `.bak` 恢复，并把原因写进运行日志与启动提示队列。
pub fn load<T: DeserializeOwned + Default>(name: &str) -> T {
    let p = path_of(name);
    let raw = match std::fs::read_to_string(&p) {
        Ok(s) => s,
        // 容忍外部编辑器/脚本写入的 UTF-8 BOM
        Err(_) => return T::default(),
    };
    match serde_json::from_str::<T>(raw.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => {
            // 1) 保留坏文件现场
            let bad = p.with_extension("json.bad");
            let kept = std::fs::rename(&p, &bad).is_ok() || {
                std::fs::copy(&p, &bad).is_ok() && std::fs::remove_file(&p).is_ok()
            };
            let kept_note = if kept {
                "，坏文件已保留为 .json.bad"
            } else {
                ""
            };
            // 2) 尝试从上次保存的备份恢复
            let bak = p.with_extension("json.bak");
            let recovered = std::fs::read_to_string(&bak)
                .ok()
                .and_then(|s| serde_json::from_str::<T>(s.trim_start_matches('\u{feff}')).ok());
            if let Some(v) = recovered {
                let _ = std::fs::copy(&bak, &p);
                note_error(format!(
                    "配置 {name}.json 解析失败（{e}），已从备份 {name}.json.bak 恢复{kept_note}"
                ));
                return v;
            }
            note_error(format!(
                "配置 {name}.json 解析失败（{e}），已改用默认值{kept_note}"
            ));
            T::default()
        }
    }
}
