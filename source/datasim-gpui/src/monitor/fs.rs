//! 文件系统容量与挂载点：unix 用 `libc::statvfs`，其余平台返回 None（桩）。
//!
//! 挂载点清单：`/` + data 目录所在挂载点（`/proc/self/mountinfo` 最长前缀匹配）+ 配置里的
//! `disk_mounts`，去重后每条输出一份 `disks`。
//! 设备名从 `/proc/self/mountinfo` 的挂载源取（`/dev/nvme0n1p2` → `nvme0n1p2`）；
//! 源不是 `/dev/` 下的块设备（overlay / tmpfs / none）时为空串，磁盘 IO 记 0。

use std::path::Path;

/// 一次 statvfs 的容量（字节）
#[derive(Clone, Copy, Debug, Default)]
pub struct SpaceInfo {
    pub total: u64,
    /// df 口径「已用」= (f_blocks - f_bfree) * f_frsize
    pub used: u64,
    /// 普通用户可用 = f_bavail * f_frsize
    pub avail: u64,
    /// used / (used + avail) * 100（与 df 的 Use% 同口径）
    pub used_pct: f64,
}

/// 挂载点容量；unix 走 `libc::statvfs`，其他平台/失败返回 None
#[cfg(unix)]
pub fn space_of(path: &str) -> Option<SpaceInfo> {
    use std::ffi::CString;
    let c = CString::new(path).ok()?;
    // SAFETY: statvfs 只写 buf，路径是合法 C 字符串
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    let frsize = if buf.f_frsize > 0 {
        buf.f_frsize as u64
    } else {
        buf.f_bsize as u64
    };
    let total = (buf.f_blocks as u64).saturating_mul(frsize);
    let free = (buf.f_bfree as u64).saturating_mul(frsize);
    let avail = (buf.f_bavail as u64).saturating_mul(frsize);
    let used = total.saturating_sub(free);
    let denom = (used + avail) as f64;
    let used_pct = if denom > 0.0 {
        (used as f64 / denom * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    Some(SpaceInfo {
        total,
        used,
        avail,
        used_pct,
    })
}

#[cfg(not(unix))]
pub fn space_of(_path: &str) -> Option<SpaceInfo> {
    None
}

// ---------------------------------------------------------------------------
// /proc/self/mountinfo
// ---------------------------------------------------------------------------

/// 一条挂载记录
#[derive(Clone, Debug, Default)]
pub struct MountEntry {
    /// 挂载点（已反转义，如 `/data/my disk`）
    pub mount: String,
    /// 挂载源（如 `/dev/nvme0n1p2`；overlay/tmpfs 时为 `overlay` / `tmpfs`）
    pub source: String,
}

/// 反转义 `/proc/self/mountinfo` 的八进制转义（`\040` 空格、`\011` 制表、`\012` 换行、`\134` 反斜杠）
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            let oct = &b[i + 1..i + 4];
            if oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                let v = (oct[0] - b'0') as u32 * 64 + (oct[1] - b'0') as u32 * 8 + (oct[2] - b'0') as u32;
                if v > 0 && v < 256 {
                    out.push(v as u8);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 读 `/proc/self/mountinfo`；读不到（非 Linux）返回空表
///
/// 每行形如：`id parent major:minor root mountpoint opts [optional...] - fstype source superopts`
pub fn mount_table() -> Vec<MountEntry> {
    let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let lf: Vec<&str> = left.split_whitespace().collect();
        let rf: Vec<&str> = right.split_whitespace().collect();
        let Some(mount) = lf.get(4) else { continue };
        let source = rf.get(1).copied().unwrap_or("");
        out.push(MountEntry {
            mount: unescape(mount),
            source: unescape(source),
        });
    }
    out
}

/// 路径所在挂载点（最长前缀匹配）；匹配不到返回 None
pub fn mount_point_of(path: &str) -> Option<String> {
    let p = path.trim_end_matches('/');
    let p = if p.is_empty() { "/" } else { p };
    let mut best: Option<String> = None;
    for e in mount_table() {
        let m = e.mount.trim_end_matches('/');
        let m = if m.is_empty() { "/" } else { m };
        let hit = if m == "/" {
            p.starts_with('/')
        } else {
            p == m || p.starts_with(&format!("{m}/"))
        };
        if hit && best.as_ref().map(|b| m.len() > b.len()).unwrap_or(true) {
            best = Some(m.to_string());
        }
    }
    best
}

/// 挂载点对应的块设备名（去掉 `/dev/` 前缀）；非块设备源返回空串
pub fn device_of_mount(mount: &str) -> String {
    let m = mount.trim_end_matches('/');
    let m = if m.is_empty() { "/" } else { m };
    for e in mount_table() {
        let em = e.mount.trim_end_matches('/');
        let em = if em.is_empty() { "/" } else { em };
        if em == m {
            return e
                .source
                .strip_prefix("/dev/")
                .unwrap_or("")
                .to_string();
        }
    }
    String::new()
}

/// 需要输出容量的挂载点：`/` + data 目录所在挂载点 + 配置 `disk_mounts`，去重保序
pub fn targets(cfg_mounts: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |m: &str| {
        let m = m.trim();
        if !m.is_empty() && !out.iter().any(|x| x == m) {
            out.push(m.to_string());
        }
    };
    push("/");
    let data_root = crate::core::util::data_root();
    if let Some(m) = mount_point_of(&data_root.to_string_lossy()) {
        push(&m);
    }
    for m in cfg_mounts {
        push(m);
    }
    out
}

/// 挂载点是否为目录（配置校验用）
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}
