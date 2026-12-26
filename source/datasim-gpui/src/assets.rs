//! 资源包：只嵌入界面实际用到的图标。
//!
//! 上游 `gpui_kit::assets::AllAssets` 会把全部 1830 个 Lucide 图标
//! （约 2.8 MB 原始字节）编进 `.rdata`；本工程实际只用到 144 个
//! （默认组件图标集 106 + 本工程引用 55，去重后 144，约 210 KB）。
//!
//! 换成本地资源包后：图标总量降到约 7%，`.rdata` 明显缩小，
//! 且 `Icon::empty().path("icons/xxx.svg")` 的行为完全不变。
//! 新增图标时把 SVG 放进 `assets/icons/`，再重新生成本文件即可。

use std::borrow::Cow;

use gpui_kit::{AssetSource, Result, SharedString};

/// (路径, 内容)；路径与 `Icon::empty().path("icons/xxx.svg")` 中的写法一致
static ICONS: &[(&str, &[u8])] = &[
    ("icons/a-large-small.svg", include_bytes!("../assets/icons/a-large-small.svg")),
    ("icons/activity.svg", include_bytes!("../assets/icons/activity.svg")),
    ("icons/archive.svg", include_bytes!("../assets/icons/archive.svg")),
    ("icons/arrow-down.svg", include_bytes!("../assets/icons/arrow-down.svg")),
    ("icons/arrow-left.svg", include_bytes!("../assets/icons/arrow-left.svg")),
    ("icons/arrow-right.svg", include_bytes!("../assets/icons/arrow-right.svg")),
    ("icons/arrow-up.svg", include_bytes!("../assets/icons/arrow-up.svg")),
    ("icons/asterisk.svg", include_bytes!("../assets/icons/asterisk.svg")),
    ("icons/ban.svg", include_bytes!("../assets/icons/ban.svg")),
    ("icons/battery.svg", include_bytes!("../assets/icons/battery.svg")),
    ("icons/battery-charging.svg", include_bytes!("../assets/icons/battery-charging.svg")),
    ("icons/battery-full.svg", include_bytes!("../assets/icons/battery-full.svg")),
    ("icons/battery-low.svg", include_bytes!("../assets/icons/battery-low.svg")),
    ("icons/battery-medium.svg", include_bytes!("../assets/icons/battery-medium.svg")),
    ("icons/battery-warning.svg", include_bytes!("../assets/icons/battery-warning.svg")),
    ("icons/bell.svg", include_bytes!("../assets/icons/bell.svg")),
    ("icons/bell-ring.svg", include_bytes!("../assets/icons/bell-ring.svg")),
    ("icons/book-open.svg", include_bytes!("../assets/icons/book-open.svg")),
    ("icons/bot.svg", include_bytes!("../assets/icons/bot.svg")),
    ("icons/braces.svg", include_bytes!("../assets/icons/braces.svg")),
    ("icons/building-2.svg", include_bytes!("../assets/icons/building-2.svg")),
    ("icons/calendar.svg", include_bytes!("../assets/icons/calendar.svg")),
    ("icons/case-sensitive.svg", include_bytes!("../assets/icons/case-sensitive.svg")),
    ("icons/chart-pie.svg", include_bytes!("../assets/icons/chart-pie.svg")),
    ("icons/check.svg", include_bytes!("../assets/icons/check.svg")),
    ("icons/chevron-down.svg", include_bytes!("../assets/icons/chevron-down.svg")),
    ("icons/chevron-left.svg", include_bytes!("../assets/icons/chevron-left.svg")),
    ("icons/chevron-right.svg", include_bytes!("../assets/icons/chevron-right.svg")),
    ("icons/chevron-up.svg", include_bytes!("../assets/icons/chevron-up.svg")),
    ("icons/chevrons-up-down.svg", include_bytes!("../assets/icons/chevrons-up-down.svg")),
    ("icons/circle-alert.svg", include_bytes!("../assets/icons/circle-alert.svg")),
    ("icons/circle-check.svg", include_bytes!("../assets/icons/circle-check.svg")),
    ("icons/circle-question-mark.svg", include_bytes!("../assets/icons/circle-question-mark.svg")),
    ("icons/circle-user.svg", include_bytes!("../assets/icons/circle-user.svg")),
    ("icons/circle-x.svg", include_bytes!("../assets/icons/circle-x.svg")),
    ("icons/close.svg", include_bytes!("../assets/icons/close.svg")),
    ("icons/copy.svg", include_bytes!("../assets/icons/copy.svg")),
    ("icons/cpu.svg", include_bytes!("../assets/icons/cpu.svg")),
    ("icons/dash.svg", include_bytes!("../assets/icons/dash.svg")),
    ("icons/database.svg", include_bytes!("../assets/icons/database.svg")),
    ("icons/delete.svg", include_bytes!("../assets/icons/delete.svg")),
    ("icons/dices.svg", include_bytes!("../assets/icons/dices.svg")),
    ("icons/download.svg", include_bytes!("../assets/icons/download.svg")),
    ("icons/ellipsis.svg", include_bytes!("../assets/icons/ellipsis.svg")),
    ("icons/ellipsis-vertical.svg", include_bytes!("../assets/icons/ellipsis-vertical.svg")),
    ("icons/eraser.svg", include_bytes!("../assets/icons/eraser.svg")),
    ("icons/external-link.svg", include_bytes!("../assets/icons/external-link.svg")),
    ("icons/eye.svg", include_bytes!("../assets/icons/eye.svg")),
    ("icons/eye-off.svg", include_bytes!("../assets/icons/eye-off.svg")),
    ("icons/file.svg", include_bytes!("../assets/icons/file.svg")),
    ("icons/file-braces.svg", include_bytes!("../assets/icons/file-braces.svg")),
    ("icons/file-code.svg", include_bytes!("../assets/icons/file-code.svg")),
    ("icons/file-text.svg", include_bytes!("../assets/icons/file-text.svg")),
    ("icons/folder.svg", include_bytes!("../assets/icons/folder.svg")),
    ("icons/folder-closed.svg", include_bytes!("../assets/icons/folder-closed.svg")),
    ("icons/folder-open.svg", include_bytes!("../assets/icons/folder-open.svg")),
    ("icons/frame.svg", include_bytes!("../assets/icons/frame.svg")),
    ("icons/gallery-vertical-end.svg", include_bytes!("../assets/icons/gallery-vertical-end.svg")),
    ("icons/gauge.svg", include_bytes!("../assets/icons/gauge.svg")),
    ("icons/git-branch.svg", include_bytes!("../assets/icons/git-branch.svg")),
    ("icons/github.svg", include_bytes!("../assets/icons/github.svg")),
    ("icons/globe.svg", include_bytes!("../assets/icons/globe.svg")),
    ("icons/hard-drive.svg", include_bytes!("../assets/icons/hard-drive.svg")),
    ("icons/heart.svg", include_bytes!("../assets/icons/heart.svg")),
    ("icons/heart-off.svg", include_bytes!("../assets/icons/heart-off.svg")),
    ("icons/inbox.svg", include_bytes!("../assets/icons/inbox.svg")),
    ("icons/info.svg", include_bytes!("../assets/icons/info.svg")),
    ("icons/inspector.svg", include_bytes!("../assets/icons/inspector.svg")),
    ("icons/key.svg", include_bytes!("../assets/icons/key.svg")),
    ("icons/key-round.svg", include_bytes!("../assets/icons/key-round.svg")),
    ("icons/layers.svg", include_bytes!("../assets/icons/layers.svg")),
    ("icons/layout-dashboard.svg", include_bytes!("../assets/icons/layout-dashboard.svg")),
    ("icons/list.svg", include_bytes!("../assets/icons/list.svg")),
    ("icons/list-plus.svg", include_bytes!("../assets/icons/list-plus.svg")),
    ("icons/list-tree.svg", include_bytes!("../assets/icons/list-tree.svg")),
    ("icons/loader.svg", include_bytes!("../assets/icons/loader.svg")),
    ("icons/loader-circle.svg", include_bytes!("../assets/icons/loader-circle.svg")),
    ("icons/lock.svg", include_bytes!("../assets/icons/lock.svg")),
    ("icons/logs.svg", include_bytes!("../assets/icons/logs.svg")),
    ("icons/map.svg", include_bytes!("../assets/icons/map.svg")),
    ("icons/maximize.svg", include_bytes!("../assets/icons/maximize.svg")),
    ("icons/memory-stick.svg", include_bytes!("../assets/icons/memory-stick.svg")),
    ("icons/menu.svg", include_bytes!("../assets/icons/menu.svg")),
    ("icons/mic.svg", include_bytes!("../assets/icons/mic.svg")),
    ("icons/minimize.svg", include_bytes!("../assets/icons/minimize.svg")),
    ("icons/minus.svg", include_bytes!("../assets/icons/minus.svg")),
    ("icons/moon.svg", include_bytes!("../assets/icons/moon.svg")),
    ("icons/network.svg", include_bytes!("../assets/icons/network.svg")),
    ("icons/palette.svg", include_bytes!("../assets/icons/palette.svg")),
    ("icons/panel-bottom.svg", include_bytes!("../assets/icons/panel-bottom.svg")),
    ("icons/panel-bottom-open.svg", include_bytes!("../assets/icons/panel-bottom-open.svg")),
    ("icons/panel-left.svg", include_bytes!("../assets/icons/panel-left.svg")),
    ("icons/panel-left-close.svg", include_bytes!("../assets/icons/panel-left-close.svg")),
    ("icons/panel-left-open.svg", include_bytes!("../assets/icons/panel-left-open.svg")),
    ("icons/panel-right.svg", include_bytes!("../assets/icons/panel-right.svg")),
    ("icons/panel-right-close.svg", include_bytes!("../assets/icons/panel-right-close.svg")),
    ("icons/panel-right-open.svg", include_bytes!("../assets/icons/panel-right-open.svg")),
    ("icons/pause.svg", include_bytes!("../assets/icons/pause.svg")),
    ("icons/play.svg", include_bytes!("../assets/icons/play.svg")),
    ("icons/plus.svg", include_bytes!("../assets/icons/plus.svg")),
    ("icons/radar.svg", include_bytes!("../assets/icons/radar.svg")),
    ("icons/radio-tower.svg", include_bytes!("../assets/icons/radio-tower.svg")),
    ("icons/redo.svg", include_bytes!("../assets/icons/redo.svg")),
    ("icons/redo-2.svg", include_bytes!("../assets/icons/redo-2.svg")),
    ("icons/refresh-cw.svg", include_bytes!("../assets/icons/refresh-cw.svg")),
    ("icons/replace.svg", include_bytes!("../assets/icons/replace.svg")),
    ("icons/resize-corner.svg", include_bytes!("../assets/icons/resize-corner.svg")),
    ("icons/rotate-cw.svg", include_bytes!("../assets/icons/rotate-cw.svg")),
    ("icons/save.svg", include_bytes!("../assets/icons/save.svg")),
    ("icons/scroll-text.svg", include_bytes!("../assets/icons/scroll-text.svg")),
    ("icons/search.svg", include_bytes!("../assets/icons/search.svg")),
    ("icons/send.svg", include_bytes!("../assets/icons/send.svg")),
    ("icons/server.svg", include_bytes!("../assets/icons/server.svg")),
    ("icons/settings.svg", include_bytes!("../assets/icons/settings.svg")),
    ("icons/settings-2.svg", include_bytes!("../assets/icons/settings-2.svg")),
    ("icons/shield-check.svg", include_bytes!("../assets/icons/shield-check.svg")),
    ("icons/shuffle.svg", include_bytes!("../assets/icons/shuffle.svg")),
    ("icons/signature.svg", include_bytes!("../assets/icons/signature.svg")),
    ("icons/slash.svg", include_bytes!("../assets/icons/slash.svg")),
    ("icons/sort-ascending.svg", include_bytes!("../assets/icons/sort-ascending.svg")),
    ("icons/sort-descending.svg", include_bytes!("../assets/icons/sort-descending.svg")),
    ("icons/sparkles.svg", include_bytes!("../assets/icons/sparkles.svg")),
    ("icons/square.svg", include_bytes!("../assets/icons/square.svg")),
    ("icons/square-terminal.svg", include_bytes!("../assets/icons/square-terminal.svg")),
    ("icons/star.svg", include_bytes!("../assets/icons/star.svg")),
    ("icons/star-fill.svg", include_bytes!("../assets/icons/star-fill.svg")),
    ("icons/star-off.svg", include_bytes!("../assets/icons/star-off.svg")),
    ("icons/sun.svg", include_bytes!("../assets/icons/sun.svg")),
    ("icons/table-2.svg", include_bytes!("../assets/icons/table-2.svg")),
    ("icons/tags.svg", include_bytes!("../assets/icons/tags.svg")),
    ("icons/thumbs-down.svg", include_bytes!("../assets/icons/thumbs-down.svg")),
    ("icons/thumbs-up.svg", include_bytes!("../assets/icons/thumbs-up.svg")),
    ("icons/trash.svg", include_bytes!("../assets/icons/trash.svg")),
    ("icons/triangle-alert.svg", include_bytes!("../assets/icons/triangle-alert.svg")),
    ("icons/type.svg", include_bytes!("../assets/icons/type.svg")),
    ("icons/undo.svg", include_bytes!("../assets/icons/undo.svg")),
    ("icons/undo-2.svg", include_bytes!("../assets/icons/undo-2.svg")),
    ("icons/upload.svg", include_bytes!("../assets/icons/upload.svg")),
    ("icons/user.svg", include_bytes!("../assets/icons/user.svg")),
    ("icons/wand-sparkles.svg", include_bytes!("../assets/icons/wand-sparkles.svg")),
    ("icons/window-close.svg", include_bytes!("../assets/icons/window-close.svg")),
    ("icons/window-maximize.svg", include_bytes!("../assets/icons/window-maximize.svg")),
    ("icons/window-minimize.svg", include_bytes!("../assets/icons/window-minimize.svg")),
    ("icons/window-restore.svg", include_bytes!("../assets/icons/window-restore.svg")),
    ("icons/x.svg", include_bytes!("../assets/icons/x.svg")),
];

/// 应用资源包（`Application::with_assets(AppAssets)`）
pub struct AppAssets;

/// 记录运行期缺失的资源。
///
/// 起因：图标名写错（`trash-2`、`x`）时 `Icon` 会**静默不渲染**——按钮区域还在、
/// 能点，但看不见，界面少个控件却没有任何报错。两次都是从用户截图才发现。
/// 这里在首次缺失时落盘 `logs/missing-icons.log`，点开对应页面即可暴露问题。
static MISSING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

impl AssetSource for AppAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.is_empty() {
            return Ok(None);
        }
        if let Some((_, data)) = ICONS.iter().find(|(name, _)| *name == path) {
            return Ok(Some(Cow::Borrowed(*data)));
        }
        // 缺一个记一个，只在新增时写文件，避免每帧 IO
        if let Ok(mut list) = MISSING.lock() {
            if !list.iter().any(|p| p == path) {
                list.push(path.to_string());
                let _ = std::fs::write(
                    crate::core::util::log_path("missing-icons.log"),
                    list.join("\n") + "\n",
                );
            }
        }
        Ok(None)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(ICONS
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::from(*name))
            .collect())
    }
}
