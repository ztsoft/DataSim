//! 图标：Lucide（gpui-kit-assets 全量目录）与内联 SVG 品牌标。

use gpui_kit::component::Icon;
use gpui_kit::*;

/// Lucide 图标 `name`（`assets/icons/<name>.svg`），`size` 像素见方。
pub fn icon(name: &str, color: Rgba, size: f32) -> Icon {
    Icon::empty()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .text_color(Hsla::from(color))
        .size(px(size))
}

/// 品牌标：圆角方框里的一条脉冲线，跟随强调色。
const LOGO: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="5"/><path d="M7 13.5h2.5l2-5 3 9 2-4H17"/></svg>"##;

pub fn logo(color: Rgba, size: f32) -> Icon {
    Icon::empty()
        .data(LOGO)
        .text_color(Hsla::from(color))
        .size(px(size))
}
