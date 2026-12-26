//! 指标卡的趋势曲线：canvas + PathBuilder 绘制，
//! 左侧向卡片文字渐隐（Argus 的 `CURVE_FADE`）。

use crate::style::VITALS_BASELINE;
use gpui_kit::*;

/// 曲线与标尺线开始、结束渐显的宽度比例
const FADE: (f32, f32) = (0.22, 0.66);
/// 线宽（theme.json → chartStrokeWidth）
const STROKE: f32 = 1.5;
/// 曲线下的面积填充
const FILL: f32 = 0.2;

/// 一条归一到 `max` 的折线与其面积，铺满父容器。
/// `headroom` 是顶部留给标尺标签的高度，曲线最高点落在标尺线上。
pub fn curve(color: Rgba, data: &[f32], max: f32, headroom: f32) -> impl IntoElement {
    let data = data.to_vec();
    canvas(
        move |_, _, _| {},
        move |bounds, _, window, _| {
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            let plot = h - VITALS_BASELINE - headroom;
            if w <= 1.0 || plot <= 1.0 || data.len() < 2 {
                return;
            }
            let n = data.len();
            let max = if max > 0.0 { max } else { 1.0 };
            let base = bounds.origin.y + px(h - VITALS_BASELINE);
            let at = |i: usize| {
                let x = bounds.origin.x + px(w * i as f32 / (n - 1) as f32);
                let v = (data[i] / max).clamp(0.0, 1.0);
                point(x, base - px(plot * v))
            };
            for i in 0..n - 1 {
                let across = (i as f32 + 0.5) / (n - 1) as f32;
                let alpha = ((across - FADE.0) / (FADE.1 - FADE.0)).clamp(0.0, 1.0);
                if alpha <= 0.0 {
                    continue;
                }
                let (a, b) = (at(i), at(i + 1));
                let mut area = PathBuilder::fill();
                area.add_polygon(&[a, b, point(b.x, base), point(a.x, base)], true);
                if let Ok(path) = area.build() {
                    window.paint_path(path, Hsla::from(color).opacity(FILL * alpha));
                }
                let mut line = PathBuilder::stroke(px(STROKE));
                line.move_to(a);
                line.line_to(b);
                if let Ok(path) = line.build() {
                    window.paint_path(path, Hsla::from(color).opacity(alpha));
                }
            }
        },
    )
    .absolute()
    .inset_0()
}

/// 标尺线：横贯卡片、左侧渐显的 1px 线，颜色同曲线。
pub fn scale_line(color: Rgba, top: f32) -> impl IntoElement {
    div()
        .absolute()
        .top(px(top - 0.5))
        .left_0()
        .right_0()
        .h(px(1.0))
        .bg(linear_gradient(
            90.,
            linear_color_stop(Hsla::from(color).opacity(0.), FADE.0),
            linear_color_stop(Hsla::from(color).opacity(0.3), FADE.1),
        ))
}
