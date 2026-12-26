//! 指标带：一整张卡片，按资源分格，每格有数值、读数与近期曲线。
//!
//! 版式取自 Argus 的 `pages/vitals.rs`：卡片高 128、圆角 8、1px 描边，
//! 格与格之间是 1px 分隔线；每格自上而下是彩点 + 名称、右上角的标尺标签、
//! 34px 的大数值与单位、一行读数，曲线铺在文字之下并向左侧渐隐。

use crate::core::util;
use crate::sparkline;
use crate::style::*;
use crate::{App, fmt_num};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

/// 标尺标签上方的留白：标签顶距 3 + 11px 文字行高 + 2
fn headroom() -> f32 {
    3.0 + 11.0 * LINE_HEIGHT + 2.0
}

/// 一格指标卡
fn vital_cell(s: &Look, v: &Vital, index: usize, width: f32) -> impl IntoElement {
    let content = (width - 2.0 * VITALS_PX).max(0.0);
    // 数值随卡片宽度收缩：clamp(16px, 33cqw, 34px)，单位 clamp(9px, 15cqw, 15px)
    let figure = (content * 0.33).min(FIGURE_SIZE).max(16.0);
    let unit = (content * 0.15).min(UNIT_SIZE).max(9.0);
    let top = headroom();
    div()
        .relative()
        .flex()
        .flex_col()
        .w(px(width))
        .flex_none()
        .h_full()
        .when(index > 0, |d| d.border_l_1().border_color(s.stroke))
        .child(sparkline::curve(v.color, &v.trend, v.max, top))
        .child(sparkline::scale_line(v.color, top))
        .when(width >= 200.0, |d| {
            d.child(
                div()
                    .absolute()
                    .top(px(3.0))
                    .right(px(VITALS_PX))
                    .text_size(px(11.0))
                    .line_height(relative(LINE_HEIGHT))
                    .font_features(tabular())
                    .text_color(s.ink2)
                    .whitespace_nowrap()
                    .child(v.scale.clone()),
            )
        })
        .child(
            div()
                .relative()
                .flex()
                .flex_col()
                .gap(px(5.0))
                .pt(px(VITALS_PT))
                .px(px(VITALS_PX))
                .overflow_hidden()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .h(px(12.0 * LINE_HEIGHT))
                        .text_size(px(12.0))
                        .text_color(s.ink2)
                        .whitespace_nowrap()
                        .child(div().flex_none().size(px(6.0)).rounded_full().bg(v.color))
                        .child(v.label),
                )
                .child(
                    div()
                        .flex()
                        .items_baseline()
                        .min_w(px(0.0))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family(DISPLAY)
                        .font_features(tabular())
                        .child(
                            div()
                                .text_size(px(figure))
                                .font_weight(FontWeight(330.))
                                .line_height(relative(1.05))
                                .text_color(s.ink)
                                .child(v.value.clone()),
                        )
                        .child(
                            div()
                                .ml(px(3.0))
                                .text_size(px(unit))
                                .text_color(s.ink2)
                                .child(v.unit.clone()),
                        ),
                )
                .child(
                    div()
                        .min_w(px(0.0))
                        .truncate()
                        .text_size(px(12.0))
                        .font_features(tabular())
                        .text_color(s.ink2)
                        .child(v.detail.clone()),
                ),
        )
}

impl App {
    /// 五格指标：已发送、速率、失败、流量、运行时长
    fn vitals(&self, s: &Look) -> Vec<Vital> {
        let snap = self.snapshot();
        let cfg = &self.syslog.cfg;
        let peak = |series: usize| {
            self.trends[series]
                .iter()
                .cloned()
                .fold(0.0_f32, f32::max)
        };
        let sent_peak = peak(0).max(1.0);
        let eps_peak = peak(1).max(cfg.eps as f32).max(1.0);
        let failed_peak = peak(2).max(1.0);
        let bytes_peak = peak(3).max(1.0);
        let elapsed_peak = peak(4).max(1.0);
        vec![
            Vital {
                label: "已发送",
                scale: format!("{}条", fmt_num(sent_peak as u64)),
                value: fmt_num(snap.sent),
                unit: "条".into(),
                detail: "本轮累计".into(),
                color: s.cpu,
                trend: self.trends[0].clone(),
                max: sent_peak,
            },
            Vital {
                label: "速率",
                scale: format!("{}/s", util::fmt_eps(eps_peak as f64)),
                value: util::fmt_eps(snap.instant_eps),
                unit: "条/秒".into(),
                detail: format!("目标 {}", cfg.eps as u64),
                color: s.memory,
                trend: self.trends[1].clone(),
                max: eps_peak,
            },
            Vital {
                label: "失败",
                scale: format!("{}次", fmt_num(failed_peak as u64)),
                value: snap.failed.to_string(),
                unit: "次".into(),
                detail: if snap.failed == 0 {
                    "无错误".into()
                } else {
                    "需检查".into()
                },
                color: s.io,
                trend: self.trends[2].clone(),
                max: failed_peak,
            },
            Vital {
                label: "流量",
                scale: util::fmt_bytes(bytes_peak as u64),
                value: util::fmt_bytes(snap.bytes),
                unit: String::new(),
                detail: format!("平均 {} 条/秒", util::fmt_eps(snap.avg_eps)),
                color: s.network,
                trend: self.trends[3].clone(),
                max: bytes_peak,
            },
            Vital {
                label: "运行时长",
                scale: format!("{:.0}s", elapsed_peak),
                value: format!("{:.0}s", snap.elapsed_secs),
                unit: String::new(),
                detail: if self.running() {
                    "已启动".into()
                } else {
                    "未启动".into()
                },
                color: s.gpu,
                trend: self.trends[4].clone(),
                max: elapsed_peak,
            },
        ]
    }

    /// 指标带。`width` 是页面内容宽度（已扣掉左右边距）。
    pub fn vitals_band(&self, s: &Look, width: f32) -> impl IntoElement {
        let vitals = self.vitals(s);
        let count = vitals.len() as f32;
        // 首格（已发送）占 1.3 份，其余各 1 份；格间是 1px 分隔线
        let parts: f32 = vitals
            .iter()
            .enumerate()
            .map(|(index, _)| if index == 0 { 1.3 } else { 1.0 })
            .sum();
        let inner = (width - 2.0).max(0.0);
        let borders = (count - 1.0).max(0.0);
        let each = ((inner - borders) / parts).max(0.0);
        let mut band = div()
            .flex()
            .flex_row()
            .h(px(VITALS_HEIGHT))
            .flex_none()
            .border_1()
            .border_color(s.stroke)
            .rounded(px(RADIUS))
            .bg(s.chart_surface)
            .overflow_hidden();
        for (index, vital) in vitals.iter().enumerate() {
            let share = if index == 0 { 1.3 } else { 1.0 };
            band = band.child(vital_cell(s, vital, index, each * share + if index > 0 { 1.0 } else { 0.0 }));
        }
        band
    }
}
