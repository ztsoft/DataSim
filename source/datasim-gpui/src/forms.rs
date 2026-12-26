//! 表单与版式基元：下拉、分段、开关、输入框、按钮、卡片、指标与表格头。
//!
//! 供 Agent / SnmpGet / Trap / Kafka / Consume / Certs 六个业务页面复用，
//! 视觉规格与 Argus 一致（见 `style.rs`）。

use crate::core::fields::{FieldMode, FieldSpec};
use crate::icons::icon;
use crate::style::*;
use crate::App;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputState, Textarea, TextareaState};
use gpui_kit::component::menu::{DropdownMenu, PopupMenuItem};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

// ---------------------------------------------------------------------------
// 下拉
// ---------------------------------------------------------------------------

/// 下拉选择。`options` 为 (显示文本, 值) 列表，`apply` 更新 App 字段。
///
/// `id` 支持动态构造（表格行内下拉各行一个），`apply` 支持捕获行号。
pub fn dropdown<T, A>(
    id: impl Into<ElementId> + 'static,
    options: Vec<(String, T)>,
    current_label: String,
    width: f32,
    s: &Look,
    cx: &mut Context<App>,
    apply: A,
) -> impl IntoElement
where
    T: Clone + 'static,
    A: Fn(&mut App, T) + 'static,
{
    let flat: Vec<(Option<&'static str>, String, T)> =
        options.into_iter().map(|(l, v)| (None, l, v)).collect();
    dropdown_grouped(id, flat, current_label, width, s, cx, apply)
}

/// 分组下拉：`(分类, 显示文本, 值)`，分类变化时插入分隔线与组标题。
///
/// 组标题用 [`PopupMenuItem::label`]（不可交互），选项必须用
/// [`PopupMenuItem::new`]——`label()` 构造的是 `Label` 变体，
/// `on_click` 会被丢弃，点了没反应（这是 2026-12-13 修掉的 bug）。
pub fn dropdown_grouped<T, A>(
    id: impl Into<ElementId> + 'static,
    options: Vec<(Option<&'static str>, String, T)>,
    current_label: String,
    width: f32,
    s: &Look,
    cx: &mut Context<App>,
    apply: A,
) -> impl IntoElement
where
    T: Clone + 'static,
    A: Fn(&mut App, T) + 'static,
{
    use std::sync::Arc;
    let weak = cx.entity().downgrade();
    let apply = Arc::new(apply);
    let look = *s;
    Button::new(id)
        .ghost()
        .h(px(CONTROL_H))
        .w(px(width))
        .text_size(px(FONT_SIZE))
        .text_color(s.ink)
        .label(current_label)
        .dropdown_caret(true)
        .dropdown_menu(move |menu, _w, _cx| {
            let mut m = menu;
            let mut last: Option<&'static str> = None;
            for (category, label, value) in options.iter() {
                if let Some(cat) = *category {
                    if last != Some(cat) {
                        if last.is_some() {
                            m = m.item(PopupMenuItem::separator());
                        }
                        // 组标题：小号弱色，不可点
                        let title: &'static str = cat;
                        m = m.item(PopupMenuItem::element(move |_, _| {
                            div()
                                .px(px(10.0))
                                .pt(px(6.0))
                                .pb(px(2.0))
                                .text_size(px(11.0))
                                .text_color(look.ink3)
                                .child(title)
                        }));
                        last = Some(cat);
                    }
                }
                let label = label.clone();
                let value = value.clone();
                let weak = weak.clone();
                let apply = apply.clone();
                m = m.item(PopupMenuItem::new(label).on_click(move |_, _, cx| {
                    if let Some(e) = weak.upgrade() {
                        e.update(cx, |app, cx| {
                            apply(app, value.clone());
                            cx.notify();
                        });
                    }
                }));
            }
            m
        })
}

// ---------------------------------------------------------------------------
// 分段选择
// ---------------------------------------------------------------------------

/// 小号分段选择：选中项用控件选中底
pub fn chips<T, A>(
    id: &'static str,
    options: Vec<(String, T)>,
    current: T,
    s: &Look,
    cx: &mut Context<App>,
    apply: A,
) -> impl IntoElement
where
    T: Copy + PartialEq + 'static,
    A: Fn(&mut App, T) + 'static,
{
    use std::sync::Arc;
    let weak = cx.entity().downgrade();
    let apply = Arc::new(apply);
    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.0))
        .h(px(CONTROL_H))
        .flex_none();
    for (index, (label, value)) in options.into_iter().enumerate() {
        let chosen = value == current;
        let weak = weak.clone();
        let apply = apply.clone();
        row = row.child(
            div()
                .id((id, index))
                .flex()
                .items_center()
                .justify_center()
                .h(px(28.0))
                .px(px(10.0))
                .rounded(px(RADIUS_SM))
                .border_1()
                .border_color(if chosen { s.stroke_strong } else { s.stroke })
                .when(chosen, |d| d.bg(s.control_checked))
                .text_size(px(12.0))
                .text_color(if chosen { s.ink } else { s.ink2 })
                .cursor_pointer()
                .hover(move |d| d.bg(s.hover))
                .child(label)
                .on_click(move |_, _, cx| {
                    if let Some(e) = weak.upgrade() {
                        e.update(cx, |app, cx| {
                            apply(app, value);
                            cx.notify();
                        });
                    }
                }),
        );
    }
    row
}

// ---------------------------------------------------------------------------
// 开关
// ---------------------------------------------------------------------------

/// 开关（自制，与 Argus 控件同风格）。`flip` 内部读取当前值并取反。
pub fn toggle<F>(
    id: impl Into<ElementId> + 'static,
    checked: bool,
    label: &'static str,
    s: &Look,
    cx: &mut Context<App>,
    flip: F,
) -> impl IntoElement
where
    F: Fn(&mut App) + 'static,
{
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(8.0))
        .h(px(CONTROL_H))
        .cursor_pointer()
        .child(
            div()
                .w(px(30.0))
                .h(px(17.0))
                .rounded_full()
                .flex()
                .items_center()
                .px(px(2.0))
                .when(checked, |d| d.justify_end().bg(s.accent))
                .when(!checked, |d| d.justify_start().bg(s.control_edge))
                .child(div().w(px(13.0)).h(px(13.0)).rounded_full().bg(s.on_accent)),
        )
        .when(!label.is_empty(), |d| {
            d.child(
                div()
                    .text_size(px(FONT_SIZE))
                    .text_color(s.ink2)
                    .child(label),
            )
        })
        .on_click(cx.listener(move |this, _, _, cx| {
            flip(this);
            cx.notify();
        }))
}

// ---------------------------------------------------------------------------
// 按钮
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Primary,
    Danger,
    Ghost,
}

/// 动作按钮：主操作用强调底，停止用警示底，其余为控件面
pub fn btn(
    id: impl Into<ElementId>,
    text: &str,
    glyph: Option<&str>,
    tone: Tone,
    s: &Look,
) -> Stateful<Div> {
    let (face, ink, hover, border) = match tone {
        Tone::Primary => (s.accent, s.on_accent, mix(s.accent, s.ink, 0.14), s.accent),
        Tone::Danger => (s.danger, s.on_danger, mix(s.danger, s.ink, 0.14), s.danger),
        Tone::Ghost => (s.control, s.ink, s.control_hover, s.stroke),
    };
    let ghost = tone == Tone::Ghost;
    let press = s.press;
    let label = text.to_string();
    div()
        .id(id)
        .relative()
        .h(px(CONTROL_H))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .when(text.is_empty(), |b| b.w(px(CONTROL_H)))
        .when(!text.is_empty(), |b| b.px(px(12.0)))
        .rounded(px(RADIUS_SM))
        .border_1()
        .border_color(border)
        .bg(face)
        .text_color(ink)
        .text_size(px(FONT_SIZE))
        .cursor_pointer()
        .hover(move |b| b.bg(hover))
        .active(move |b| b.bg(press))
        .when(ghost, |b| {
            b.child(
                div()
                    .absolute()
                    .left(px(3.0))
                    .right(px(3.0))
                    .bottom(px(-1.0))
                    .h(px(1.0))
                    .bg(s.control_edge),
            )
        })
        .children(glyph.map(|name| icon(name, ink, 16.0)))
        .when(!text.is_empty(), |b| b.child(label))
}

/// 图标按钮：26 × 26，用于表格行内的删除
pub fn icon_btn(id: impl Into<ElementId>, glyph: &str, s: &Look) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .w(px(26.0))
        .h(px(26.0))
        .rounded(px(RADIUS_SM))
        .cursor_pointer()
        .text_color(s.ink2)
        .hover(move |d| d.bg(s.hover).text_color(s.danger))
        .child(icon(glyph, s.ink2, 15.0))
}

// ---------------------------------------------------------------------------
// 输入框
// ---------------------------------------------------------------------------

/// 单行输入框（1px 描边 + 控件面 + 重底边）
pub fn input_field(
    e: &Entity<InputState>,
    s: &Look,
    width: f32,
    height: f32,
    mono: bool,
    password: bool,
) -> impl IntoElement {
    let inner = Input::new(e)
        .appearance(false)
        // 窄格子里不显示清除按钮，否则数字被挤得只剩一两个字符
        .cleanable(width >= 100.0)
        .h_full()
        .pl(px(9.0))
        .pr(px(4.0))
        .text_size(px(FONT_SIZE))
        .when(password, |d| d.mask_toggle());
    div()
        .relative()
        .w(px(width))
        .h(px(height))
        .flex_none()
        .rounded(px(RADIUS_SM))
        .border_1()
        .border_color(s.stroke)
        .bg(s.control)
        .when(mono, |d| d.font_family(MONO))
        .child(crate::shell::control_edge(s))
        .child(inner)
}

/// 多行输入框
pub fn textarea_field(
    e: &Entity<TextareaState>,
    s: &Look,
    height: f32,
    mono: bool,
) -> impl IntoElement {
    let inner = Textarea::new(e)
        .appearance(false)
        .h_full()
        .pl(px(9.0))
        .pr(px(8.0))
        .py(px(6.0))
        .text_size(px(12.0));
    div()
        .relative()
        .w_full()
        .h(px(height))
        .rounded(px(RADIUS_SM))
        .border_1()
        .border_color(s.stroke)
        .bg(s.control)
        .when(mono, |d| d.font_family(MONO))
        .child(crate::shell::control_edge(s))
        .child(inner)
}

// ---------------------------------------------------------------------------
// 版式
// ---------------------------------------------------------------------------

/// 卡片框：1px 描边、圆角 6、layer 底
///
/// `flex_none` 很关键：卡片放在可滚动列里时不能参与压缩，
/// 否则内容会被挤扁（输入框、表格被裁掉半截）。
pub fn card(s: &Look) -> Div {
    div()
        .flex_none()
        .px(px(16.0))
        .py(px(12.0))
        .border_1()
        .border_color(s.stroke)
        .rounded(px(6.0))
        .bg(s.layer)
}

/// 卡片标题：20px 图标 + 标题 + 一句说明
pub fn card_header(
    s: &Look,
    glyph: &str,
    title: &'static str,
    desc: &str,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(icon(glyph, s.ink, 20.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(FONT_SIZE))
                        .font_weight(LABEL_WEIGHT)
                        .text_color(s.ink)
                        .child(title),
                )
                .when(!desc.is_empty(), |d| {
                    d.child(div().text_size(px(12.0)).text_color(s.ink2).child(desc.to_string()))
                }),
        )
}

/// 一行键值：标签 96px，值占满其余
#[allow(dead_code)]
pub fn kv(s: &Look, key: &'static str, value: String) -> Div {
    div()
        .flex()
        .flex_row()
        .items_center()
        .h(px(CONTROL_H))
        .gap(px(12.0))
        .border_b_1()
        .border_color(s.stroke)
        .child(
            div()
                .w(px(96.0))
                .flex_none()
                .text_size(px(FONT_SIZE))
                .text_color(s.ink2)
                .child(key),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .truncate()
                .text_size(px(FONT_SIZE))
                .font_features(tabular())
                .text_color(s.ink)
                .child(value),
        )
}

/// 一行「标签 + 控件」
pub fn field_row(s: &Look, label: &'static str, control: impl IntoElement) -> impl IntoElement {
    div()
        .flex()
        .flex_row()
        .items_center()
        .gap(px(12.0))
        .h(px(CONTROL_H))
        .child(
            div()
                .w(px(96.0))
                .flex_none()
                .text_size(px(FONT_SIZE))
                .text_color(s.ink2)
                .child(label),
        )
        .child(control)
}

/// 分区小标题（accent 色）
#[allow(dead_code)]
pub fn section_title(s: &Look, title: &'static str) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .h(px(20.0))
        .text_size(px(12.0))
        .font_weight(LABEL_WEIGHT)
        .text_color(s.accent)
        .child(title)
}

/// 弱提示文字
pub fn hint(s: &Look, text: &str) -> impl IntoElement {
    div()
        .text_size(px(12.0))
        .text_color(s.ink3)
        .child(text.to_string())
}

/// 状态行（成功 / 失败）
pub fn status_line(s: &Look, ok: bool, text: &str) -> impl IntoElement {
    let color = if ok { s.network } else { s.danger };
    div()
        .text_size(px(12.0))
        .text_color(color)
        .child(text.to_string())
}

/// 运行状态徽标
#[allow(dead_code)]
pub fn run_badge(s: &Look, running: bool) -> impl IntoElement {
    let (text, color) = if running {
        ("运行中", s.network)
    } else {
        ("空闲", s.ink3)
    };
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .h(px(20.0))
        .px(px(8.0))
        .rounded_full()
        .border_1()
        .border_color(color.opacity(0.4))
        .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(color))
        .child(div().text_size(px(11.0)).text_color(color).child(text))
}

// ---------------------------------------------------------------------------
// 指标与表格
// ---------------------------------------------------------------------------

/// 指标卡：标签 + 数值 + 单位
pub fn stat(
    s: &Look,
    label: &'static str,
    value: String,
    unit: &'static str,
    color: Rgba,
) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(2.0))
        .flex_1()
        .min_w(px(0.0))
        .px(px(14.0))
        .py(px(10.0))
        .rounded(px(RADIUS))
        .border_1()
        .border_color(s.stroke)
        .bg(s.layer)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(color))
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(s.ink2)
                        .child(label),
                ),
        )
        .child(
            div()
                .flex()
                .items_baseline()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(DISPLAY)
                        .text_size(px(20.0))
                        .font_features(tabular())
                        .text_color(s.ink)
                        .child(value),
                )
                .when(!unit.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child(unit),
                    )
                }),
        )
}

/// 指标行：若干指标卡横向排开
pub fn stat_row(
    s: &Look,
    items: Vec<(&'static str, String, &'static str, Rgba)>,
) -> impl IntoElement {
    let mut row = div().flex().flex_row().gap(px(8.0)).flex_none();
    for (label, value, unit, color) in items {
        row = row.child(stat(s, label, value, unit, color));
    }
    row
}

/// 表头：固定宽度列 + 一个占满剩余的自定义尾列
pub fn table_head(
    s: &Look,
    cols: Vec<(&'static str, f32)>,
    tail: impl IntoElement,
) -> impl IntoElement {
    let mut row = div()
        .flex()
        .flex_row()
        .items_center()
        .h(px(TABLE_HEADER_H))
        .flex_none()
        .px(px(12.0))
        .gap(px(8.0))
        .border_b_1()
        .border_color(s.stroke);
    for (text, width) in cols {
        row = row.child(
            div()
                .w(px(width))
                .flex_none()
                .text_size(px(12.0))
                .text_color(s.ink2)
                .child(text),
        );
    }
    row.child(div().flex_1().min_w(px(0.0)).child(tail))
}

// ---------------------------------------------------------------------------
// 自定义字段编辑器（Syslog / Kafka 共用）
// ---------------------------------------------------------------------------

/// 字段表属于哪个页面
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FieldOwner {
    Syslog,
    Kafka,
}

impl App {
    pub fn field_specs(&mut self, owner: FieldOwner) -> &mut Vec<FieldSpec> {
        match owner {
            FieldOwner::Syslog => &mut self.syslog.cfg.fields,
            FieldOwner::Kafka => &mut self.kafka.cfg.fields,
        }
    }

    /// 字段表：启用开关 + 字段名 + 取值方式 + 值 + 删除
    pub fn fields_editor(
        &mut self,
        s: &Look,
        owner: FieldOwner,
        window: &mut Window,
        cx: &mut Context<App>,
    ) -> impl IntoElement {
        let rows = self.field_specs(owner).clone();
        let prefix = if owner == FieldOwner::Syslog {
            "sys"
        } else {
            "kfk"
        };
        let mut list = div().flex().flex_col().gap(px(6.0));
        if rows.is_empty() {
            list = list.child(hint(
                s,
                "尚未添加字段。模板中用 {{f:字段名}} 引用；导入日志文件时同名字段的值会被就地替换。",
            ));
        }
        for (i, f) in rows.iter().enumerate() {
            let name = self.text_field(
                &format!("{prefix}-f{i}-name"),
                f.name.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.field_specs(owner).get_mut(i) {
                        x.name = v;
                    }
                },
            );
            let value = self.text_field(
                &format!("{prefix}-f{i}-val"),
                f.value.clone(),
                false,
                false,
                window,
                cx,
                move |app: &mut App, v: String| {
                    if let Some(x) = app.field_specs(owner).get_mut(i) {
                        x.value = v;
                    }
                },
            );
            let mode = dropdown(
                format!("{prefix}-f{i}-mode"),
                FieldMode::ALL
                    .iter()
                    .map(|m| (m.label().to_string(), *m))
                    .collect(),
                f.mode.label().to_string(),
                130.0,
                s,
                cx,
                move |app: &mut App, v: FieldMode| {
                    if let Some(x) = app.field_specs(owner).get_mut(i) {
                        x.mode = v;
                    }
                },
            );
            let enabled = toggle(
                format!("{prefix}-f{i}-on"),
                f.enabled,
                "",
                s,
                cx,
                move |app: &mut App| {
                    if let Some(x) = app.field_specs(owner).get_mut(i) {
                        x.enabled = !x.enabled;
                    }
                },
            );
            let del = icon_btn(
                (SharedString::from(format!("{prefix}-f{i}-del")), 0usize),
                "trash",
                s,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let list = this.field_specs(owner);
                if i < list.len() {
                    list.remove(i);
                }
                cx.notify();
            }));
            list = list.child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(enabled)
                    .child(input_field(&name, s, 130.0, 28.0, true, false))
                    .child(mode)
                    .child(input_field(&value, s, 250.0, 28.0, false, false))
                    .child(del),
            );
        }
        let add = btn(
            format!("{prefix}-f-add"),
            "添加字段",
            Some("plus"),
            Tone::Ghost,
            s,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            this.field_specs(owner)
                .push(FieldSpec::new("", FieldMode::Fixed, ""));
            cx.notify();
        }));
        div()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(12.0))
                    .child(add)
                    .child(hint(
                        s,
                        "取值方式：固定值 / 列表随机（a|b|c）/ 整数范围（1-100）/ 随机字符串（长度）/ 随机 IP（前缀）/ 当前时间（格式）",
                    )),
            )
            .child(list)
    }
}
