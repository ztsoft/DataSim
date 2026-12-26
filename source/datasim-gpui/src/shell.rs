//! 外壳：工具栏、侧栏、页头（page bar）、状态栏与共用控件。
//!
//! 版式取自 Argus 的 `frontend/layout.rs`、`caption.rs`、`widgets.rs`：
//! 工具栏 48 → 主体[侧栏 184/48 + (页头 38 + 内容 + 状态栏 32)]。

use crate::changelog;
use crate::forms;
use crate::icons::{icon, logo};
use crate::style::*;
use crate::{App, LogFilter, Page};
use gpui_kit::component::input::Input;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::time::Instant;

/// Fluent 控件的「更重的底边」：叠在 1px 描边上，父容器须为 relative
pub fn control_edge(s: &Look) -> impl IntoElement {
    div()
        .absolute()
        .left(px(3.0))
        .right(px(3.0))
        .bottom(px(-1.0))
        .h(px(1.0))
        .bg(s.control_edge)
}

/// 强调色底边：聚焦 2px、过滤中 1px
fn accent_edge(color: Rgba, width: f32) -> impl IntoElement {
    div()
        .absolute()
        .left(px(3.0))
        .right(px(3.0))
        .bottom_0()
        .h(px(width))
        .bg(color)
}

/// 工具栏按钮：32px 高、1px 描边 + 更重的底边、控件面；按下时文字取强调色
pub fn tool_button(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    glyph: Option<&str>,
    pressed: bool,
    s: &Look,
) -> Stateful<Div> {
    let text = text.into();
    let color = if pressed { s.accent } else { s.ink };
    let (press, stroke, face, edge, control_hover) =
        (s.press, s.stroke, s.control, s.control_edge, s.control_hover);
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
        .border_color(stroke)
        .bg(face)
        .text_color(color)
        .text_size(px(FONT_SIZE))
        .cursor_pointer()
        .hover(move |b| b.bg(control_hover))
        .active(move |b| b.bg(press).text_color(s.ink2))
        .child(div().absolute().left(px(3.0)).right(px(3.0)).bottom(px(-1.0)).h(px(1.0)).bg(edge))
        .children(glyph.map(|name| icon(name, color, 16.0)))
        .when(!text.is_empty(), |b| b.child(text))
}

/// 分段选择器：layer 底的轨道 + 1px 描边，选中的药丸在选项之间滑动（250ms 位移曲线）
pub fn segments(
    app: &mut App,
    s: &Look,
    choices: Vec<(LogFilter, &'static str)>,
    window: &mut Window,
    cx: &mut Context<App>,
) -> impl IntoElement {
    let selected = choices
        .iter()
        .position(|choice| choice.0 == app.log_filter)
        .unwrap_or(0);
    let anchors = app.seg_anchors.clone();
    let geometry = {
        let anchors = anchors.borrow();
        match (anchors.get(&usize::MAX), anchors.get(&selected)) {
            (Some(track), Some(item)) => Some((
                f32::from(item.left() - track.left()),
                f32::from(item.size.width),
            )),
            _ => None,
        }
    };
    // 选中项变了：从上一个位置滑到新位置
    if app.seg.selected != selected {
        if app.seg.to.is_some() {
            app.seg.from = app.seg.to;
            app.seg.start = Instant::now();
        }
        app.seg.selected = selected;
    }
    if geometry.is_some() {
        app.seg.to = geometry;
    }
    let (pill, running) = match (app.seg.from, app.seg.to) {
        (Some((from_x, from_w)), Some((to_x, to_w))) if from_x != to_x || from_w != to_w => {
            let t = (app.seg.start.elapsed().as_secs_f32() / (T_SLOW_MS / 1000.0)).min(1.0);
            let eased = ease_move(t);
            (
                Some((
                    from_x + (to_x - from_x) * eased,
                    from_w + (to_w - from_w) * eased,
                )),
                t < 1.0,
            )
        }
        (_, Some((x, w))) => (Some((x, w)), false),
        _ => (None, false),
    };
    if running {
        window.request_animation_frame();
    }
    let mut track = div()
        .id("log-filter")
        .relative()
        .flex()
        .items_center()
        .gap(px(2.0))
        .p(px(2.0))
        .flex_none()
        .border_1()
        .border_color(s.stroke)
        .rounded(px(6.0))
        .bg(s.layer)
        .child({
            let anchors = anchors.clone();
            canvas(
                move |bounds, _, _| {
                    anchors.borrow_mut().insert(usize::MAX, bounds);
                },
                |_, _, _, _| {},
            )
            .absolute()
            .inset_0()
        });
    if let Some((x, width)) = pill {
        track = track.child(
            div()
                .absolute()
                .top(px(1.0))
                .bottom(px(1.0))
                .left(px(x - 1.0))
                .w(px(width + 2.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(s.stroke)
                .child(div().size_full().rounded(px(4.0)).bg(s.control_checked)),
        );
    }
    for (index, (filter, name)) in choices.into_iter().enumerate() {
        let chosen = index == selected;
        let anchors = anchors.clone();
        track = track.child(
            div()
                .id(("seg", index))
                .relative()
                .flex()
                .items_center()
                .h(px(26.0))
                .px(px(10.0))
                .rounded(px(RADIUS_SM))
                .cursor_pointer()
                .text_size(px(FONT_SIZE))
                .text_color(if chosen { s.ink } else { s.ink2 })
                .hover(move |d| d.text_color(s.ink))
                .child(name)
                .child(
                    canvas(
                        move |bounds, _, _| {
                            anchors.borrow_mut().insert(index, bounds);
                        },
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .inset_0(),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.log_filter != filter {
                        this.log_filter = filter;
                        cx.notify();
                    }
                })),
        );
    }
    track
}

impl App {
    // —— 工具栏 ——

    pub fn toolbar(&mut self, s: &Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let nav_width = if self.nav_expanded { NAV_WIDTH } else { NAV_RAIL };
        let brand = div()
            .flex()
            .items_center()
            .gap(px(10.0))
            .pl(px(4.0))
            .flex_none()
            // 与侧栏同宽，搜索框因此与页面左缘对齐
            .min_w(px(nav_width - 8.0))
            .text_size(px(14.0))
            .text_color(s.ink)
            .child(logo(s.accent, 24.0))
            .child("DataSim");
        let theme_toggle = div()
            .id("theme-toggle")
            .relative()
            .flex_none()
            .w(px(CONTROL_H))
            .h(px(CAPTION_H))
            .flex()
            .items_center()
            .justify_center()
            .rounded(px(RADIUS_SM))
            .cursor_pointer()
            .text_color(s.ink)
            .hover(move |d| d.bg(s.hover))
            .active(move |d| d.bg(s.press))
            .child(icon(if s.dark { "sun" } else { "moon" }, s.ink, 16.0))
            .on_click(cx.listener(|_, _, window, cx| {
                crate::apply_theme(crate::next_mode(cx), Some(window), cx);
                cx.notify();
            }));
        let caption = |id: &'static str, glyph: &'static str, danger: bool| {
            div()
                .id(id)
                .relative()
                .flex_none()
                .w(px(CAPTION_W))
                .h(px(CAPTION_H))
                .flex()
                .items_center()
                .justify_center()
                .text_color(s.ink)
                .hover(move |d| {
                    if danger {
                        d.bg(s.danger).text_color(s.on_danger)
                    } else {
                        d.bg(s.hover_strong)
                    }
                })
                .active(move |d| {
                    if danger {
                        d.bg(s.danger.opacity(0.9)).text_color(s.on_danger)
                    } else {
                        d.bg(s.press)
                    }
                })
                .child(icon(glyph, s.ink, 14.0))
        };
        let mut row = div()
            .h(px(TOOLBAR_HEIGHT))
            .flex_none()
            .flex()
            .flex_row()
            .child(
                div()
                    .h_full()
                    .flex_1()
                    .min_w(px(0.0))
                    // 与 Argus 一致：标题栏空白处注册为原生拖动区域，
                    // 拖动与双击最大化都由系统处理
                    .window_control_area(WindowControlArea::Drag)
                    .child(
                        div()
                            .size_full()
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .pl(px(12.0))
                            .pr(px(4.0))
                            .child(brand),
                    ),
            )
            .child(
                div()
                    .h_full()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .h(px(CAPTION_H))
                            .child(theme_toggle)
                            .child(
                                caption("win-min", "minus", false)
                                    .window_control_area(WindowControlArea::Min),
                            )
                            .child(
                                // 与 Argus 一致：注册为原生按钮区域，最大化/还原与
                                // 贴靠布局交给系统处理，图标按窗口当前状态切换
                                caption(
                                    "win-max",
                                    if window.is_maximized() { "copy" } else { "square" },
                                    false,
                                )
                                .window_control_area(WindowControlArea::Max),
                            )
                            .child(
                                caption("win-close", "x", true)
                                    .window_control_area(WindowControlArea::Close),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex_1()
                            .window_control_area(WindowControlArea::Drag),
                    ),
            );
        // 居中搜索框：窗口宽度的 30%，最宽 480，不压到品牌与标题栏按钮
        let filled = !self.query.trim().is_empty();
        let focused = self.search.read(cx).focus_handle(cx).is_focused(window);
        let width = (self.root_w * SEARCH_SHARE)
            .max(240.0)
            .min(SEARCH_WIDTH)
            .min(self.root_w - nav_width - 3.0 * CAPTION_W - CONTROL_H - 40.0);
        if width > 120.0 {
            let left = ((self.root_w - width) / 2.0)
                .max(nav_width + 12.0)
                .min(self.root_w - width - 3.0 * CAPTION_W - CONTROL_H - 12.0);
            let (border, background) = if filled {
                (s.accent.opacity(0.55), mix(s.face, s.accent, 0.09))
            } else if focused {
                (s.stroke, s.layer_strong)
            } else {
                (s.stroke, s.control)
            };
            let edge = if focused {
                Some(2.0)
            } else if filled {
                Some(1.0)
            } else {
                None
            };
            let mut face = div()
                .relative()
                .size_full()
                .flex()
                .items_center()
                .rounded(px(RADIUS_SM))
                .border_1()
                .border_color(border)
                .bg(background)
                .when(!filled && !focused, |d| d.hover(move |st| st.bg(s.control_hover)))
                .child(
                    Input::new(&self.search)
                        .appearance(false)
                        .cleanable(true)
                        .h_full()
                        .pl(px(9.0))
                        .gap(px(9.0))
                        .text_size(px(FONT_SIZE))
                        .prefix(icon(
                            "search",
                            if filled { s.accent } else { s.ink2 },
                            16.0,
                        )),
                );
            if edge.is_none() {
                face = face.child(control_edge(s));
            }
            let hint = (!filled && !focused).then(|| {
                div()
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .right(px(7.0))
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .px(px(5.0))
                            .border_1()
                            .border_color(s.stroke_strong)
                            .rounded(px(3.0))
                            .text_size(px(11.0))
                            .text_color(s.ink3)
                            .child("Ctrl+F"),
                    )
            });
            row = row.child(
                div()
                    .id("toolbar-search")
                    .absolute()
                    .left(px(left.max(0.0)))
                    .top(px((TOOLBAR_HEIGHT - CONTROL_H) / 2.0))
                    .w(px(width))
                    .h(px(CONTROL_H))
                    .child(face)
                    .children(edge.map(|w| accent_edge(s.accent, w)))
                    .children(hint),
            );
        }
        div()
            .relative()
            .w_full()
            .h(px(TOOLBAR_HEIGHT))
            .flex_none()
            .bg(s.bg)
            .child(row)
    }

    // —— 侧栏 ——

    /// 侧栏条目在条目容器里的纵向位置（指示条用）
    fn nav_y(page: Page, items_h: f32) -> f32 {
        let step = NAV_ENTRY_H + NAV_GAP;
        let inset = (NAV_ENTRY_H - NAV_MARK_H) / 2.0;
        if let Some(index) = Page::NAV_MAIN.iter().position(|p| *p == page) {
            index as f32 * step + inset
        } else if let Some(index) = Page::NAV_BOTTOM.iter().position(|p| *p == page) {
            let count = Page::NAV_BOTTOM.len() as f32;
            items_h - NAV_ENTRY_H - (count - 1.0 - index as f32) * step + inset
        } else {
            0.0
        }
    }

    fn nav_entry(&self, s: &Look, page: Page, cx: &mut Context<Self>) -> impl IntoElement {
        let chosen = page == self.page;
        let expanded = self.nav_expanded;
        let glyph_color = if chosen { s.accent } else { s.ink2 };
        let (hover, press, hover_strong) = (s.hover, s.press, s.hover_strong);
        let name_fade = self
            .nav_opened
            .map(|at| (at.elapsed().as_secs_f32() / (T_MED_MS / 1000.0)).min(1.0));
        div()
            .id(("nav", page as usize))
            .relative()
            .flex()
            .flex_row()
            .items_center()
            .h(px(NAV_ENTRY_H))
            .flex_none()
            .rounded(px(RADIUS_SM))
            .gap(px(12.0))
            .when(expanded, |d| d.px(px(12.0)).justify_start())
            .when(!expanded, |d| d.justify_center())
            .cursor_pointer()
            .text_size(px(FONT_SIZE))
            .text_color(if chosen { s.ink } else { s.ink2 })
            .when(chosen, |d| d.bg(hover_strong))
            .hover(move |d| {
                d.bg(if chosen { hover_strong } else { hover })
                    .text_color(s.ink)
            })
            .active(move |d| d.bg(if chosen { hover_strong } else { press }))
            .child(icon(page.glyph(), glyph_color, 16.0))
            .when(expanded, |d| {
                let name = div()
                    .min_w(px(0.0))
                    .truncate()
                    .when(chosen, |n| n.font_weight(LABEL_WEIGHT))
                    .child(page.label());
                match name_fade {
                    Some(fade) => d.child(name.opacity(fade)),
                    None => d.child(name),
                }
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.goto(page, window, cx);
            }))
    }

    pub fn side_nav(
        &mut self,
        s: &Look,
        nav_h: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let width = if self.nav_expanded { NAV_WIDTH } else { NAV_RAIL };
        // 条目容器的高度：扣掉上下内缩与顶部的折叠按钮
        let items_h = (nav_h - 8.0 - NAV_ENTRY_H - NAV_GAP).max(0.0);
        let target = Self::nav_y(self.page, items_h);
        if self.mark.selected != self.page as usize {
            self.mark.from = self.mark.to;
            self.mark.to = target;
            self.mark.start = Instant::now();
            self.mark.selected = self.page as usize;
        } else {
            self.mark.to = target;
        }
        let t = (self.mark.start.elapsed().as_secs_f32() / (T_SLOW_MS / 1000.0)).min(1.0);
        let mark_y = self.mark.from + (self.mark.to - self.mark.from) * ease_move(t);
        if t < 1.0 {
            window.request_animation_frame();
        }
        let mut items = div()
            .relative()
            .flex()
            .flex_col()
            .gap(px(NAV_GAP))
            .flex_1()
            .min_h(px(0.0))
            .child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(mark_y))
                    .w(px(NAV_MARK_W))
                    .h(px(NAV_MARK_H))
                    .rounded(px(2.0))
                    .bg(s.accent),
            );
        for page in Page::NAV_MAIN {
            items = items.child(self.nav_entry(s, page, cx));
        }
        items = items.child(div().flex_1());
        for page in Page::NAV_BOTTOM {
            items = items.child(self.nav_entry(s, page, cx));
        }
        div()
            .flex()
            .flex_col()
            .w(px(width))
            .h(px(nav_h))
            .flex_none()
            .gap(px(NAV_GAP))
            .px(px(NAV_INSET))
            .pb(px(8.0))
            .child(
                div()
                    .id("nav-toggle")
                    .flex()
                    .items_center()
                    .h(px(NAV_ENTRY_H))
                    .flex_none()
                    .rounded(px(RADIUS_SM))
                    .px(px(12.0))
                    .when(!self.nav_expanded, |d| d.justify_center())
                    .cursor_pointer()
                    .text_color(s.ink2)
                    .hover(move |d| d.bg(s.hover).text_color(s.ink))
                    .active(move |d| d.bg(s.press))
                    .child(icon("menu", s.ink2, 16.0))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.nav_expanded = !this.nav_expanded;
                        this.nav_opened = this.nav_expanded.then(Instant::now);
                        cx.notify();
                    })),
            )
            .child(items)
    }

    // —— 页头 ——

    pub fn page_bar(&mut self, s: &Look, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let title = div()
            .flex()
            .items_center()
            .h(px(PAGE_BAR_ROW))
            .flex_none()
            .font_family(DISPLAY)
            .text_size(px(PAGE_TITLE_SIZE))
            .font_weight(LABEL_WEIGHT)
            .text_color(s.ink)
            .whitespace_nowrap()
            .child(self.page.label());
        let stretch = div()
            .relative()
            .flex_1()
            .min_w(px(16.0))
            .h(px(PAGE_BAR_ROW))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|_, _, window, _| window.start_window_move()),
            );
        let mut trailing = div()
            .relative()
            .flex()
            .items_center()
            .gap(px(8.0))
            .flex_none();
        match self.page {
            Page::Syslog => {
                let running = self.running();
                let save = forms::btn("sys-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_syslog(cx)));
                trailing = trailing
                    .child(save)
                    .child(
                        tool_button(
                            "primary-action",
                            if running { "停止发送" } else { "开始发送" },
                            Some(if running { "square" } else { "play" }),
                            running,
                            s,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.running() {
                                this.stop_sending(cx);
                            } else {
                                let _ = this.start_sending(cx);
                            }
                        })),
                    );
            }
            Page::Logs => {
                let copy = forms::btn("logs-copy", "复制", Some("copy"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.copy_logs(cx)));
                let export = forms::btn(
                    "logs-export",
                    "导出 CSV",
                    Some("download"),
                    forms::Tone::Ghost,
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| this.export_logs(cx)));
                trailing = trailing
                    .child(segments(
                        self,
                        s,
                        vec![
                            (LogFilter::All, "全部"),
                            (LogFilter::Warn, "警告"),
                            (LogFilter::Error, "错误"),
                        ],
                        window,
                        cx,
                    ))
                    .child(copy)
                    .child(export);
            }
            Page::Agent => {
                let running = self.agent.running();
                let save = forms::btn("agent-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_agent(cx)));
                let start = forms::btn(
                    "agent-toggle",
                    if running { "停止 Agent" } else { "启动 Agent" },
                    Some(if running { "square" } else { "play" }),
                    if running {
                        forms::Tone::Danger
                    } else {
                        forms::Tone::Primary
                    },
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.agent.running() {
                        this.stop_agent(cx);
                    } else {
                        let _ = this.start_agent(cx);
                    }
                }));
                trailing = trailing.child(save).child(start);
            }
            Page::SnmpGet => {
                let running = self.snmp_get.running;
                let save = forms::btn("get-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_snmp_get(cx)));
                let clear = forms::btn("get-clear", "清空结果", Some("eraser"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.clear_query(cx)));
                let run = forms::btn(
                    "get-run",
                    if running { "查询中…" } else { "执行查询" },
                    Some(if running { "loader" } else { "radar" }),
                    forms::Tone::Primary,
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| this.run_query(cx)));
                trailing = trailing.child(save).child(clear).child(run);
            }
            Page::Trap => {
                let running = self.trap.running();
                let save = forms::btn("trap-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_trap(cx)));
                let start = forms::btn(
                    "trap-toggle",
                    if running { "停止发送" } else { "开始发送" },
                    Some(if running { "square" } else { "play" }),
                    if running {
                        forms::Tone::Danger
                    } else {
                        forms::Tone::Primary
                    },
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.trap.running() {
                        this.stop_trap(cx);
                    } else {
                        let _ = this.start_trap(cx);
                    }
                }));
                trailing = trailing.child(save).child(start);
            }
            Page::Kafka => {
                let running = self.kafka.running();
                let save = forms::btn("kafka-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_kafka(cx)));
                let start = forms::btn(
                    "kafka-toggle",
                    if running { "停止生产" } else { "开始生产" },
                    Some(if running { "square" } else { "play" }),
                    if running {
                        forms::Tone::Danger
                    } else {
                        forms::Tone::Primary
                    },
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.kafka.running() {
                        this.stop_kafka(cx);
                    } else {
                        let _ = this.start_kafka(cx);
                    }
                }));
                trailing = trailing.child(save).child(start);
            }
            Page::Consume => {
                let running = self.consume.running();
                let save = forms::btn("cons-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_consume(cx)));
                let clear = forms::btn("cons-clear", "清空", Some("eraser"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.clear_consume(cx)));
                let start = forms::btn(
                    "cons-toggle",
                    if running { "停止订阅" } else { "开始订阅" },
                    Some(if running { "square" } else { "inbox" }),
                    if running {
                        forms::Tone::Danger
                    } else {
                        forms::Tone::Primary
                    },
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if this.consume.running() {
                        this.stop_consume(cx);
                    } else {
                        let _ = this.start_consume(cx);
                    }
                }));
                trailing = trailing.child(save).child(clear).child(start);
            }
            Page::Probe => {
                let running = self.probe.running;
                let save = forms::btn("probe-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_probe(cx)));
                let run = forms::btn(
                    "probe-run",
                    if running { "探测中…" } else { "开始探测" },
                    Some(if running { "loader" } else { "search" }),
                    forms::Tone::Primary,
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| this.start_probe(cx)));
                trailing = trailing.child(save).child(run);
            }
            Page::Certs => {
                let busy = self.certs.busy;
                let save = forms::btn("cert-save", "保存配置", Some("save"), forms::Tone::Ghost, s)
                    .on_click(cx.listener(|this, _, _, cx| this.save_certs_config(cx)));
                let gen = forms::btn(
                    "cert-gen",
                    if busy { "生成中…" } else { "生成并入库" },
                    Some(if busy { "loader" } else { "shield-check" }),
                    forms::Tone::Primary,
                    s,
                )
                .on_click(cx.listener(|this, _, _, cx| this.generate_cert(cx)));
                trailing = trailing.child(save).child(gen);
            }
            _ => {}
        }
        div()
            .relative()
            .flex_none()
            .flex()
            .flex_col()
            .pl(px(PAGE_BAR_PL))
            .pr(px(PAGE_BAR_PR))
            .pb(px(PAGE_BAR_PB))
            .child(
                div()
                    .flex()
                    .items_start()
                    .child(title)
                    .child(stretch)
                    .child(trailing),
            )
    }

    // —— 状态栏 ——

    /// 当前页是否有任务在跑（状态栏徽标用）
    fn page_running(&self) -> bool {
        match self.page {
            Page::Syslog => self.running(),
            Page::Agent => self.agent.running(),
            Page::Trap => self.trap.running(),
            Page::Kafka => self.kafka.running(),
            Page::Consume => self.consume.running(),
            Page::Probe => self.probe.running,
            Page::Certs => self.certs.busy,
            _ => false,
        }
    }

    /// 浮动提示条：保存结果 / 参数校验 / 配置读取失败（到期由渲染逻辑自动清掉）
    pub fn toast_layer(
        &self,
        s: &Look,
        toast: Option<(bool, String, String, f32, f32)>,
    ) -> AnyElement {
        let Some((ok, title, text, alpha, dy)) = toast else {
            return div().into_any_element();
        };
        let color = if ok { s.network } else { s.danger };
        div()
            .absolute()
            .top(px(TOOLBAR_HEIGHT + PAGE_BAR_ROW + PAGE_BAR_PB + 10.0 + dy))
            .left(px(0.0))
            .right(px(0.0))
            .flex()
            .justify_center()
            .opacity(alpha.clamp(0.0, 1.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .min_h(px(36.0))
                    .max_w(px(640.0))
                    .py(px(7.0))
                    .px(px(14.0))
                    .rounded(px(RADIUS))
                    .border_1()
                    .border_color(color.opacity(0.55))
                    .bg(s.raised)
                    .text_size(px(13.0))
                    .text_color(s.ink)
                    .child(icon(if ok { "circle-check" } else { "circle-x" }, color, 18.0))
                    .child(
                        div()
                            .flex_none()
                            .font_weight(LABEL_WEIGHT)
                            .text_color(color)
                            .child(SharedString::from(title)),
                    )
                    .child(div().min_w(px(0.0)).child(text)),
            )
            .into_any_element()
    }

    pub fn status_bar(&self, s: &Look) -> impl IntoElement {
        let running = self.page_running();
        let figures = self.page_figures();
        let mut row = div()
            .flex()
            .flex_row()
            .items_center()
            .flex_1()
            .min_w(px(0.0))
            .overflow_hidden();
        for (index, (label, value)) in figures.iter().enumerate() {
            let mut figure = div().flex().flex_row().items_center().gap(px(4.0));
            if index > 0 {
                figure = figure.pl(px(20.0));
            }
            row = row.child(
                figure
                    .child(div().text_color(s.ink3).child(*label))
                    .child(div().text_color(s.ink2).child(value.clone())),
            );
        }
        let (status_text, status_color) = if running {
            ("运行中", s.network)
        } else {
            ("空闲", s.ink3)
        };
        div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(STATUS_HEIGHT))
            .flex_none()
            .px(px(STATUS_PX))
            .gap(px(20.0))
            .text_size(px(12.0))
            .text_color(s.ink3)
            .whitespace_nowrap()
            .font_features(tabular())
            // 版本徽标
            .child(
                div()
                    .flex()
                    .items_center()
                    .h(px(20.0))
                    .px(px(8.0))
                    .border_1()
                    .border_color(s.stroke)
                    .rounded_full()
                    .text_color(s.ink2)
                    .hover(move |d| d.bg(s.hover).text_color(s.ink))
                    .child(format!("v{}", changelog::VERSION)),
            )
            .child(row)
            // 状态徽标
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .h(px(20.0))
                    .px(px(8.0))
                    .border_1()
                    .border_color(status_color.opacity(0.4))
                    .rounded_full()
                    .text_color(status_color)
                    .child(icon("activity", status_color, 12.0))
                    .child(status_text),
            )
    }
}
