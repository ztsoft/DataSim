//! Argus 视觉规格。
//!
//! 全部取自 Ray-lea/Argus 的 `resources/theme.json` 与
//! `src-gpui/src/frontend/theme.rs`：只搬「规格」，不搬代码。
//! 颜色、尺寸、圆角、字号、动效曲线与时长逐项对齐，
//! 使 DataSim 与 Argus 放在一起时观感一致。

use gpui_kit::*;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// 版式（theme.json → layout）
// ---------------------------------------------------------------------------

/// 界面基准字号
pub const FONT_SIZE: f32 = 13.0;
/// 继承行高（1.4 倍字号）
pub const LINE_HEIGHT: f32 = 1.4;

/// 标题行高度
pub const TOOLBAR_HEIGHT: f32 = 48.0;
/// 系统标题栏按钮：46 × 32，贴窗口右上角
pub const CAPTION_W: f32 = 46.0;
pub const CAPTION_H: f32 = 32.0;
/// 工具按钮 / 输入框高度
pub const CONTROL_H: f32 = 32.0;

/// 侧栏展开宽度与折叠轨道宽度
pub const NAV_WIDTH: f32 = 184.0;
pub const NAV_RAIL: f32 = 48.0;
/// 侧栏左右内缩
pub const NAV_INSET: f32 = 4.0;
/// 侧栏条目高度与间距
pub const NAV_ENTRY_H: f32 = 36.0;
pub const NAV_GAP: f32 = 4.0;
/// 选中指示条：3 × 16，圆角 2
pub const NAV_MARK_W: f32 = 3.0;
pub const NAV_MARK_H: f32 = 16.0;

/// 页头（page bar）：标题行 32 + 与内容的间距 6
pub const PAGE_BAR_ROW: f32 = 32.0;
pub const PAGE_BAR_PB: f32 = 6.0;
pub const PAGE_BAR_PL: f32 = 16.0;
pub const PAGE_BAR_PR: f32 = 12.0;
pub const PAGE_TITLE_SIZE: f32 = 20.0;

/// 指标带
pub const VITALS_HEIGHT: f32 = 128.0;
/// 指标带与其下内容的间距
pub const VITALS_GAP: f32 = 10.0;
/// 页面内容左右边距
pub const PAGE_PX: f32 = 12.0;
/// 指标卡内边距
pub const VITALS_PT: f32 = 11.0;
pub const VITALS_PX: f32 = 16.0;
/// 曲线底边留白
pub const VITALS_BASELINE: f32 = 8.0;
/// 大数值字号上限与单位字号
pub const FIGURE_SIZE: f32 = 34.0;
pub const UNIT_SIZE: f32 = 15.0;

/// 卡片圆角与控件圆角
pub const RADIUS: f32 = 8.0;
pub const RADIUS_SM: f32 = 4.0;

/// 表格：行高 30、单元格内边距 10
pub const ROW_HEIGHT: f32 = 30.0;
#[allow(dead_code)]
pub const CELL_PADDING: f32 = 10.0;
pub const TABLE_HEADER_H: f32 = 32.0;

/// 状态栏
pub const STATUS_HEIGHT: f32 = 32.0;
pub const STATUS_PX: f32 = 16.0;

/// 搜索框：窗口宽度的 30%，最宽 480
pub const SEARCH_WIDTH: f32 = 480.0;
pub const SEARCH_SHARE: f32 = 0.3;

// ---------------------------------------------------------------------------
// 字体（theme.json → fonts）
// ---------------------------------------------------------------------------

pub const SANS: &str = "Segoe UI Variable Text";
pub const DISPLAY: &str = "Segoe UI Variable Display";
pub const MONO: &str = "Cascadia Mono";

/// 名称、标题、导航的强调字重（Segoe UI Variable 的 500）
pub const LABEL_WEIGHT: FontWeight = FontWeight::MEDIUM;

/// 等宽数字：读数变化时列宽不动
pub fn tabular() -> FontFeatures {
    static FEATURES: std::sync::OnceLock<FontFeatures> = std::sync::OnceLock::new();
    FEATURES
        .get_or_init(|| FontFeatures(Arc::new(vec![("tnum".into(), 1)])))
        .clone()
}

// ---------------------------------------------------------------------------
// 颜色
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Look {
    pub dark: bool,
    /// 主文字
    pub ink: Rgba,
    /// 次级文字
    pub ink2: Rgba,
    /// 弱文字
    pub ink3: Rgba,
    /// 窗口底色
    pub bg: Rgba,
    /// 卡片底（很淡的一层）
    pub layer: Rgba,
    /// 强调一档的卡片底
    pub layer_strong: Rgba,
    /// 卡片内的图表底（不透明）
    pub chart_surface: Rgba,
    /// 1px 描边
    pub stroke: Rgba,
    pub stroke_strong: Rgba,
    /// 控件面（按钮、输入框）
    pub control: Rgba,
    pub control_hover: Rgba,
    pub control_checked: Rgba,
    /// 叠在 1px 描边上的「更重的底边」
    pub control_edge: Rgba,
    /// 控件面叠在卡片上的不透明等价色
    pub face: Rgba,
    /// 卡片上再抬一层的表面，不透明
    pub raised: Rgba,
    /// hover 蒙层
    pub hover: Rgba,
    pub hover_strong: Rgba,
    pub press: Rgba,
    pub accent: Rgba,
    pub on_accent: Rgba,
    pub danger: Rgba,
    pub on_danger: Rgba,
    /// 浮层、遮罩、提示
    pub flyout: Rgba,
    pub scrim: Rgba,
    pub tip: Rgba,
    /// 缺图标时的替身字形
    pub glyph: Rgba,
    pub scroll_thumb: Rgba,
    pub scroll_thumb_hover: Rgba,
    pub monitor_floor: Rgba,

    pub cpu: Rgba,
    pub cpu_e: Rgba,
    pub cpu_lp: Rgba,
    pub memory: Rgba,
    pub io: Rgba,
    pub network: Rgba,
    pub gpu: Rgba,
    pub npu: Rgba,
    pub battery: Rgba,
    pub temperature: Rgba,
    pub heat: Rgba,
    pub group_apps: Rgba,
    pub group_background: Rgba,
    pub group_windows: Rgba,
}

fn hex(v: u32) -> Rgba {
    rgb(v)
}

fn alpha(v: u32, a: f32) -> Rgba {
    rgb(v).opacity(a)
}

/// `over` 叠在不透明的 `base` 上（预乘 sRGB），结果不透明
fn blend(base: Rgba, over: Rgba) -> Rgba {
    Rgba {
        r: base.r * (1.0 - over.a) + over.r * over.a,
        g: base.g * (1.0 - over.a) + over.g * over.a,
        b: base.b * (1.0 - over.a) + over.b * over.a,
        a: 1.0,
    }
}

/// `name` 叠在卡片（`layer`）上、再叠在窗口上，合成一个不透明色
fn on_card(bg: Rgba, layer: Rgba, name: Rgba) -> Rgba {
    blend(blend(bg, layer), name)
}

/// 叠在 `under` 上得到 `over` 的余量色：两者是同色的不同强度（白或黑）
fn remainder(under: Rgba, over: Rgba) -> Rgba {
    Rgba {
        a: 1.0 - (1.0 - over.a) / (1.0 - under.a),
        ..over
    }
}

impl Look {
    pub fn of(dark: bool) -> Self {
        let (bg, layer, layer_strong, stroke, stroke_strong, control, control_hover, control_checked) =
            if dark {
                (
                    hex(0x202020),
                    alpha(0xffffff, 0.035),
                    alpha(0xffffff, 0.06),
                    alpha(0xffffff, 0.07),
                    alpha(0xffffff, 0.12),
                    alpha(0xffffff, 0.06),
                    alpha(0xffffff, 0.085),
                    alpha(0xffffff, 0.12),
                )
            } else {
                (
                    hex(0xf3f3f3),
                    alpha(0xffffff, 0.5),
                    alpha(0xffffff, 0.78),
                    alpha(0x000000, 0.075),
                    alpha(0x000000, 0.14),
                    alpha(0xffffff, 0.72),
                    alpha(0xfafafa, 0.55),
                    hex(0xffffff),
                )
            };
        Self {
            dark,
            ink: if dark { hex(0xf1f2f6) } else { hex(0x1b1c22) },
            ink2: if dark { hex(0xa9adbb) } else { hex(0x5b5f6d) },
            ink3: if dark { hex(0x6f7384) } else { hex(0x8e92a0) },
            bg,
            layer,
            layer_strong,
            chart_surface: blend(bg, layer),
            stroke,
            stroke_strong,
            control,
            control_hover,
            control_checked,
            control_edge: remainder(stroke, stroke_strong),
            face: on_card(bg, layer, control),
            raised: on_card(bg, layer, layer_strong),
            hover: if dark {
                alpha(0xffffff, 0.045)
            } else {
                alpha(0x000000, 0.04)
            },
            hover_strong: if dark {
                alpha(0xffffff, 0.08)
            } else {
                alpha(0x000000, 0.06)
            },
            press: if dark {
                alpha(0xffffff, 0.03)
            } else {
                alpha(0x000000, 0.07)
            },
            accent: if dark { hex(0x4cc2ff) } else { hex(0x0067c0) },
            on_accent: if dark { hex(0x00213b) } else { hex(0xffffff) },
            danger: if dark { hex(0xff6a5c) } else { hex(0xc42b1c) },
            on_danger: if dark { hex(0x2a0400) } else { hex(0xffffff) },
            flyout: if dark {
                Rgba {
                    r: 40.0 / 255.0,
                    g: 41.0 / 255.0,
                    b: 48.0 / 255.0,
                    a: 0.92,
                }
            } else {
                Rgba {
                    r: 250.0 / 255.0,
                    g: 250.0 / 255.0,
                    b: 252.0 / 255.0,
                    a: 0.9,
                }
            },
            scrim: if dark {
                alpha(0x000000, 0.45)
            } else {
                alpha(0x000000, 0.28)
            },
            tip: if dark {
                Rgba {
                    r: 44.0 / 255.0,
                    g: 45.0 / 255.0,
                    b: 52.0 / 255.0,
                    a: 0.96,
                }
            } else {
                Rgba {
                    r: 252.0 / 255.0,
                    g: 252.0 / 255.0,
                    b: 253.0 / 255.0,
                    a: 0.96,
                }
            },
            glyph: if dark {
                alpha(0xffffff, 0.42)
            } else {
                alpha(0x000000, 0.38)
            },
            scroll_thumb: if dark {
                alpha(0xffffff, 0.2)
            } else {
                alpha(0x000000, 0.22)
            },
            scroll_thumb_hover: if dark {
                alpha(0xffffff, 0.34)
            } else {
                alpha(0x000000, 0.38)
            },
            monitor_floor: if dark { hex(0x1d1e21) } else { hex(0xececef) },

            cpu: if dark { hex(0x46cff4) } else { hex(0x0a8bbd) },
            cpu_e: if dark { hex(0x8eb2ff) } else { hex(0x3a6fd6) },
            cpu_lp: if dark { hex(0x93dd8f) } else { hex(0x3d9140) },
            memory: if dark { hex(0x9b8cff) } else { hex(0x6a52ec) },
            io: if dark { hex(0xf4b446) } else { hex(0xc27a00) },
            network: if dark { hex(0x4fd18b) } else { hex(0x1f9d55) },
            gpu: if dark { hex(0xff7aa8) } else { hex(0xd6336c) },
            npu: if dark { hex(0x8eb2ff) } else { hex(0x3a6fd6) },
            battery: if dark { hex(0xb6dc4b) } else { hex(0x6b8e00) },
            temperature: if dark { hex(0xff8b66) } else { hex(0xcf4f26) },
            heat: if dark {
                Rgba {
                    r: 244.0 / 255.0,
                    g: 170.0 / 255.0,
                    b: 60.0 / 255.0,
                    a: 1.0,
                }
            } else {
                Rgba {
                    r: 240.0 / 255.0,
                    g: 160.0 / 255.0,
                    b: 30.0 / 255.0,
                    a: 1.0,
                }
            },
            group_apps: if dark { hex(0x4cc2ff) } else { hex(0x0067c0) },
            group_background: if dark { hex(0xf28cb8) } else { hex(0xc2407a) },
            group_windows: if dark { hex(0x9aabbf) } else { hex(0x5c6e82) },
        }
    }
}

/// CSS 的 `color-mix`：预乘 sRGB 混色，alpha 一并过渡
pub fn mix(from: Rgba, to: Rgba, t: f32) -> Rgba {
    let t = t.clamp(0.0, 1.0);
    let alpha = from.a + (to.a - from.a) * t;
    if alpha <= 0.0 {
        return Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.0,
        };
    }
    let channel = |x: f32, y: f32| (x * from.a + (y * to.a - x * from.a) * t) / alpha;
    Rgba {
        r: channel(from.r, to.r),
        g: channel(from.g, to.g),
        b: channel(from.b, to.b),
        a: alpha,
    }
}

// ---------------------------------------------------------------------------
// 动效（Fluent 曲线，取自 Argus `frontend/theme.rs`）
// ---------------------------------------------------------------------------

/// 常规过渡 167ms
pub const T_MED_MS: f32 = 167.0;
/// 慢速过渡 250ms（指示条、指标带折叠、分段选择滑动）
pub const T_SLOW_MS: f32 = 250.0;
/// 页面切换入场时长
pub const PAGE_ENTER_MS: f32 = 250.0;
/// 页面入场位移（侧栏在侧时纵向）
pub const PAGE_SHIFT: f32 = 24.0;

/// CSS cubic-bezier 在 t 处的取值（二分求 x(s)=t）
pub fn bezier(x1: f32, y1: f32, x2: f32, y2: f32, t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    let curve = |a: f32, b: f32, s: f32| {
        let u = 1.0 - s;
        3.0 * u * u * s * a + 3.0 * u * s * s * b + s * s * s
    };
    let (mut low, mut high) = (0.0_f32, 1.0_f32);
    for _ in 0..24 {
        let mid = (low + high) / 2.0;
        if curve(x1, x2, mid) < t {
            low = mid;
        } else {
            high = mid;
        }
    }
    curve(y1, y2, (low + high) / 2.0)
}

/// Fluent 减速出场曲线
#[allow(dead_code)]
pub fn ease_out(t: f32) -> f32 {
    bezier(0.1, 0.9, 0.2, 1.0, t)
}

/// 页面入场：只滑入不淡入（ease-out cubic）
pub fn ease_enter(t: f32) -> f32 {
    bezier(0.33, 1.0, 0.68, 1.0, t)
}

/// Fluent 加速退场曲线
#[allow(dead_code)]
pub fn ease_in(t: f32) -> f32 {
    bezier(0.7, 0.0, 1.0, 0.5, t)
}

/// Fluent 位移曲线：两者之间移动
pub fn ease_move(t: f32) -> f32 {
    bezier(0.33, 0.0, 0.1, 1.0, t)
}

/// 指标卡的一格：标签、标尺、值、单位、副信息、趋势、颜色
pub struct Vital {
    pub label: &'static str,
    /// 标尺上限的标签（右上角）
    pub scale: String,
    pub value: String,
    pub unit: String,
    pub detail: String,
    pub color: Rgba,
    pub trend: Vec<f32>,
    /// 标尺上限，曲线按它归一
    pub max: f32,
}
