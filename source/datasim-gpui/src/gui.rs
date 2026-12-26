
//! DataSim · GPUI 界面（`gui` 模块：原 `main.rs` 全部内容，入口为 `gui::run()`）。
//!
//! 版式与视觉规格对齐 Ray-lea/Argus（gpui-kit 项目）：
//! 工具栏 48 → 主体[侧栏 184/48 + (页头 38 + 内容 + 状态栏 32)]，
//! Syslog 页内容顶部是指标带（128 + 10），下面是参数卡片。
//! 颜色、尺寸、字体与动效曲线见 `style.rs`（取自 Argus 的 theme.json 与 theme.rs）。



use crate::core::logbus::{bus, Level};
use crate::core::stats::StatsSnapshot;
use gpui_kit::component::input::InputState;
use gpui_kit::component::{ActiveTheme, Theme, ThemeMode};
use gpui_kit::*;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};
use crate::style::*;
use crate::engine::SyslogState;

// ---------------------------------------------------------------------------
// 页面
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogFilter {
    All,
    Warn,
    Error,
}

impl LogFilter {
    pub fn keeps(self, level: Level) -> bool {
        match self {
            LogFilter::All => true,
            LogFilter::Warn => matches!(level, Level::Warn | Level::Error),
            LogFilter::Error => matches!(level, Level::Error),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Syslog,
    Agent,
    SnmpGet,
    Probe,
    Trap,
    Kafka,
    Consume,
    Logs,
    Certs,
    AiAccess,
    Help,
    Changelog,
}

impl Page {
    /// 侧栏上半部分（算法探测放在最后一项）
    pub const NAV_MAIN: [Page; 7] = [
        Page::Syslog,
        Page::Agent,
        Page::SnmpGet,
        Page::Trap,
        Page::Kafka,
        Page::Consume,
        Page::Probe,
    ];
    /// 侧栏底部：与主导航分开（运行日志归到工具组）
    pub const NAV_BOTTOM: [Page; 5] = [
        Page::Certs,
        Page::Logs,
        Page::AiAccess,
        Page::Help,
        Page::Changelog,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Page::Syslog => "Syslog 发送",
            Page::Agent => "SNMP Agent",
            Page::SnmpGet => "SNMP 查询",
            Page::Probe => "算法探测",
            Page::Trap => "SNMP Trap",
            Page::Kafka => "Kafka 生产",
            Page::Consume => "Kafka 订阅",
            Page::Logs => "运行日志",
            Page::Certs => "证书管理",
            Page::AiAccess => "AI 访问",
            Page::Help => "使用说明",
            Page::Changelog => "更新记录",
        }
    }

    /// Lucide 图标名（`assets/icons/<name>.svg`）
    pub fn glyph(self) -> &'static str {
        match self {
            Page::Syslog => "send",
            Page::Agent => "server",
            Page::SnmpGet => "radar",
            Page::Probe => "shield-check",
            Page::Trap => "bell-ring",
            Page::Kafka => "database",
            Page::Consume => "inbox",
            Page::Logs => "scroll-text",
            Page::Certs => "shield-check",
            Page::AiAccess => "bot",
            Page::Help => "circle-question-mark",
            Page::Changelog => "git-branch",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}


// ---------------------------------------------------------------------------
// 状态
// ---------------------------------------------------------------------------


/// 侧栏选中指示条的滑动
pub struct Mark {
    pub selected: usize,
    pub from: f32,
    pub to: f32,
    pub start: Instant,
}

/// 每 500ms 采集一次的各页统计
#[derive(Default)]
pub struct SnapCache {
    pub syslog: StatsSnapshot,
    pub agent: StatsSnapshot,
    pub trap: StatsSnapshot,
    pub kafka: StatsSnapshot,
}

/// 约 2 秒滑动窗口的速率。
///
/// `Stats::instant_eps` 按两次调用的时间差算，若每帧都读会得到 0 或翻倍；
/// 这里用最近 5 次采样（≈2 秒）的增量做平均，低频（1 条/秒）也稳定。
#[derive(Default)]
pub struct RateWindow {
    hist: Vec<(Instant, u64)>,
}

impl RateWindow {
    fn update(&mut self, sent: u64) -> f64 {
        let now = Instant::now();
        self.hist.push((now, sent));
        if self.hist.len() > 5 {
            self.hist.remove(0);
        }
        let (t0, s0) = self.hist[0];
        let dt = now.duration_since(t0).as_secs_f64();
        if dt < 0.2 {
            return 0.0;
        }
        sent.saturating_sub(s0) as f64 / dt
    }
}

/// 分段选择器药丸的滑动
pub struct Seg {
    pub selected: usize,
    pub from: Option<(f32, f32)>,
    pub to: Option<(f32, f32)>,
    pub start: Instant,
}

/// 趋势曲线保留的采样数（Argus `chartSamples`）
const SAMPLES: usize = 60;
/// 采样周期
const TICK_MS: u64 = 500;
/// 保存提示的停留时长
const TOAST_MS: u64 = 3000;
/// 浮动提示入场淡入时长（毫秒）
const TOAST_FADE_IN_MS: f32 = 160.0;
/// 浮动提示退场淡出时长（毫秒）
const TOAST_FADE_OUT_MS: f32 = 260.0;

/// 浮动提示（保存结果 / 参数校验 / 配置读取失败等，到期自动消失）
pub struct Toast {
    pub ok: bool,
    pub title: String,
    pub text: String,
    /// 出现时刻，用于淡入
    pub start: Instant,
    /// 消失时刻，用于淡出与到期清理
    pub until: Instant,
}

pub struct App {
    pub page: Page,
    /// 运行态内核（syslog / agent / snmp_get / probe / trap / kafka / consume / certs / ai）
    pub engine: crate::engine::Engine,
    /// 保存配置的浮动提示（成功/失败）
    pub toast: Option<Toast>,
    /// 业务页文本框的同步登记表
    pub fields: crate::state::Fields,
    pub nav_expanded: bool,
    /// 侧栏展开时刻：名称随之淡入
    pub nav_opened: Option<Instant>,
    pub mark: Mark,
    pub seg: Seg,
    /// 分段选择器各项与轨道的位置（上一帧测得）
    pub seg_anchors: Rc<RefCell<HashMap<usize, Bounds<Pixels>>>>,
    pub log_filter: LogFilter,
    pub selected_log: Option<String>,
    pub query: String,
    pub search: Entity<InputState>,
    pub focus: FocusHandle,
    /// 五条趋势：已发送、速率、失败、流量、运行时长
    pub trends: [Vec<f32>; 5],
    /// 每 500ms 采样一次的统计快照（渲染只读缓存，避免瞬时速率被重复计算成 0）
    pub cache: SnapCache,
    /// 各页速率平滑窗口：syslog / agent / trap / kafka
    pub rates: [RateWindow; 4],
    prev: StatsSnapshot,
    /// 页面切换的入场起点与方向（Fluent 只滑入不淡入）
    page_enter: Option<(Instant, f32)>,
    pub root_w: f32,
    pub root_h: f32,
    /// 实时预览上次刷新时刻（Syslog / Kafka 页每秒自动重算一次）
    preview_refresh: Option<Instant>,
}

impl App {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        // 运行日志落盘（exe 同级 logs/runtime.log）：运行日志页之外，MCP 的 list_logs 也读它
        crate::core::logbus::bus().attach_file();
        // 启动页：`--page <名字>` 优先，其次环境变量 DATASIM_PAGE（截图回归用）
        let page_arg = {
            let mut args = std::env::args().skip(1);
            let mut found = None;
            while let Some(a) = args.next() {
                if a == "--page" {
                    found = args.next();
                    break;
                }
            }
            found
        };
        let page_env = page_arg
            .or_else(|| std::env::var("DATASIM_PAGE").ok())
            .unwrap_or_default();
        let page = match page_env.trim() {
            "logs" => Page::Logs,
            "agent" => Page::Agent,
            "snmpget" => Page::SnmpGet,
            "probe" => Page::Probe,
            "trap" => Page::Trap,
            "kafka" => Page::Kafka,
            "consume" => Page::Consume,
            "certs" => Page::Certs,
            "ai" | "aiaccess" => Page::AiAccess,
            "help" => Page::Help,
            "changelog" => Page::Changelog,
            _ => Page::Syslog,
        };
        record_startup(&SyslogState::default());
        // 「AI 访问 → 启动时默认开启」：开启时每次启动自动把 AI 访问置为开启并落盘
        if crate::core::settings::apply_ai_access_default() {
            crate::core::logbus::bus().push(
                Level::Ok,
                "配置",
                "AI 访问已按「启动时默认开启」自动开启（settings.json）",
            );
        }
        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder("搜索日志、来源或消息")
        });
        let mut app = Self {
            page,
            engine: crate::engine::Engine::new(),
            toast: None,
            fields: crate::state::Fields::default(),
            nav_expanded: true,
            nav_opened: None,
            mark: Mark {
                selected: usize::MAX,
                from: 0.0,
                to: 0.0,
                start: Instant::now(),
            },
            seg: Seg {
                selected: 0,
                from: None,
                to: None,
                start: Instant::now(),
            },
            seg_anchors: Rc::new(RefCell::new(HashMap::new())),
            log_filter: LogFilter::All,
            selected_log: None,
            query: String::new(),
            search,
            focus: cx.focus_handle(),
            trends: std::array::from_fn(|_| vec![0.0; SAMPLES]),
            cache: SnapCache::default(),
            rates: Default::default(),
            prev: StatsSnapshot::default(),
            page_enter: Some((Instant::now(), 1.0)),
            root_w: 0.0,
            root_h: 0.0,
            preview_refresh: None,
        };
        // 搜索框内容变化：过滤日志，非日志页则切过去
        cx.observe(&app.search, |this, state, cx| {
            this.query = state.read(cx).value().to_string();
            if !this.query.trim().is_empty() && this.page != Page::Logs {
                this.page = Page::Logs;
                this.page_enter = None;
            }
            cx.notify();
        })
        .detach();
        // 回归自测入口：命令行 `--autotest-dialog`（或 `DATASIM_AUTOTEST=dialog`）
        // 时启动后自动弹一次文件对话框。用来验证「弹窗 → 取消 → 进程存活」：
        // panic=abort 下如果崩溃会直接退出，与手动点「选择文件…」走同一段代码。
        let autotest = std::env::args().any(|a| a == "--autotest-dialog")
            || std::env::var("DATASIM_AUTOTEST").as_deref() == Ok("dialog");
        if autotest {
            cx.spawn(async move |this, cx| {
                cx.background_executor()
                    .timer(Duration::from_millis(1500))
                    .await;
                let _ = std::fs::write(
                    crate::core::util::log_path("selftest.log"),
                    "spawn reached, opening dialog...\n",
                );
                let picked = rfd::AsyncFileDialog::new()
                    .add_filter("日志文件", &["log", "txt"])
                    .pick_file()
                    .await;
                let path = picked.map(|f| f.path().display().to_string());
                let _ = std::fs::write(
                    crate::core::util::log_path("selftest.log"),
                    format!("spawn reached, picker returned: {path:?}\n"),
                );
                if let Some(p) = path {
                    this.update(cx, |app, cx| {
                        app.syslog.cfg.log_file = Some(p);
                        cx.notify();
                    })
                    .ok();
                }
            })
            .detach();
        }
        // 每 500ms 采样一次，指标与日志跟着动。
        // 注意：`this.update()` 内部是 RefCell::borrow_mut，若此刻 GPUI 正在处理输入事件
        // （window.rs 的 on_input → dispatch_event 持有 App 借用），就会 panic；
        // 拖动窗口边缘连续触发 resize 时命中概率很高，之前直接崩退。
        // 这里用 catch_unwind 兜住：借用冲突只丢一拍，不终止进程。
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(TICK_MS))
                .await;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                this.update(cx, |app, cx| {
                    app.sample(cx);
                    cx.notify();
                })
            }));
            match outcome {
                Ok(Ok(())) => {}
                // 实体已释放，退出循环
                Ok(Err(_)) => break,
                // 借用冲突：跳过这一拍，下一拍再试
                Err(_) => continue,
            }
        })
        .detach();
        // 启动阶段读配置失败（损坏 JSON 等）立刻弹红色提示；运行期间的新错误由 sample 兜住
        app.surface_load_errors();
        app
    }

    /// 采样：累计值与每周期增量各进一条趋势
    fn sample(&mut self, cx: &mut Context<Self>) {
        let snap = self.raw_snapshot();
        // 各页统计只在这里取一次，渲染阶段读缓存：
        // Stats 的瞬时速率按两次调用的时间差计算，同一帧内多次调用会得到 0
        let mut s = snap.clone();
        s.instant_eps = self.rates[0].update(s.sent);
        self.cache.syslog = s.clone();
        let mut a = self.agent.snapshot();
        a.instant_eps = self.rates[1].update(a.sent);
        self.cache.agent = a;
        let mut t = self.trap.snapshot();
        t.instant_eps = self.rates[2].update(t.sent);
        self.cache.trap = t;
        let mut k = self.kafka.snapshot();
        k.instant_eps = self.rates[3].update(k.sent);
        self.cache.kafka = k;
        let snap = s;
        let failed = snap.failed.saturating_sub(self.prev.failed) as f32;
        let bytes = snap.bytes.saturating_sub(self.prev.bytes) as f32;
        let values = [
            snap.sent as f32,
            snap.instant_eps as f32,
            failed,
            bytes,
            snap.elapsed_secs as f32,
        ];
        for (series, value) in values.into_iter().enumerate() {
            let trend = &mut self.trends[series];
            trend.push(value);
            if trend.len() > SAMPLES {
                trend.remove(0);
            }
        }
        self.prev = snap;
        self.poll_pages(cx);
        // MCP：执行界面命令、把访问记录灌进运行日志
        self.poll_mcp_host(cx);
        // 运行快照（runtime_status.json / 订阅快照）已由 poll_pages → Engine::tick 内节流落盘
        // 实时预览自动刷新：Syslog / Kafka 页每秒重算一次（文件模式会重新读取文件最新内容）
        if matches!(self.page, Page::Syslog | Page::Kafka) {
            let due = self
                .preview_refresh
                .map_or(true, |t| t.elapsed() >= Duration::from_millis(1000));
            if due {
                match self.page {
                    Page::Syslog => {
                        let text = crate::page_syslog::make_preview(&self.syslog.cfg);
                        self.syslog.preview = text;
                    }
                    Page::Kafka => {
                        let text = crate::page_kafka::make_preview(&self.kafka.cfg);
                        self.kafka.preview = text;
                    }
                    _ => {}
                }
                self.preview_refresh = Some(Instant::now());
            }
        }
        // 运行期间出现的配置读取失败也弹出来（正常情况下这里为空）
        self.surface_load_errors();
    }


    /// 切页：从新页的方向滑入
    pub fn goto(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.page != page {
            let direction = (page.index() as f32 - self.page.index() as f32).signum();
            self.page = page;
            self.page_enter = Some((Instant::now(), direction));
            // 注意：这里不能调用 window.request_animation_frame() —— 它内部会取
            // window.current_view()，而该方法断言只能在 request_layout/prepaint/paint
            // 阶段调用；点击回调不在这些阶段，会直接 panic。下一帧由 render 里的
            // 动画分支自行请求。
            let _ = window;
        }
        cx.notify();
    }


    /// 保存配置后的浮动提示：成功/失败 + 说明，3 秒后自动消失。
    pub fn toast_save(&mut self, ok: bool, text: impl Into<String>, cx: &mut Context<Self>) {
        let title = if ok { "保存成功" } else { "保存失败" };
        self.toast_custom(ok, title, text, TOAST_MS, cx);
    }

    /// 自定义标题与停留时长的浮动提示（参数校验、配置读取失败等共用）
    pub fn toast_custom(
        &mut self,
        ok: bool,
        title: &str,
        text: impl Into<String>,
        hold_ms: u64,
        cx: &mut Context<Self>,
    ) {
        let now = Instant::now();
        self.toast = Some(Toast {
            ok,
            title: title.to_string(),
            text: text.into(),
            start: now,
            until: now + Duration::from_millis(hold_ms),
        });
        cx.notify();
    }

    /// 把启动/运行期间读配置失败的原因弹成红色提示（停留 10 秒，同时已写入运行日志）
    fn surface_load_errors(&mut self) {
        let errs = crate::core::config::take_load_errors();
        if errs.is_empty() {
            return;
        }
        let text = if errs.len() == 1 {
            errs[0].clone()
        } else {
            format!(
                "{}（另有 {} 份配置读取失败，详见运行日志）",
                errs[0],
                errs.len() - 1
            )
        };
        let now = Instant::now();
        self.toast = Some(Toast {
            ok: false,
            title: "配置读取失败".into(),
            text,
            start: now,
            until: now + Duration::from_secs(10),
        });
    }


    /// 渲染阶段使用的快照（每 500ms 刷新一次）
    pub fn snapshot(&self) -> crate::core::stats::StatsSnapshot {
        self.cache.syslog.clone()
    }


    fn page_content(
        &mut self,
        s: &Look,
        page_width: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match self.page {
            Page::Syslog => self.syslog_page(s, page_width, window, cx),
            Page::Logs => self.logs_page(s, cx).into_any_element(),
            Page::Changelog => self.changelog_page(s).into_any_element(),
            Page::Help => self.help_page(s).into_any_element(),
            Page::Agent => self.agent_page(s, window, cx),
            Page::SnmpGet => self.snmp_get_page(s, window, cx),
            Page::Probe => self.probe_page(s, window, cx),
            Page::Trap => self.trap_page(s, window, cx),
            Page::Kafka => self.kafka_page(s, window, cx),
            Page::Consume => self.consume_page(s, window, cx),
            Page::Certs => self.certs_page(s, window, cx),
            Page::AiAccess => self.ai_access_page(s, window, cx),
        }
    }
}

// ---------------------------------------------------------------------------
// App → Engine 委托
//
// 全部运行态字段与逻辑都在 crate::engine::Engine。App 通过 Deref/DerefMut 把字段访问
// （self.syslog / self.certs / self.agent …）与只读方法调用（self.validate_agent() /
// self.running()）原样转发给 Engine，界面代码无需逐处改成 self.engine.xxx。
// ---------------------------------------------------------------------------

impl std::ops::Deref for App {
    type Target = crate::engine::Engine;
    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl std::ops::DerefMut for App {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.engine
    }
}

// ---------------------------------------------------------------------------
// 运行态内核 → 界面薄壳
//
// 运行态逻辑已全部迁到 crate::engine::Engine（impl Engine）。下面这些方法只做三件事：
// 调 Engine 对应方法 → 把 Engine 排队的提示落成浮动提示 → 请求重绘。
// 无头版（Linux CLI / MCP / daemon）不经这里，直接调 Engine。
// ---------------------------------------------------------------------------

impl App {
    /// 把 Engine 排队的提示（原 toast_save / toast_custom）转成本窗口的浮动提示
    fn drain_engine_toasts(&mut self, cx: &mut Context<Self>) {
        let drained: Vec<crate::engine::EngineToast> = std::mem::take(&mut self.engine.toasts);
        for t in drained {
            let now = Instant::now();
            self.toast = Some(Toast {
                ok: t.ok,
                title: t.title,
                text: t.text,
                start: now,
                until: now + Duration::from_millis(t.hold_ms),
            });
            cx.notify();
        }
    }

    /// 每 500ms 的 Engine 驱动（回收异步结果 + 节流写运行快照）+ 重绘
    pub fn poll_pages(&mut self, cx: &mut Context<Self>) {
        self.engine.tick();
        self.drain_engine_toasts(cx);
        cx.notify();
    }

    pub fn start_sending(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let r = self.engine.start_sending();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn stop_sending(&mut self, cx: &mut Context<Self>) {
        self.engine.stop_sending();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn reapply_syslog_if_running(&mut self, cx: &mut Context<Self>) -> bool {
        let r = self.engine.reapply_syslog_if_running();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn start_agent(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let r = self.engine.start_agent();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn stop_agent(&mut self, cx: &mut Context<Self>) {
        self.engine.stop_agent();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn save_agent(&mut self, cx: &mut Context<Self>) {
        self.engine.save_agent();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn start_trap(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let r = self.engine.start_trap();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn stop_trap(&mut self, cx: &mut Context<Self>) {
        self.engine.stop_trap();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn save_trap(&mut self, cx: &mut Context<Self>) {
        self.engine.save_trap();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn start_kafka(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let r = self.engine.start_kafka();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn stop_kafka(&mut self, cx: &mut Context<Self>) {
        self.engine.stop_kafka();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn save_kafka(&mut self, cx: &mut Context<Self>) {
        self.engine.save_kafka();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn start_consume(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let r = self.engine.start_consume();
        self.drain_engine_toasts(cx);
        cx.notify();
        r
    }
    pub fn stop_consume(&mut self, cx: &mut Context<Self>) {
        self.engine.stop_consume();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn clear_consume(&mut self, cx: &mut Context<Self>) {
        self.engine.clear_consume();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn save_consume(&mut self, cx: &mut Context<Self>) {
        self.engine.save_consume();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn save_snmp_get(&mut self, cx: &mut Context<Self>) {
        self.engine.save_snmp_get();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn run_query(&mut self, cx: &mut Context<Self>) {
        self.engine.run_query();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn clear_query(&mut self, cx: &mut Context<Self>) {
        self.engine.clear_query();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn generate_kem(&mut self, cx: &mut Context<Self>) {
        self.engine.generate_kem();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn generate_cert(&mut self, cx: &mut Context<Self>) {
        self.engine.generate_cert();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
    pub fn start_probe(&mut self, cx: &mut Context<Self>) {
        self.engine.start_probe();
        self.drain_engine_toasts(cx);
        cx.notify();
    }
}

// ---------------------------------------------------------------------------
// 渲染
// ---------------------------------------------------------------------------

impl Render for App {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let s = Look::of(cx.theme().mode.is_dark());

        // 平台层已修好 DPI（vendor/gpui-pre-windows-0.3.16）：viewport 现在直接
        // 返回逻辑像素，无需再按 scale 折算。
        let vp = window.viewport_size();
        let root_w = f32::from(vp.width);
        let root_h = f32::from(vp.height);
        self.root_w = root_w;
        self.root_h = root_h;

        // 页面入场：Fluent 只滑入不淡入；动画期间持续请求下一帧
        let offset = match self.page_enter {
            Some((at, direction)) => {
                let progress = at.elapsed().as_secs_f32() / (PAGE_ENTER_MS / 1000.0);
                if progress < 1.0 {
                    window.request_animation_frame();
                }
                (1.0 - ease_enter(progress.min(1.0))) * PAGE_SHIFT * direction
            }
            None => 0.0,
        };

        let nav_width = if self.nav_expanded { NAV_WIDTH } else { NAV_RAIL };
        let nav_h = (root_h - TOOLBAR_HEIGHT).max(0.0);
        let page_width = (root_w - nav_width).max(0.0);
        let page_h =
            (root_h - TOOLBAR_HEIGHT - PAGE_BAR_ROW - PAGE_BAR_PB - STATUS_HEIGHT).max(0.0);

        // 提示条：入场淡入 + 8px 下滑，结束前淡出；动画期间持续请求下一帧，
        // 完全结束后交给 500ms 采样循环清理（无需额外定时器）
        let now = Instant::now();
        let toast = match &self.toast {
            Some(t) if now < t.until => {
                let elapsed = now.saturating_duration_since(t.start).as_secs_f32();
                let remain = t.until.saturating_duration_since(now).as_secs_f32();
                let fade_in = TOAST_FADE_IN_MS / 1000.0;
                let fade_out = TOAST_FADE_OUT_MS / 1000.0;
                let t_in = (elapsed / fade_in).clamp(0.0, 1.0);
                let t_out = (remain / fade_out).clamp(0.0, 1.0);
                let eased_in = ease_out(t_in);
                if t_in < 1.0 || remain < fade_out {
                    window.request_animation_frame();
                }
                Some((
                    t.ok,
                    t.title.clone(),
                    t.text.clone(),
                    eased_in.min(t_out),
                    -8.0 * (1.0 - eased_in),
                ))
            }
            _ => None,
        };
        if toast.is_none() {
            self.toast = None;
        }

        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(s.bg)
            .child(
                div()
                    .id("datasim-root")
                    .flex()
                    .flex_col()
                    .w(px(root_w))
                    .h(px(root_h))
                    .text_color(s.ink)
                    .text_size(px(FONT_SIZE))
                    .line_height(relative(LINE_HEIGHT))
                    .font_family(SANS)
                    .font_features(tabular())
                    .track_focus(&self.focus)
                    .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                        if event.keystroke.modifiers.control && event.keystroke.key.as_str() == "f" {
                            let handle = this.search.read(cx).focus_handle(cx);
                            handle.focus(window, cx);
                            cx.stop_propagation();
                        }
                    }))
                    .child(self.toolbar(&s, window, cx))
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .min_h(px(0.0))
                            .child(self.side_nav(&s, nav_h, window, cx))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .min_h(px(0.0))
                                    .child(self.page_bar(&s, window, cx))
                                    .child(
                                        div()
                                            .relative()
                                            .flex_1()
                                            .min_h(px(0.0))
                                            .overflow_hidden()
                                            .child(
                                                // 固定高度 + 位移：入场时页面内部不重排
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .flex_none()
                                                    .w_full()
                                                    .h(px(page_h))
                                                    .mt(px(offset))
                                                    .child(self.page_content(
                                                        &s, page_width, window, cx,
                                                    )),
                                            ),
                                    )
                                    .child(self.status_bar(&s)),
                            ),
                    ),
            )
            .child(self.toast_layer(&s, toast))
    }
}

// ---------------------------------------------------------------------------
// 主题
// ---------------------------------------------------------------------------

/// 下一个主题模式
pub fn next_mode(cx: &gpui_kit::App) -> ThemeMode {
    if cx.theme().mode.is_dark() {
        ThemeMode::Light
    } else {
        ThemeMode::Dark
    }
}

/// 把 Argus 的颜色写进组件库主题：控件（输入框等）随之取色
pub fn apply_theme(mode: ThemeMode, window: Option<&mut Window>, cx: &mut gpui_kit::App) {
    Theme::change(mode, window, cx);
    let s = Look::of(mode.is_dark());
    let theme = Theme::global_mut(cx);
    theme.colors.background = s.bg.into();
    theme.colors.foreground = s.ink.into();
    theme.colors.muted_foreground = s.ink2.into();
    theme.colors.border = s.stroke.into();
    theme.colors.input = s.control.into();
    theme.colors.primary = s.accent.into();
    theme.colors.primary_foreground = s.on_accent.into();
    theme.colors.secondary = s.control.into();
    theme.colors.secondary_foreground = s.ink.into();
    theme.colors.muted = s.layer.into();
    theme.colors.accent = s.hover.into();
    theme.colors.accent_foreground = s.ink.into();
    theme.colors.danger = s.danger.into();
    theme.colors.danger_foreground = s.on_danger.into();
    theme.colors.ring = s.accent.into();
    theme.radius_lg = px(RADIUS);
    theme.tokens = theme.colors.into();
    Theme::sync_base(cx);
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

/// 启动时把初始化情况写进日志总线（日志页据此呈现表格）
fn record_startup(syslog: &SyslogState) {
    let bus = bus();
    bus.push(Level::Info, "app", "DataSim 启动");
    bus.push(
        Level::Info,
        "config",
        format!(
            "已加载 Syslog 配置：{} 条/秒 → {}:{}",
            syslog.cfg.eps as u64, syslog.cfg.target_ip, syslog.cfg.target_port
        ),
    );
    bus.push(
        Level::Ok,
        "net",
        format!("探测到本机地址 {} 个", syslog.local_ips.len()),
    );
    for ip in syslog.local_ips.iter().take(4) {
        bus.push(Level::Info, "net", format!("本机地址 {ip}"));
    }
    bus.push(
        Level::Warn,
        "syslog",
        "尚未启动发送：点击开始后才会计入速率与流量",
    );
}

/// 千分位分组
pub fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let b = s.as_bytes();
    let mut out = String::new();
    for (i, c) in b.iter().enumerate() {
        if i > 0 && (b.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(*c as char);
    }
    out
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

/// 崩溃落盘：`panic = "abort"` 没有回溯窗口，至少把消息与位置写进 exe 同级 `logs/panic.log`。
///
/// 排查完疑难问题后这三行可以留着——它只在真 panic 时触发，不影响正常路径。
fn install_panic_log() {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    // 限速：同一位置 2 秒内的重复 panic（窗口 resize 时高频触发）只写首次，避免刷盘刷屏
    static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;

        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "未知位置".to_string());
        {
            let mut g = LAST.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((last_loc, t)) = g.as_ref() {
                if *last_loc == loc && t.elapsed() < Duration::from_secs(2) {
                    return;
                }
            }
            *g = Some((loc.clone(), Instant::now()));
        }
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "（非字符串载荷）".to_string()
        };
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let path = crate::core::util::log_path("panic.log");
        // 轮转：panic.log 超过 1 MiB 挪到 panic.log.1（只保留一份历史）
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > 1024 * 1024 {
                let _ = std::fs::rename(&path, crate::core::util::log_path("panic.log.1"));
            }
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(f, "[{ts}] {loc}\n  {msg}");
        }
    }));
}

/// 日志统一放 exe 同级 `logs\` 后，把旧 `data\` 下的同名日志一次性搬过去（不覆盖已存在的新文件）
fn migrate_legacy_logs() {
    let logs = crate::core::util::logs_dir();
    let data = crate::core::util::data_root();
    for name in [
        "runtime.log",
        "runtime.log.1",
        "panic.log",
        "boot.log",
        "selftest.log",
        "selftest-cert.log",
        "missing-icons.log",
    ] {
        let old = data.join(name);
        let new = logs.join(name);
        if old.is_file() && !new.exists() {
            if std::fs::rename(&old, &new).is_err() && std::fs::copy(&old, &new).is_ok() {
                let _ = std::fs::remove_file(&old);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 单实例：避免两个界面同时写同一份配置 / 日志
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod single_instance {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attrs: *mut core::ffi::c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn GetLastError() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(cb: Option<unsafe extern "system" fn(Handle, isize) -> i32>, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Handle, pid: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: Handle) -> i32;
        fn GetWindowTextLengthW(hwnd: Handle) -> i32;
        fn IsIconic(hwnd: Handle) -> i32;
        fn ShowWindow(hwnd: Handle, cmd: i32) -> i32;
        fn BringWindowToTop(hwnd: Handle) -> i32;
        fn SetForegroundWindow(hwnd: Handle) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct Finder {
        /// 目标 exe 全路径（小写、反斜杠）
        target: String,
        found: Handle,
    }

    /// 窗口所属进程的映像路径是否等于目标 exe（同一程序目录的第一个实例）
    unsafe extern "system" fn enum_cb(hwnd: Handle, lparam: isize) -> i32 {
        let f = &mut *(lparam as *mut Finder);
        if IsWindowVisible(hwnd) == 0 || GetWindowTextLengthW(hwnd) <= 0 {
            return 1; // 继续枚举
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        // PROCESS_QUERY_LIMITED_INFORMATION
        let h = OpenProcess(0x1000, 0, pid);
        if h.is_null() {
            return 1;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok != 0 {
            let s = String::from_utf16_lossy(&buf[..len as usize])
                .replace('/', "\\")
                .to_lowercase();
            if s == f.target {
                f.found = hwnd;
                return 0; // 找到，停止枚举
            }
        }
        1
    }

    /// 按「窗口所属进程的 exe 全路径」查找同目录实例的主窗口（不再按标题匹配，避免误激活同名窗口）
    fn find_same_exe_window(target: &str) -> Option<Handle> {
        let mut finder = Finder {
            target: target.to_string(),
            found: std::ptr::null_mut(),
        };
        unsafe {
            EnumWindows(Some(enum_cb), &mut finder as *mut Finder as isize);
        }
        if finder.found.is_null() {
            None
        } else {
            Some(finder.found)
        }
    }

    fn activate(hwnd: Handle) {
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, 9); // SW_RESTORE
            }
            ShowWindow(hwnd, 5); // SW_SHOW
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
        }
    }

    /// GUI 启动前调用：同一程序目录已有实例时把它的主窗口调到前台并返回 false。
    /// 锁名按程序所在目录区分：不同目录各自使用独立的 data / logs，可同时运行；
    /// 同一目录仍然只允许一个界面实例，避免并发写同一份配置与日志。
    /// 句柄故意不关闭，进程退出时由系统回收。
    pub fn acquire() -> bool {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().replace('/', "\\").to_lowercase())
            .unwrap_or_default();
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .map(|d| d.to_string_lossy().replace('/', "\\").to_lowercase())
            .unwrap_or_default();
        // FNV-1a 64 位：只为把任意路径压成稳定短串，不做安全用途
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in dir.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mutex_name = if dir.is_empty() {
            "Local\\DataSim_GPUI_SingleInstance".to_string()
        } else {
            format!("Local\\DataSim_GPUI_SingleInstance_{h:016x}")
        };
        let name = wide(&mutex_name);
        let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
        if handle.is_null() {
            return true; // 创建失败不拦截启动
        }
        const ERROR_ALREADY_EXISTS: u32 = 183;
        if unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
            return true;
        }
        // 已有同目录实例：按 exe 全路径找它的窗口并唤起；首个实例可能尚未建窗，重试片刻
        for i in 0..15 {
            if let Some(hwnd) = find_same_exe_window(&exe) {
                activate(hwnd);
                crate::core::logbus::bus().push(
                    crate::core::logbus::Level::Info,
                    "启动",
                    "DataSim 已在运行，已唤起现有窗口（同一程序目录只允许一个实例）",
                );
                return false;
            }
            if i < 14 {
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
        }
        crate::core::logbus::bus().push(
            crate::core::logbus::Level::Warn,
            "启动",
            "DataSim 已在运行（同目录单实例锁生效），但未找到现有窗口（可能正在启动）；本次退出",
        );
        false
    }
}

#[cfg(not(windows))]
mod single_instance {
    pub fn acquire() -> bool {
        true
    }
}

pub fn run() {
    install_panic_log();
    // 启动打点：确认命令行参数与环境变量是否真的传进来了（排查自测入口用）
    let args: Vec<String> = std::env::args().collect();
    // AI 客户端桥：`--mcp` 以 stdio 提供只读 MCP 服务，不启动界面、不写 boot.log；
    // 这条路径上 stdout 只给协议消息，诊断一律 eprintln。
    if args.iter().skip(1).any(|a| a == "--mcp") {
        std::process::exit(crate::core::mcp::run());
    }
    migrate_legacy_logs();
    // 先挂接日志文件：单实例判定（第二个进程「已唤起/未找到窗口」）与启动清理的日志都要能落盘
    crate::core::logbus::bus().attach_file();
    // 启动清理：历史遗留的证书生成临时目录（可能含未加密私钥）、MCP 桥残留的命令/结果文件
    crate::certs::gen::cleanup_stale_tmp();
    crate::core::mcp::bridge::cleanup_stale();
    let autotest_env = std::env::var("DATASIM_AUTOTEST").unwrap_or_default();
    let _ = std::fs::write(
        crate::core::util::log_path("boot.log"),
        format!("args={args:?}\nautotest_env={autotest_env:?}\n"),
    );
    // 自测：不启动界面，直接生成一张后量子证书并入库，结果写 logs/selftest-cert.log。
    // 用来回归「命令拼装 → 子进程 → 入库 → 解析」整条链路（UI 合成点击在本机不可靠）。
    if args.iter().any(|a| a.as_str() == "--selftest-cert") {
        use crate::certs::gen::{GenAlgo, GenRequest, SlhVariant};
        let mut log = String::new();
        let mut store = crate::certs::CertStore::load();
        for (name, algo) in [
            ("selftest-mldsa65", GenAlgo::MlDsa { level: 65 }),
            (
                "selftest-slh128s",
                GenAlgo::SlhDsa {
                    variant: SlhVariant::Sha2_128s,
                },
            ),
        ] {
            let mut req = GenRequest::default();
            req.name = name.to_string();
            req.algo = algo.clone();
            req.cn = "DataSim SelfTest".to_string();
            req.org = "DataSim".to_string();
            req.country = "CN".to_string();
            req.san_dns = "selftest.local".to_string();
            req.san_ip = "127.0.0.1".to_string();
            req.days = 30;
            match crate::certs::gen::generate(&req) {
                Ok(out) => match store.import(name, &out.cert_path, Some(&out.key_path), None) {
                    Ok(id) => log.push_str(&format!("{} -> OK，入库为 {id}\n", algo.label())),
                    Err(e) => log.push_str(&format!("{} -> 入库失败: {e}\n", algo.label())),
                },
                Err(e) => log.push_str(&format!("{} -> 生成失败: {e}\n", algo.label())),
            }
        }
        let _ = std::fs::write(
            crate::core::util::log_path("selftest-cert.log"),
            log,
        );
        return;
    }
    // 单实例：已有同目录 DataSim 窗口时唤起它并退出（--mcp / 自测入口在上面已提前返回，不受影响）
    if !single_instance::acquire() {
        return;
    }
    // 高精度定时器：进程存活期间把系统定时器粒度提到 1 ms（Drop 时恢复）
    let _high_res_timer = crate::core::timer::HighResTimer::start();
    gpui_kit::application()
        // 只嵌入用到的 144 个图标（上游 AllAssets 会带全部 1830 个，约 2.8 MB）
        .with_assets(crate::assets::AppAssets)
        .run(|cx| {
            gpui_kit::init(cx);
            let theme_env = std::env::var("DATASIM_THEME").unwrap_or_default();
            let mode = match theme_env.trim() {
                "light" => ThemeMode::Light,
                _ => ThemeMode::Dark,
            };
            apply_theme(mode, None, cx);

            let opts = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("DataSim".into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    point(px(1.0), px(1.0)),
                    size(px(1408.0), px(864.0)),
                ))),
                // 与 Argus 一致：Win11 22H2+ 用 Mica 底材，边框那圈由 DWM 画毛玻璃。
                // 前提是渲染器走 DirectComposition 合成（vendor/gpui-pre-windows 已换成
                // Argus 那一版，带 IDCompositionDevice + CreateSwapChainForComposition）。
                window_background: gpui_kit::WindowBackgroundAppearance::MicaBackdrop,
                ..Default::default()
            };
            let task =
                gpui_kit::open_window(opts, cx, |window, cx| cx.new(|cx| App::new(window, cx)));

            // 窗口创建阶段平台层的 scale_factor 还是 1（DPI 尚未就绪），上面的
            // 1408×864 会被当成物理像素；落到 150% 缩放的屏幕上只有 938×576 逻辑
            // 像素，内容放不下。等 WM_DPICHANGED 把 scale_factor 写正确之后再
            // resize 一次（resize 内部会 to_device_pixels(scale_factor)）。
            cx.spawn(async move |cx| {
                let Ok((handle, _)) = task.await else {
                    return;
                };
                cx.background_executor()
                    .timer(Duration::from_millis(400))
                    .await;
                let _ = cx.update_window(handle, |_, window, _| {
                    window.resize(size(px(1408.0), px(864.0)));
                });
            })
            .detach();
        });
}
