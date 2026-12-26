//! 「AI 访问」页：允许开关、给 AI 客户端的配置指引。
//!
//! 版式对齐 Argus 的「设置 → AI 访问」：
//! 1. 允许 AI 客户端访问（开关 + 启动时默认开启 + 使用说明）
//! 2. 交给 AI 配置（复制提示词 / 复制 MCP 配置 JSON / 复制启动命令，按钮下方附用途说明）
//! 3. 可查询的内容（工具清单）
//!
//! MCP 调用日志统一在「运行日志」页下方「AI 访问日志」框展示（含调用端 IP）。

use crate::forms::{self, Tone};
use crate::style::*;
use crate::App;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

fn quote_arg(s: &str) -> String {
    if s.contains(' ') || s.contains('\t') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

/// 当前可执行文件路径（MCP 客户端要启动的就是它）
pub fn program_path() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "datasim-gpui.exe".to_string())
}

/// `"C:\...\datasim-gpui.exe" --mcp`
pub fn command_line() -> String {
    format!("{} --mcp", quote_arg(&program_path()))
}

/// 贴进 MCP 客户端配置的 JSON（mcpServers.datasim）
pub fn client_config() -> String {
    let v = serde_json::json!({
        "mcpServers": {
            "datasim": {
                "command": program_path(),
                "args": ["--mcp"]
            }
        }
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// 交给 AI 客户端自己配置用的自然语言指令
pub fn setup_prompt() -> String {
    format!(
        "请将 DataSim 添加为本机的 MCP 服务器（名称 datasim，传输方式 stdio，命令 `{}`，参数 `--mcp`），写入当前 AI 客户端的 MCP 配置，并说明如何重新加载使其生效。",
        program_path()
    )
}

fn code_box(s: &Look, text: String) -> Div {
    div()
        .w_full()
        .px(px(12.0))
        .py(px(8.0))
        .rounded(px(RADIUS_SM))
        .border_1()
        .border_color(s.stroke)
        .bg(s.control)
        .font_family(MONO)
        .text_size(px(12.0))
        .text_color(s.ink2)
        .child(text)
}

impl App {
    pub fn ai_access_page(
        &mut self,
        s: &Look,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let on = self.ai.settings.ai_access;
        let default_on = self.ai.settings.ai_access_default;
        let copied = self.ai.copied;
        let command = command_line();
        let config = client_config();
        let prompt = setup_prompt();

        let mut col = div()
            .id("ai-access-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(8.0))
            .px(px(PAGE_PX))
            .overflow_y_scroll();

        // —— 1. 允许 AI 客户端访问 ——
        let help = forms::btn(
            "ai-help",
            "使用说明",
            Some("circle-question-mark"),
            Tone::Ghost,
            s,
        )
        .on_click(cx.listener(|this, _, window, cx| this.goto(crate::Page::Help, window, cx)));
        let switch = forms::toggle("ai-access-toggle", on, "", s, cx, |app: &mut App| {
            app.ai.flip();
            app.ai.copied = None;
        });
        col = col.child(
            forms::card(s)
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .items_start()
                        .justify_between()
                        .gap(px(16.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .child(forms::card_header(
                                    s,
                                    "bot",
                                    "允许 AI 客户端访问",
                                    "本机的 AI 客户端可通过 MCP 查询状态并操作 DataSim：启停发送任务、改配置、SNMP 查询、证书生成/导出/删除、ML-KEM、OID 条目管理；写操作需要 DataSim 窗口正在运行。",
                                ))
                                .child(
                                    div()
                                        .pl(px(32.0))
                                        .text_size(px(12.0))
                                        .text_color(s.ink3)
                                        .child("不提供私钥内容、SASL 密码、SNMP 团体名与 USM 口令；证书只返回元信息。"),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .flex_none()
                                .child(help)
                                .child(switch),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(16.0))
                        .pt(px(6.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .pl(px(32.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .text_color(s.ink2)
                                        .child("启动时默认开启"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(s.ink3)
                                        .child("开启后每次启动 DataSim 自动打开「允许 AI 客户端访问」，无需每次手动设置（settings.json 的 ai_access_default）；仍可随时用上面的开关临时关闭本次访问。"),
                                ),
                        )
                        .child(
                            div().flex_none().child(forms::toggle(
                                "ai-default-toggle",
                                default_on,
                                "",
                                s,
                                cx,
                                |app: &mut App| {
                                    app.ai.flip_default();
                                    app.ai.copied = None;
                                },
                            )),
                        ),
                ),
        );

        // —— 2. 交给 AI 配置（提示词 / MCP 配置 JSON / 启动命令，按钮下方附用途说明） ——
        let copy_prompt_text = prompt.clone();
        let copy_prompt = forms::btn("ai-copy-prompt", "复制提示词", Some("copy"), Tone::Primary, s)
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(copy_prompt_text.clone()));
                this.ai.copied = Some("prompt");
                cx.notify();
            }));
        let cfg_text = config.clone();
        let copy_config = forms::btn("ai-copy-config", "复制 MCP 配置", Some("copy"), Tone::Ghost, s)
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(cfg_text.clone()));
                this.ai.copied = Some("config");
                cx.notify();
            }));
        let cmd_text = command.clone();
        let copy_command =
            forms::btn("ai-copy-command", "复制启动命令", Some("copy"), Tone::Ghost, s).on_click(
                cx.listener(move |this, _, _, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(cmd_text.clone()));
                    this.ai.copied = Some("command");
                    cx.notify();
                }),
            );
        let hint_style = |text: &'static str| {
            div()
                .text_size(px(11.0))
                .line_height(relative(1.4))
                .text_color(s.ink3)
                .child(text)
        };
        col = col.child(
            forms::card(s)
                .flex()
                .flex_col()
                .gap(px(8.0))
                .child(forms::card_header(
                    s,
                    "sparkles",
                    "交给 AI 配置",
                    "推荐复制提示词发给 WorkBuddy、Codex 等 AI 客户端，由它自动写入 MCP 配置；也可手动复制 JSON 配置或启动命令（DataSim 界面需保持运行）。",
                ))
                .child(code_box(s, prompt.clone()))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_start()
                        .gap(px(16.0))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap(px(4.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .child(copy_prompt)
                                .child(hint_style(
                                    "发给 WorkBuddy / Codex 等 AI 客户端，让它自己把 DataSim 写入 MCP 配置（推荐）",
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap(px(4.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .child(copy_config)
                                .child(hint_style(
                                    "MCP 配置 JSON（mcpServers.datasim），手动粘贴到客户端的配置文件",
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_start()
                                .gap(px(4.0))
                                .flex_1()
                                .min_w(px(0.0))
                                .child(copy_command)
                                .child(hint_style(
                                    "仅命令行「datasim-gpui.exe --mcp」，客户端分「命令 / 参数」两栏时填这里",
                                )),
                        ),
                )
                .when(copied.is_some(), |d| {
                    let tip = match copied {
                        Some("prompt") => "已复制提示词到剪贴板",
                        Some("config") => "已复制 MCP 配置 JSON 到剪贴板",
                        Some("command") => "已复制启动命令到剪贴板",
                        _ => "已复制到剪贴板",
                    };
                    d.child(forms::hint(s, tip))
                }),
        );

        // —— 3. 可用的工具 ——
        col = col.child(
            forms::card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(forms::card_header(
                    s,
                    "list",
                    "可用的工具",
                    "只读 10 个 + 操作 27 个（共 37 个）；写操作经界面进程执行，需要 DataSim 窗口正在运行；详细参数见「使用说明 → MCP 能力矩阵」。",
                ))
                .child(
                    div()
                        .pl(px(32.0))
                        .font_family(MONO)
                        .text_size(px(12.0))
                        .text_color(s.ink2)
                        .child(
                            "只读（10）：get_overview · get_syslog_status · get_kafka_status · get_kafka_consume_status\n          get_snmp_status · get_config · list_logs · list_certs · list_samples · list_mib\n操作（27）：启停 5 类任务 × 2（10）· clear_kafka_consume · snmp_query · probe_tls · probe_ssh\n          generate_cert · delete_cert · export_cert · generate_kem · set_cert_engine · export_logs\n          patch_config（8 段配置）· random_oids · import_oids · export_oids · upsert_oid\n          delete_oid · clear_oids",
                        ),
                ),
        );

        col.into_any_element()
    }
}
