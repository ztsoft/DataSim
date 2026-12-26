//! 页面内容：运行日志表格、更新记录与使用说明。

use crate::changelog;
use crate::core::logbus::{bus, Level, LogItem};
use crate::forms::{self, card, card_header};
use crate::style::*;
use crate::App;
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

fn level_color(s: &Look, level: Level) -> Rgba {
    match level {
        Level::Info => s.ink2,
        Level::Ok => s.network,
        Level::Warn => s.io,
        Level::Error => s.danger,
    }
}

fn log_line_text(item: &LogItem) -> String {
    format!(
        "{} [{}] [{}] {}",
        item.ts,
        item.level.tag(),
        item.source,
        item.msg
    )
}

fn access_time(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

fn head_cell(s: &Look, text: &'static str, width: f32) -> impl IntoElement {
    div()
        .w(px(width))
        .flex_none()
        .text_size(px(12.0))
        .text_color(s.ink2)
        .child(text)
}

impl App {
    // —— 运行日志 ——

    /// 运行日志页当前筛选后的条目（级别筛选 + 搜索词，新→旧，最多 300 条，与界面显示一致）
    /// `include_mcp = false` 时排除来源 MCP 的行（这些调用单独显示在「AI 访问日志」框）
    fn visible_logs_matching(&self, include_mcp: bool) -> Vec<LogItem> {
        let items = bus().snapshot();
        let query = self.query.trim().to_lowercase();
        items
            .into_iter()
            .rev()
            .filter(|item| {
                (include_mcp || item.source != "MCP")
                    && self.log_filter.keeps(item.level)
                    && (query.is_empty()
                        || item.msg.to_lowercase().contains(&query)
                        || item.source.to_lowercase().contains(&query)
                        || item.ts.contains(&query))
            })
            .take(300)
            .collect()
    }

    /// 复制 / 导出用：全部纳入筛选的日志（含 AI 访问调用行）
    fn visible_logs(&self) -> Vec<LogItem> {
        self.visible_logs_matching(true)
    }

    /// 上方「运行日志」框：不含 AI 访问调用行
    fn visible_runtime_logs(&self) -> Vec<LogItem> {
        self.visible_logs_matching(false)
    }

    /// 下方「AI 访问日志」框：最近 300 条 MCP 调用记录，按搜索词过滤，新→旧
    fn visible_ai_accesses(&self) -> Vec<crate::core::settings::AccessRecord> {
        let query = self.query.trim().to_lowercase();
        let mut rows = crate::core::settings::recent_accesses(300);
        rows.reverse();
        if !query.is_empty() {
            rows.retain(|r| {
                r.client.to_lowercase().contains(&query)
                    || r.ip.to_lowercase().contains(&query)
                    || r.tool.to_lowercase().contains(&query)
                    || r.args.to_lowercase().contains(&query)
                    || r.detail.to_lowercase().contains(&query)
                    || access_time(r.at).contains(&query)
            });
        }
        rows.truncate(300);
        rows
    }

    /// 复制当前筛选后的运行日志到剪贴板（每行：时间 [级别] [来源] 消息）
    pub fn copy_logs(&mut self, cx: &mut Context<Self>) {
        let rows = self.visible_logs();
        if rows.is_empty() {
            self.toast_custom(false, "没有可复制的日志", "当前筛选条件下没有日志", 2500, cx);
            return;
        }
        let text = rows
            .iter()
            .map(log_line_text)
            .collect::<Vec<_>>()
            .join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        let n = rows.len();
        self.toast_custom(true, "已复制", format!("{n} 条日志已复制到剪贴板"), 2000, cx);
    }

    /// 导出当前筛选后的运行日志为 CSV（UTF-8 带 BOM，Excel 可直接打开）
    pub fn export_logs(&mut self, cx: &mut Context<Self>) {
        let rows = self.visible_logs();
        if rows.is_empty() {
            self.toast_custom(false, "没有可导出的日志", "当前筛选条件下没有日志", 2500, cx);
            return;
        }
        cx.spawn(async move |this, cx| {
            let picked = rfd::AsyncFileDialog::new()
                .set_file_name("datasim-logs.csv")
                .save_file()
                .await;
            let Some(file) = picked else { return };
            let path = file.path().to_path_buf();
            this.update(cx, |app, cx| {
                let mut text = String::from("\u{feff}时间,级别,来源,消息\n");
                for r in &rows {
                    text.push_str(&format!(
                        "\"{}\",\"{}\",\"{}\",\"{}\"\n",
                        r.ts,
                        r.level.tag(),
                        crate::core::util::csv_escape(&r.source),
                        crate::core::util::csv_escape(&r.msg)
                    ));
                }
                let wrote = std::fs::write(&path, text).is_ok();
                if wrote {
                    app.toast_custom(
                        true,
                        "导出成功",
                        format!("{} 条日志已导出到 {}", rows.len(), path.display()),
                        3000,
                        cx,
                    );
                } else {
                    app.toast_custom(
                        false,
                        "导出失败",
                        format!("写入失败：{}", path.display()),
                        4000,
                        cx,
                    );
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn logs_page(&self, s: &Look, cx: &mut Context<Self>) -> impl IntoElement {
        let items = bus().snapshot();
        let rows = self.visible_runtime_logs();
        let runtime_items: Vec<&LogItem> = items.iter().filter(|i| i.source != "MCP").collect();
        let warnings = runtime_items
            .iter()
            .filter(|i| i.level == Level::Warn)
            .count();
        let errors = runtime_items
            .iter()
            .filter(|i| i.level == Level::Error)
            .count();

        // —— 框 1：运行日志（系统 / 任务日志，不含 AI 访问） ——
        let runtime_header = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(12.0))
            .h(px(52.0))
            .flex_none()
            .px(px(14.0))
            .border_b_1()
            .border_color(s.stroke)
            .child(forms::card_header(
                s,
                "scroll-text",
                "运行日志",
                "系统与任务日志（AI 访问记录见下方框）",
            ))
            .child(div().flex_1())
            .child(
                div()
                    .flex_none()
                    .text_size(px(12.0))
                    .font_features(tabular())
                    .text_color(s.ink3)
                    .child(format!(
                        "共 {} 条 · {} 警告 · {} 错误",
                        runtime_items.len(),
                        warnings,
                        errors
                    )),
            );

        let runtime_head = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(TABLE_HEADER_H))
            .flex_none()
            .px(px(12.0))
            .border_b_1()
            .border_color(s.stroke)
            .child(head_cell(s, "时间", 96.0))
            .child(head_cell(s, "级别", 72.0))
            .child(head_cell(s, "来源", 112.0))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .text_size(px(12.0))
                    .text_color(s.ink2)
                    .child("消息"),
            );

        let mut runtime_body = div()
            .id("logs-runtime-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .overflow_y_scroll();
        if rows.is_empty() {
            runtime_body = runtime_body.child(
                div()
                    .py(px(14.0))
                    .px(px(12.0))
                    .text_size(px(FONT_SIZE))
                    .text_color(s.ink3)
                    .child("没有符合条件的日志。"),
            );
        }
        for (index, item) in rows.iter().enumerate() {
            let key = format!("{}|{}|{}", item.ts, item.source, item.msg);
            let selected = self.selected_log.as_deref() == Some(key.as_str());
            let level = item.level;
            runtime_body = runtime_body.child(
                div()
                    .id(("logrow", index))
                    .relative()
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(ROW_HEIGHT))
                    .flex_none()
                    .px(px(12.0))
                    .cursor_pointer()
                    .when(selected, |d| d.bg(s.accent.opacity(0.15)))
                    .hover(move |d| d.bg(s.hover))
                    .when(selected, |d| {
                        d.child(
                            div()
                                .absolute()
                                .left_0()
                                .top(px((ROW_HEIGHT - NAV_MARK_H) / 2.0))
                                .w(px(NAV_MARK_W))
                                .h(px(NAV_MARK_H))
                                .rounded(px(2.0))
                                .bg(s.accent),
                        )
                    })
                    .child(
                        div()
                            .w(px(96.0))
                            .flex_none()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .font_features(tabular())
                            .text_color(s.ink3)
                            .child(item.ts.clone()),
                    )
                    .child(
                        div()
                            .w(px(72.0))
                            .flex_none()
                            .text_size(px(FONT_SIZE))
                            .text_color(level_color(s, level))
                            .child(level.tag()),
                    )
                    .child(
                        div()
                            .w(px(112.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .text_color(s.accent)
                            .child(format!("[{}]", item.source)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .text_size(px(FONT_SIZE))
                            .text_color(s.ink)
                            .child(item.msg.clone()),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_log = if this.selected_log.as_deref() == Some(key.as_str()) {
                            None
                        } else {
                            Some(key.clone())
                        };
                        cx.notify();
                    })),
            );
        }

        let runtime_box = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .overflow_hidden()
            .border_1()
            .border_color(s.stroke)
            .rounded(px(RADIUS))
            .bg(s.layer)
            .child(runtime_header)
            .child(runtime_head)
            .child(runtime_body);

        // —— 框 2：AI 访问日志（MCP 调用记录，含调用端 IP） ——
        let all_ai = crate::core::settings::recent_accesses(300);
        let ai_total = all_ai.len();
        let ai_fail = all_ai.iter().filter(|r| !r.ok).count();
        let ai_rows = self.visible_ai_accesses();
        let ai_desc = format!(
            "MCP 调用记录（含调用端 IP、参数脱敏）· 最近 {} 条 · 失败 {} 条 · 来源 data\\config\\mcp_access.jsonl",
            ai_total, ai_fail
        );
        let ai_header = div()
            .flex()
            .flex_row()
            .items_center()
            .gap(px(12.0))
            .h(px(52.0))
            .flex_none()
            .px(px(14.0))
            .border_b_1()
            .border_color(s.stroke)
            .child(forms::card_header(s, "bot", "AI 访问日志", &ai_desc));
        let ai_head = div()
            .flex()
            .flex_row()
            .items_center()
            .h(px(TABLE_HEADER_H))
            .flex_none()
            .px(px(12.0))
            .border_b_1()
            .border_color(s.stroke)
            .child(head_cell(s, "时间", 112.0))
            .child(head_cell(s, "客户端", 110.0))
            .child(head_cell(s, "调用端 IP", 112.0))
            .child(head_cell(s, "工具", 160.0))
            .child(head_cell(s, "结果", 52.0))
            .child(head_cell(s, "耗时", 64.0))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .text_size(px(12.0))
                    .text_color(s.ink2)
                    .child("参数 / 说明"),
            );
        let mut ai_body = div()
            .id("logs-ai-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .overflow_y_scroll();
        if ai_rows.is_empty() {
            let tip = if ai_total == 0 {
                "暂无 AI 访问记录。AI 客户端调用工具后，会在这里显示（含客户端、调用端 IP、参数脱敏与耗时）。"
            } else {
                "没有符合条件的 AI 访问记录。"
            };
            ai_body = ai_body.child(
                div()
                    .py(px(14.0))
                    .px(px(12.0))
                    .text_size(px(FONT_SIZE))
                    .text_color(s.ink3)
                    .child(tip),
            );
        }
        for (index, rec) in ai_rows.iter().enumerate() {
            let who = if rec.client.is_empty() {
                "AI 客户端".to_string()
            } else {
                rec.client.clone()
            };
            let ip = if rec.ip.is_empty() {
                "—".to_string()
            } else {
                rec.ip.clone()
            };
            let (status_text, status_color) = if rec.ok {
                ("成功", s.network)
            } else {
                ("失败", s.danger)
            };
            let info = if !rec.ok || rec.tool == "initialize" {
                rec.detail.clone()
            } else if !rec.args.is_empty() {
                rec.args.clone()
            } else if rec.detail.starts_with('{') {
                String::new()
            } else {
                rec.detail.clone()
            };
            ai_body = ai_body.child(
                div()
                    .id(("ailogrow", index))
                    .flex()
                    .flex_row()
                    .items_center()
                    .h(px(ROW_HEIGHT))
                    .flex_none()
                    .px(px(12.0))
                    .hover(move |d| d.bg(s.hover))
                    .child(
                        div()
                            .w(px(112.0))
                            .flex_none()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .font_features(tabular())
                            .text_color(s.ink3)
                            .child(access_time(rec.at)),
                    )
                    .child(
                        div()
                            .w(px(110.0))
                            .flex_none()
                            .truncate()
                            .text_size(px(12.0))
                            .text_color(s.ink2)
                            .child(who),
                    )
                    .child(
                        div()
                            .w(px(112.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .text_color(s.ink2)
                            .child(ip),
                    )
                    .child(
                        div()
                            .w(px(160.0))
                            .flex_none()
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .text_color(s.ink)
                            .child(rec.tool.clone()),
                    )
                    .child(
                        div()
                            .w(px(52.0))
                            .flex_none()
                            .text_size(px(12.0))
                            .text_color(status_color)
                            .child(status_text),
                    )
                    .child(
                        div()
                            .w(px(64.0))
                            .flex_none()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .font_features(tabular())
                            .text_color(s.ink3)
                            .child(format!("{} ms", rec.ms)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .font_family(MONO)
                            .text_size(px(12.0))
                            .text_color(if rec.ok { s.ink2 } else { s.danger })
                            .child(info),
                    ),
            );
        }

        let ai_box = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .overflow_hidden()
            .border_1()
            .border_color(s.stroke)
            .rounded(px(RADIUS))
            .bg(s.layer)
            .child(ai_header)
            .child(ai_head)
            .child(ai_body);

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(8.0))
            .px(px(PAGE_PX))
            .child(runtime_box)
            .child(ai_box)
    }

    // —— 更新记录 ——

    pub fn changelog_page(&self, s: &Look) -> impl IntoElement {
        let mut col = div()
            .id("changelog-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(8.0))
            .px(px(PAGE_PX))
            .overflow_y_scroll();
        for release in changelog::RELEASES {
            let current = release.version == changelog::VERSION;
            let mut item = card(s)
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(FONT_SIZE))
                                .font_weight(LABEL_WEIGHT)
                                .text_color(if current { s.accent } else { s.ink })
                                .child(format!("v{}", release.version)),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(s.ink3)
                                .child(release.date),
                        )
                        .children(current.then(|| {
                            div()
                                .h(px(18.0))
                                .px(px(6.0))
                                .flex()
                                .items_center()
                                .rounded_full()
                                .border_1()
                                .border_color(s.accent.opacity(0.4))
                                .text_size(px(11.0))
                                .text_color(s.accent)
                                .child("当前")
                        })),
                );
            for highlight in release.highlights {
                item = item.child(
                    div()
                        .text_size(px(FONT_SIZE))
                        .text_color(s.ink2)
                        .child(format!("· {highlight}")),
                );
            }
            col = col.child(item);
        }
        col
    }

    // —— 使用说明 ——

    pub fn help_page(&self, s: &Look) -> impl IntoElement {
        let sections = [
            (
                "send",
                "概述",
                "向安全设备、日志平台或消息队列批量投送模拟数据，用于态势感知、SIEM、SOC 的接入联调与压力验证。Syslog、SNMP、Kafka 三个生产页共用一套模板变量语法，证书页负责准备联调所需的密钥材料。",
            ),
            (
                "braces",
                "模板变量",
                "报文模板用 {{变量}} 拼装，发送时逐条求值：{{ip}} 源 IP、{{host}} 主机名、{{app}} 应用、{{proc}} 进程号、{{seq}} 自增序号、{{body}} 正文、{{severity}}/{{facility}}/{{pri}} 级别与 PRI；{{uuid}} UUID、{{int:1-100}} 区间整数、{{pick:a|b|c}} 随机选一、{{rand:6}} 随机数字、{{randstr:8}} 随机串、{{hex:16}} 十六进制；{{ts}} 时间戳支持 rfc5424 / rfc3164 / unix / unix_ms / utc / iso / datetime / date / huawei / h3c / panos / slash 等格式；{{field}} 引用字段表里的值。改模板即可改报文，不用改代码。",
            ),
            (
                "radio-tower",
                "Syslog",
                "UDP / TCP / TLS / TLCP 四种传输，源 IP 可绑定本机地址，令牌桶限速精确到 1 条/秒。内置 30 条样本：标准协议（RFC 5424/3164）、安全设备、网络设备、安全告警、主机终端、日志平台，以及 8 家国内厂商（深信服 AF/AC、绿盟、天融信、启明星辰、山石、安恒、奇安信）。",
            ),
            (
                "radar",
                "SNMP",
                "Agent 模式可被 snmpwalk 遍历；Trap 支持 v1/v2c/v3（USM）与 Inform 应答等待；查询支持 GET / GETNEXT / WALK，结果可复制或导出 CSV；MIB 支持导入导出与 OID 树批量生成。",
            ),
            (
                "search",
                "算法探测",
                "对端服务器加密能力体检：HTTPS/TLS 逐协议版本（SSL 3.0 / TLS 1.0 / 1.1 / 1.2 / 1.3 / TLCP）与逐套件主动握手枚举，抓取服务端证书，并探测 PQC 抗量子能力（ML-KEM / Kyber 混合密钥交换组、ML-DSA 签名证书）；SSH 读取 banner 与 KEXINIT 全量算法清单（不登录、不认证），识别国密与 mlkem / sntrup / ml-dsa 等抗量子算法。结论按等保 2.0 三级（GB/T 22239-2019 8.1.2.2 通信传输）与密评三级（GB/T 39786-2021 8.2 网络和通信安全）逐条对照测评项（符合 / 部分符合 / 不符合 / 不适用），给出总体结论（符合 / 基本符合 / 不符合）、差距项与通过项，可复制结果或导出 CSV。注意：TLCP 属于 TLS 层的国密协议，SSH 协议不使用 TLS/TLCP；PQC 为能力加分项，不改变合规判定。",
            ),
            (
                "database",
                "Kafka",
                "纯 Rust 客户端，支持 SASL 认证、Avro（含 Confluent 线格式）与订阅解码；订阅按分区拉取、不加入消费组、不提交位点。内置 27 条消息体样本，与 Syslog 样本对齐，只是不带 syslog 头。",
            ),
            (
                "shield-check",
                "证书",
                "生成 RSA / EC / Ed25519 / SM2（含国密双证书）与后量子签名 ML-DSA（44/65/87）、SLH-DSA（12 个参数集）；另有 ML-KEM 密钥交换卡片，生成密钥对并现场跑封装/解封装自检，用于验证对端的后量子能力。证书库支持一键导出证书 + 私钥 + PKCS#12，文件名按「算法-位数_时间戳」命名。",
            ),
            (
                "cpu",
                "引擎",
                "随包提供自编译的铜锁 Tongsuo 8.5.0（基于 OpenSSL 3.5.4，含 AES-NI/SM4 汇编优化），国密与后量子可用同一引擎；启动时自动探测，也可手动指定 tongsuo.exe / openssl.exe 路径。引擎行会标注 [SM2 / PQC] 能力，选中不支持的算法时自动切换。",
            ),
            (
                "square-terminal",
                "命令行",
                "datasim-gpui.exe --page syslog|snmp|probe|kafka|certs|ai|logs|changelog|help 直接打开指定页；--selftest-cert 不启动界面，直接跑一次后量子证书生成与入库，结果写 logs\\selftest-cert.log；--mcp 以 stdio 提供 MCP 服务（10 个只读 + 27 个操作工具，见下方「AI 访问」）。",
            ),
            (
                "bot",
                "AI 访问",
                "在「AI 访问」页打开「允许 AI 客户端访问」后，本机的 AI 客户端可通过 MCP（stdio）调用 datasim-gpui.exe --mcp。默认开启：每次启动程序时由「启动时默认开启」选项（默认开，settings.json 的 ai_access_default）自动把总开关打开，无需每次手动设置；关闭时协议握手与工具清单仍可用，但每次调用返回「AI 访问已关闭」；总开关是安全边界，只能在界面开启（MCP 不能自行开启）。只读工具 10 个：get_overview、get_syslog_status、get_kafka_status、get_kafka_consume_status、get_snmp_status、get_config、list_logs、list_certs、list_samples、list_mib。操作工具 27 个：启停 5 类任务（syslog、SNMP Agent、SNMP Trap、Kafka 生产与订阅，共 10 个）、clear_kafka_consume、snmp_query（全部参数，可 exportPath 导出 CSV）、probe_tls / probe_ssh（算法探测与等保/密评测评项，可 exportPath 导出 CSV）、generate_cert（证书页全部参数）、delete_cert、export_cert、generate_kem、set_cert_engine（重新探测 / 使用指定引擎）、export_logs（日志导出 CSV）、patch_config（8 段配置全字段：syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs），random_oids、import_oids、export_oids、upsert_oid、delete_oid、clear_oids（SNMP Agent 的 OID 条目管理）——写操作由界面进程执行，需要 DataSim 窗口正在运行。每次调用（含 initialize）都记入 data\\config\\mcp_access.jsonl（含调用端 IP、口令类参数打码 ***），并统一在「运行日志」页下方「AI 访问日志」框展示（上方「运行日志」框显示系统与任务日志；同时写入运行日志，来源列 MCP）。页面提供复制提示词、复制 MCP 配置 JSON 与复制启动命令（按钮下方附用途说明）。",
            ),
            (
                "save",
                "配置保存与 MCP 统一规格",
                "8 份模块配置（syslog、snmp_agent、snmp_trap、snmp_get、kafka、kafka_consume、probe、certs）均可通过页面右上角「保存配置」写入 data\\config\\<模块>.json（原子写入 + .bak 备份），启动自动恢复，保存后弹出成功/失败提示并写入运行日志；MCP 用 patch_config 修改保存、用 get_config 读取（团体名/口令打码 ***）。所有模块功能都有对应 MCP 工具：启停、SNMP 查询、算法探测、证书生成/导出/删除/KEM、引擎重新探测与切换、OID 管理、Kafka 订阅查看与清空、运行日志查询与导出；复制/预览/刷新等界面辅助动作由工具返回的数据等价覆盖。",
            ),
        ];
        let mut col = div()
            .id("help-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(8.0))
            .px(px(PAGE_PX))
            .overflow_y_scroll();
        for (glyph, title, desc) in sections {
            col = col.child(
                card(s)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(card_header(s, glyph, title, ""))
                    .child(
                        div()
                            .pl(px(36.0))
                            .text_size(px(FONT_SIZE))
                            .text_color(s.ink2)
                            .child(desc),
                    ),
            );
        }
        // —— MCP 能力矩阵（只读 10 / 操作 27） ——
        let ro_tools: &[(&str, &str)] = &[
            ("get_overview", "状态总览：版本、开关、四个任务的运行状态与计数、证书与样本数、运行快照新鲜度"),
            ("get_syslog_status", "Syslog 配置摘要与运行统计"),
            ("get_kafka_status", "Kafka 生产配置摘要与运行统计（不含 SASL 凭据）"),
            ("get_kafka_consume_status", "Kafka 订阅状态与最近消息快照（最多 50 条，不含 SASL 凭据）"),
            ("get_snmp_status", "SNMP Agent / Trap 配置摘要与统计（不含团体名与口令）"),
            ("get_config", "读取 8 段模块配置（syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs，口令打码）"),
            ("list_logs", "运行日志尾部，可按级别与关键字过滤"),
            ("list_certs", "证书元信息（不含私钥与路径）"),
            ("list_samples", "内置模板样本库（syslog 30 条 / kafka 27 条）"),
            ("list_mib", "SNMP Agent 的 OID 条目"),
        ];
        let rw_tools: &[(&str, &str)] = &[
            ("start_syslog / stop_syslog", "启停 Syslog 发送"),
            ("start_snmp_agent / stop_snmp_agent", "启停 SNMP Agent"),
            ("start_snmp_trap / stop_snmp_trap", "启停 SNMP Trap 发送"),
            ("start_kafka_produce / stop_kafka_produce", "启停 Kafka 生产"),
            ("start_kafka_consume / stop_kafka_consume", "启停 Kafka 订阅"),
            ("clear_kafka_consume", "清空 Kafka 订阅消息缓冲区"),
            ("snmp_query", "SNMP GET / GETNEXT / WALK；目标、团体名、版本 v1/v2c/v3、超时、重试、最大行数、v3 认证全部可覆盖，可 exportPath 导出 CSV"),
            ("probe_tls / probe_ssh", "对端 HTTPS/TLS/TLCP 或 SSH 算法探测（逐版本逐套件枚举 / KEXINIT 全量清单、PQC 抗量子能力），按等保 2.0 三级与密评三级逐条对照测评项并给出总体结论与差距项，可 exportPath 导出 CSV"),
            ("generate_cert", "生成自签证书并入库；算法、主题全字段、有效期、SAN、CA、摘要、位数、对称密钥、PKCS#12、国密双证书、引擎均可指定"),
            ("delete_cert", "按 id 删除证书（不可恢复）"),
            ("export_cert", "导出证书到指定路径（同目录同名写出 .key / .p12）"),
            ("generate_kem", "生成 ML-KEM 密钥对并做封装/解封装自检"),
            ("set_cert_engine", "重新探测本机引擎，或校验并切换到指定引擎路径（保存到 certs.json）"),
            ("export_logs", "按级别与关键字筛选运行日志并导出 CSV（UTF-8 带 BOM）"),
            ("patch_config", "修改并保存 8 段配置的全部字段（syslog / snmp_agent / snmp_trap / snmp_get / kafka / kafka_consume / probe / certs）"),
            ("random_oids", "随机生成 OID 条目（前缀、数量、深度、类型、方式、取值范围、追加或替换）"),
            ("import_oids / export_oids", "导入 JSON 或内置标准 MIB、导出 OID 条目为 JSON"),
            ("upsert_oid / delete_oid / clear_oids", "单条新增或修改 / 单条删除 / 清空 OID 条目"),
        ];
        let matrix_row = |name: &str, desc: &str| {
            div()
                .flex()
                .items_start()
                .gap(px(12.0))
                .child(
                    div()
                        .w(px(300.0))
                        .flex_none()
                        .font_family(MONO)
                        .text_size(px(12.0))
                        .text_color(s.ink)
                        .child(name.to_string()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.0))
                        .text_size(px(12.0))
                        .text_color(s.ink2)
                        .child(desc.to_string()),
                )
        };
        let mut matrix = div()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .pl(px(36.0))
            .child(
                div()
                    .pb(px(2.0))
                    .text_size(px(12.0))
                    .font_weight(LABEL_WEIGHT)
                    .text_color(s.ink3)
                    .child("只读（10）· 直接查本机文件，界面未运行也可用"),
            );
        for (name, desc) in ro_tools {
            matrix = matrix.child(matrix_row(name, desc));
        }
        matrix = matrix.child(
            div()
                .pt(px(8.0))
                .pb(px(2.0))
                .text_size(px(12.0))
                .font_weight(LABEL_WEIGHT)
                .text_color(s.ink3)
                .child("操作（27）· 经界面进程执行，需要 DataSim 窗口正在运行"),
        );
        for (name, desc) in rw_tools {
            matrix = matrix.child(matrix_row(name, desc));
        }
        col = col.child(
            card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(card_header(s, "bot", "MCP 能力矩阵", ""))
                .child(matrix),
        );
        // 作者与组织
        col = col.child(
            card(s)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(card_header(s, "user", "关于", ""))
                .child(
                    div()
                        .pl(px(36.0))
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(FONT_SIZE))
                                .text_color(s.ink2)
                                .child("作者　ztsoft"),
                        )
                        .child(
                            div()
                                .text_size(px(FONT_SIZE))
                                .text_color(s.ink2)
                                .child("组织　Topsec（天融信）"),
                        ),
                ),
        );
        col
    }
}
