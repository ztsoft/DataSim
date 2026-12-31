//! Engine 的运行态方法（自 state.rs / main.rs / page_probe.rs 迁入）：
//! 启停任务、保存配置、后台任务结果回收（`tick`）、运行快照落盘、Syslog 配置校验与 tokio 运行时入口。
//! 不依赖 UI（gpui）：原来弹 toast 的地方改为 `Engine::toast_save` / `toast_custom` 排队，
//! 由 GUI 薄壳（`App::drain_engine_toasts`）落成浮动提示，无头版忽略。

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::types::*;
use super::Engine;
use crate::certs::gen::{self, GenOutput};
use crate::certs::CertStore;
use crate::core::config;
use crate::core::logbus::{bus, Level};
use crate::core::stats::{Stats, StatsSnapshot};
use crate::core::util;
use crate::kafka;
use crate::kafka::consumer::MsgView;
use crate::snmp::agent;
use crate::snmp::client;
use crate::snmp::trap;
use crate::syslog;

/// Syslog 配置校验（界面保存 / 开始发送 / MCP patch_config / 自动重启用同一套规则）
pub fn validate_syslog_cfg(
    cfg: &crate::syslog::SyslogConfig,
    local_ips: &[String],
) -> Result<(), String> {
    use crate::core::validate::*;
    check_host(&cfg.target_ip, "目标地址")?;
    check_port(cfg.target_port, "目标端口")?;
    check_source_ip(&cfg.source_ip, local_ips, "源地址")?;
    check_eps(cfg.eps, "速率")?;
    if cfg.connections == 0 {
        return Err("并发连接数必须 ≥ 1".into());
    }
    check_pad_to(cfg.pad_to, "补齐字节数")?;
    // frame() 会在报文后追加帧头（Newline 追加 1 字节；OctetCounting 追加 "<len> " 前缀，最长 6 字节）。
    // 流式发送（TCP/TLS/TLCP）下 pad_to 与帧头合计不得超过 IPv4/UDP 单包上限 65507 字节；
    // UDP 同样会成帧，pad_to 由发送端按帧格式封顶（Newline 65506 / OctetCounting 65501），仍可配置到 65507 并保证数据报不超限。
    if cfg.pad_to > 0 && !matches!(cfg.transport, crate::syslog::Transport::Udp) {
        let extra = match cfg.framing {
            crate::syslog::Framing::Newline => 1usize,
            crate::syslog::Framing::OctetCounting => 6usize,
        };
        if cfg.pad_to + extra > 65_507 {
            return Err(format!(
                "补齐字节数 {} 与帧头（{extra} 字节）合计超过 65507 字节上限",
                cfg.pad_to
            ));
        }
    }
    Ok(())
}

/// TLS 发送且未开启服务端证书校验时，记一条警告（明文提示风险）
pub fn warn_if_insecure_tls(cfg: &crate::syslog::SyslogConfig) {
    if matches!(cfg.transport, crate::syslog::Transport::Tls) && !cfg.tls.verify_server {
        bus().push(
            Level::Warn,
            "syslog",
            "未开启「校验服务端证书」：TLS 连接不会校验服务端证书与主机名（仅建议用于测试环境）",
        );
    }
}

// GPUI 用自带 executor，而 syslog::start / agent::start 等内部直接 tokio::spawn，
// 必须给它一个 tokio 运行时上下文。
pub fn tokiort() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        // worker 数按 CPU 核数（2~8）：3.9.0 每个受看护任务额外派 1 个监督任务，固定 2 个 worker 偏紧
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 8);
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(workers)
            .build()
            .expect("tokio runtime")
    })
}

impl Engine {
    /// 每 500ms 驱动一次（GUI 采样循环 / 无头 daemon）：
    /// 回收各后台任务的异步结果 + 节流写运行快照（runtime_status.json / 订阅快照）。
    pub fn tick(&mut self) {
        self.poll_async_results();
        // Linux 无头版：驱动持续监控（内部按 interval_ms 节流采样，同时落盘与阈值告警）
        #[cfg(feature = "headless")]
        self.monitor.tick();
        self.publish_runtime_status();
    }
}

impl Engine {
    /// SNMP Agent 保存/启动前校验
    pub fn validate_agent(&self) -> Result<(), String> {
        validate_agent_cfg(&self.agent.cfg)
    }

    /// SNMP Trap 保存/启动前校验
    pub fn validate_trap(&self) -> Result<(), String> {
        validate_trap_cfg(&self.trap.cfg, &self.trap.local_ips)
    }

    /// Kafka 生产保存/启动前校验
    pub fn validate_kafka(&self) -> Result<(), String> {
        validate_kafka_cfg(&self.kafka.cfg)
    }

    /// Kafka 订阅保存/启动前校验
    pub fn validate_consume(&self) -> Result<(), String> {
        validate_consume_cfg(&self.consume.cfg)
    }

    /// SNMP 查询保存/查询前校验
    pub fn validate_snmp_get(&self) -> Result<(), String> {
        SnmpGetFile {
            query: self.snmp_get.cfg.clone(),
            op: self.snmp_get.op,
            oid_text: self.snmp_get.oid_text.clone(),
        }
        .validate()
    }

    pub fn start_agent(&mut self) -> Result<(), String> {
        if self.agent.running() {
            return Ok(());
        }
        if let Err(e) = self.validate_agent() {
            bus().push(Level::Error, "agent", format!("无法启动 Agent：{e}"));
            self.agent.msg = Some((false, format!("参数有误：{e}")));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            return Err(e);
        }
        let stats = Arc::new(Stats::default());
        let _guard = crate::engine::tokiort().enter();
        let cfg = self.agent.cfg.clone();
        self.agent.handle = Some(agent::start(cfg, stats));
        self.agent.msg = Some((
            true,
            format!(
                "Agent 已启动：{}:{}，v{}（团体名已隐藏）",
                self.agent.cfg.bind_ip, self.agent.cfg.port, self.agent.cfg.version
            ),
        ));
        Ok(())
    }

    pub fn stop_agent(&mut self) {
        if let Some(h) = self.agent.handle.take() {
            let snap = h.stats.snapshot();
            h.stop();
            self.agent.msg = Some((true, format!("Agent 已停止，累计响应 {} 次", snap.sent)));
        }
    }

    pub fn save_agent(&mut self) {
        if let Err(e) = self.validate_agent() {
            bus().push(Level::Error, "配置", format!("SNMP Agent 配置未保存：{e}"));
            self.agent.msg = Some((false, e.clone()));
            self.toast_custom(false, "参数有误", e, 5000);
            return;
        }
        let running = self.agent.running();
        match config::save("snmp_agent", &self.agent.cfg) {
            Ok(_) => {
                let detail = if running {
                    "SNMP Agent 配置已保存（运行中，需停止后重新启动生效）"
                } else {
                    "SNMP Agent 配置已保存"
                };
                bus().push(Level::Ok, "配置", detail);
                self.agent.msg = Some((true, "配置已保存".into()));
                self.toast_save(true, detail);
            }
            Err(e) => {
                self.agent.msg = Some((false, format!("保存失败：{e}")));
                self.toast_save(false, format!("{e}"));
            }
        }
    }

    pub fn start_trap(&mut self) -> Result<(), String> {
        if self.trap.running() {
            return Ok(());
        }
        if let Err(e) = self.validate_trap() {
            bus().push(Level::Error, "trap", format!("无法开始发送 Trap：{e}"));
            self.trap.msg = Some((false, format!("参数有误：{e}")));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            return Err(e);
        }
        let stats = Arc::new(Stats::default());
        let _guard = crate::engine::tokiort().enter();
        self.trap.handle = Some(trap::start(self.trap.cfg.clone(), stats));
        self.trap.msg = Some((
            true,
            format!(
                "开始发送 Trap → {}:{}，间隔 {}ms",
                self.trap.cfg.target_ip, self.trap.cfg.target_port, self.trap.cfg.interval_ms
            ),
        ));
        Ok(())
    }

    pub fn stop_trap(&mut self) {
        if let Some(h) = self.trap.handle.take() {
            let snap = h.stats.snapshot();
            h.stop();
            self.trap.msg = Some((true, format!("已停止，本轮共发送 {} 条", snap.sent)));
        }
    }

    pub fn save_trap(&mut self) {
        if let Err(e) = self.validate_trap() {
            bus().push(Level::Error, "配置", format!("SNMP Trap 配置未保存：{e}"));
            self.trap.msg = Some((false, e.clone()));
            self.toast_custom(false, "参数有误", e, 5000);
            return;
        }
        let running = self.trap.running();
        match config::save("snmp_trap", &self.trap.cfg) {
            Ok(_) => {
                let detail = if running {
                    "SNMP Trap 配置已保存（运行中，需停止后重新开始生效）"
                } else {
                    "SNMP Trap 配置已保存"
                };
                bus().push(Level::Ok, "配置", detail);
                self.trap.msg = Some((true, "配置已保存".into()));
                self.toast_save(true, detail);
            }
            Err(e) => {
                self.trap.msg = Some((false, format!("保存失败：{e}")));
                self.toast_save(false, format!("{e}"));
            }
        }
    }

    pub fn start_kafka(&mut self) -> Result<(), String> {
        if self.kafka.running() {
            return Ok(());
        }
        if let Err(e) = self.validate_kafka() {
            bus().push(Level::Error, "kafka", format!("无法开始生产：{e}"));
            self.kafka.msg = Some((false, format!("参数有误：{e}")));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            return Err(e);
        }
        // 文件模式：每次点「开始生产」都在此刻重新读取文件，拿到最新内容（文件可能已被修改）
        let body_lines = match crate::core::generator::preload_body_lines(
            self.kafka.cfg.body_source,
            self.kafka.cfg.log_file.as_deref(),
            self.kafka.cfg.file_encoding,
        ) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("读取数据文件失败：{e}");
                bus().push(Level::Error, "kafka", format!("无法开始生产：{msg}"));
                self.kafka.msg = Some((false, format!("参数有误：{msg}")));
                self.toast_custom(false, "参数有误", msg.clone(), 5000);
                return Err(msg);
            }
        };
        if let Some(lines) = &body_lines {
            bus().push(
                Level::Info,
                "kafka",
                format!(
                    "已重新读取数据文件：{}（{} 行，本次生产使用该内容）",
                    self.kafka.cfg.log_file.clone().unwrap_or_default(),
                    lines.len()
                ),
            );
        }
        let stats = Arc::new(Stats::default());
        let _guard = crate::engine::tokiort().enter();
        self.kafka.handle = Some(kafka::start(self.kafka.cfg.clone(), stats, body_lines));
        self.kafka.msg = Some((
            true,
            format!(
                "开始生产：{} 条/秒 → {} / {}",
                self.kafka.cfg.eps as u64, self.kafka.cfg.brokers, self.kafka.cfg.topic
            ),
        ));
        Ok(())
    }

    pub fn stop_kafka(&mut self) {
        if let Some(h) = self.kafka.handle.take() {
            let snap = h.stats.snapshot();
            h.stop();
            self.kafka.msg = Some((true, format!("已停止，本轮共生产 {} 条", snap.sent)));
        }
    }

    pub fn save_kafka(&mut self) {
        if let Err(e) = self.validate_kafka() {
            bus().push(Level::Error, "配置", format!("Kafka 配置未保存：{e}"));
            self.kafka.msg = Some((false, e.clone()));
            self.toast_custom(false, "参数有误", e, 5000);
            return;
        }
        let running = self.kafka.running();
        let mut cfg = self.kafka.cfg.clone();
        cfg.sasl.password.clear();
        match config::save("kafka", &cfg) {
            Ok(_) => {
                let detail = if running {
                    "Kafka 配置已保存（密码不落盘，需重新输入；运行中，需停止后重新开始生效）"
                } else {
                    "Kafka 配置已保存（密码不落盘，需重新输入）"
                };
                bus().push(Level::Ok, "配置", detail);
                self.kafka.msg = Some((true, "配置已保存（密码不落盘）".into()));
                self.toast_save(true, if running { "Kafka 配置已保存（密码不落盘；运行中，需重新开始生效）" } else { "Kafka 配置已保存（密码不落盘）" });
            }
            Err(e) => {
                self.kafka.msg = Some((false, format!("保存失败：{e}")));
                self.toast_save(false, format!("{e}"));
            }
        }
    }

    pub fn start_consume(&mut self) -> Result<(), String> {
        if self.consume.running() {
            return Ok(());
        }
        if let Err(e) = self.validate_consume() {
            bus().push(Level::Error, "kafka", format!("无法开始订阅：{e}"));
            self.consume.msg = Some((false, format!("参数有误：{e}")));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            return Err(e);
        }
        let _guard = crate::engine::tokiort().enter();
        self.consume.handle = Some(crate::kafka::consumer::start(self.consume.cfg.clone()));
        self.consume.cache.clear();
        self.consume.selected = None;
        self.consume.last_total = u64::MAX;
        self.consume.msg = Some((true, "开始订阅…".into()));
        Ok(())
    }

    pub fn stop_consume(&mut self) {
        if let Some(h) = self.consume.handle.take() {
            h.stop();
            self.consume.cache = h.snapshot();
            self.consume.msg = Some((true, "已停止订阅".into()));
        }
    }

    pub fn clear_consume(&mut self) {
        if let Some(h) = &self.consume.handle {
            h.clear();
        }
        self.consume.cache.clear();
        self.consume.selected = None;
        self.consume.msg = Some((true, "已清空缓冲区".into()));
    }

    pub fn save_consume(&mut self) {
        if let Err(e) = self.validate_consume() {
            bus().push(Level::Error, "配置", format!("Kafka 订阅配置未保存：{e}"));
            self.consume.msg = Some((false, e.clone()));
            self.toast_custom(false, "参数有误", e, 5000);
            return;
        }
        let running = self.consume.running();
        let mut cfg = self.consume.cfg.clone();
        cfg.sasl.password.clear();
        match config::save("kafka_consume", &cfg) {
            Ok(_) => {
                let detail = if running {
                    "Kafka 订阅配置已保存（密码不落盘；运行中，需停止后重新开始生效）"
                } else {
                    "Kafka 订阅配置已保存（密码不落盘）"
                };
                bus().push(Level::Ok, "配置", detail);
                self.consume.msg = Some((true, "配置已保存".into()));
                self.toast_save(true, if running { "Kafka 订阅配置已保存；运行中，需重新开始生效" } else { "Kafka 订阅配置已保存" });
            }
            Err(e) => {
                self.consume.msg = Some((false, format!("保存失败：{e}")));
                self.toast_save(false, format!("{e}"));
            }
        }
    }

    /// 保存 SNMP 查询页配置到 `data/config/snmp_get.json`（查询参数 + 查询方式 + OID 列表）
    pub fn save_snmp_get(&mut self) {
        if let Err(e) = self.validate_snmp_get() {
            bus().push(Level::Error, "配置", format!("SNMP 查询配置未保存：{e}"));
            self.toast_custom(false, "参数有误", e, 5000);
            return;
        }
        let file = SnmpGetFile {
            query: self.snmp_get.cfg.clone(),
            op: self.snmp_get.op,
            oid_text: self.snmp_get.oid_text.clone(),
        };
        match config::save("snmp_get", &file) {
            Ok(_) => {
                let ver = match self.snmp_get.cfg.version {
                    1 => "v1",
                    2 => "v2c",
                    3 => "v3",
                    _ => "?",
                };
                bus().push(
                    Level::Ok,
                    "配置",
                    format!(
                        "SNMP 查询配置已保存：{}:{}（{}）",
                        self.snmp_get.cfg.target_ip, self.snmp_get.cfg.target_port, ver
                    ),
                );
                self.toast_save(true, "SNMP 查询配置已保存");
            }
            Err(e) => {
                bus().push(Level::Error, "配置", format!("保存失败: {e}"));
                self.toast_save(false, format!("{e}"));
            }
        }
    }

    pub fn run_query(&mut self) {
        if self.snmp_get.running {
            return;
        }
        if let Err(e) = self.validate_snmp_get() {
            bus().push(Level::Error, "snmp", format!("查询未执行：{e}"));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            self.snmp_get.summary = format!("参数有误：{e}");
            self.snmp_get.ok = false;
            return;
        }
        let cfg = self.snmp_get.cfg.clone();
        let op = self.snmp_get.op;
        let text = self.snmp_get.oid_text.clone();
        let slot = self.snmp_get.slot.clone();
        self.snmp_get.running = true;
        self.snmp_get.summary = "正在发送请求…".into();
        let _guard = crate::engine::tokiort().enter();
        let slot_err = self.snmp_get.slot.clone();
        crate::core::task::spawn_supervised(
            async move {
                let r = match client::parse_oids(&text) {
                    Ok(oids) => client::query(cfg, op, oids).await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
            },
            move |msg| {
                *slot_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(Err(msg));
            },
        );
    }

    pub fn clear_query(&mut self) {
        self.snmp_get.rows.clear();
        self.snmp_get.summary.clear();
    }

    /// ML-KEM 密钥对生成 + 封装/解封装自检（后台线程执行，结果由 poll_pages 回收）。
    /// 正常情况下约 200 ms，但引擎异常时 4 个 openssl 调用最坏各超时 120 秒，不能在 UI 线程同步等待。
    pub fn generate_kem(&mut self) {
        if self.certs.kem_busy {
            return;
        }
        let engine_path = if self.certs.engine_idx == 0 {
            None
        } else {
            self.certs
                .engines
                .get(self.certs.engine_idx - 1)
                .map(|e| e.path.clone())
        };
        let algo = self.certs.kem_algo;
        let name = self.certs.kem_name.clone();
        let slot = self.certs.kem_slot.clone();
        self.certs.kem_busy = true;
        self.certs.kem_status = Some((true, "正在生成 ML-KEM 密钥并自检…".into()));
        std::thread::spawn(move || {
            let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::certs::kem::generate(algo, &name, engine_path.as_deref())
                    .map_err(|e| format!("{e:#}"))
            })) {
                Ok(v) => v,
                Err(_) => Err("ML-KEM 生成任务异常终止（panic）".to_string()),
            };
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        });
    }

    pub fn generate_cert(&mut self) {        if self.certs.busy {
            return;
        }
        self.certs.sync_request();
        if self.certs.engines.is_empty() {
            self.certs.status = Some((false, "未找到可用的证书生成引擎".into()));
            return;
        }
        let req = self.certs.gen.clone();
        let slot = self.certs.slot.clone();
        self.certs.busy = true;
        self.certs.gen_seq = self.certs.gen_seq.wrapping_add(1);
        self.certs.status = Some((true, "正在调用引擎生成…".into()));
        // 生成要拉起子进程（RSA-4096 可能数秒），放到独立线程，避免卡住渲染；
        // 用 catch_unwind 兜底：线程 panic 时也要把失败结果写回槽位，避免 busy 永不复位
        std::thread::spawn(move || {
            let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                gen::generate(&req).map_err(|e| e.to_string())
            })) {
                Ok(v) => v,
                Err(_) => Err("证书生成任务异常终止（panic）".to_string()),
            };
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        });
    }

    /// 生成完成：入库、关联文件落盘、清理临时目录
    fn finish_generate(&mut self, out: GenOutput) {
        let name = {
            let n = self.certs.gen.name.trim();
            if n.is_empty() {
                "generated".to_string()
            } else {
                n.to_string()
            }
        };
        let algo = self.certs.gen.algo.label();
        let mut extra: Vec<String> = Vec::new();
        let result: Result<String, String>;

        match self
            .certs
            .store
            .import(&name, &out.cert_path, Some(&out.key_path), None)
        {
            Ok(id) => {
                let dir = util::certs_dir();
                if let Some(k) = &out.sym_key {
                    let p = dir.join(format!("{id}.symkey"));
                    if std::fs::write(&p, format!("{}\n", gen::hex_encode(k))).is_ok() {
                        #[cfg(unix)]
                        crate::core::util::restrict_file_0600(&p);
                        extra.push(p.display().to_string());
                    }
                }
                if let Some(p12) = &out.p12_path {
                    let dst = dir.join(format!("{id}.p12"));
                    if std::fs::copy(p12, &dst).is_ok() {
                        #[cfg(unix)]
                        crate::core::util::restrict_file_0600(&dst);
                        extra.push(dst.display().to_string());
                    }
                }
                let mut extras: Vec<String> = Vec::new();
                for (purpose, cert, key) in &out.extra_certs {
                    let sub = format!("{id}-enc");
                    if self.certs.store.import(&sub, cert, Some(key), None).is_ok() {
                        extras.push(format!("{sub}（{}）", purpose.label()));
                    }
                }
                self.certs.selected = Some(id.clone());
                self.certs.store = CertStore::load();
                self.certs.store.entries.sort_by(|a, b| a.name.cmp(&b.name));

                let mut m = format!("已生成并入库：{id}（{algo}）");
                if !extras.is_empty() {
                    m.push_str(&format!("；附加：{}", extras.join("，")));
                }
                if !extra.is_empty() {
                    m.push_str(&format!("；关联文件：{}", extra.join("，")));
                }
                for w in &out.warnings {
                    m.push_str(&format!("；警告：{w}"));
                }
                bus().push(Level::Ok, "证书", format!("生成证书 {id}，算法 {algo}"));
                result = Ok(m);
            }
            Err(e) => {
                bus().push(Level::Error, "证书", format!("生成成功但入库失败：{e}"));
                result = Err(format!("生成成功但入库失败：{e}"));
            }
        }

        // 无论成败都清理临时目录
        for d in &out.extra_cleanup {
            let _ = std::fs::remove_dir_all(d);
        }
        if let Some(parent) = out.cert_path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        self.certs.status = Some(match result {
            Ok(m) => (true, m),
            Err(e) => (false, e),
        });
    }

    /// 每 500ms 的轮询：异步结果、订阅缓冲
    fn poll_async_results(&mut self) {
        // 证书页后台引擎探测结果
        if self.certs.detecting {
            let taken = self
                .certs
                .engines_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(list) = taken {
                self.certs.detecting = false;
                self.certs.detected = true;
                self.certs.engines = list;
                self.certs.resolve_desired_engine();
            }
        }
        // ML-KEM 生成结果（后台线程）
        if self.certs.kem_busy {
            let taken = self
                .certs
                .kem_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(r) = taken {
                self.certs.kem_busy = false;
                match r {
                    Ok(out) => {
                        let key_kb = std::fs::metadata(&out.key_path)
                            .map(|m| m.len() as f64 / 1024.0)
                            .unwrap_or(0.0);
                        self.certs.kem_status = Some((
                            true,
                            format!(
                                "{} · 私钥 {key_kb:.1} KB · 密文 {} 字节 · 共享密钥 {} 字节 · 封装/解封装一致 → {}",
                                self.certs.kem_algo.label(),
                                out.ct_len,
                                out.secret_len,
                                out.dir.display()
                            ),
                        ));
                    }
                    Err(e) => self.certs.kem_status = Some((false, e)),
                }
            }
        }
        // SNMP 查询结果
        if self.snmp_get.running {
            let taken = self.snmp_get.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(r) = taken {
                self.snmp_get.running = false;
                match r {
                    Ok(out) => {
                        self.snmp_get.ok = true;
                        self.snmp_get.requests = out.requests;
                        self.snmp_get.elapsed_ms = out.elapsed_ms;
                        self.snmp_get.summary = format!(
                            "{} · 请求 {} 次 · 返回 {} 行 · 总耗时 {} ms",
                            out.target,
                            out.requests,
                            out.rows.len(),
                            out.elapsed_ms
                        );
                        self.snmp_get.rows = out.rows;
                    }
                    Err(e) => {
                        self.snmp_get.ok = false;
                        self.snmp_get.summary = format!("查询失败：{e}");
                        self.snmp_get.requests = 0;
                        self.snmp_get.elapsed_ms = 0;
                        self.snmp_get.rows.clear();
                    }
                }
            }
        }

        // 算法探测结果
        if self.probe.running {
            let taken = self.probe.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(r) = taken {
                self.probe.running = false;
                match r {
                    Ok(rep) => {
                        let verdict = if !rep.ok {
                            "无法判定".to_string()
                        } else if rep.verdict.compliant {
                            rep.verdict.conclusion.to_string()
                        } else {
                            format!("{}（{} 项差距）", rep.verdict.conclusion, rep.verdict.gaps.len())
                        };
                        self.probe.summary = format!("{} · {} · {} ms", rep.target, verdict, rep.elapsed_ms);
                        let (level, msg) = if !rep.ok {
                            (Level::Error, format!("算法探测失败 {}：{}", rep.target, rep.error.clone().unwrap_or_default()))
                        } else if rep.verdict.compliant {
                            (
                                Level::Ok,
                                format!("算法探测 {}：{}（{}）", rep.target, rep.verdict.conclusion, rep.verdict.standard),
                            )
                        } else {
                            (
                                Level::Warn,
                                format!(
                                    "算法探测 {}：{}（{}）",
                                    rep.target,
                                    rep.verdict.conclusion,
                                    rep.verdict.gaps.join("；")
                                ),
                            )
                        };
                        bus().push(level, "探测", msg);
                        self.probe.report = Some(rep);
                    }
                    Err(e) => {
                        self.probe.summary = format!("探测失败：{e}");
                        bus().push(Level::Error, "探测", format!("算法探测失败：{e}"));
                        self.probe.report = None;
                    }
                }
            }
        }

        // 证书生成结果
        if self.certs.busy {
            let taken = self.certs.slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(r) = taken {
                self.certs.busy = false;
                match r {
                    Ok(out) => self.finish_generate(out),
                    Err(e) => {
                        bus().push(Level::Error, "证书", format!("生成失败：{e}"));
                        self.certs.status = Some((false, format!("生成失败：{e}")));
                    }
                }
            }
        }

        // 订阅缓冲：只有总数变化才重新拷贝
        let mut refreshed: Option<(u64, Vec<Arc<MsgView>>)> = None;
        if let Some(h) = &self.consume.handle {
            let total = h.total.load(std::sync::atomic::Ordering::Relaxed);
            if total != self.consume.last_total {
                refreshed = Some((total, h.snapshot()));
            }
        }
        if let Some((total, rows)) = refreshed {
            self.consume.last_total = total;
            self.consume.cache = rows;
        }
    }
}


impl Engine {
    /// 把最新采样的统计写到 data/config/runtime_status.json（节流 1s）。
    /// `--mcp` 进程只读这个文件回答运行状态，不直接跨进程读内存。
    fn publish_runtime_status(&mut self) {
        let now = Instant::now();
        if let Some(t) = self.status_written {
            if now.duration_since(t) < Duration::from_millis(1000) {
                return;
            }
        }
        self.status_written = Some(now);
        let mk = |running: bool, s: &StatsSnapshot| crate::core::settings::TaskStat {
            running,
            sent: s.sent,
            failed: s.failed,
            bytes: s.bytes,
            instant_eps: s.instant_eps,
            avg_eps: s.avg_eps,
            elapsed_secs: s.elapsed_secs,
        };
        let sys_snap = self.raw_snapshot();
        let agent_snap = self.agent.snapshot();
        let trap_snap = self.trap.snapshot();
        let kafka_snap = self.kafka.snapshot();
        let status = crate::core::settings::RuntimeStatus {
            updated_at: chrono::Utc::now().timestamp_millis(),
            version: crate::changelog::VERSION.to_string(),
            syslog: mk(self.running(), &sys_snap),
            agent: mk(self.agent.running(), &agent_snap),
            trap: mk(self.trap.running(), &trap_snap),
            kafka: mk(self.kafka.running(), &kafka_snap),
        };
        crate::core::settings::write_runtime(&status);

        // Kafka 订阅快照：最近 50 条消息 + 运行状态，供 MCP get_kafka_consume_status 读取
        let consume_status = self.consume.handle.as_ref().map(|h| h.status());
        let cache = &self.consume.cache;
        let start = cache.len().saturating_sub(50);
        let messages = cache[start..]
            .iter()
            .map(|m| {
                let mut value = m.value.clone();
                if value.chars().count() > 4096 {
                    value = value.chars().take(4096).collect::<String>() + "…";
                }
                crate::core::settings::ConsumeMsgSnapshot {
                    partition: m.partition,
                    offset: m.offset,
                    ts: m.ts.clone(),
                    key: m.key.clone(),
                    value,
                    headers: m.headers.clone(),
                    bytes: m.bytes,
                    encoding: m.encoding.clone(),
                    value_is_text: m.value_is_text,
                }
            })
            .collect();
        let cs = crate::core::settings::ConsumeSnapshot {
            updated_at: chrono::Utc::now().timestamp_millis(),
            version: crate::changelog::VERSION.to_string(),
            running: consume_status.as_ref().map(|s| s.running).unwrap_or(false),
            fetched: consume_status.as_ref().map(|s| s.fetched).unwrap_or(0),
            total_cached: cache.len(),
            messages,
        };
        crate::core::settings::write_consume(&cs);
    }

    pub fn start_sending(&mut self) -> Result<(), String> {
        if self.running() {
            return Ok(());
        }
        if let Err(e) = self.validate_syslog() {
            bus().push(Level::Error, "syslog", format!("无法开始发送：{e}"));
            self.toast_custom(false, "参数有误", e.clone(), 5000);
            return Err(e);
        }
        // 文件模式：每次点「开始发送」都在此刻重新读取文件，拿到最新内容（文件可能已被修改）
        let body_lines = match self.syslog_body_lines() {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("读取数据文件失败：{e}");
                bus().push(Level::Error, "syslog", format!("无法开始发送：{msg}"));
                self.toast_custom(false, "参数有误", msg.clone(), 5000);
                return Err(msg);
            }
        };
        if let Some(lines) = &body_lines {
            bus().push(
                Level::Info,
                "syslog",
                format!(
                    "已重新读取数据文件：{}（{} 行，本次发送使用该内容）",
                    self.syslog.cfg.log_file.clone().unwrap_or_default(),
                    lines.len()
                ),
            );
        }
        warn_if_insecure_tls(&self.syslog.cfg);
        let stats = std::sync::Arc::new(crate::core::stats::Stats::default());
        stats.begin();
        let _guard = tokiort().enter();
        let handle = syslog::start(self.syslog.cfg.clone(), stats, body_lines);
        self.syslog.handle = Some(handle);
        bus().push(
            Level::Ok,
            "syslog",
            format!(
                "开始发送：{} 条/秒 → {}:{}",
                self.syslog.cfg.eps as u64,
                self.syslog.cfg.target_ip,
                self.syslog.cfg.target_port
            ),
        );
        Ok(())
    }

    /// 文件模式下重新读取数据文件（每次开始发送 / 发送中重启前调用）
    fn syslog_body_lines(&self) -> Result<Option<Vec<String>>, String> {
        crate::core::generator::preload_body_lines(
            self.syslog.cfg.body_source,
            self.syslog.cfg.log_file.as_deref(),
            self.syslog.cfg.file_encoding,
        )
        .map_err(|e| e.to_string())
    }

    pub fn stop_sending(&mut self) {
        if let Some(h) = self.syslog.handle.take() {
            let snap = h.stats.snapshot();
            h.stop();
            bus().push(
                Level::Warn,
                "syslog",
                format!("已停止发送，本轮共 {} 条", snap.sent),
            );
        }
    }

    /// 发送中保存配置后立即生效：停掉旧任务，用最新配置重新起发送；
    /// 已发送条数、失败数、流量与运行时长接着上一轮（不归零）。
    /// 返回 true 表示当时正在发送并已重启。
    pub fn reapply_syslog_if_running(&mut self) -> bool {
        let Some(old) = self.syslog.handle.take() else {
            return false;
        };
        let was_running = old.is_running();
        let snap = old.stats.snapshot();
        old.stop();
        if !was_running {
            // 任务已自然结束（达到条数/时长上限）或已停止，无需重启
            return false;
        }
        // 重启前同样校验（防止非法配置绕过校验直接生效）
        if let Err(e) = validate_syslog_cfg(&self.syslog.cfg, &self.syslog.local_ips) {
            bus().push(
                Level::Error,
                "syslog",
                format!("配置已保存，但新配置未通过校验，未重启发送：{e}"),
            );
            return false;
        }
        // 文件模式：重启发送前同样重新读取文件，使用最新内容
        let body_lines = match self.syslog_body_lines() {
            Ok(v) => v,
            Err(e) => {
                bus().push(
                    Level::Error,
                    "syslog",
                    format!("配置已保存，但重新开始发送失败：读取数据文件失败：{e}"),
                );
                return false;
            }
        };
        if let Some(lines) = &body_lines {
            bus().push(
                Level::Info,
                "syslog",
                format!(
                    "已重新读取数据文件：{}（{} 行，本次发送使用该内容）",
                    self.syslog.cfg.log_file.clone().unwrap_or_default(),
                    lines.len()
                ),
            );
        }
        warn_if_insecure_tls(&self.syslog.cfg);
        let stats = std::sync::Arc::new(crate::core::stats::Stats::default());
        stats.resume_from(&snap);
        let _guard = tokiort().enter();
        let handle = syslog::start(self.syslog.cfg.clone(), stats, body_lines);
        self.syslog.handle = Some(handle);
        bus().push(
            Level::Ok,
            "syslog",
            format!(
                "已按新配置重启发送：{} 条/秒 → {}:{}（{}），本轮累计保留 {} 条",
                self.syslog.cfg.eps as u64,
                self.syslog.cfg.target_ip,
                self.syslog.cfg.target_port,
                self.syslog.cfg.transport.label(),
                snap.sent
            ),
        );
        true
    }

    /// Syslog 保存/开始前校验：目标地址、端口、源地址、速率、连接数、补齐字节数
    pub fn validate_syslog(&self) -> Result<(), String> {
        validate_syslog_cfg(&self.syslog.cfg, &self.syslog.local_ips)
    }

    /// 直接读取当前值（仅采样用）
    pub fn raw_snapshot(&self) -> crate::core::stats::StatsSnapshot {
        self.syslog
            .handle
            .as_ref()
            .map(|h| h.stats.snapshot())
            .unwrap_or_default()
    }

    pub fn running(&self) -> bool {
        self.syslog
            .handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }
}


impl Engine {
    pub fn start_probe(&mut self) {
        if self.probe.running {
            return;
        }
        let host = self.probe.host.trim().to_string();
        if host.is_empty() {
            self.toast_custom(false, "参数有误", "目标主机不能为空", 3000);
            return;
        }
        if self.probe.port == 0 {
            self.toast_custom(false, "参数有误", "端口范围 1-65535", 3000);
            return;
        }
        let port = self.probe.port;
        let timeout = self.probe.timeout_ms.clamp(200, 30000);
        let mode = self.probe.mode;
        let concurrency = crate::probe::normalize_concurrency(self.probe.concurrency);
        let tab = self.probe.tab;
        let sni = self.probe.sni.clone();
        let slot = self.probe.slot.clone();
        self.probe.running = true;
        self.probe.report = None;
        self.probe.summary = if tab == 1 {
            format!("正在探测 {}:{} …（SSH 单连接；mode/concurrency 仅对 TLS 生效）", host, port)
        } else {
            format!(
                "正在探测 {}:{} …（{}档，并发 {}）",
                host,
                port,
                mode.label(),
                concurrency
            )
        };
        let host2 = host.clone();
        let target = format!("{}:{}", host, port);
        let _guard = crate::engine::tokiort().enter();
        let slot_err = self.probe.slot.clone();
        crate::core::task::spawn_supervised(
            async move {
                let res = tokio::task::spawn_blocking(move || {
                    if tab == 1 {
                        crate::probe::probe_ssh_with_options(&host2, port, timeout, mode, concurrency)
                    } else {
                        crate::probe::probe_tls_with_options(
                            &host2,
                            port,
                            &sni,
                            timeout,
                            mode,
                            concurrency,
                        )
                    }
                })
                .await;
                let out = match res {
                    Ok(rep) => Ok(rep),
                    Err(e) => Ok(crate::probe::failed_report(
                        if tab == 1 { "ssh" } else { "tls" },
                        target,
                        format!("探测任务异常终止：{e}"),
                        0,
                    )),
                };
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
            },
            move |msg| {
                *slot_err.lock().unwrap_or_else(|e| e.into_inner()) = Some(Err(msg));
            },
        );
    }
}
