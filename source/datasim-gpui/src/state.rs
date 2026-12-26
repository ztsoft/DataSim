//! 六个业务页面的状态，以及「文本输入 ↔ 配置字段」的双向绑定。
//!
//! 绑定思路：每个输入框以固定 key 缓存在 `Window` 上（`use_keyed_state`），
//! 同时在本模块记一份「上次同步值」。用户输入时回调直接写进对应配置；
//! 配置被别处改动（载入预设、批量生成）时，下一次渲染把新值回推给控件。


use std::collections::HashMap;

use gpui_kit::component::input::{InputState, TextareaState};
use gpui_kit::*;

use crate::core::util;
use crate::App;

// ---------------------------------------------------------------------------
// 文本输入绑定
// ---------------------------------------------------------------------------

struct FieldEntry {
    /// 上次同步给控件的文本
    shadow: String,
    /// 是否已挂上变更回调
    wired: bool,
}

/// 全部文本框的登记表
#[derive(Default)]
pub struct Fields {
    map: HashMap<String, FieldEntry>,
}

/// 本次渲染要对某个输入框做的事
enum Plan {
    /// 第一次见到：挂变更回调
    Wire,
    /// 外部改动过配置：把新值回推给控件
    Sync,
    Nothing,
}

/// 解析数字，失败时保留原值
pub fn num<T: std::str::FromStr>(text: &str, fallback: T) -> T {
    text.trim().parse().unwrap_or(fallback)
}

impl App {
    /// 单行输入框。`num` 为真时按数值比较，避免 "08" 与 "8" 互相覆盖。
    pub fn text_field<F>(
        &mut self,
        id: &str,
        value: String,
        num_cmp: bool,
        password: bool,
        window: &mut Window,
        cx: &mut Context<App>,
        apply: F,
    ) -> Entity<InputState>
    where
        F: Fn(&mut App, String) + 'static,
    {
        let key = ElementId::Name(SharedString::from(format!("tf:{id}")));
        let init = value.clone();
        // use_keyed_state 存的是「实体」本身，取出来还要再解一层
        let holder = window.use_keyed_state(key, cx, move |window, cx| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(init)
                    .masked(password)
            })
        });
        let entity: Entity<InputState> = holder.read(cx).clone();
        // 兜底同步：输入框里的文本若已与登记值不同（变更回调没来得及执行或被并帧），
        // 以输入框为准直接回写配置——否则界面显示新值、配置还是旧值，保存配置会存旧值。
        if let Some(shadow) = self
            .fields
            .map
            .get(id)
            .filter(|e| e.wired)
            .map(|e| e.shadow.clone())
        {
            let current = entity.read(cx).value().to_string();
            if current != shadow {
                if let Some(entry) = self.fields.map.get_mut(id) {
                    entry.shadow = current.clone();
                }
                apply(self, current);
                return entity;
            }
        }
        let plan = if let Some(entry) = self.fields.map.get_mut(id) {
            if !entry.wired {
                Plan::Wire
            } else {
                let same = if num_cmp {
                    let a: Option<f64> = entry.shadow.trim().parse().ok();
                    let b: Option<f64> = value.trim().parse().ok();
                    a == b
                } else {
                    entry.shadow == value
                };
                if same {
                    Plan::Nothing
                } else {
                    entry.shadow = value.clone();
                    Plan::Sync
                }
            }
        } else {
            self.fields.map.insert(
                id.to_string(),
                FieldEntry {
                    shadow: value.clone(),
                    wired: false,
                },
            );
            Plan::Wire
        };
        match plan {
            Plan::Wire => {
                if let Some(entry) = self.fields.map.get_mut(id) {
                    entry.wired = true;
                }
                let owned = id.to_string();
                cx.observe(&entity, move |app, st, cx| {
                    let v = st.read(cx).value().to_string();
                    if let Some(entry) = app.fields.map.get_mut(&owned) {
                        entry.shadow = v.clone();
                    }
                    apply(app, v);
                    cx.notify();
                })
                .detach();
            }
            Plan::Sync => {
                entity.update(cx, |st, cx| st.set_value(value, window, cx));
            }
            Plan::Nothing => {}
        }
        entity
    }

    /// 多行输入框
    pub fn text_area<F>(
        &mut self,
        id: &str,
        value: String,
        window: &mut Window,
        cx: &mut Context<App>,
        apply: F,
    ) -> Entity<TextareaState>
    where
        F: Fn(&mut App, String) + 'static,
    {
        let key = ElementId::Name(SharedString::from(format!("ta:{id}")));
        let init = value.clone();
        let holder = window.use_keyed_state(key, cx, move |window, cx| {
            cx.new(|cx| TextareaState::new(window, cx).default_value(init))
        });
        let entity: Entity<TextareaState> = holder.read(cx).clone();
        // 兜底同步（同 text_field）：多行框文本被改而回调未触发时，以控件为准回写配置
        if let Some(shadow) = self
            .fields
            .map
            .get(id)
            .filter(|e| e.wired)
            .map(|e| e.shadow.clone())
        {
            let current = entity.read(cx).value().to_string();
            if current != shadow {
                if let Some(entry) = self.fields.map.get_mut(id) {
                    entry.shadow = current.clone();
                }
                apply(self, current);
                return entity;
            }
        }
        let plan = if let Some(entry) = self.fields.map.get_mut(id) {
            if !entry.wired {
                Plan::Wire
            } else if entry.shadow == value {
                Plan::Nothing
            } else {
                entry.shadow = value.clone();
                Plan::Sync
            }
        } else {
            self.fields.map.insert(
                id.to_string(),
                FieldEntry {
                    shadow: value.clone(),
                    wired: false,
                },
            );
            Plan::Wire
        };
        match plan {
            Plan::Wire => {
                if let Some(entry) = self.fields.map.get_mut(id) {
                    entry.wired = true;
                }
                let owned = id.to_string();
                cx.observe(&entity, move |app, st, cx| {
                    let v = st.read(cx).value().to_string();
                    if let Some(entry) = app.fields.map.get_mut(&owned) {
                        entry.shadow = v.clone();
                    }
                    apply(app, v);
                    cx.notify();
                })
                .detach();
            }
            Plan::Sync => {
                entity.update(cx, |st, cx| st.set_value(value, window, cx));
            }
            Plan::Nothing => {}
        }
        entity
    }
}

// ---------------------------------------------------------------------------
// 状态栏
// ---------------------------------------------------------------------------

impl App {
    /// 状态栏展示的指标（随页面切换）
    pub fn page_figures(&self) -> Vec<(&'static str, String)> {
        use crate::Page;
        match self.page {
            Page::Syslog => {
                let snap = self.snapshot();
                vec![
                    ("已发送", crate::fmt_num(snap.sent)),
                    ("失败", snap.failed.to_string()),
                    ("速率", format!("{} 条/秒", util::fmt_eps(snap.instant_eps))),
                    (
                        "传输",
                        format!(
                            "{} {}",
                            self.syslog.cfg.transport.label(),
                            self.syslog.cfg.target_port
                        ),
                    ),
                    ("本机地址", self.syslog.local_ips.len().to_string()),
                ]
            }
            Page::Agent => {
                let snap = self.cache.agent.clone();
                vec![
                    ("已响应", crate::fmt_num(snap.sent)),
                    ("失败", snap.failed.to_string()),
                    ("速率", format!("{} 次/秒", util::fmt_eps(snap.instant_eps))),
                    ("流量", util::fmt_bytes(snap.bytes)),
                    ("MIB", self.agent.cfg.entries.len().to_string()),
                ]
            }
            Page::SnmpGet => vec![
                (
                    "目标",
                    format!(
                        "{}:{}",
                        self.snmp_get.cfg.target_ip, self.snmp_get.cfg.target_port
                    ),
                ),
                ("操作", self.snmp_get.op.label().to_string()),
                ("结果行", self.snmp_get.rows.len().to_string()),
                (
                    "状态",
                    if self.snmp_get.running {
                        "查询中".to_string()
                    } else if self.snmp_get.summary.is_empty() {
                        "空闲".to_string()
                    } else {
                        "已完成".to_string()
                    },
                ),
            ],
            Page::Trap => {
                let snap = self.cache.trap.clone();
                vec![
                    ("已发送", crate::fmt_num(snap.sent)),
                    ("失败", snap.failed.to_string()),
                    ("速率", format!("{} 条/秒", util::fmt_eps(snap.instant_eps))),
                    (
                        "目标",
                        format!(
                            "{}:{}",
                            self.trap.cfg.target_ip, self.trap.cfg.target_port
                        ),
                    ),
                    ("间隔", format!("{} ms", self.trap.cfg.interval_ms)),
                ]
            }
            Page::Kafka => {
                let snap = self.cache.kafka.clone();
                vec![
                    ("已生产", crate::fmt_num(snap.sent)),
                    ("失败", snap.failed.to_string()),
                    ("速率", format!("{} 条/秒", util::fmt_eps(snap.instant_eps))),
                    ("流量", util::fmt_bytes(snap.bytes)),
                    ("Topic", self.kafka.cfg.topic.clone()),
                ]
            }
            Page::Consume => {
                let status = self
                    .consume
                    .handle
                    .as_ref()
                    .map(|h| h.status())
                    .unwrap_or_default();
                vec![
                    ("已拉取", self.consume.cache.len().to_string()),
                    ("缓冲", self.consume.cache.len().to_string()),
                    ("Topic", self.consume.cfg.topic.clone()),
                    ("分区", self.consume.cfg.partition.to_string()),
                    (
                        "状态",
                        if status.running {
                            "订阅中".to_string()
                        } else if self.consume.handle.is_some() {
                            "已结束".to_string()
                        } else {
                            "空闲".to_string()
                        },
                    ),
                ]
            }
            Page::Certs => vec![
                ("证书", self.certs.store.entries.len().to_string()),
                ("引擎", self.certs.engine_label()),
                (
                    "状态",
                    if self.certs.busy {
                        "生成中".to_string()
                    } else {
                        "空闲".to_string()
                    },
                ),
            ],
            _ => Vec::new(),
        }
    }
}
