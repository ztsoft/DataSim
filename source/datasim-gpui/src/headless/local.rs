//! 进程内 Engine 宿主（`--local` / P3 的 `datasim mcp`）：
//! 一个后台线程独占 `Engine`（与 Windows GUI 的单线程模型同构，Engine 无需加锁），
//! 每 100ms 调 `Engine::tick()`（回收异步结果、节流写运行快照、驱动监控采样），
//! 通过 mpsc 接收 `Backend::call` 转发来的写工具调用。
//!
//! 语义与 GUI 版一致：同一时刻只允许一个异步 pending（`generate_cert` / `snmp_query` /
//! `probe_*` / `generate_kem`），忙时新异步调用由 `Engine::handle_command` 自行回
//! 「引擎正忙」；同步调用与读工具照常处理。进程退出即停（`--local` 形态下长任务不跨进程存活）。

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::core::mcp::backend::Backend;
use crate::core::mcp::bridge::{Command, CommandResult};
use crate::engine::Engine;

enum Req {
    Call {
        tool: String,
        args: Value,
        timeout: Duration,
        reply: mpsc::Sender<Result<CommandResult, String>>,
    },
}

/// 进程内写操作后端：把工具调用经 mpsc 发给独占 `Engine` 的宿主线程
#[derive(Clone)]
pub struct InProcBackend {
    tx: Arc<Mutex<mpsc::Sender<Req>>>,
}

impl Backend for InProcBackend {
    fn call(&self, name: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        {
            let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            tx.send(Req::Call {
                tool: name.to_string(),
                args: args.clone(),
                timeout,
                reply: reply_tx,
            })
            .map_err(|_| "本地引擎已退出（datasim 内部错误）".to_string())?;
        }
        // 宿主线程已按 Engine 的 PendingOp 超时给结果，这里多留 60s 余量兜底
        reply_rx
            .recv_timeout(timeout + Duration::from_secs(60))
            .map_err(|_| format!("{name} 超时：本地引擎没有返回结果"))?
    }
}

struct PendingReply {
    tool: String,
    /// 兜底墙钟截止（Engine::poll_pending_op 自身已有超时文案，这里是最后的保险）
    deadline: Instant,
    reply: mpsc::Sender<Result<CommandResult, String>>,
}

/// Engine 宿主：持有工作线程与后端句柄；drop 后线程随之退出（Engine 析构会停掉各任务）
pub struct EngineHost {
    pub backend: InProcBackend,
    join: Option<std::thread::JoinHandle<()>>,
}

impl EngineHost {
    pub fn start() -> Self {
        let (tx, rx) = mpsc::channel::<Req>();
        let join = std::thread::Builder::new()
            .name("datasim-engine".into())
            .spawn(move || worker(rx))
            .expect("启动本地引擎线程失败");
        Self {
            backend: InProcBackend {
                tx: Arc::new(Mutex::new(tx)),
            },
            join: Some(join),
        }
    }

    /// 同步调用一个写工具（CLI 用；等价于 MCP 写路径）
    pub fn call(&self, tool: &str, args: &Value, timeout: Duration) -> Result<CommandResult, String> {
        self.backend.call(tool, args, timeout)
    }

    /// 优雅退出：等宿主线程把当前请求处理完（进程退出时通常直接 drop 即可）
    pub fn shutdown(mut self) {
        drop(self.backend.clone());
        if let Some(j) = self.join.take() {
            // 断开所有发送端后 worker 的 recv 返回 Disconnected 并退出
            // 注意 backend 仍被 self 持有到此处：先手动关闭通道不可行，直接 detach（进程即将退出）
            drop(j);
        }
    }
}

fn worker(rx: mpsc::Receiver<Req>) {
    let mut engine = Engine::new();
    let mut waiting: Option<PendingReply> = None;
    let mut next_tick = Instant::now();
    loop {
        // 1) 到点 tick：回收异步结果、节流写运行快照（runtime_status.json / 订阅快照）、监控采样
        if Instant::now() >= next_tick {
            engine.tick();
            if let Some(res) = engine.poll_pending_op() {
                if let Some(w) = waiting.take() {
                    let _ = w.reply.send(Ok(res));
                }
            }
            if let Some(w) = &waiting {
                if Instant::now() >= w.deadline {
                    let w = waiting.take().expect("waiting checked");
                    let _ = w
                        .reply
                        .send(Err(format!("{} 超时：等待本地引擎完成超时", w.tool)));
                }
            }
            next_tick = Instant::now() + Duration::from_millis(100);
        }
        // 2) 等下一个请求：有等待中的异步任务时短轮询，否则睡到下一次 tick
        let wait = if waiting.is_some() {
            Duration::from_millis(20)
        } else {
            next_tick
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        };
        match rx.recv_timeout(wait) {
            Ok(Req::Call {
                tool,
                args,
                timeout,
                reply,
            }) => {
                let cmd = Command {
                    id: uuid::Uuid::new_v4().to_string(),
                    tool: tool.clone(),
                    args,
                };
                match engine.handle_command(&cmd) {
                    Some(res) => {
                        let _ = reply.send(Ok(res));
                    }
                    None => {
                        // 异步工具已登记 PendingOp，等 tick 里 poll_pending_op 回收
                        waiting = Some(PendingReply {
                            tool,
                            deadline: Instant::now() + timeout + Duration::from_secs(30),
                            reply,
                        });
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}
