//! 后台任务看门狗：确保任务结束（含 panic）后状态必然复位，并把 panic 写入运行日志。
//!
//! release 构建为 `panic = "unwind"`，tokio 会吞掉任务里的 panic，任务体末尾的
//! 复位语句永远执行不到；这里用 `Drop` 保证复位，并用一个监督任务观测
//! `JoinHandle` 的 `Err`，把「任务异常终止（panic）」推进运行日志，界面可见。

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// 作用域结束时执行一次回调（panic unwind 时也会执行）。
pub struct DropGuard<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> DropGuard<F> {
    pub fn new(f: F) -> Self {
        Self(Some(f))
    }

    /// 取消回调（如成功路径需要保留资源时），Drop 时不再执行
    pub fn disarm(mut self) {
        let _ = self.0.take();
    }
}

impl<F: FnOnce()> Drop for DropGuard<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// 发出一个受看护的后台任务：任务退出（正常 / 出错 / panic）时把 `alive` 置 false；
/// 若任务 panic，额外写一条运行日志（source=`label`，级别=错误）。
pub fn spawn_guarded<F>(label: &'static str, alive: Arc<AtomicBool>, fut: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let flag = alive.clone();
    let inner = tokio::spawn(async move {
        let _reset = DropGuard::new(move || flag.store(false, Ordering::Relaxed));
        fut.await;
    });
    tokio::spawn(async move {
        if let Err(e) = inner.await {
            let msg = if e.is_panic() {
                format!("任务异常终止（panic）：{e}")
            } else {
                format!("任务被取消：{e}")
            };
            crate::core::logbus::bus().push(crate::core::logbus::Level::Error, label, msg);
        }
    });
}

/// 发出一个带 `JoinError` 回收的异步任务：`fut` panic 时调用 `on_err`（如把失败原因写入结果槽位），
/// 避免 UI 标志位永远卡在运行中。
pub fn spawn_supervised<Fut, F>(fut: Fut, on_err: F)
where
    Fut: Future<Output = ()> + Send + 'static,
    F: FnOnce(String) + Send + 'static,
{
    let inner = tokio::spawn(fut);
    tokio::spawn(async move {
        if let Err(e) = inner.await {
            let msg = if e.is_panic() {
                format!("任务异常终止（panic）：{e}")
            } else {
                format!("任务被取消：{e}")
            };
            on_err(msg);
        }
    });
}
