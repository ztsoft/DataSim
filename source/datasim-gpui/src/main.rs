// Windows 下必须声明 windows 子系统，否则双击 exe 会先弹一个控制台窗口
// （GUI 起来后它仍然在，用户看到的就是「黑窗口」）。
// 自测入口 --selftest-cert 的结果写 logs/selftest-cert.log，不依赖 stdout。
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! GUI 可执行入口：全部界面代码在库 crate 的 `gui` 模块（`datasim_gpui::gui`）。
//! 无界面版（Linux）入口见 `src/bin/datasim.rs`。

fn main() {
    datasim_gpui::gui::run();
}
