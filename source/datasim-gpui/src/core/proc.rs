//! 子进程工具。
//!
//! GUI 子系统（`windows_subsystem = "windows"`）的程序本身没有控制台，
//! 一旦调用控制台程序（ipconfig、openssl 等），Windows 会为它新建一个控制台窗口，
//! 在父进程退出前一闪而过。所有子进程调用都必须加上 `CREATE_NO_WINDOW`。

use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 让命令的子进程不创建控制台窗口。
pub fn hide_console(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// 构造一个不会弹出控制台窗口的命令。
pub fn hidden(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    hide_console(&mut cmd);
    cmd
}

/// 执行命令并等待结束，带超时（超时则强杀子进程）。
///
/// 返回 `Ok(None)` 表示超时；`Ok(Some(output))` 为正常结束（不要求退出码为 0，
/// 由调用方判断 `status.success()`）。stdout / stderr 由后台线程并发读取，
/// 避免子进程输出很多时写满管道导致互相等待。
pub fn output_with_timeout(
    cmd: &mut Command,
    timeout: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    output_with_timeout_input(cmd, timeout, None)
}

/// 同 [`output_with_timeout`]，可向子进程 stdin 写入一行数据后关闭（如 `openssl -passout stdin`）。
pub fn output_with_timeout_input(
    cmd: &mut Command,
    timeout: std::time::Duration,
    input: Option<&[u8]>,
) -> std::io::Result<Option<std::process::Output>> {
    use std::io::Read;
    use std::io::Write;
    use std::process::Stdio;
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    // Unix：子进程自成进程组（pgid = pid），超时强杀整组（连带其派生的孙进程）
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;

    // 写 stdin 放到独立线程：子进程不读输入时也不会阻塞下面的 wait 循环
    // （线程分离：子进程退出/被杀后管道写端关闭，write 返回错误线程自行结束）
    if let Some(mut si) = child.stdin.take() {
        match input {
            Some(data) => {
                let mut want = data.to_vec();
                want.push(b'\n');
                std::thread::spawn(move || {
                    let _ = si.write_all(&want);
                    let _ = si.flush();
                });
            }
            None => drop(si),
        }
    }

    // stdout / stderr 由后台线程读取并通过通道送回：超时放弃时不再无界 join 读线程。
    // （若子进程派生了继承管道写端的孙进程，kill 直接子进程后管道不会 EOF，join 会永久阻塞 → 超时/卡死。）
    let (tx_out, rx_out) = std::sync::mpsc::channel::<Vec<u8>>();
    let (tx_err, rx_err) = std::sync::mpsc::channel::<Vec<u8>>();
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = tx_out.send(buf);
    });
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = tx_err.send(buf);
    });
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => {
                kill_child_tree(&mut child);
                return Err(e);
            }
        }
        if start.elapsed() >= timeout {
            kill_child_tree(&mut child);
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    };
    // 子进程已退出：正常应立刻读到 EOF 并收到完整输出；最多宽限 500 ms 后放弃等待（避免孙进程持有管道时阻塞）
    const GRACE: std::time::Duration = std::time::Duration::from_millis(500);
    let stdout = rx_out.recv_timeout(GRACE).unwrap_or_default();
    let stderr = rx_err.recv_timeout(GRACE).unwrap_or_default();
    Ok(Some(std::process::Output {
        status,
        stdout,
        stderr,
    }))
}

/// 强杀子进程并回收：Unix 杀整个进程组（pgid = 子进程 pid，连带孙进程），再兜底 kill 直接子进程
fn kill_child_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            // SAFETY: 向自己创建的子进程组发 SIGKILL，pgid 由 spawn 时的 process_group(0) 建立
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}
