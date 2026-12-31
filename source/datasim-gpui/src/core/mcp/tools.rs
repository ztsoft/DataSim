//! MCP 工具清单与参数校验。
//!
//! 清单只给模型看（inputSchema），校验是手写的（不引 jsonschema crate），
//! 口径同 Argus：协议级错误（未知工具）走 -32602，参数写错与执行失败走工具结果 `isError:true`。
//!
//! 读工具直接查本机文件（answers）；写工具经 `bridge` 交给界面进程执行 —— 需要 DataSim 窗口在跑。

mod call;
mod spec;
#[cfg(test)]
mod tests;

pub use call::call;
pub use spec::list;

use spec::NAMES;

pub enum CallError {
    Unknown,
    Arguments(String),
    /// 界面执行失败或界面不可达（以 isError 文本返回给模型）
    Failed(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Unknown => write!(f, "未知工具"),
            CallError::Arguments(m) => write!(f, "{m}"),
            CallError::Failed(m) => write!(f, "{m}"),
        }
    }
}


pub fn exists(name: &str) -> bool {
    NAMES.contains(&name)
}
