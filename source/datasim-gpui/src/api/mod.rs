//! 无头版（仅 `feature = "headless"`）REST API 层：
//!
//! - `config`：`api.json` 配置段（listen / TLS / 证书来源 / 鉴权）与校验；
//! - `client`：同步 HTTPS 客户端（`ApiClient`）与写操作后端 `HttpBackend`（`datasim mcp` / CLI 用）；
//! - `server`：手写 HTTP/1.1 服务端（`ServerState` + `serve_conn`，零新依赖，由 daemon 驱动）。
//!
//! Windows GUI（默认 features）不编译本模块，行为零变化。

pub mod client;
pub mod config;
pub mod server;
