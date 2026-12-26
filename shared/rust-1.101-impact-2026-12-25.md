# Rust 1.101.0 升级变化与 DataSim GPUI 影响评估

- 评估日期：2026-12-25
- 评估对象：`datasim-gpui` 3.9.0（`x86_64-pc-windows-gnu`，edition 2021，`opt-level="z"` + `lto="fat"` + `strip=true` + `codegen-units=1`）
- 结论先行：**可以升级，项目源码与构建配置零改动即可通过；无新增编译告警、产物更小、全量 e2e 192/192 通过。** 唯一建议顺手加的是 `[profile.release] trim-paths = "object"`（1.101 新稳定项，可清除 exe 内 1,011 处构建机绝对路径）。

---

## 1. 发布与工具链现状

| 项 | 值 |
|---|---|
| 最新稳定版 | **Rust 1.101.0**（2026-12-24 发布；commit `4fe83d837` 2026-12-22；LLVM 23.1.8） |
| 上一版 | 1.100.0（2026-11-12）、1.100.1（2026-11-27，Iterater 推断回退修复） |
| 项目使用的工具链 | `rust-toolchain.toml` → `stable-x86_64-pc-windows-gnu`，当前 **1.100.1**（`20ddd0171` 2026-11-25） |
| 本机 default 工具链 | `stable-x86_64-pc-windows-msvc` 1.99.1（项目不用） |
| `rustup check` | gnu stable 1.100.1 → **1.101.0**；msvc stable 1.99.1 → 1.101.0；rustup 1.29.2 → 1.29.4 |

> ⚠️ **升级命令**：`rustup update stable-x86_64-pc-windows-gnu`（或 `rustup update` 更新全部已装工具链）。
> 不要用 `rustup update stable`——它只更新 default（msvc），不会更新本项目的 gnu 工具链。

---

## 2. Rust 1.101.0 变化一览（按与本项目相关性排序）

### 2.1 直接影响

| 变化 | 说明 | 对项目的影响 |
|---|---|---|
| `*-windows-gnu` 改用原生 TLS | 所有 windows-gnu 目标线程局部存储从 emutls 仿真改为 Windows 原生 TLS（同时修复 rust#100917 的 `STATUS_ACCESS_VIOLATION` 问题） | 项目正是该目标；依赖树（gpui / tokio / rustls 等）内部大量使用 `thread_local!`。**1.101 编译产物 e2e 192/192 通过**，未见异常 |
| Cargo `profile.trim-paths` 稳定（RFC 3127） | `[profile.release] trim-paths = "object"` 可清理 panic 消息、debuginfo 中的绝对路径；默认关闭 | 3.9.0 exe 内嵌 **1,011 条** `E:\AI Agents\Runtimes\...\registry\src\rsproxy.cn-...` 绝对路径（约 124 KB 字符串），加此配置后清零，exe 再减 **54,272 B**（见第 3 节） |
| 新 lint `let_underscore_drop_guard` | `let _ = expr;` 丢弃 DropGuard 时告警 | 项目 95 处 `let _ =` 全部作用于 `Result` / `Option`，**未触发**；`core/task.rs` 的 DropGuard 无此写法 |
| clippy 变化（0.1.101） | 新增 9 个 lint（`unnecessary_as_slice`、`try_from_instead_of_from_str` 等）；`large_stack_frames` 更名 `large_unopt_stack_frames` 并移入 suspicious；`while_let_loop` 缩小范围等 | 实测 clippy 告警 37 → **26 条**，无新增类型；减少的 10 条为 `manual_is_multiple_of`（1.101 clippy 已无此 lint） |
| `#[optimize(size|speed|none)]` 稳定 | 单函数级优化提示（仅优化构建生效） | 项目已全局 `opt-level="z"`，无需改动；个别热点可选用 `#[optimize(speed)]`，收益未测 |
| `-Cembed-metadata` 稳定 | 缩小 `.rlib` 体积；rustc 默认仍为 yes，Cargo 未默认启用 | 只影响 target 构建缓存体积，不影响 exe；升级不会自动缩小 `target/` |
| 新 API `os::windows::process::CommandExt::inherit_handles`、`ExitCodeExt`、`sync::SyncView`、`<[T]>::split_once` 等 | 标准库新增 | 可用但当前无需求 |

### 2.2 无影响（已核对）

| 变化 | 为何无影响 |
|---|---|
| Cargo git 依赖默认用系统 `git` CLI | 项目无 git 依赖（全部 crates.io registry + 本地 `[patch] gm-tlcp = { path = ... }`） |
| `build.profile` / `install.profile` 新配置 | 可选配置，项目未使用 `cargo install` |
| `OUT_DIR` 不再泄漏进 `cargo run` 子进程 | 仅影响 `cargo run` 启动的进程；`build.rs` 仍正常收到 `OUT_DIR`；发布 exe 直接运行不涉及 |
| `std::vec::from_elem` 弃用 | 项目源码未调用（仅旧的、不参与构建的 `vendor/gpui-pre-*` 内出现） |
| repr(C) 零大小类型 ABI 兼容性收紧、match guard 赋值限制、表达式 `#[cfg]` 语法拒绝、doc 属性非字面量报错等 | 1.101 下 `cargo check` / `cargo build` 全量（含 700+ 依赖）**0 error / 0 warning**，均未触发 |

---

## 3. 实测数据（侧装 1.101.0，未动现有 stable）

验证方式：`rustup toolchain install 1.101.0-x86_64-pc-windows-gnu --profile minimal`（经 rsproxy 镜像，58 秒；官方源 ~7 KB/s）。构建时用 `--config` 把 linker / self-contained 指到 1.101 自己的 `rust-lld.exe` 与 `self-contained` 目录（等价于升级后的 `.cargo/config.toml` 路径），独立 `CARGO_TARGET_DIR`，**未改动项目文件与归档交付物**。

| 项目 | 1.100.1（现状） | 1.101.0（默认） | 1.101.0 + `trim-paths="object"` |
|---|---|---|---|
| `cargo check --release` | — | EXIT 0，0 warning / 0 error | — |
| `cargo clippy --release` | EXIT 0，37 条（风格/性能） | EXIT 0，**26 条**（无 correctness、无新类型） | — |
| `cargo build --release`（全新编译） | 4m03s（增量）/ 5m55s 全量 | EXIT 0，0 warning，5m55s | EXIT 0，0 warning，6m24s |
| exe 体积 | **17,042,432 B** | **16,880,640 B**（−161,792 B / −0.95%） | **16,826,368 B**（−216,064 B / −1.27%） |
| exe MD5 | `BC0A44F487E519006BF3DB22ED1A988A` | `CB940DDD1502DC7226E93D8265A7AD60` | `78DD3A422B081BAFD02A51CB9B1D1122` |
| exe 内嵌绝对路径条数（`E:\AI Agents\Runtimes\...`） | 1,011 | 1,011 | **0** |
| e2e 回归（192 项，`D:\tmp\e2e_341.py`） | 192/192 PASS | **192/192 PASS**（`D:\tmp\e2e_1101.out`） | **192/192 PASS**（`D:\tmp\e2e_1101_trim.out`） |
| `panic.log` | 无 | 无 | 无 |

产物副本：`D:\tmp\ds-1101-plain.exe`、`D:\tmp\ds-1101-trim.exe`。

### 关于 `trim-paths` 的实测现象

- 未开启时：exe 内含 1,011 条构建机路径字符串（最长 157 字符，字符串总量约 123,755 字节；全部为各依赖 crate 的 panic 位置 `file!()` 字符串，如 `...\registry\src\rsproxy.cn-e3de039b2554c837\gpui-kit-1.0.0\src\lib.rs`）。
- 开启 `trim-paths = "object"` 后：绝对路径清零，panic 位置变为相对路径（如 `src\core\avro.rs`），exe 再减 54,272 字节。
- 唯一 `C:\Users\ztsoft` 字面量来自程序内「使用说明」文案（讲 mingw junction 的说明文字），**不是构建泄漏**，保留。

---

## 4. 升级步骤与回退

### 方案 A：升级（推荐，风险已实测为低）

1. `rustup update stable-x86_64-pc-windows-gnu`（1.100.1 → 1.101.0，替换 `toolchains\stable-x86_64-pc-windows-gnu` 目录，`.cargo/config.toml` 的 `rust-lld` 与 `self-contained` 路径不变，目录结构一致）。
2. 在 `Cargo.toml` 的 `[profile.release]` 增加一行：
   ```toml
   trim-paths = "object"
   ```
   （须在升级后加：1.100.x 的 Cargo 不识别该键。）
3. `cargo build --release --offline -j 16`（全量重编约 4–6 分钟）；`cargo clippy --release --offline` 复核（预期 26 条提示）。
4. 跑 `D:\tmp\e2e_341.py`（更新 G0 的 MD5 断言为新产物 MD5）确认 192/192。
5. 按既有流程同步 exe / 变更说明 / 源码到归档；版本号建议升 3.9.1 或按发布节奏决定。

### 方案 B：暂不升级

保持 1.100.1；侧装的 `1.101.0-x86_64-pc-windows-gnu` 留作随时切换（也可 `rustup toolchain uninstall 1.101.0-x86_64-pc-windows-gnu` 卸载，约几十秒）。

### 回退路径

- 升级前：`stable-x86_64-pc-windows-gnu` 仍为 1.100.1，随时可继续构建。
- 升级后如需回退：`rustup toolchain install 1.100.1-x86_64-pc-windows-gnu` 后把 `rust-toolchain.toml` 的 `channel` 临时固定为 `1.100.1-x86_64-pc-windows-gnu` 并重新编译（target 缓存会因编译器变化再次全量重编）。

---

## 5. 备注

- 验证全程未修改项目源码、`Cargo.toml`、归档 `dist\` / `docs\` / `source\`（仍为 3.9.0，exe MD5 `BC0A44F487E519006BF3DB22ED1A988A`）。
- 未更新 `stable-*` 工具链，未更新 rustup（1.29.2 → 1.29.4 可选，不阻塞 1.101）。
- 对日构建机而言，`trim-paths` 的意义是消除用户名与工具链目录结构泄漏、提升构建可复现性；对功能无影响（已由 e2e 验证）。
