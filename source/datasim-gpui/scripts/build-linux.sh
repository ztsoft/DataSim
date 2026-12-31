#!/usr/bin/env bash
# DataSim Linux 无界面版（datasim）构建脚本
#
# 用法：在 Linux 构建机（openEuler / Kylin / Debian / Ubuntu）的仓库根目录执行：
#   bash scripts/build-linux.sh
# 构建机需先安装：rustup（stable 工具链）、gcc、pkg-config、openssl-devel（Debian 系 libssl-dev）、perl、make。
# crates 默认走 rsproxy 镜像（与 Windows 侧一致）；DATASIM_CRATES_MIRROR=off 改用 crates.io 官方源
# （GitHub Actions 等海外环境），也可直接给 sparse+https://... 指定其他镜像。离线构建在末尾追加 --offline。
#
# 为什么从仓库目录之外调用 cargo（关键）：
#   开发者本机可能存在未入库的 .cargo/config.toml（Windows 专属：[build]
#   target=x86_64-pc-windows-gnu、[env] 把 GCC_EXEC_PREFIX 指向 mingw 目录、PATH 前置
#   mingw）；rust-toolchain.toml 也把 channel 钉在 stable-x86_64-pc-windows-gnu。cargo
#   只读取「当前目录及其祖先」的 .cargo/config.toml —— 在仓库根目录直接跑 cargo 时，
#   [env] 里的 GCC_EXEC_PREFIX 会被注入（unset 也没用：cargo 的 [env] 对未设置的变量会
#   补上），Linux 的 gcc 因此找不到 liblto_plugin.so，连 build script 都链接失败
#   （"-fuse-linker-plugin, but liblto_plugin.so not found"）。从上级目录用 --manifest-path
#   调用即可彻底绕开这些 Windows 配置，不需要修改仓库文件，也不影响 Windows 本机构建。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${DATASIM_TARGET:-x86_64-unknown-linux-gnu}"
TOOLCHAIN="${DATASIM_TOOLCHAIN:-stable-${TARGET}}"

export RUSTUP_TOOLCHAIN="${TOOLCHAIN}"
export CARGO_NET_RETRY="${CARGO_NET_RETRY:-3}"

# crates 源：默认 rsproxy；off/空 = crates.io 官方源；其他值当作 sparse+ 镜像地址
MIRROR="${DATASIM_CRATES_MIRROR-rsproxy}"
MIRROR_ARGS=()
case "${MIRROR}" in
  off|"") ;;
  rsproxy)
    MIRROR_ARGS=(--config 'source.crates-io.replace-with="rsproxy-sparse"' --config 'source.rsproxy-sparse.registry="sparse+https://rsproxy.cn/index/"')
    ;;
  *)
    MIRROR_ARGS=(--config 'source.crates-io.replace-with="datasim-mirror"' --config "source.datasim-mirror.registry=\"${MIRROR}\"")
    ;;
esac

echo "== 构建 datasim（无界面版 headless） 目标 ${TARGET} 工具链 ${TOOLCHAIN} =="
cd "${ROOT}/.."
cargo build --manifest-path "${ROOT}/Cargo.toml" --release --target "${TARGET}" \
  --no-default-features --features headless \
  ${MIRROR_ARGS[@]+"${MIRROR_ARGS[@]}"} \
  "$@"

OUT="${ROOT}/target/${TARGET}/release/datasim"
echo "== 产物 =="
ls -l "${OUT}"
md5sum "${OUT}"
