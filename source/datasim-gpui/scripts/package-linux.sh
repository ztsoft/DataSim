#!/usr/bin/env bash
# 打包 Linux 无界面版交付物（需先在构建机上跑过 scripts/build-linux.sh）
# 默认输出到 <仓库>/dist/linux-x86_64/；可用环境变量 DATASIM_OUT_DIR 指定到归档目录，例如：
#   DATASIM_OUT_DIR=/mnt/archive/DataSim数据模拟器/dist/linux-x86_64 bash scripts/package-linux.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${DATASIM_TARGET:-x86_64-unknown-linux-gnu}"
VER=$(grep -m1 '^version' "$ROOT/Cargo.toml" | sed 's/.*"\(.*\)"/\1/')
BIN="${ROOT}/target/${TARGET}/release/datasim"
[ -f "$BIN" ] || { echo "未找到 $BIN，请先运行 bash scripts/build-linux.sh"; exit 1; }
OUT_DIR="${DATASIM_OUT_DIR:-$ROOT/dist/linux-x86_64}"
STAGE="$OUT_DIR/datasim-$VER-linux-x86_64"
rm -rf "$STAGE"
mkdir -p "$STAGE/systemd"
cp "$BIN" "$STAGE/datasim"
chmod 755 "$STAGE/datasim"
cp "$ROOT/packaging/systemd/datasim.service" "$ROOT/packaging/systemd/datasim-user.service" "$STAGE/systemd/"
[ -f "$ROOT/docs/使用说明-linux.html" ] && cp "$ROOT/docs/使用说明-linux.html" "$STAGE/使用说明.html"
[ -f "$ROOT/docs/README-linux.md" ] && cp "$ROOT/docs/README-linux.md" "$STAGE/README.md"
# 变更说明随包（shared/变更说明-v<版本>.html 同步一份在 docs/ 下，文件名带版本号）
[ -f "$ROOT/docs/变更说明-v$VER.html" ] && cp "$ROOT/docs/变更说明-v$VER.html" "$STAGE/变更说明-v$VER.html"
# AGPL-3.0-or-later：许可全文随包分发
[ -f "$ROOT/LICENSE" ] && cp "$ROOT/LICENSE" "$STAGE/LICENSE"
# 归档目录同级的散装副本（方便直接双击/打开，不必解包）
[ -f "$STAGE/使用说明.html" ] && cp "$STAGE/使用说明.html" "$OUT_DIR/使用说明.html"
[ -f "$STAGE/README.md" ] && cp "$STAGE/README.md" "$OUT_DIR/README.md"
cat > "$STAGE/install.sh" <<'SH'
#!/usr/bin/env bash
# DataSim Linux 无界面版快速安装（root）
set -euo pipefail
cd "$(dirname "$0")"
install -m 755 datasim /usr/local/bin/datasim
if id datasim >/dev/null 2>&1; then :; else useradd -r -s /sbin/nologin -d /var/lib/datasim -m datasim; fi
install -d -m 700 -o datasim -g datasim /var/lib/datasim
if [ -f systemd/datasim.service ]; then
  install -m 644 systemd/datasim.service /etc/systemd/system/datasim.service
  systemctl daemon-reload || true
  echo "已安装。启动：systemctl enable --now datasim；然后：sudo -u datasim DATASIM_HOME=/var/lib/datasim datasim api info"
fi
SH
chmod 755 "$STAGE/install.sh"
# 包内校验清单（不含自身；与 Windows 完整包内 MD5SUMS.txt 对称）
( cd "$STAGE" && : > MD5SUMS.txt
  for f in datasim install.sh "变更说明-v$VER.html" LICENSE 使用说明.html README.md systemd/datasim.service systemd/datasim-user.service; do
    [ -f "$f" ] && md5sum "$f" >> MD5SUMS.txt
  done
  sed -i 's/ \*/  /' MD5SUMS.txt )
cd "$OUT_DIR"
tar czf "datasim-$VER-linux-x86_64.tar.gz" "datasim-$VER-linux-x86_64"
# 统一校验清单：tar 包 + 同级散装文档（与归档目录约定一致，GNU md5sum 两空格格式）
{
  md5sum "datasim-$VER-linux-x86_64.tar.gz"
  [ -f "使用说明.html" ] && md5sum "使用说明.html"
  [ -f "README.md" ] && md5sum "README.md"
} > MD5SUMS.txt
echo "== $OUT_DIR =="
ls -l "datasim-$VER-linux-x86_64.tar.gz"
cat MD5SUMS.txt
echo "包内 datasim: $(md5sum "$STAGE/datasim" | sed 's/ \*/  /')"
