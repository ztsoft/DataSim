#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""打包 Windows 桌面版完整 zip（GitHub Release 附件 DataSim-<版本>-Windows-x64.zip）。

用法（仓库根执行）：
  python scripts/package-windows.py                     # 取默认构建产物，输出到 windows/dist/
  python scripts/package-windows.py --exe PATH --out PATH [--version X.Y.Z]

包内顶层目录 DataSim-<版本>-Windows-x64/：
  datasim-gpui.exe、使用说明.html、变更说明-v<版本>.html、LICENSE、
  tools/tongsuo/（铜锁 8.5.0，取自 windows/tools/tongsuo/）、MD5SUMS.txt（包内清单）
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_version() -> str:
    cargo = os.path.join(ROOT, "source", "datasim-gpui", "Cargo.toml")
    text = open(cargo, encoding="utf-8").read()
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not m:
        raise SystemExit(f"无法从 {cargo} 读取 version")
    return m.group(1)


def require(path: str, what: str) -> str:
    if not os.path.isfile(path):
        raise SystemExit(f"缺少{what}：{path}")
    return path


def main() -> int:
    # Windows 控制台 / CI 的默认编码可能不是 UTF-8（如 cp1252）：不可编码字符替换输出，避免打印中文文件名时崩溃
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(description="打包 DataSim Windows 完整 zip")
    ap.add_argument("--version", default=None, help="版本号（默认读 source/datasim-gpui/Cargo.toml）")
    ap.add_argument("--exe", default=None, help="datasim-gpui.exe 路径（默认 target 下的 release 产物）")
    ap.add_argument("--out", default=None, help="输出 zip 路径（默认 windows/dist/DataSim-<版本>-Windows-x64.zip）")
    args = ap.parse_args()

    ver = args.version or read_version()
    exe = args.exe or os.path.join(
        ROOT, "source", "datasim-gpui", "target", "x86_64-pc-windows-gnu", "release", "datasim-gpui.exe"
    )
    out = args.out or os.path.join(ROOT, "windows", "dist", f"DataSim-{ver}-Windows-x64.zip")
    manual = require(os.path.join(ROOT, "windows", "dist", "使用说明.html"), "Windows 使用说明")
    notes = require(os.path.join(ROOT, "shared", f"变更说明-v{ver}.html"), "变更说明")
    license_file = require(os.path.join(ROOT, "LICENSE"), "LICENSE")
    tongsuo = os.path.join(ROOT, "windows", "tools", "tongsuo")
    if not os.path.isdir(tongsuo):
        raise SystemExit(f"缺少铜锁目录：{tongsuo}")
    require(exe, "Windows 可执行文件")

    top = f"DataSim-{ver}-Windows-x64"
    stage_root = tempfile.mkdtemp(prefix="datasim-winpkg-")
    stage = os.path.join(stage_root, top)
    try:
        os.makedirs(stage)
        shutil.copy2(exe, os.path.join(stage, "datasim-gpui.exe"))
        shutil.copy2(manual, os.path.join(stage, "使用说明.html"))
        shutil.copy2(notes, os.path.join(stage, f"变更说明-v{ver}.html"))
        shutil.copy2(license_file, os.path.join(stage, "LICENSE"))
        for base, _dirs, files in os.walk(tongsuo):
            for fn in files:
                src = os.path.join(base, fn)
                rel = os.path.relpath(src, os.path.join(ROOT, "windows"))
                dst = os.path.join(stage, rel.replace(os.sep, "/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)

        # 包内 MD5SUMS.txt：普通文件在前，tools/ 在后（与历史包一致；不含自身）
        items = []
        for base, _dirs, files in os.walk(stage):
            for fn in files:
                p = os.path.join(base, fn)
                rel = os.path.relpath(p, stage).replace(os.sep, "/")
                if rel == "MD5SUMS.txt":
                    continue
                items.append((md5_file(p), rel))
        items.sort(key=lambda x: (x[1].startswith("tools/"), x[1]))
        manifest_path = os.path.join(stage, "MD5SUMS.txt")
        with open(manifest_path, "wb") as f:
            f.write("".join(f"{h}  {rel}\n" for h, rel in items).encode("utf-8"))

        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        if os.path.exists(out):
            os.remove(out)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            z.writestr(zipfile.ZipInfo(top + "/"), b"")
            dirs = sorted(
                {os.path.dirname(rel) for _h, rel in items if rel.startswith("tools/")}
            )
            for d in dirs:
                z.writestr(zipfile.ZipInfo(f"{top}/{d}/"), b"")
            for h, rel in items:
                z.write(os.path.join(stage, rel.replace("/", os.sep)), f"{top}/{rel}")
            z.write(manifest_path, f"{top}/MD5SUMS.txt")

        # 回读校验：包内 MD5SUMS.txt 与每个文件逐一比对
        bad = 0
        with zipfile.ZipFile(out) as z:
            manifest = z.read(f"{top}/MD5SUMS.txt").decode("utf-8")
            for line in manifest.splitlines():
                h, rel = line.split("  ", 1)
                got = hashlib.md5(z.read(f"{top}/{rel}")).hexdigest()
                if got != h:
                    bad += 1
                    print(f"FAIL {rel}", file=sys.stderr)
            names = z.namelist()
        print(f"zip : {out}")
        print(f"size: {os.path.getsize(out)} B  md5: {md5_file(out)}")
        print(f"entries: {len(names)}  inner md5 mismatches: {bad}")
        for h, rel in items:
            print(f"  {h}  {rel}")
        return 0 if bad == 0 else 1
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
