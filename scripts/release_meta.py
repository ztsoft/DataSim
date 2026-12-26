#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 GitHub Release 的元数据：附件 MD5SUMS.txt 与 Release 正文 Markdown。

用法（仓库根执行）：
  python scripts/release_meta.py --dist DIR --version 3.9.1 \\
      --notes shared/变更说明-v3.9.1.html \\
      [--out-body DIR/release-body.md] [--title-file DIR/release-title.txt]

--dist 目录内应有 3 个附件：
  DataSim-<版本>-Windows-x64.zip
  datasim-<版本>-linux-x86_64.tar.gz
  DataSim-<版本>-ReleaseNotes.html
脚本写 <dist>/MD5SUMS.txt（3 个附件的校验清单），并把 Release 正文写到 --out-body
（不给则打印到标准输出）。
"""
from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import os
import re
import sys


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def asset_specs(ver: str):
    return [
        (
            f"DataSim-{ver}-Windows-x64.zip",
            f"Windows 完整包：`datasim-gpui.exe`、`使用说明.html`、`变更说明-v{ver}.html`、`LICENSE`、"
            f"`tools\\tongsuo\\`（铜锁 8.5.0）、包内 `MD5SUMS.txt`",
        ),
        (
            f"datasim-{ver}-linux-x86_64.tar.gz",
            f"Linux 完整包：`datasim`、`install.sh`、`systemd/`、`使用说明.html`、`README.md`、"
            f"`变更说明-v{ver}.html`、`LICENSE`、包内 `MD5SUMS.txt`",
        ),
        (
            f"DataSim-{ver}-ReleaseNotes.html",
            "变更说明网页版（与两个包内的同名文件一致）",
        ),
    ]


# ---------- 变更说明 HTML → Markdown（覆盖本仓库 HTML 的结构：h1/h2/h3、p、ul、table） ----------

def _inline(s: str) -> str:
    s = re.sub(r'<span class="tag">(.*?)</span>', r"【\1】", s, flags=re.S)
    s = re.sub(r"<(b|strong)\b[^>]*>(.*?)</\1>", r"**\2**", s, flags=re.S)
    s = re.sub(r"<code\b[^>]*>(.*?)</code>", r"`\1`", s, flags=re.S)
    s = re.sub(r"<br\s*/?>", " ", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = html_lib.unescape(s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def html_to_markdown(src: str) -> str:
    m = re.search(r"(?s)<body[^>]*>(.*)</body>", src)
    body = m.group(1) if m else src
    out = []
    for m in re.finditer(r"(?s)<(h1|h2|h3|p|ul|table)\b[^>]*>(.*?)</\1>", body):
        tag, inner = m.group(1), m.group(2)
        if tag == "h1":
            ms = re.match(r"(?s)(.*?)<small\b[^>]*>(.*?)</small>", inner)
            if ms:
                title, sub = _inline(ms.group(1)), _inline(ms.group(2))
                out.append(f"# {title}" + (f"\n\n*{sub}*" if sub else ""))
            else:
                out.append("# " + _inline(inner))
        elif tag == "h2":
            out.append("## " + _inline(inner))
        elif tag == "h3":
            out.append("### " + _inline(inner))
        elif tag == "p":
            t = _inline(inner)
            if t:
                out.append(t)
        elif tag == "ul":
            items = re.findall(r"(?s)<li\b[^>]*>(.*?)</li>", inner)
            out.append("\n".join("- " + _inline(i) for i in items))
        elif tag == "table":
            rows = []
            for tr in re.findall(r"(?s)<tr\b[^>]*>(.*?)</tr>", inner):
                cells = re.findall(r"(?s)<t[hd]\b[^>]*>(.*?)</t[hd]>", tr)
                rows.append([_inline(c) for c in cells])
            if rows:
                lines = ["| " + " | ".join(rows[0]) + " |",
                         "| " + " | ".join(["---"] * len(rows[0])) + " |"]
                for r in rows[1:]:
                    lines.append("| " + " | ".join(r) + " |")
                out.append("\n".join(lines))
    return "\n\n".join(x for x in out if x.strip())


def build_body(ver: str, dist: str, notes_path: str | None, specs) -> str:
    notes_md = ""
    if notes_path and os.path.isfile(notes_path):
        notes_md = html_to_markdown(open(notes_path, encoding="utf-8").read()).strip()

    rows = ["| 附件 | 平台 / 用途 | 大小 | MD5 |", "| --- | --- | --- | --- |"]
    for name, desc in specs:
        p = os.path.join(dist, name)
        rows.append(f"| `{name}` | {desc} | {os.path.getsize(p):,} B | `{md5_file(p)}` |")
    rows.append("| `MD5SUMS.txt` | 上述附件的校验清单 | — | — |")

    tail = f"""
---

## 下载与校验

{chr(10).join(rows)}

- **Windows**：解压 `DataSim-{ver}-Windows-x64.zip` 后双击 `datasim-gpui.exe` 即可（便携版，不写注册表、不装服务）；首次运行在同级创建 `data\\` 与 `logs\\`。包内已含随包铜锁 8.5.0（`tools\\tongsuo\\`，与 exe 保持相对位置即被优先选用）。
- **Linux**：解压后 `sudo bash install.sh` 安装，或 `./datasim --home /tmp/ds daemon --detach` 临时运行；需系统自带 `libssl.so.3`。
- **校验**：`md5sum -c MD5SUMS.txt`（Linux / Git Bash）或 `certutil -hashfile <文件> MD5`（Windows cmd）。
- **许可**：[AGPL-3.0-or-later](https://github.com/ztsoft/DataSim/blob/main/LICENSE)，各完整包内附 `LICENSE` 全文。
""".strip("\n")

    head = notes_md if notes_md else f"# DataSim {ver} 变更说明"
    return f"{head}\n\n{tail}\n"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(description="生成 Release 附件 MD5SUMS.txt 与正文 Markdown")
    ap.add_argument("--dist", required=True, help="附件所在目录")
    ap.add_argument("--version", required=True, help="版本号，如 3.9.1")
    ap.add_argument("--notes", default=None, help="变更说明 HTML（shared/变更说明-v<版本>.html）")
    ap.add_argument("--out-body", default=None, help="Release 正文输出路径（不给则打印到 stdout）")
    ap.add_argument("--title-file", default=None, help="Release 标题输出路径")
    args = ap.parse_args()

    ver, dist = args.version, args.dist
    specs = asset_specs(ver)
    missing = [n for n, _ in specs if not os.path.isfile(os.path.join(dist, n))]
    if missing:
        raise SystemExit("缺少附件：\n  " + "\n  ".join(missing))

    # 附件清单 MD5SUMS.txt（两空格格式，顺序固定）
    lines = "".join(f"{md5_file(os.path.join(dist, n))}  {n}\n" for n, _ in specs)
    with open(os.path.join(dist, "MD5SUMS.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(lines)

    notes = args.notes or os.path.join("shared", f"变更说明-v{ver}.html")
    if not os.path.isfile(notes):
        print(f"注意：未找到变更说明 {notes}，Release 正文不含变更说明内容", file=sys.stderr)
        notes = None
    body = build_body(ver, dist, notes, specs)

    if args.out_body:
        os.makedirs(os.path.dirname(os.path.abspath(args.out_body)), exist_ok=True)
        with open(args.out_body, "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        print(f"body : {args.out_body} ({len(body)} chars)")
    else:
        sys.stdout.buffer.write(body.encode("utf-8"))

    if args.title_file:
        title = f"DataSim {ver} —— Windows 桌面版 + Linux 无界面版"
        with open(args.title_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(title)
        print(f"title: {args.title_file}")

    print("MD5SUMS.txt:")
    sys.stdout.write(lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
