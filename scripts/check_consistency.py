#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DataSim 版本 / 归档 / 文档一致性校验（仅 Python 标准库，Windows 与 Linux 通用）。

用法（仓库任意目录执行）:
  python3 scripts/check_consistency.py
  python3 scripts/check_consistency.py --root D:/path/to/repo

校验项（每项输出 [PASS] 或 [FAIL]；任一 [FAIL] 时退出码为 1）:
  1. source/datasim-gpui/Cargo.toml 的 [package].version
  2. source/datasim-gpui/src/changelog.rs 的 RELEASES 头部版本，且数组含当前版本
  3. windows/dist 与 linux/dist 的完整包文件名版本（不允许旧版本完整包残留）
  4. 根 MD5SUMS.txt、windows/dist/MD5SUMS.txt、linux/dist/MD5SUMS.txt：路径存在且 MD5 一致
  5. 两个完整包内的 MD5SUMS.txt：成员 MD5 一致，且列出包内全部文件
  6. 根 README.md、readme/README.zh-TW.md、readme/README.en.md 的下载表：附件名、大小、MD5、版本一致
  7. shared/维护手册.md：当前版本标记、第七节交付物表（含包内成员行与别名）与归档一致
  8. 可选提示 [HINT]（不计入失败）：src/pages.rs 的 help_page 是否覆盖当前版本更新要点中的能力关键词

说明：
  - 分支/CI 中脚本只依赖 Python 3 标准库，不调用 cargo / git / zip / tar 命令行。
  - 若新增了发布附件，请同步更新本脚本的 expected_assets 与 README 下载表校验规则。
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import tarfile
import zipfile

DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 版本号（允许可选预发布后缀）
SEMVER = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?"
SEMVER_RE = re.compile(r"^" + SEMVER + r"$")

# md5sum 文本格式：<32位十六进制><空格><空格或*><相对路径>
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{32}) [ *](.+)$")

# 仅用于 help_page 覆盖度的可选提示关键词（命中即提示，不判失败）
HELP_KEYWORDS = [
    "MCP", "SNMP", "Syslog", "Kafka", "Avro", "OID", "TLS", "TLCP", "PQC",
    "ML-KEM", "ML-DSA", "SLH-DSA", "KEM", "SM2", "CSV", "HTTPS", "REST", "mTLS",
    "systemd", "Linux", "数据库", "证书", "引擎", "配置", "命令行", "算法探测",
    "模板变量", "口令", "团体名", "监控", "导出", "后台",
]

BT = chr(96)  # 反引号


class Report:
    """收集 PASS / FAIL / HINT 并打印。"""

    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.hinted = 0

    def check(self, name: str, problems: list, detail: str = "") -> None:
        if problems:
            self.failed += 1
            print(f"[FAIL] {name}")
            for p in problems:
                print(f"       - {p}")
        else:
            self.passed += 1
            suffix = f"（{detail}）" if detail else ""
            print(f"[PASS] {name}{suffix}")

    def hint(self, name: str, notes: list, detail: str = "") -> None:
        if notes:
            self.hinted += 1
            print(f"[HINT] {name}（可选提示，不计入失败）")
            for n in notes:
                print(f"       - {n}")
        else:
            self.passed += 1
            suffix = f"（{detail}）" if detail else ""
            print(f"[PASS] {name}{suffix}")


def md5_file(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def file_info(path: str):
    """返回 (size, md5)；文件不存在或不可读返回 None。"""
    try:
        if not os.path.isfile(path):
            return None
        return (os.path.getsize(path), md5_file(path))
    except OSError:
        return None


def read_text(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
    return data.decode("utf-8-sig")


def read_text_safe(path: str):
    try:
        return read_text(path), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def under(root: str, rel: str) -> str:
    """把 / 分隔的相对路径拼到 root 下。"""
    return os.path.join(root, *[p for p in rel.split("/") if p])


# ---------------------------------------------------------------------------
# 版本来源：Cargo.toml 与 changelog.rs
# ---------------------------------------------------------------------------

def read_cargo_version(root: str):
    rel = "source/datasim-gpui/Cargo.toml"
    path = under(root, rel)
    if not os.path.isfile(path):
        return None, f"缺少文件 {rel}", None
    text, err = read_text_safe(path)
    if text is None:
        return None, f"无法读取 {rel}: {err}", None
    in_package = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[\s*([^\[\]]+?)\s*\]$", line)
        if m:
            in_package = (m.group(1).strip() == "package")
            continue
        if in_package:
            m = re.match(r'^version\s*=\s*"([^"]+)"\s*(?:#.*)?$', line)
            if m:
                return m.group(1), None, f"{rel}:{lineno}"
    return None, f'{rel} 的 [package] 段未找到 version = "..."', None


def strip_rust_comments(src: str) -> str:
    """去掉 Rust 行注释与块注释，保留字符串字面量与换行（用于稳健定位块结构）。"""
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = src.find("\n", i)
            if j == -1:
                j = n
            out.append(" " * (j - i))
            i = j
        elif c == "/" and nxt == "*":
            j = src.find("*/", i + 2)
            j = n - 2 if j == -1 else j
            chunk = src[i:j + 2]
            out.append("".join("\n" if ch == "\n" else " " for ch in chunk))
            i = j + 2
        elif c == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            i = j
        elif c == "r" and (nxt == '"' or nxt == "#") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                end = '"' + "#" * hashes
                k = src.find(end, j + 1)
                k = n if k == -1 else k + len(end)
                out.append(src[i:k])
                i = k
            else:
                out.append(c)
                i += 1
        elif c == "'":
            m = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^'\\])'", src[i:i + 16])
            if m:
                out.append(m.group(0))
                i += len(m.group(0))
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def rust_block(src: str, start_idx: int, open_ch: str, close_ch: str):
    """从 start_idx 起找第一个 open_ch，返回配对的 (block, (start, end))；跳过字符串与字符字面量。"""
    i = src.find(open_ch, start_idx)
    if i == -1:
        return None, None
    depth = 0
    j = i
    n = len(src)
    while j < n:
        c = src[j]
        if c == '"':
            j += 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            continue
        if c == "'":
            m = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]+\}|.)|[^'\\])'", src[j:j + 16])
            if m:
                j += len(m.group(0))
                continue
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return src[i:j + 1], (i, j + 1)
        j += 1
    return None, None


def check_changelog(root: str, version: str, rep: Report):
    """校验 changelog.rs 的 RELEASES 头部版本；返回头部 release 的 highlights 列表（供 hint 使用）。"""
    rel = "source/datasim-gpui/src/changelog.rs"
    problems = []
    highlights: list = []
    path = under(root, rel)
    if not os.path.isfile(path):
        rep.check("changelog.rs RELEASES 头部版本", [f"缺少文件 {rel}"])
        return highlights
    raw, err = read_text_safe(path)
    if raw is None:
        rep.check("changelog.rs RELEASES 头部版本", [f"无法读取 {rel}: {err}"])
        return highlights
    src = strip_rust_comments(raw)
    decl = re.search(r"\bconst\s+RELEASES\b", src)
    block = None
    if not decl:
        problems.append(f"{rel}: 未找到 const RELEASES 定义")
    else:
        eq = src.find("=", decl.end())
        if eq == -1:
            problems.append(f"{rel}: RELEASES 定义缺少 '='")
        else:
            block, _span = rust_block(src, eq, "[", "]")
            if block is None:
                problems.append(f"{rel}: 无法定位 RELEASES 的数组字面量（[...]）")
    head_ver = None
    if block is not None:
        versions = re.findall(r'\bversion\s*:\s*"([^"]+)"', block)
        if not versions:
            problems.append(f"{rel}: RELEASES 数组内未解析到 version: \"...\" 字面量")
        else:
            head_ver = versions[0]
            if head_ver != version:
                problems.append(f"{rel}: RELEASES 头部版本为 {head_ver}，Cargo.toml 为 {version}")
            if version not in versions:
                problems.append(f"{rel}: RELEASES 数组中不包含当前版本 {version}")
            dups = sorted({v for v in versions if versions.count(v) > 1})
            if dups:
                problems.append(f"{rel}: RELEASES 中版本重复: {', '.join(dups)}")
            # 取头部记录的 highlights（仅用于可选提示）
            hv = re.search(r'\bversion\s*:\s*"' + re.escape(head_ver) + r'"', block)
            if hv:
                hm = re.search(r"\bhighlights\s*:\s*&", block[hv.end():])
                if hm:
                    hl_block, _ = rust_block(block, hv.end() + hm.end(), "[", "]")
                    if hl_block:
                        highlights = re.findall(r'"((?:[^"\\]|\\.)*)"', hl_block)
    detail = f"Cargo 版本 {version} 位于 RELEASES 头部" if not problems else ""
    rep.check("changelog.rs RELEASES 头部版本", problems, detail)
    return highlights


# ---------------------------------------------------------------------------
# 校验清单与完整包
# ---------------------------------------------------------------------------

def parse_manifest(text: str, label: str):
    entries = []
    problems = []
    seen = set()
    for lineno, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip("\r")
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            continue
        m = MANIFEST_LINE_RE.match(line)
        if not m:
            problems.append(f"{label}:{lineno} 无法识别（应为 '32位MD5 + 两空格 + 相对路径'）: {line[:80]!r}")
            continue
        digest = m.group(1).lower()
        rel = m.group(2)
        if rel in seen:
            problems.append(f"{label}:{lineno} 重复条目: {rel}")
        seen.add(rel)
        entries.append((lineno, digest, rel))
    if not entries and not problems:
        problems.append(f"{label} 为空清单")
    return entries, problems


def resolve_manifest_path(base: str, rel: str):
    if "\\" in rel:
        return None, f"清单路径含反斜杠（应使用 /）: {rel}"
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        return None, f"清单路径不允许为绝对路径: {rel}"
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None, f"清单路径不合法（空段/./..）: {rel}"
    return os.path.join(base, *parts), None


def verify_manifest(base: str, manifest_path: str, display: str, required=()):
    """校验清单中每个路径存在且 MD5 与实际文件一致；required 为必须列出的相对路径。"""
    entries = []
    problems = []
    if not os.path.isfile(manifest_path):
        return entries, [f"缺少校验清单 {display}"]
    text, err = read_text_safe(manifest_path)
    if text is None:
        return entries, [f"无法读取 {display}: {err}"]
    entries, problems = parse_manifest(text, display)
    listed = set()
    for lineno, digest, rel in entries:
        listed.add(rel)
        full, perr = resolve_manifest_path(base, rel)
        if perr:
            problems.append(f"{display}:{lineno} {perr}")
            continue
        if not os.path.isfile(full):
            problems.append(f"{display}:{lineno} 路径不存在: {rel}")
            continue
        try:
            actual = md5_file(full)
        except OSError as exc:
            problems.append(f"{display}:{lineno} 无法读取 {rel}: {exc}")
            continue
        if actual != digest:
            problems.append(f"{display}:{lineno} MD5 不一致: {rel}（清单 {digest}，实际 {actual}）")
    for req in required:
        if req not in listed:
            problems.append(f"{display} 缺少必需条目: {req}")
    return entries, problems


def read_zip_members(path: str, top: str):
    """读取 zip 内 top/ 下全部文件，返回 (members, manifest_bytes, problems)。"""
    members = {}
    manifest_bytes = None
    problems = []
    try:
        with zipfile.ZipFile(path) as z:
            bad = z.testzip()
            if bad is not None:
                problems.append(f"zip CRC 校验失败: {bad}")
            for info in z.infolist():
                if info.is_dir():
                    continue
                name = info.filename.replace("\\", "/")
                if not name.startswith(top + "/"):
                    problems.append(f"zip 含顶层目录 {top}/ 之外的文件: {info.filename}")
                    continue
                rel = name[len(top) + 1:]
                h = hashlib.md5()
                size = 0
                chunks = []
                with z.open(info) as f:
                    while True:
                        chunk = f.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        h.update(chunk)
                        if rel == "MD5SUMS.txt":
                            chunks.append(chunk)
                if rel == "MD5SUMS.txt":
                    manifest_bytes = b"".join(chunks)
                members[rel] = (size, h.hexdigest())
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        return {}, None, [f"无法读取 zip {path}: {type(exc).__name__}: {exc}"]
    return members, manifest_bytes, problems


def read_tar_members(path: str, top: str):
    """读取 tar.gz 内 top/ 下全部普通文件，返回 (members, manifest_bytes, problems)。"""
    members = {}
    manifest_bytes = None
    problems = []
    try:
        with tarfile.open(path, "r:gz") as tf:
            for m in tf.getmembers():
                name = m.name.replace("\\", "/")
                if name.startswith("./"):
                    name = name[2:]
                if m.isdir():
                    continue
                if not name.startswith(top + "/"):
                    problems.append(f"tar 含顶层目录 {top}/ 之外的条目: {m.name}")
                    continue
                rel = name[len(top) + 1:]
                if not m.isfile():
                    problems.append(f"tar 含非普通文件条目: {m.name}")
                    continue
                fobj = tf.extractfile(m)
                if fobj is None:
                    problems.append(f"无法读取 tar 成员: {m.name}")
                    continue
                h = hashlib.md5()
                size = 0
                chunks = []
                while True:
                    chunk = fobj.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    h.update(chunk)
                    if rel == "MD5SUMS.txt":
                        chunks.append(chunk)
                if rel == "MD5SUMS.txt":
                    manifest_bytes = b"".join(chunks)
                members[rel] = (size, h.hexdigest())
    except (tarfile.TarError, OSError, EOFError) as exc:
        return {}, None, [f"无法读取 tar.gz {path}: {type(exc).__name__}: {exc}"]
    return members, manifest_bytes, problems


def verify_inner_manifest(archive_label: str, top: str, members: dict, manifest_bytes):
    if manifest_bytes is None:
        return [f"{archive_label} 缺少包内 {top}/MD5SUMS.txt"]
    try:
        text = manifest_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return [f"{archive_label} 包内 MD5SUMS.txt 不是 UTF-8: {exc}"]
    entries, problems = parse_manifest(text, f"{archive_label}:{top}/MD5SUMS.txt")
    listed = set()
    for lineno, digest, rel in entries:
        listed.add(rel)
        if rel not in members:
            problems.append(f"{archive_label} 包内清单第 {lineno} 行指向不存在的成员: {rel}")
            continue
        actual = members[rel][1]
        if actual != digest:
            problems.append(f"{archive_label} 包内清单 MD5 不一致: {rel}（清单 {digest}，实际 {actual}）")
    for rel in sorted(members):
        if rel == "MD5SUMS.txt":
            continue
        if rel not in listed:
            problems.append(f"{archive_label} 包内清单漏列文件: {rel}")
    return problems


def find_dist_archives(dist_dir: str, pattern: str, expected: str, label: str):
    problems = []
    if not os.path.isdir(dist_dir):
        return [f"目录不存在: {label}"]
    try:
        names = sorted(os.listdir(dist_dir))
    except OSError as exc:
        return [f"无法列出 {label}: {exc}"]
    archives = [n for n in names if re.fullmatch(pattern, n)]
    if expected not in archives:
        problems.append(f"{label} 缺少完整包 {expected}（现有完整包: {', '.join(archives) or '无'}）")
    for n in archives:
        if n != expected:
            problems.append(f"{label} 存在版本/名称不一致的旧完整包: {n}（应为 {expected}）")
    return problems


# ---------------------------------------------------------------------------
# README 下载表
# ---------------------------------------------------------------------------

def split_md_row(line: str):
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def check_readme(root: str, rel: str, version: str, expected_assets: dict):
    path = under(root, rel)
    if not os.path.isfile(path):
        return [f"缺少文件 {rel}"]
    text, err = read_text_safe(path)
    if text is None:
        return [f"无法读取 {rel}: {err}"]
    problems = []
    lines = text.splitlines()
    sec_start = None
    for i, ln in enumerate(lines):
        if re.match(r"^##\s+", ln) and "📦" in ln:
            sec_start = i
            break
    if sec_start is None:
        return [f"{rel}: 未找到 '## 📦 ...' 下载章节标题"]
    sec_end = len(lines)
    for i in range(sec_start + 1, len(lines)):
        if re.match(r"^##\s+", lines[i]):
            sec_end = i
            break
    table = []
    for i in range(sec_start + 1, sec_end):
        if lines[i].lstrip().startswith("|"):
            table.append((i + 1, lines[i]))
        elif table:
            break
    if len(table) < 3:
        return [f"{rel}: 下载章节未找到 Markdown 下载表"]
    header = split_md_row(table[0][1])
    if len(header) < 3 or "MD5" not in header[-1].upper() or not ("大小" in header[-2] or header[-2].strip().lower() == "size"):
        return [f"{rel}:{table[0][0]} 下载表表头无法识别（期望 ... | 大小/Size | MD5）: {table[0][1].strip()}"]
    sep = split_md_row(table[1][1])
    if len(sep) != len(header) or not all(re.fullmatch(r":?-{3,}:?", c.replace(" ", "")) for c in sep):
        return [f"{rel}:{table[1][0]} 下载表缺少合法分隔行"]
    rows = table[2:]
    seen = {}
    name_re = re.compile(r"^" + BT + r"([^" + BT + r"]+)" + BT + r"$")
    for lineno, raw in rows:
        cells = split_md_row(raw)
        if len(cells) != len(header):
            problems.append(f"{rel}:{lineno} 下载表列数不符（{len(cells)} != {len(header)}）")
            continue
        m = name_re.match(cells[0].strip())
        if not m:
            problems.append(f"{rel}:{lineno} 第一列应为反引号包裹的附件名: {cells[0]!r}")
            continue
        name = m.group(1).strip()
        if name in seen:
            problems.append(f"{rel}:{lineno} 附件 {name} 重复出现（另见第 {seen[name]} 行）")
            continue
        seen[name] = lineno
        if name not in expected_assets:
            problems.append(
                f"{rel}:{lineno} 出现未预期的附件行 {name}（不是当前版本 {version} 的发布物；如确为新增发布物，请同步更新 scripts/check_consistency.py）"
            )
            continue
        info = expected_assets[name]
        size_cell = cells[-2].strip()
        md5_cell = cells[-1].strip()
        placeholders = ("—", "-", "–", "N/A", "")
        if name == "MD5SUMS.txt" and size_cell.strip(BT + " ") in placeholders:
            if md5_cell.strip(BT + " ") not in placeholders:
                problems.append(f"{rel}:{lineno} MD5SUMS.txt 行 MD5 列应为占位符 — 或真实 MD5")
            continue
        if info is None:
            problems.append(f"{rel}:{lineno} 无法核对 {name}: 对应实际文件不存在")
            continue
        sm = re.fullmatch(r"([0-9][0-9,]*)\s*B", size_cell)
        if not sm:
            problems.append(f"{rel}:{lineno} {name} 大小格式无法识别（期望如 11,441,082 B）: {size_cell!r}")
        else:
            got = int(sm.group(1).replace(",", ""))
            if got != info[0]:
                problems.append(f"{rel}:{lineno} {name} 大小不一致：文档 {size_cell}，实际 {info[0]} B")
        mm = re.fullmatch(r"[0-9a-fA-F]{32}", md5_cell.strip().strip(BT).strip())
        if not mm:
            problems.append(f"{rel}:{lineno} {name} MD5 格式无法识别: {md5_cell!r}")
        elif mm.group(0).lower() != info[1]:
            problems.append(f"{rel}:{lineno} {name} MD5 不一致：文档 {mm.group(0)}，实际 {info[1]}")
    for name in expected_assets:
        if name not in seen:
            problems.append(f"{rel}: 下载表缺少附件行 {name}")
    # 下载章节内的版本字样与产物名必须与当前版本一致
    sec_text = "\n".join(lines[sec_start:sec_end])
    artifact_re = re.compile(
        r"DataSim-(" + SEMVER + r")-Windows-x64\.zip"
        r"|datasim-(" + SEMVER + r")-linux-x86_64\.tar\.gz"
        r"|DataSim-(" + SEMVER + r")-ReleaseNotes\.html"
        r"|变更说明-v(" + SEMVER + r")\.html"
    )
    for mm in artifact_re.finditer(sec_text):
        got = next(g for g in mm.groups() if g is not None)
        if got != version:
            problems.append(f"{rel}: 下载章节出现其他版本的产物名 {mm.group(0)}（当前版本 {version}）")
    for mm in re.finditer(r"(?<![0-9A-Za-z])v(" + SEMVER + r")(?![0-9A-Za-z.])", sec_text):
        if mm.group(1) != version:
            problems.append(f"{rel}: 下载章节出现其他版本标记 v{mm.group(1)}（当前版本 {version}）")
    return list(dict.fromkeys(problems))


# ---------------------------------------------------------------------------
# 维护手册
# ---------------------------------------------------------------------------

def find_member(members: dict, name: str):
    """在包内成员表中按相对路径或唯一 basename 查找，返回 (rel, (size, md5), error)。"""
    if name in members:
        return name, members[name], None
    base = name.rsplit("/", 1)[-1]
    matches = sorted(rel for rel in members if rel.rsplit("/", 1)[-1] == base)
    if not matches:
        return None, None, f"包内不存在成员 {name}"
    if len(matches) > 1:
        return None, None, f"包内存在多个同名成员 {base}: {', '.join(matches)}"
    return matches[0], members[matches[0]], None


def verify_alias(tok: str, row_size: int, row_md5: str, root: str, members_by_archive: dict):
    """验证手册表格行中的别名（根相对路径 或 两个完整包内的同名成员）。"""
    out = []
    norm = tok.replace("\\", "/")
    if "/" in norm:
        info = file_info(under(root, norm))
        if info is None:
            return [f"别名路径不存在: {tok}"]
        if info != (row_size, row_md5):
            out.append(f"别名 {tok} 与表不一致：表 {row_size} B / {row_md5}，实际 {info[0]} B / {info[1]}")
        return out
    found = False
    for key, label in (("zip", "Windows zip"), ("tar", "Linux tar")):
        members = members_by_archive.get(key) or {}
        matches = sorted(rel for rel in members if rel.rsplit("/", 1)[-1] == norm)
        if not matches:
            continue
        found = True
        if len(matches) > 1:
            out.append(f"{label} 包内存在多个同名成员 {norm}: {', '.join(matches)}")
            continue
        info = members[matches[0]]
        if info != (row_size, row_md5):
            out.append(f"{label} 包内 {matches[0]} 与表不一致：表 {row_size} B / {row_md5}，实际 {info[0]} B / {info[1]}")
    if not found:
        out.append(f"别名 {tok} 在根目录与两个完整包内均未找到")
    return out


def check_manual(root: str, version: str, members_by_archive: dict, win_archive_rel: str, linux_archive_rel: str):
    rel = "shared/维护手册.md"
    path = under(root, rel)
    if not os.path.isfile(path):
        return [f"缺少文件 {rel}"]
    text, err = read_text_safe(path)
    if text is None:
        return [f"无法读取 {rel}: {err}"]
    problems = []
    lines = text.splitlines()
    # 1) 当前版本标记
    marks = re.findall(r"\*\*当前版本\s+([0-9][0-9A-Za-z.+-]*)", text)
    if not marks:
        problems.append(f"{rel}: 未找到 '**当前版本 X.Y.Z（日期）**' 版本标记")
    for got in marks:
        if got != version:
            problems.append(f"{rel}: 当前版本标记为 {got}，与 Cargo.toml 的 {version} 不一致")
    # 2) 全文出现的完整包文件名必须使用当前版本
    for mm in re.finditer(r"(DataSim-(" + SEMVER + r")-Windows-x64\.zip|datasim-(" + SEMVER + r")-linux-x86_64\.tar\.gz)", text):
        got = mm.group(2) or mm.group(3)
        if got != version:
            problems.append(f"{rel}: 出现其他版本的完整包名 {mm.group(0)}（当前版本 {version}）")
    # 3) 第七节标题与交付物表
    heading_idx = None
    heading_ver = None
    for i, ln in enumerate(lines):
        m = re.match(r"^##\s+七、交付物与校验(?:\s*[（(]([^）)]+)[）)])?\s*$", ln)
        if m:
            heading_idx = i
            heading_ver = m.group(1)
            break
    if heading_idx is None:
        problems.append(f"{rel}: 未找到 '## 七、交付物与校验（版本）' 章节标题")
        return problems
    if heading_ver is not None and heading_ver.strip() != version:
        problems.append(f"{rel}:{heading_idx + 1} 第七节标题版本为 {heading_ver.strip()}，当前版本为 {version}")
    table = []
    started = False
    for i in range(heading_idx + 1, len(lines)):
        ln = lines[i]
        if re.match(r"^##\s+", ln):
            break
        if ln.lstrip().startswith("|"):
            table.append((i + 1, ln))
            started = True
        elif started:
            break
    if len(table) < 3:
        problems.append(f"{rel}:{heading_idx + 1} 第七节未找到交付物 Markdown 表格")
        return problems
    header = split_md_row(table[0][1])
    if len(header) != 3 or "MD5" not in header[-1].upper() or "大小" not in header[1]:
        problems.append(f"{rel}:{table[0][0]} 第七节表头无法识别（期望 文件 | 大小 | MD5）: {table[0][1].strip()}")
        return problems
    sep = split_md_row(table[1][1])
    if len(sep) != 3 or not all(re.fullmatch(r":?-{3,}:?", c.replace(" ", "")) for c in sep):
        problems.append(f"{rel}:{table[1][0]} 第七节表格缺少合法分隔行")
        return problems
    token_re = re.compile(BT + r"([^" + BT + r"]+)" + BT)
    current_archive = None
    saw_win_archive = False
    saw_linux_archive = False
    verified_rows = 0
    for lineno, raw in table[2:]:
        cells = split_md_row(raw)
        if len(cells) != 3:
            problems.append(f"{rel}:{lineno} 第七节表格列数不符（期望 3 列）")
            continue
        first, size_cell, md5_cell = cells
        sm = re.search(r"([0-9][0-9,]*)\s*B\b", size_cell)
        mm = re.fullmatch(r"[0-9a-fA-F]{32}", md5_cell.strip().strip(BT).strip())
        if not sm or not mm:
            problems.append(f"{rel}:{lineno} 无法解析大小/MD5 列: {size_cell!r} | {md5_cell!r}")
            continue
        row_size = int(sm.group(1).replace(",", ""))
        row_md5 = mm.group(0).lower()
        tokens = token_re.findall(first)
        if not tokens:
            problems.append(f"{rel}:{lineno} 未找到反引号包裹的文件名: {first!r}")
            continue
        row_problems = []
        if first.lstrip().startswith("↳"):
            if current_archive is None:
                problems.append(f"{rel}:{lineno} '↳ 包内' 行之前没有完整包行，无法确定所属压缩包")
                continue
            arch_key = current_archive
            arch_label = "Windows zip" if arch_key == "zip" else "Linux tar"
            mname = tokens[0]
            rel_member, minfo, merr = find_member(members_by_archive.get(arch_key) or {}, mname)
            if merr:
                row_problems.append(f"{arch_label} {merr}")
            elif minfo != (row_size, row_md5):
                row_problems.append(
                    f"{arch_label} 包内 {rel_member} 与表不一致：表 {row_size} B / {row_md5}，实际 {minfo[0]} B / {minfo[1]}"
                )
            for tok in tokens[1:]:
                row_problems.extend(verify_alias(tok, row_size, row_md5, root, members_by_archive))
        else:
            primary = tokens[0]
            rel_norm = primary.replace("\\", "/")
            finfo = file_info(under(root, rel_norm))
            if finfo is None:
                problems.append(f"{rel}:{lineno} 路径不存在: {primary}")
                continue
            if finfo != (row_size, row_md5):
                row_problems.append(
                    f"{primary} 与表不一致：表 {row_size} B / {row_md5}，实际 {finfo[0]} B / {finfo[1]}"
                )
            if rel_norm == win_archive_rel:
                current_archive = "zip"
                saw_win_archive = True
            elif rel_norm == linux_archive_rel:
                current_archive = "tar"
                saw_linux_archive = True
            for tok in tokens[1:]:
                row_problems.extend(verify_alias(tok, row_size, row_md5, root, members_by_archive))
            if "包内同名" in first:
                arch_key = "zip" if rel_norm.startswith("windows/") else ("tar" if rel_norm.startswith("linux/") else None)
                if arch_key is None:
                    row_problems.append("含 '包内同名' 但无法判断属于哪个完整包")
                else:
                    base = rel_norm.rsplit("/", 1)[-1]
                    arch_label = "Windows zip" if arch_key == "zip" else "Linux tar"
                    rel_member, minfo, merr = find_member(members_by_archive.get(arch_key) or {}, base)
                    if merr:
                        row_problems.append(f"{arch_label} {merr}")
                    elif minfo != (row_size, row_md5):
                        row_problems.append(
                            f"{arch_label} 包内同名 {rel_member} 与表不一致：表 {row_size} B / {row_md5}，实际 {minfo[0]} B / {minfo[1]}"
                        )
        verified_rows += 1
        if row_problems:
            problems.append(f"{rel}:{lineno} " + "；".join(row_problems))
    if not saw_win_archive:
        problems.append(f"{rel}: 第七节表格缺少 Windows 完整包行 {win_archive_rel}")
    if not saw_linux_archive:
        problems.append(f"{rel}: 第七节表格缺少 Linux 完整包行 {linux_archive_rel}")
    return problems, verified_rows


# ---------------------------------------------------------------------------
# 可选提示：help_page 覆盖度
# ---------------------------------------------------------------------------

def check_help_hint(root: str, highlights: list):
    rel = "source/datasim-gpui/src/pages.rs"
    path = under(root, rel)
    if not os.path.isfile(path):
        return [f"缺少 {rel}，跳过覆盖度提示"], False
    raw, err = read_text_safe(path)
    if raw is None:
        return [f"无法读取 {rel}: {err}"], False
    src = strip_rust_comments(raw)
    m = re.search(r"\bfn\s+help_page\s*\(", src)
    if not m:
        return [f"{rel}: 未找到 fn help_page（可能已改名，请更新本提示规则）"], False
    block, _span = rust_block(src, m.end(), "{", "}")
    if block is None:
        return [f"{rel}: 无法定位 help_page 函数体"], False
    literals = re.findall(r'"((?:[^"\\]|\\.)*)"', block)
    help_text = "\n".join(literals)
    if not help_text.strip():
        return [f"{rel}: help_page 函数体内未提取到说明文本字面量"], False
    notes = []
    for idx, hl in enumerate(highlights, 1):
        kws = [k for k in HELP_KEYWORDS if k in hl]
        missing = [k for k in kws if k not in help_text]
        if kws and missing:
            notes.append(
                f"更新要点 {idx} 提到 {', '.join(missing)}，但 GUI help_page 文本中未出现（可能由命令行/无头版覆盖，请人工确认是否需要在“使用说明”页补充）"
            )
    return notes, True


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    # Windows 控制台默认编码可能不是 UTF-8：遇到不可编码字符替换输出，避免打印中文文件名时崩溃
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="DataSim 版本 / 归档 / 文档一致性校验（仅标准库）")
    ap.add_argument("--root", default=DEFAULT_ROOT, help="仓库根目录（默认取本脚本所在仓库）")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)
    rep = Report()
    print(f"DataSim 一致性校验  root={root}")

    # 1. Cargo.toml 版本
    version, err, ver_loc = read_cargo_version(root)
    if version is None:
        rep.check("Cargo.toml 版本", [err])
        print()
        print(f"结果：通过 {rep.passed} 项，失败 {rep.failed} 项，提示 {rep.hinted} 项")
        print("一致性校验未通过：无法读取当前版本，后续检查已跳过。")
        return 1
    ver_problems = []
    if not SEMVER_RE.match(version):
        ver_problems.append(f"版本号格式不符合 x.y.z（可带 -预发布后缀）: {version!r}")
    rep.check("Cargo.toml 版本", ver_problems, f"version = {version}（{ver_loc}）")
    print(f"当前版本: {version}")

    # 2. changelog.rs RELEASES
    head_highlights = check_changelog(root, version, rep)

    # 3. 完整包文件名版本
    win_name = f"DataSim-{version}-Windows-x64.zip"
    linux_name = f"datasim-{version}-linux-x86_64.tar.gz"
    win_top = f"DataSim-{version}-Windows-x64"
    linux_top = f"datasim-{version}-linux-x86_64"
    win_zip_rel = f"windows/dist/{win_name}"
    linux_tgz_rel = f"linux/dist/{linux_name}"
    notes_rel = f"shared/变更说明-v{version}.html"
    win_zip = under(root, win_zip_rel)
    linux_tgz = under(root, linux_tgz_rel)
    notes_path = under(root, notes_rel)
    root_md5_rel = "MD5SUMS.txt"
    root_md5 = under(root, root_md5_rel)
    win_dist_dir = under(root, "windows/dist")
    linux_dist_dir = under(root, "linux/dist")
    dist_problems = []
    dist_problems.extend(find_dist_archives(win_dist_dir, r"DataSim-.+-Windows-x64\.zip", win_name, "windows/dist"))
    dist_problems.extend(find_dist_archives(linux_dist_dir, r"datasim-.+-linux-x86_64\.tar\.gz", linux_name, "linux/dist"))
    rep.check("完整包文件名版本", dist_problems, f"{win_name}、{linux_name}")

    # 4. 根与 dist 校验清单
    manifest_problems = []
    root_required = [
        win_zip_rel,
        "windows/dist/使用说明.html",
        notes_rel,
        "LICENSE",
        linux_tgz_rel,
        "linux/dist/使用说明.html",
        "linux/dist/README.md",
    ]
    _, p = verify_manifest(root, root_md5, root_md5_rel, required=root_required)
    manifest_problems.extend(p)
    for base, mrel, req, label in (
        (win_dist_dir, "MD5SUMS.txt", [win_name, "使用说明.html"], "windows/dist/MD5SUMS.txt"),
        (linux_dist_dir, "MD5SUMS.txt", [linux_name, "使用说明.html", "README.md"], "linux/dist/MD5SUMS.txt"),
    ):
        _, p = verify_manifest(base, os.path.join(base, mrel), label, required=req)
        manifest_problems.extend(p)
    rep.check("校验清单 MD5 与路径（根 + windows/dist + linux/dist）", manifest_problems)

    # 5. 完整包内清单
    win_info = file_info(win_zip)
    tgz_info = file_info(linux_tgz)
    notes_info = file_info(notes_path)
    root_md5_info = file_info(root_md5)
    members_by_archive = {"zip": {}, "tar": {}}
    if win_info is None:
        rep.check("Windows 完整包 zip 与包内清单", [f"缺少完整包 {win_zip_rel}"])
    else:
        zmembers, zmanifest, zp = read_zip_members(win_zip, win_top)
        members_by_archive["zip"] = zmembers
        zp = list(zp) + verify_inner_manifest("Windows 完整包", win_top, zmembers, zmanifest)
        rep.check(
            "Windows 完整包 zip 与包内清单",
            zp,
            f"{win_top}/ 下 {len(zmembers)} 个文件，包内 MD5SUMS.txt 一致且无漏列",
        )
    if tgz_info is None:
        rep.check("Linux 完整包 tar.gz 与包内清单", [f"缺少完整包 {linux_tgz_rel}"])
    else:
        tmembers, tmanifest, tp = read_tar_members(linux_tgz, linux_top)
        members_by_archive["tar"] = tmembers
        tp = list(tp) + verify_inner_manifest("Linux 完整包", linux_top, tmembers, tmanifest)
        rep.check(
            "Linux 完整包 tar.gz 与包内清单",
            tp,
            f"{linux_top}/ 下 {len(tmembers)} 个文件，包内 MD5SUMS.txt 一致且无漏列",
        )

    # 6. 三份 README 下载表
    expected_assets = {
        win_name: win_info,
        linux_name: tgz_info,
        f"DataSim-{version}-ReleaseNotes.html": notes_info,
        "MD5SUMS.txt": root_md5_info,
    }
    for rel in ("README.md", "readme/README.zh-TW.md", "readme/README.en.md"):
        problems = check_readme(root, rel, version, expected_assets)
        rep.check(f"README 下载表与归档一致（{rel}）", problems, "附件名 / 大小 / MD5 / 版本一致")

    # 7. 维护手册
    mp = check_manual(root, version, members_by_archive, win_zip_rel, linux_tgz_rel)
    if isinstance(mp, tuple):
        manual_problems, verified_rows = mp
        rep.check(
            "维护手册版本与第七节交付物表",
            manual_problems,
            f"当前版本标记、章节标题与 {verified_rows} 行交付物（含包内成员/别名）一致",
        )
    else:
        rep.check("维护手册版本与第七节交付物表", mp)

    # 8. 可选提示
    notes, ok = check_help_hint(root, head_highlights)
    rep.hint("help_page 能力覆盖提示", notes, "当前版本更新要点里的能力关键词均已在 help_page 出现")

    print()
    print(f"结果：通过 {rep.passed} 项，失败 {rep.failed} 项，提示 {rep.hinted} 项")
    if rep.failed:
        print("一致性校验未通过，请按上面 [FAIL] 项修正后重跑。")
        return 1
    print("一致性校验全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
