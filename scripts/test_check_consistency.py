#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_consistency.py 的自测（仅标准库 unittest）。

构造一个最小的假仓库（Cargo.toml / changelog.rs / pages.rs / 两个完整包 /
根与 dist 清单 / 三份 README / 维护手册），验证：
  - 基线全部 PASS；help_page 覆盖度只给 [HINT] 不失败
  - 各类不一致（README MD5、changelog 头部、清单哈希/路径、包内清单、
    旧版本完整包、维护手册版本/大小/别名）都能被检出并非零退出

用法（仓库任意目录）:
  python3 scripts/test_check_consistency.py
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

BT = chr(96)  # 反引号
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_consistency.py")
VER = "9.9.9"


def md5_bytes(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def file_info(path: str):
    with open(path, "rb") as f:
        data = f.read()
    return (len(data), md5_bytes(data))


class ConsistencyScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="datasim-consistency-")
        self.root = os.path.join(self.tmp, "repo")
        os.makedirs(self.root)
        self._build_fixture()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------ 夹具

    def _write(self, rel, content):
        path = os.path.join(self.root, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if isinstance(content, bytes):
            with open(path, "wb") as f:
                f.write(content)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
        return path

    def _path(self, rel):
        return os.path.join(self.root, *rel.split("/"))

    def _write_zip(self, members=None, manifest_members=None, manifest_md5_override=None, manifest_omit=()):
        members = self.win_members if members is None else members
        m_src = members if manifest_members is None else manifest_members
        lines = []
        for rel, data in m_src.items():
            if rel == "MD5SUMS.txt" or rel in manifest_omit:
                continue
            digest = md5_bytes(data)
            if manifest_md5_override and rel in manifest_md5_override:
                digest = manifest_md5_override[rel]
            lines.append(f"{digest}  {rel}")
        manifest = ("\n".join(lines) + "\n").encode("utf-8")
        out = self._path(f"windows/dist/DataSim-{VER}-Windows-x64.zip")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo(self.win_top + "/"), b"")
            for rel, data in members.items():
                z.writestr(self.win_top + "/" + rel, data)
            z.writestr(self.win_top + "/MD5SUMS.txt", manifest)
        return out

    def _write_tar(self, members=None, manifest_members=None, manifest_md5_override=None, manifest_omit=()):
        members = self.tar_members if members is None else members
        m_src = members if manifest_members is None else manifest_members
        lines = []
        for rel, data in m_src.items():
            if rel == "MD5SUMS.txt" or rel in manifest_omit:
                continue
            digest = md5_bytes(data)
            if manifest_md5_override and rel in manifest_md5_override:
                digest = manifest_md5_override[rel]
            lines.append(f"{digest}  {rel}")
        manifest = ("\n".join(lines) + "\n").encode("utf-8")
        out = self._path(f"linux/dist/datasim-{VER}-linux-x86_64.tar.gz")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with tarfile.open(out, "w:gz") as tf:
            top = tarfile.TarInfo(self.tar_top)
            top.type = tarfile.DIRTYPE
            top.mode = 0o755
            top.mtime = 0
            tf.addfile(top)
            for rel, data in list(members.items()) + [("MD5SUMS.txt", manifest)]:
                ti = tarfile.TarInfo(self.tar_top + "/" + rel)
                ti.size = len(data)
                ti.mode = 0o755
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(data))
        return out

    def _build_fixture(self):
        self.win_top = f"DataSim-{VER}-Windows-x64"
        self.tar_top = f"datasim-{VER}-linux-x86_64"
        self.license = b"AGPL-3.0-or-later license text\n" * 3
        self.notes = ("<html><body>变更说明 v" + VER + "</body></html>\n").encode("utf-8")
        self.win_help = b"<html>windows help</html>\n"
        self.linux_help = b"<html>linux help</html>\n"
        self.linux_readme = ("# DataSim Linux README " + VER + "\n").encode("utf-8")
        self.win_exe = b"MZ fake exe for test\n" * 5
        self.datasim_bin = b"\x7fELF fake datasim for test\n" * 4
        self.win_members = {
            "datasim-gpui.exe": self.win_exe,
            "使用说明.html": self.win_help,
            f"变更说明-v{VER}.html": self.notes,
            "LICENSE": self.license,
            "tools/tongsuo/ssl/openssl.cnf": b"openssl conf for test\n",
        }
        self.tar_members = {
            "datasim": self.datasim_bin,
            "install.sh": b"#!/bin/sh\necho install\n",
            f"变更说明-v{VER}.html": self.notes,
            "LICENSE": self.license,
            "使用说明.html": self.linux_help,
            "README.md": self.linux_readme,
            "systemd/datasim.service": b"[Unit]\nDescription=DataSim\n",
        }
        self.zip_path = self._write_zip()
        self.tar_path = self._write_tar()
        self.win_info = file_info(self.zip_path)
        self.tgz_info = file_info(self.tar_path)
        self.win_help_info = (len(self.win_help), md5_bytes(self.win_help))
        self.linux_help_info = (len(self.linux_help), md5_bytes(self.linux_help))
        self.linux_readme_info = (len(self.linux_readme), md5_bytes(self.linux_readme))
        self.notes_info = (len(self.notes), md5_bytes(self.notes))
        self.license_info = (len(self.license), md5_bytes(self.license))
        self.win_exe_info = (len(self.win_exe), md5_bytes(self.win_exe))
        self.datasim_info = (len(self.datasim_bin), md5_bytes(self.datasim_bin))

        # 散装文件
        self._write("windows/dist/使用说明.html", self.win_help)
        self._write("linux/dist/使用说明.html", self.linux_help)
        self._write("linux/dist/README.md", self.linux_readme)
        self._write("linux/docs/README-linux.md", self.linux_readme)
        self._write(f"shared/变更说明-v{VER}.html", self.notes)
        self._write("LICENSE", self.license)

        # 根清单（与维护手册第七节契约一致：7 个条目）
        root_entries = [
            (self.win_info[1], f"windows/dist/DataSim-{VER}-Windows-x64.zip"),
            (self.win_help_info[1], "windows/dist/使用说明.html"),
            (self.notes_info[1], f"shared/变更说明-v{VER}.html"),
            (self.license_info[1], "LICENSE"),
            (self.tgz_info[1], f"linux/dist/datasim-{VER}-linux-x86_64.tar.gz"),
            (self.linux_help_info[1], "linux/dist/使用说明.html"),
            (self.linux_readme_info[1], "linux/dist/README.md"),
        ]
        self._write("MD5SUMS.txt", "".join(f"{h}  {p}\n" for h, p in root_entries))
        self._write(
            "windows/dist/MD5SUMS.txt",
            f"{self.win_info[1]}  DataSim-{VER}-Windows-x64.zip\n{self.win_help_info[1]}  使用说明.html\n",
        )
        self._write(
            "linux/dist/MD5SUMS.txt",
            f"{self.tgz_info[1]}  datasim-{VER}-linux-x86_64.tar.gz\n"
            f"{self.linux_help_info[1]}  使用说明.html\n{self.linux_readme_info[1]}  README.md\n",
        )

        # 源码相关
        self._write(
            "source/datasim-gpui/Cargo.toml",
            '[package]\nname = "datasim-gpui"\nversion = "' + VER + '"\nedition = "2021"\n\n'
            '[package.metadata]\nversion = "0.0.1"\n',
        )
        self._write(
            "source/datasim-gpui/src/changelog.rs",
            "// 注释里的 version: \"0.0.0\" 不应被当成头部\n"
            "pub const RELEASES: &[Release] = &[\n"
            "    // Release { version: \"8.8.8\", date: \"x\", highlights: &[] },\n"
            "    Release {\n"
            f'        version: "{VER}",\n        date: "2026-01-01",\n'
            '        highlights: &[\n            "能力：MCP 与证书管理 [SM2]；命令行支持 Linux 无界面版",\n        ],\n    },\n'
            '    Release {\n        version: "9.9.8",\n        date: "2025-12-01",\n        highlights: &["旧版本"],\n    },\n];\n',
        )
        self._write(
            "source/datasim-gpui/src/pages.rs",
            'pub fn help_page() -> &\'static str {\n'
            '    "MCP 证书 SM2 Linux 命令行：能力说明"\n'
            "}\n\n"
            'pub fn other() { let _ = "不在 help_page 内的关键字：Kafka"; }\n',
        )

        # 三份 README
        self._write("README.md", self._readme("下载", ("附件", "内容", "大小", "MD5"), "最新版本（当前"))
        self._write("readme/README.zh-TW.md", self._readme("下載", ("附件", "內容", "大小", "MD5"), "最新版本（目前"))
        self._write("readme/README.en.md", self._readme("Download", ("Asset", "Contents", "Size", "MD5"), "The latest release (currently"))

        # 维护手册
        self._write("shared/维护手册.md", self._manual())

    def _readme(self, heading, header, latest):
        zip_name = f"DataSim-{VER}-Windows-x64.zip"
        tar_name = f"datasim-{VER}-linux-x86_64.tar.gz"
        lines = [
            "# DataSim",
            "",
            f"## 📦 {heading}",
            "",
            f"{latest} {BT}v{VER}{BT}）。两种形态各打一个完整包。",
            "",
            f"| {header[0]} | {header[1]} | {header[2]} | {header[3]} |",
            "| --- | --- | --- | --- |",
            f"| {BT}{zip_name}{BT} | Windows 完整包 | {self.win_info[0]:,} B | {BT}{self.win_info[1]}{BT} |",
            f"| {BT}{tar_name}{BT} | Linux 完整包 | {self.tgz_info[0]:,} B | {BT}{self.tgz_info[1]}{BT} |",
            f"| {BT}DataSim-{VER}-ReleaseNotes.html{BT} | 变更说明 | {self.notes_info[0]:,} B | {BT}{self.notes_info[1]}{BT} |",
            f"| {BT}MD5SUMS.txt{BT} | 校验清单 | — | — |",
            "",
            "## 其他",
            "",
            "占位正文。",
            "",
        ]
        return "\n".join(lines)

    def _manual(self):
        lines = [
            "# DataSim 开发与维护手册",
            "",
            f"**当前版本 {VER}（2026-01-01）**。同一套代码交付两种形态：",
            "",
            "| 形态 | 位置 | 适用环境 | 入口 |",
            "|---|---|---|---|",
            f"| Windows 桌面版 | {BT}windows\\dist\\DataSim-{VER}-Windows-x64.zip{BT} | Windows | exe |",
            f"| Linux 无界面版 | {BT}linux\\dist\\datasim-{VER}-linux-x86_64.tar.gz{BT} | Linux | datasim |",
            "",
            "## 七、交付物与校验（" + VER + "）",
            "",
            "| 文件（相对项目根） | 大小 | MD5 |",
            "|---|---|---|",
            f"| {BT}windows\\dist\\DataSim-{VER}-Windows-x64.zip{BT}（Windows 完整包） | {self.win_info[0]:,} B | {BT}{self.win_info[1]}{BT} |",
            f"| ↳ 包内 {BT}datasim-gpui.exe{BT} | {self.win_exe_info[0]:,} B | {BT}{self.win_exe_info[1]}{BT} |",
            f"| ↳ 包内 {BT}使用说明.html{BT}（= {BT}windows\\dist\\使用说明.html{BT} 散装副本） | {self.win_help_info[0]:,} B | {BT}{self.win_help_info[1]}{BT} |",
            f"| {BT}linux\\dist\\datasim-{VER}-linux-x86_64.tar.gz{BT}（Linux 完整包） | {self.tgz_info[0]:,} B | {BT}{self.tgz_info[1]}{BT} |",
            f"| ↳ 包内 {BT}datasim{BT}（Linux 可执行文件） | {self.datasim_info[0]:,} B | {BT}{self.datasim_info[1]}{BT} |",
            f"| {BT}linux\\dist\\使用说明.html{BT} / 包内同名 | {self.linux_help_info[0]:,} B | {BT}{self.linux_help_info[1]}{BT} |",
            f"| {BT}linux\\dist\\README.md{BT} / 包内同名 / {BT}linux\\docs\\README-linux.md{BT} | {self.linux_readme_info[0]:,} B | {BT}{self.linux_readme_info[1]}{BT} |",
            f"| {BT}shared\\变更说明-v{VER}.html{BT}（= 两包内 {BT}变更说明-v{VER}.html{BT}） | {self.notes_info[0]:,} B | {BT}{self.notes_info[1]}{BT} |",
            f"| {BT}LICENSE{BT}（= 两包内 {BT}LICENSE{BT}） | {self.license_info[0]:,} B | {BT}{self.license_info[1]}{BT} |",
            "",
            f"历史变更说明：{BT}变更说明-v3.8.0.html{BT} / {BT}变更说明-v{VER}.html{BT}。",
            "",
            "## 八、归档维护约定",
            "",
            "结束。",
            "",
        ]
        return "\n".join(lines)

    # ------------------------------------------------------------------ 运行器

    def run_script(self):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        return subprocess.run(
            [sys.executable, SCRIPT, "--root", self.root],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )

    def read(self, rel):
        with open(self._path(rel), "r", encoding="utf-8") as f:
            return f.read()

    def write(self, rel, content):
        return self._write(rel, content)

    # ------------------------------------------------------------------ 测试

    def test_fixture_passes(self):
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("[FAIL]", r.stdout)
        self.assertNotIn("[HINT]", r.stdout)
        self.assertIn("失败 0 项", r.stdout)
        self.assertIn("通过 11 项", r.stdout)
        self.assertIn("help_page 能力覆盖提示", r.stdout)
        self.assertIn("[PASS] changelog.rs RELEASES 头部版本", r.stdout)
        self.assertIn("[PASS] 维护手册版本与第七节交付物表", r.stdout)

    def test_readme_md5_mismatch_fails(self):
        text = self.read("README.md")
        bad = self.notes_info[1][:-1] + ("0" if self.notes_info[1][-1] != "0" else "1")
        self.write("README.md", text.replace(self.notes_info[1], bad, 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] README 下载表与归档一致（README.md）", r.stdout)
        self.assertIn("MD5 不一致", r.stdout)
        self.assertIn("失败 1 项", r.stdout)

    def test_readme_size_mismatch_and_stale_version_fail(self):
        text = self.read("readme/README.en.md")
        self.write(
            "readme/README.en.md",
            text.replace(f"{self.win_info[0]:,} B", f"{self.win_info[0] + 1:,} B", 1)
            .replace(f"{BT}v{VER}{BT}", f"{BT}v9.9.8{BT}", 1),
        )
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("大小不一致", r.stdout)
        self.assertIn("下载章节出现其他版本标记 v9.9.8", r.stdout)

    def test_readme_stale_asset_row_fails(self):
        text = self.read("README.md")
        old_row = f"| {BT}DataSim-9.9.8-ReleaseNotes.html{BT} | 旧版 | 1 B | {BT}{'0' * 32}{BT} |"
        self.write("README.md", text.replace(f"| {BT}MD5SUMS.txt{BT} |", old_row + "\n| " + BT + "MD5SUMS.txt" + BT + " |", 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("出现未预期的附件行 DataSim-9.9.8-ReleaseNotes.html", r.stdout)

    def test_readme_missing_asset_row_fails(self):
        text = self.read("README.md")
        lines = [ln for ln in text.splitlines() if "ReleaseNotes.html" not in ln]
        self.write("README.md", "\n".join(lines) + "\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(f"下载表缺少附件行 DataSim-{VER}-ReleaseNotes.html", r.stdout)

    def test_changelog_head_version_mismatch_fails(self):
        text = self.read("source/datasim-gpui/src/changelog.rs")
        self.write("source/datasim-gpui/src/changelog.rs", text.replace(f'version: "{VER}"', 'version: "9.9.8"', 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("RELEASES 头部版本为 9.9.8，Cargo.toml 为 9.9.9", r.stdout)
        self.assertIn("不包含当前版本 9.9.9", r.stdout)

    def test_root_manifest_hash_mismatch_fails(self):
        lines = self.read("MD5SUMS.txt").splitlines()
        out = []
        for ln in lines:
            if ln.endswith("  LICENSE"):
                ln = "0" * 32 + "  LICENSE"
            out.append(ln)
        self.write("MD5SUMS.txt", "\n".join(out) + "\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("MD5 不一致: LICENSE", r.stdout)

    def test_root_manifest_missing_path_fails(self):
        os.remove(self._path("linux/dist/使用说明.html"))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("路径不存在: linux/dist/使用说明.html", r.stdout)

    def test_dist_manifest_mismatch_fails(self):
        text = self.read("windows/dist/MD5SUMS.txt")
        self.write("windows/dist/MD5SUMS.txt", text.replace(self.win_info[1], "f" * 32, 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] 校验清单 MD5 与路径（根 + windows/dist + linux/dist）", r.stdout)
        self.assertIn("windows/dist/MD5SUMS.txt:1 MD5 不一致", r.stdout)

    def test_stale_archive_version_detected(self):
        shutil.copyfile(self.zip_path, self._path("windows/dist/DataSim-9.9.8-Windows-x64.zip"))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("旧完整包: DataSim-9.9.8-Windows-x64.zip", r.stdout)

    def test_inner_zip_manifest_md5_mismatch_fails(self):
        self._write_zip(manifest_md5_override={"datasim-gpui.exe": "0" * 32})
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] Windows 完整包 zip 与包内清单", r.stdout)
        self.assertIn("包内清单 MD5 不一致: datasim-gpui.exe", r.stdout)

    def test_inner_tar_manifest_md5_mismatch_fails(self):
        self._write_tar(manifest_md5_override={"datasim": "0" * 32})
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("[FAIL] Linux 完整包 tar.gz 与包内清单", r.stdout)
        self.assertIn("包内清单 MD5 不一致: datasim", r.stdout)

    def test_inner_manifest_missing_member_fails(self):
        reduced = {k: v for k, v in self.win_members.items() if not k.endswith("openssl.cnf")}
        self._write_zip(members=reduced, manifest_members=self.win_members)
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("指向不存在的成员: tools/tongsuo/ssl/openssl.cnf", r.stdout)

    def test_inner_manifest_omitted_file_fails(self):
        self._write_zip(manifest_omit=("datasim-gpui.exe",))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("包内清单漏列文件: datasim-gpui.exe", r.stdout)

    def test_manual_current_version_mismatch_fails(self):
        text = self.read("shared/维护手册.md")
        self.write("shared/维护手册.md", text.replace(f"**当前版本 {VER}", "**当前版本 9.9.8", 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("当前版本标记为 9.9.8", r.stdout)

    def test_manual_section7_size_mismatch_fails(self):
        text = self.read("shared/维护手册.md")
        old = f"| ↳ 包内 {BT}datasim-gpui.exe{BT} | {self.win_exe_info[0]:,} B |"
        new = f"| ↳ 包内 {BT}datasim-gpui.exe{BT} | {self.win_exe_info[0] + 1:,} B |"
        self.assertIn(old, text)
        self.write("shared/维护手册.md", text.replace(old, new, 1))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("Windows zip 包内 datasim-gpui.exe 与表不一致", r.stdout)

    def test_manual_alias_file_mismatch_fails(self):
        self.write("linux/docs/README-linux.md", b"# different content\n")
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("别名 linux\\docs\\README-linux.md 与表不一致", r.stdout)

    def test_manual_stale_archive_name_fails(self):
        text = self.read("shared/维护手册.md")
        self.write(
            "shared/维护手册.md",
            text.replace(f"**当前版本 {VER}（2026-01-01）**。", f"**当前版本 {VER}（2026-01-01）**。历史包 DataSim-9.9.8-Windows-x64.zip。", 1),
        )
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("出现其他版本的完整包名 DataSim-9.9.8-Windows-x64.zip", r.stdout)

    def test_help_hint_is_non_fatal(self):
        self.write(
            "source/datasim-gpui/src/pages.rs",
            'pub fn help_page() -> &\'static str {\n    "MCP 证书：能力说明"\n}\n',
        )
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("[HINT] help_page 能力覆盖提示", r.stdout)
        self.assertIn("失败 0 项，提示 1 项", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
