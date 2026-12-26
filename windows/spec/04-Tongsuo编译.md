# Tongsuo 8.5.0 · Windows（MinGW64）编译记录

> 目标：为 DataSim 提供一个**同时支持国密与后量子**的证书生成引擎。
> 结果：编译成功，产物在 `dist\tools\tongsuo\`，程序自动优先选中。

## 一、为什么选 Tongsuo 8.5

| 版本 | 底层 | 国密 | PQC |
|---|---|---|---|
| Tongsuo 8.4 | OpenSSL 3.0 | ✅ | ❌ |
| **Tongsuo 8.5.0** | **OpenSSL 3.5.4** | ✅ | ✅ ML-KEM / ML-DSA / SLH-DSA + `curveSM2MLKEM768` |
| OpenSSL 3.5.7 | — | ❌（无 SM2 曲线别名与 NTLS） | ✅ |

8.5.0 于 2026-09-30 发布，是第一个把 PQC 与国密放进同一版本的铜锁。

## 二、产物

| 文件 | 字节 | MD5 |
|---|---|---|
| `bin\tongsuo.exe` | 1,464,389 | `38f5f2b7837ffc0ae71f37fe1d104820` |
| `bin\openssl.exe` | 1,464,389 | `38f5f2b7837ffc0ae71f37fe1d104820`（同一份，复制改名） |
| `bin\libcrypto-3-x64.dll` | 6,700,016 | `b7001678c2aabb3849e58de3ebb31124` |
| `bin\libssl-3-x64.dll` | 1,481,118 | `2169130f5436a6037a8f1583812b8e2e` |
| `ssl\openssl.cnf` | — | 从 `apps\openssl.cnf` 复制 |

首版（`no-asm`）体积更小——libcrypto 5,383,066、libssl 1,339,666——保留在 `D:\tmp\tongsuo\install-x64` 作为性能对照。

版本自报：

```
Tongsuo: Tongsuo 8.5.0 (Library: Tongsuo 8.5.0)
OpenSSL 3.5.4 30 Sep 2026 (Library: OpenSSL 3.5.4 30 Sep 2026)
```

## 三、编译参数（最终版）

```bash
perl Configure mingw64 no-tests enable-ntls --prefix=D:/tmp/tongsuo/install-ntls
mingw32-make -j4
```

- **不加 `no-asm`**：PATH 里放 NASM 2.16.03，恢复 AES-NI / SM4 汇编实现
- **`enable-ntls`**：`ntls` 在 `Configure` 的 `%disabled` 表里是 `"default"`（默认关闭），不给开关就是 `no-ntls`，编出来的 s_server 根本没有 `-ntls` 参数
- `no-tests`：不编测试程序，省 3~4 分钟
- **并发压到 4**：16 并发时大量 gcc 同时写 `.d.tmp` 会触发 safe-delete 守卫、整批失败（见坑 8）

编译耗时：**约 8 分钟**（4 并发，含汇编）；首版 no-asm 用 16 并发约 9 分钟。

## 三之二、汇编带来的性能差异

`openssl speed -evp <alg> -seconds 3`，16 KB 块吞吐：

| 算法 | no-asm | 汇编 | 提升 |
|---|---|---|---|
| AES-128-GCM | 51,794.92k | **3,505,267.91k** | **约 67 倍** |
| SM4-GCM | 32,843.92k | **93,273.07k** | 约 2.8 倍 |

AES 的差距来自 AES-NI（C 实现是纯查表），SM4 是汇编 + AVX 的收益。

## 四、七个坑（按遇到顺序）

### 1. Strawberry Perl 不能用于 MinGW 构建

```
This perl implementation doesn't produce Unix like paths (with forward slash
directory separators). Please use an implementation that matches your building
platform.  This Perl version: 5.42.3 for MSWin32-x64-multi-thread
```

OpenSSL 的 `Configure` 在 mingw64 目标下要求 **msys/cygwin 版 perl**（`$^O eq 'cygwin'`），
Strawberry Perl 是原生 MSWin32，路径带反斜杠，直接判定失败。

**解法**：用 Git for Windows 自带的 msys perl。
注意 WorkBuddy 内置的 PortableGit 是精简版，`usr/bin/perl5.42.2.exe` 只有 14 KB（stub），
必须下载官方 PortableGit（约 57 MB）取其中的 `usr/bin/perl.exe`。

### 2. Git 的 perl 缺标准库模块

```
Can't locate Locale/Maketext/Simple.pm in @INC ...
Can't locate Pod/Usage.pm in @INC ...
```

Git 只装了自己需要的模块（434 个），OpenSSL 构建要 659 个。

**解法**：下载 MSYS2 的 `perl-5.44.0-1-x86_64.pkg.tar.zst`，把
`usr/share/perl5/core_perl/*` 用 `cp -rn`（不覆盖）补进 PortableGit 的同名目录。

### 3. gcc 缺 sysroot，找不到 stdio.h

```
fatal error: stdio.h: No such file or directory
```

`tools\mingw-gcc` 是从 MSYS2 提取的，缺 `x86_64-w64-mingw32\include` 这一层，
gcc 的默认搜索路径落空。

**解法**：把 `include\`（1938 个头文件，117 MB）复制到 `x86_64-w64-mingw32\include\`。
用 junction 会因路径拼接错误失效，直接复制最稳。

### 4. 环境块超限，make 调不动 find

```
find: The environment is too large for exec().
```

WorkBuddy 注入的 `CODEBUDDY_MCP_CONFIG` 有 **22 KB**，把 Windows 环境块顶到 36 KB（上限 32 KB）。

**解法**：编译脚本开头 `unset CODEBUDDY_MCP_CONFIG BAGGAGE ...`，环境块降到 9.8 KB。

### 5. mingw32-make 找不到 DLL

```
mingw32-make.exe: error while loading shared libraries: ?: cannot open shared object file
```

MSYS2 的 make 包只有 exe，依赖 mingw 运行库。

**解法**：把 `mingw32-make.exe` 复制进 `tools\mingw-gcc\bin\`（同目录有 libwinpthread 等）。

### 6. 缺 default-manifest.o，链接 openssl.exe 失败

```
ld.exe: cannot find default-manifest.o: No such file or directory
```

gcc 的 specs 里有 `%{!shared:%:if-exists(default-manifest.o%s)}`，
但库搜索路径里没有这个对象（MSYS2 的 crt 包也不带）。

**解法**：自己用 windres 造一个最小清单：

```bash
printf '<?xml version="1.0" encoding="UTF-8"?>\n<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n <assemblyIdentity type="win32" name="Tongsuo" version="8.5.0.0" processorArchitecture="amd64"/>\n</assembly>\n' > app.manifest
printf '1 24 "app.manifest"\n' > manifest.rc
tools/mingw-binutils/bin/windres.exe -i manifest.rc -o default-manifest.o -O coff --preprocessor=cat
cp default-manifest.o tools/mingw-gcc/lib/
cp default-manifest.o tools/mingw-gcc/x86_64-w64-mingw32/lib/
```

`--preprocessor=cat` 很关键：本机没有 cpp，windres 默认调不动预处理器。

### 7. msys 把 `/CN=...` 当路径转换

```
req: subject name is expected to be in the format /type0=value0/...
This name is not in that format: 'D:/Program Files/.../PortableGit/CN=tongsuo-pqc'
```

msys bash 会自动把 `/CN=xxx` 转成绝对路径。

**解法**：测试时 `export MSYS2_ARG_CONV_EXCL="*"`。
**DataSim 自身不受影响**——它用 `std::process::Command` 直接调 exe，不经过 msys。

## 五、验证

```bash
cd dist\tools\tongsuo\bin
./tongsuo.exe version
# Tongsuo 8.5.0 / OpenSSL 3.5.4

./tongsuo.exe list -signature-algorithms | grep -iE "ml-dsa|slh-dsa"   # 15 个 PQC 签名
./tongsuo.exe list -kem-algorithms       | grep -iE "mlkem"           # ML-KEM-512/768/1024 + 混合组
./tongsuo.exe ecparam -list_curves       | grep -i sm2                # SM2
```

证书生成（用 `MSYS2_ARG_CONV_EXCL="*"` 避免路径转换）：

| 算法 | 命令 | 结果 |
|---|---|---|
| ML-DSA-65 | `req -x509 -newkey mldsa65 -nodes ...` | 7,688 字节 |
| SM2 | `req -x509 -newkey SM2 -nodes -sm3 ...` | 642 字节，`Signature Algorithm: SM2-with-SM3` |

DataSim 侧：`datasim-gpui.exe --selftest-cert` → 两条 `OK`；
界面引擎行显示 `Tongsuo 8.5.0 [SM2 / PQC] · …\tools\tongsuo\bin\tongsuo.exe`。

## 六、重建步骤（从零开始）

```bash
# 1. 准备（一次性）
#    - 官方 PortableGit（提供 msys perl）：https://github.com/git-for-windows/git/releases
#    - MSYS2 perl 包补模块：https://mirrors.tuna.tsinghua.edu.cn/msys2/msys/x86_64/
#    - mingw32-make：https://mirrors.tuna.tsinghua.edu.cn/msys2/mingw/mingw64/
#    - gcc：已在本工程 tools/mingw-gcc（需补 x86_64-w64-mingw32/include 与 default-manifest.o）

# 2. 源码
curl -L -o tongsuo-8.5.0.tar.gz https://github.com/Tongsuo-Project/Tongsuo/archive/refs/tags/8.5.0.tar.gz
tar xzf tongsuo-8.5.0.tar.gz

# 3. 配置（在 PortableGit 的 bash 里，不是 WorkBuddy 的精简版）
export PATH="/d/tmp/tongsuo/makepkg/mingw64/bin:/e/.../tools/mingw-gcc/bin:$PATH"
cd Tongsuo-8.5.0
perl Configure mingw64 no-asm no-tests no-sdf-lib --prefix=D:/tmp/tongsuo/install-x64

# 4. 编译（脚本里先 unset 大环境变量）
mingw32-make -j16
mingw32-make install_sw || true
cp apps/openssl.cnf install-x64/ssl/
cp install-x64/bin/openssl.exe install-x64/bin/tongsuo.exe
```

## 七、已知限制

- **未编测试套件**（`no-tests`）：算法自测依赖 DataSim 的 `--selftest-cert` 与手工命令
- **SDF/密码卡**：最终版未加 `no-sdf-lib`（能与 `enable-ntls` 共存且编译通过），但硬件密码卡仍需实际设备才能验
- NTLS 握手未通过，见第八节

## 八、NTLS 验证现状（未通过）

`enable-ntls` 编译成功，`s_server` / `s_client` 列出了完整的 NTLS 参数
（`-ntls`、`-enable_ntls`、`-enable_force_ntls`、`-sign_cert`、`-enc_cert`、`-enc_key`、`-sign_key`、
`-disable_ntls_cert_key_usage_check`），但**握手没有走通**：

| 组合 | 结果 |
|---|---|
| 双端 `-ntls` | `state_machine:internal error`（`ssl/statem/statem.c:457`，即 `ssl_security(SECOP_VERSION)` 判版本不合规：NTLS1.1 的版本号低于 TLS1.0） |
| 双端 `-enable_ntls` + SM2 套件 | `tls_choose_sigalg:no suitable signature algorithm` |
| 上述再加 `-sigalgs sm2sig_sm3` | 同上 |
| 换官方测试证书 `test/certs/sm2/server_{sign,enc}.crt` | 与自签证书表现一致，排除证书问题 |

已确认：`sm2sig_sm3` 是 `list -tls-signature-algorithms` 的第一项；套件名 `ECC-SM2-SM4-GCM-SM3` 正确；
证书 keyUsage 符合 8.5 的双证书检查（签名证书 digitalSignature、加密证书 keyEncipherment/keyAgreement）。

**判断**：疑似 8.5.0 在 MinGW/Windows 构建下的 NTLS 缺陷——8.5 把默认 seclevel 提到 2，而 `ssl_security`
的版本判定没有为 NTLS1.1 开例外。Linux 官方构建是否同样如此，未验证。

**下一步建议**：在 Linux 侧（如 192.168.23.130，已装 Tongsuo 8.5.0-pre1）用同一组证书跑一遍，
确认是否平台相关；若 Linux 正常，Windows 侧需提 issue 或退回 8.4 的 NTLS 实现。

**对 DataSim 的影响**：无。程序证书页只用 `req` / `x509` / `genpkey` / `pkeyutl`，不涉及 NTLS 握手。
