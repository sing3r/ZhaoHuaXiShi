---
attack_surface: [认证/授权绕过, 信息泄露, 注入类]
impact: [身份伪造, 权限提升, 信息泄露]
risk_level: 高
---

# WFuzz Web Fuzzing — Web 模糊测试的安装、过滤、编码器与命令配方

> 关联文档：[Special HTTP Headers](../../Web%20Servers%20%26%20Middleware/Special%20HTTP%20Headers/README.md) · [Parameter Pollution](../../Other%20Helpful%20Vulnerabilities/Parameter%20Pollution/README.md) · [WebDAV & PUT Method](../../Web%20Servers%20%26%20Middleware/WebDAV%20%26%20PUT%20Method/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

wfuzz 是一个 Web 模糊测试器：它把 HTTP 请求中任意位置的 `FUZZ` 关键字替换为给定 payload 的值，用同一套请求模板批量探测路径、参数、请求体、请求头、认证材料与 HTTP 方法；官方仓库见参考资料 [3]。

> "Wfuzz has been created to facilitate the task in web applications assessments and it is based on a simple concept: it replaces any reference to the FUZZ keyword by the value of a given payload."
>
> 译文：wfuzz 为 Web 应用评估而设计，核心概念是把请求中所有 `FUZZ` 关键字的引用替换为给定 payload 的值。

攻击链通常按这一段推进：安装并验证 wfuzz → 用正常请求确定请求模板与 `FUZZ` 插入点 → 选择 payload 源（`-w` 词表或 `-z` 生成器）与迭代器（`-m`） → 按需套用编码器 → 配置过滤与基线（响应无差异时用 `BBB`） → 运行并筛选输出（`-o`/`-f`/`--field`） → 用 recipe 保存与重放长会话。payload 决定「试什么」，迭代器决定「怎么组合」，过滤器决定「哪些结果值得看」；三者配错时，请求发出了也得不到可用结论。

本文特有的名词：`FUZZ` 是第一个 payload 的占位符，`FUZ2Z` 是第二个 payload 的占位符；payload 是词表文件或生成器（`file`、`list`、`range` 等）；iterator 决定多个 payload 如何组合（默认笛卡尔积 `product`，`zip` 逐行配对，`chain` 串联）；baseline 是对照请求的响应，`BBB` 在过滤表达式中代表基线响应的对应字段值；encoder 是发送前对 payload 的变换；recipe 保存的是一组运行参数而非结果，可用于重放；printer 是 `-f`/`-o` 选择的输出格式。

## 1.1 攻击面

wfuzz 本身不是某个具体漏洞，攻击面取决于把 `FUZZ` 放在请求的哪个位置。下表按位置归类本文覆盖的用法：

| 攻击面 | `FUZZ` 位置 / 关键参数 | 典型问题 | 章节 |
|---|---|---|---|
| 登录与认证 | `-d` 表单字段、JSON 请求体、`--basic`、`--ntlm` | 弱口令、OTP 爆破、认证绕过 | 0x07 |
| 目录与路径 | URL 路径段、`-R` 递归 | 隐藏目录/文件、REST 端点、备份文件 | 0x08 |
| 参数 | 路径参数 `%3B`、`-V allvars` / `-V allpost` | 隐藏参数、注入候选、参数污染 | 0x08 |
| 请求头与 vhost | `-H` 的 `Cookie` / `User-Agent` / `Host`、`--ip` | 虚拟主机发现、路由与缓存差异、会话猜测 | 0x09 |
| HTTP 方法 | `-X FUZZ` | 方法枚举、访问控制差异、WebDAV | 0x09 |

过滤与输出（0x03、0x04）不直接增加攻击面，但决定结果是否可读；高级参数（0x05）与编码器（0x06）是对上述攻击面的执行控制与载荷变换。

## 1.2 分类依据

按 `FUZZ` 在请求中的位置划分主类，再按运行参数分层。前者决定「打哪里」，后者决定「怎么打、怎么判」：

| 维度 | 取值 | 说明 | 章节 |
|---|---|---|---|
| FUZZ 位置 | 认证材料 | 表单/JSON 请求体、Basic/NTLM 认证头 | 0x07 |
| FUZZ 位置 | 路径与参数 | 目录、REST 路径、路径参数、全参数 | 0x08 |
| FUZZ 位置 | 请求头与方法 | Cookie/User-Agent/Host、vhost、`-X` | 0x09 |
| payload 源 | `-w` / `-z` | 文件词表、内联 list、range、file 生成器 | 0x05、0x07、0x08 |
| 组合方式 | `-m product/zip/chain` | 默认笛卡尔积；`zip` 逐行配对；`chain` 串联 | 0x05、0x06 |
| 变换 | encoder | 写在 `-w`/`-z` 后，可链式组合 | 0x06 |
| 判定 | 过滤 / 基线 | hide/show 开关、`--filter` 表达式、`BBB` | 0x03 |
| 结果 | 输出 / recipe | printer、字段选择、保存与重放 | 0x04 |

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

wfuzz 不提供目标指纹功能，开始 fuzz 前要先手工建立请求模板和响应基线。以下步骤基于 wfuzz 的请求模型推导（基于机制推导）：

1. **抓一条正常请求**：记录方法、URL、query 参数、请求体、`Content-Type`、Cookie、认证头、状态码与响应长度。后续配方只是在它上面替换 `FUZZ`。
2. **确定 `FUZZ` 插入点**：路径段、参数值、请求体字段、JSON 字段、请求头值或 HTTP 方法。表单字段名可从页面或代理历史获得；JSON 必须保留原始结构，只在值的位置放 `FUZZ`。
3. **建立 wildcard 基线**：请求一个确定不存在的路径或无效参数，观察是否所有无效请求都返回同一个 200、302 或自定义错误页。这决定 3.2 是否启用 `BBB`。
4. **观察防护**：失败响应、账户锁定、验证码、WAF 拦截页与限速。它们决定并发 `-t`、请求间隔与 payload 规模。
5. **准备词表**：确认 `-w` 指向的文件存在且与目标语义匹配；小规模枚举可用 `-z list,...` 内联列表。

不想手工在请求里放 `FUZZ` 时，可用 `-V allvars` 或 `-V allpost` 让 wfuzz 遍历现有 GET/POST 参数（见 8.4），但请求模板本身仍要完整、可正常发送。

## 2.2 前置条件与限制

**安装与验证**

Kali 中已预装 wfuzz，常见安装方式如下：

```bash
sudo apt install wfuzz
pip install -U wfuzz
# Docker image
# docker run -v $(pwd)/wordlist:/wordlist/ -it ghcr.io/xmendez/wfuzz wfuzz
```

- 示例中的 Docker 两行是注释，保持注释态；要使用 Docker 需自行去掉 `#` 并确认镜像与挂载路径（基于机制推导）。
- Github 地址见参考资料 [3]。
- 若 `pip install wfuzz` 因 pip 24.1 起不再接受 `pyparsing>=2.4*` 这类 requirement 写法而失败（上游 PR #367 已修），注意 PyPI 最新仍是 3.1.0、修复只在 GitHub 的 3.1.1 源码中：`pip install -U wfuzz` 仍会被 pip 以同样的元数据错误拒绝；需从 GitHub 安装（如 `pip install https://github.com/xmendez/wfuzz/archive/refs/tags/v3.1.1.tar.gz`），或临时使用 pip < 24.1<sup>[1]</sup>。
- 安装后可用 `wfuzz --version` 确认入口与版本（基于机制推导）。
- 同一机器上 apt 与 pip 混装可能产生不同入口或版本；先确认 `which wfuzz` 与 `wfuzz --version`（基于机制推导）。
- 源未标注 wfuzz 版本。实际使用前按本机 `wfuzz --help` 核对。

**运行前提与限制**

- `FUZZ` 必须出现在 URL、请求体、请求头或方法中；有两个 payload 时第二个用 `FUZ2Z`（基于机制推导）。`-V allvars` / `-V allpost` 是例外，不需要在请求中手工放 `FUZZ`。
- payload 源：`-w <file>` 等价于文件词表；`-z file,<path>`、`-z list,a-b-c`、`-z range,000000-999999` 是示例中出现的生成器。`range` 的补零行为按本机版本确认（基于机制推导）。
- 词表依赖：命令引用 `users.txt`、`pass.txt`、`passwords.txt`、`user-agents.txt`、`vhosts.txt`、`dirs.txt`、`methods.txt`、`/usr/share/seclists/...`、`/usr/share/wordlists/SecLists/...` 与 dirbuster 路径；这些是示例路径，按发行版与词表位置替换。
- 目标示例：`zipper.htb`、`example.com`、`domain.com`、`target.tld`、`testphp.vulnweb.com` 与 `10.10.10.10` 是示例目标/地址，测试时替换为授权范围内的目标。
- 代理与请求修饰：`-p ip:port:type`（示例为 `127.0.0.1:8080:HTTP`）、`-b` Cookie、`-d` 请求体、`-H` 请求头。JSON 场景需要显式设置 `-H 'Content-Type: application/json'`。
- 授权与影响：爆破会产生大量请求，可能触发账户锁定、验证码、WAF 封禁或服务负载；只在授权范围内使用，并控制并发（`-t`）与请求间隔（基于机制推导）。
- 版本与参数兼容：源未标注版本；`--ip`、`-V`、`--recipe` 等参数在不同版本的行为可能不同，以本机 `wfuzz --help` 与实际返回为准（基于机制推导）。
- `-t 100` 是高并发示例，不是推荐值；使用前评估目标承受能力与封禁风险（基于机制推导）。

# 0x03 结果过滤与基线判定

## 3.1 响应过滤开关

### 3.1.1 机制

wfuzz 对每个请求产生一条结果，结果包含响应码、行数、词数、字符数与响应体。hide/show 开关按这些维度过滤：`--hs`/`--ss` 用响应体正则，`--hc`/`--sc` 用状态码，`--hl`/`--sl` 用行数，`--hw`/`--sw` 用词数，`--hh`/`--sh` 用字符数；`--filter` 用表达式组合条件，`c`/`l`/`w`/`h` 分别对应 code/lines/words/chars，`BBB` 表示取基线响应的对应值。

| 开关 | 维度 | 语义 |
|---|---|---|
| `--hs` / `--ss` | 响应体 | 按正则隐藏 / 显示 |
| `--hc` / `--sc` | 状态码 | 按 code 隐藏 / 显示 |
| `--hl` / `--sl` | 行数 | 按 lines 隐藏 / 显示 |
| `--hw` / `--sw` | 词数 | 按 words 隐藏 / 显示 |
| `--hh` / `--sh` | 字符数 | 按 chars 隐藏 / 显示 |
| `--filter` | 表达式 | 组合条件，支持 `BBB` |

过滤表达式的完整语法用 `wfuzz --filter-help` 查看。表达式写错时的报错或静默行为，需按所用版本实测（基于机制推导）。

### 3.1.2 怎么用

```bash
--hs/ss "regex" # Hide/Show by regex in response body
# Simple example, match a string: "Invalid username"
# Regex example: "Invalid .*"

--hc/sc CODE # Hide/Show by code in response
--hl/sl NUM  # Hide/Show by number of lines in response
--hw/sw NUM  # Hide/Show by number of words in response
--hh/sh NUM  # Hide/Show by number of chars in response

--filter "c=200 and h!=BBB" # Expression filter (check: wfuzz --filter-help)
# c,l,w,h are response code, lines, words and chars
# BBB means: use the baseline response value
```

以上是开关速查，不是完整命令；实际运行时把它们与 `-w`/`-z` 和目标 URL 组合。`--filter-help` 会列出表达式支持的字段与运算符。

### 3.1.3 条件与失败场景

- hide 与 show 是相反方向；同一维度同时给出 hide 和 show 时，优先级不明，先小样本验证（基于机制推导）。
- 正则匹配的范围、大小写与编码行为需按版本验证；对 `--hs`/`--ss` 先用已知响应验证匹配行为（基于机制推导）。
- 行数/词数/字符数依赖响应体的稳定计数；gzip、分块、动态内容或错误页差异都会让计数漂移（基于机制推导）。
- `--filter` 表达式写错时可能过滤掉全部结果或完全不过滤；先在少量 payload 上验证（基于机制推导）。
- 如果目标对所有请求返回同一响应，单靠维度过滤无法区分，需要 3.2 的基线。

## 3.2 基线过滤（BBB）

### 3.2.1 机制

当应用对所有无效请求返回同一个 200、302 或自定义错误页时，普通状态码/长度过滤会把噪声和真实结果混在一起。`BBB` 是过滤表达式中代表基线响应的占位符：`--hc BBB` 按基线响应的状态码隐藏，`--filter 'c=200 and h!=BBB'` 保留状态码为 200 且字符数与基线不同的响应。

`FUZZ{this-should-not-exist-123}` 的写法建立基线：`FUZZ{baseline_value}` 会先发一次把 `FUZZ` 替换为花括号内值的请求，其响应用作后续过滤的基线；正常 fuzz 请求会去掉花括号部分（基于机制推导）。基线值应选择「确定不应存在」的路径或输入，否则基线可能命中真实资源。

### 3.2.2 怎么用

```bash
# Baseline the response using a value that should not exist
wfuzz -c -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  --hc BBB http://target.tld/FUZZ{this-should-not-exist-123}

# Same idea, but keeping only responses that differ from the baseline in size
wfuzz -c -w users.txt -d 'username=FUZZ&password=invalid' \
  --filter 'c=200 and h!=BBB' http://target.tld/login.php
```

第一条把基线值放在 `FUZZ` 后的花括号中；第二条固定 `password=invalid` 作为失败条件，再用 `h!=BBB` 只保留字符数与基线不同的 200 响应。但第二条没有 `FUZZ{...}` 基线标记，按 BBB 机制会在过滤时抛 `FilterQ: specify a baseline value when using BBB`；要照原样跑通，需把 `-d` 改成 `-d 'username=FUZZ{baseline}&password=invalid'`（或去掉 `BBB`），见 3.2.3。

### 3.2.3 条件与失败场景

- 基线响应不稳定（时间戳、随机 token、广告、动态计数）时，`h!=BBB` 会把真实噪声当成差异（基于机制推导）。
- 基线值被应用回显或触发真实资源时，基线本身被污染，后续比较失去意义。
- 第二条配方与 7.1 的 JSON OTP 配方没有写出 `FUZZ{...}` 基线标记；BBB 需要基线响应，wfuzz 2.4.7 与 3.1.x 都会直接报错：`--filter` 在过滤时抛 `FilterQ: specify a baseline value when using BBB`，`--hc/--hh` 在启动时报 `Bad options: specify a baseline value when using BBB`。照源运行时需补基线标记（如 `username=FUZZ{baseline}`、`"otp":"FUZZ{000000}"`），或去掉 BBB 改用固定状态码/长度。
- `--hc BBB` 只比较状态码；要比较字符数/行数/词数，用 `--filter` 或对应的 `--h* BBB`。
- 不同路径或不同参数位置的无效响应可能不同，一次基线只对当前请求模板有意义；换模板要重新建立基线。
- 基线请求失败、超时或被 WAF 拦截时，后续过滤结果不可信；先确认基线请求本身正常返回。

# 0x04 输出与会话管理

## 4.1 输出格式与字段选择

### 4.1.1 机制

wfuzz 默认把每条结果打印到标准输出；`-e printers` 列出可用输出格式，`-f <file>,<printer>` 把结果写入文件，`-o <printer>` 指定标准输出的格式。`--efield <expr>` 在结果中追加额外字段（可用于检查原始请求），`--field <expr>` 用指定字段替换默认的 payload 列。

### 4.1.2 怎么用

```bash
wfuzz -e printers              # Prints the available output formats
-f /tmp/output.csv,csv         # Saves the output in csv format
-f /tmp/output.json,json       # Saves the output in json format
-o json                        # Prints json to stdout
--efield r                     # Print extra fields (useful to inspect raw request)
--field url                    # Replace default payload column with a selected field
```

### 4.1.3 条件与失败场景

- `-f` 的 printer 名必须来自 `-e printers` 的输出；名字写错时可能报错或回退到默认格式（基于机制推导）。
- `-f` 与 `-o` 可以同时使用；前者写文件，后者改标准输出格式，两者互不替代。
- 输出文件已存在时的覆盖/追加行为需实测，长任务前先确认（基于机制推导）。
- `--field` 会隐藏 payload 列，适合只看 URL/状态码；`--efield` 是追加，不替换默认列。
- 结果文件可能包含完整响应或请求内容；按敏感数据处理，避免写入共享目录（基于机制推导）。

## 4.2 保存与重放会话

### 4.2.1 机制

`--dump-recipe <file>` 把当前运行参数保存为 recipe；`--recipe <file>` 从 recipe 读取参数并重放。recipe 保存的是选项（请求模板、payload、过滤器、输出设置等），不是已发现的结果；重放时还可以在命令行追加参数，例如 `wfuzz --recipe /tmp/wfuzz.recipe -b 'session=abc123'` 中的 `-b` Cookie（基于机制推导）。

### 4.2.2 怎么用

```bash
wfuzz -c -w dirs.txt --hc 404 --dump-recipe /tmp/wfuzz.recipe http://example.com/FUZZ
wfuzz --recipe /tmp/wfuzz.recipe -b 'session=abc123'
```

### 4.2.3 条件与失败场景

- recipe 中的路径可能是相对路径；换工作目录重放时，词表可能找不到（基于机制推导）。
- recipe 由某一版本生成；跨版本重放时选项名或语义可能不兼容，先在小任务上验证（基于机制推导）。
- 重放时追加的参数与 recipe 中已有参数如何合并，需按版本实测；冲突项以实际版本行为为准（基于机制推导）。
- recipe 可能包含 Cookie、认证头或代理设置；按敏感配置保管（基于机制推导）。
- recipe 不含历史结果；需要结果时用 `-f` 保存输出（见 4.1）。

# 0x05 高级参数与执行控制

## 5.1 递归、重定向、扫描模式与载荷组合

### 5.1.1 机制

下列高级开关分别控制递归、重定向、错误处理、payload 组合、自动参数 fuzz、recipe 与目标 IP：

| 开关 | 作用 | 注意 |
|---|---|---|
| `-R 1` | 递归路径发现深度 | 深度越大请求量增长越快 |
| `-L` | 跟随 HTTP 重定向 | 可能偏离原始路径的判定基线 |
| `-Z` | 扫描模式：连接/DNS 错误不中止，错误记为 `XXX` | 过滤时要处理 `XXX` |
| `-m zip` | payload 逐行 1:1 配对 | 数量不一致时按较短词表截断 |
| `-m chain` | 一个 payload 接另一个 | 与 `product`/`zip` 的语义不同 |
| `-V allvars` | 自动 fuzz 所有 GET 参数 | 不需要在 URL 中放 `FUZZ` |
| `-V allpost` | 自动 fuzz 所有 POST 参数 | 不需要在请求体中放 `FUZZ` |
| `--dump-recipe` | 保存运行参数 | 见 4.2 |
| `--recipe` | 重放保存的参数 | 见 4.2 |
| `--ip` | 连接指定 IP 但保留 URL 中的主机名 | 影响 TLS SNI/证书校验，见 9.2 |

### 5.1.2 怎么用

```bash
-R 1            # Recursive path discovery depth
-L              # Follow HTTP redirections
-Z              # Scan mode: don't abort on connection/DNS errors (errors become XXX)
-m zip          # Pair payloads 1:1 instead of using the default cartesian product
-m chain        # Use one payload after another
-V allvars      # Fuzz all GET params without placing FUZZ in the URL
-V allpost      # Fuzz all POST params without placing FUZZ in the body
--dump-recipe /tmp/wfuzz.rcp  # Save a run for later reuse
--recipe /tmp/wfuzz.rcp       # Re-run a saved recipe
--ip 10.10.10.10              # Connect to a chosen IP while keeping the URL host
```

### 5.1.3 条件与失败场景

- `-Z` 下连接错误会变成 `XXX` 结果；如果过滤器只按状态码筛选，`XXX` 可能混入输出，需显式排除（基于机制推导）。
- `-m zip` 要求两个 payload 能逐行配对；数量不一致时按较短词表截断，先确认词表行数（基于机制推导）。
- `-m chain` 依次用完第一个 payload 的所有元素，再用第二个 payload 的元素，每个结果只含一个 payload 值；它不是把两个 payload 配对（基于机制推导）。
- `-V allvars` / `-V allpost` 只允许一个 payload；多 payload 组合会报错（基于机制推导）。
- `--ip` 改变连接目的地但保留 URL 主机名；HTTPS 场景可能出现 SNI/证书与主机名不匹配，必要时用代理或调整校验（基于机制推导）。
- 递归 `-R` 的 URL 拼接规则、结果去重与请求量上限需按版本确认；先用 `-R 1` 观察再加深（基于机制推导）。

# 0x06 编码器与载荷变换

## 6.1 编码器列表与基本用法

### 6.1.1 机制

编码器在发送前对 payload 做变换，例如 URL 编码、MD5、Base64、hexlify。编码器必须写在 `-w` 或 `-z` 选项后；`wfuzz -e encoders` 列出完整可用清单，例如 `urlencode`、`md5`、`base64`、`hexlify`、`uri_hex`。注意 `double urlencode` 是 2.4.x 的旧名（带空格），3.x 改为 `double_urlencode`（下划线）；以 `wfuzz -e encoders` 输出为准。

### 6.1.2 怎么用

```bash
wfuzz -e encoders # Prints the available encoders
# Examples: urlencode, md5, base64, hexlify, uri_hex, double urlencode
```

使用编码器时，要在 **`-w`** 或 **`-z`** 选项中指定<sup>[2]</sup>。例如：

```bash
-z file,/path/to/file,md5 # Will use a list inside the file, and will transform each value into its md5 hash before sending it
-w /path/to/file,base64   # Will use a list, and transform to base64
-z list,each-element-here,hexlify # Inline list and to hex before sending values
```

### 6.1.3 条件与失败场景

- 编码器名必须来自 `-e encoders` 的输出；名字写错时 wfuzz 会报编码器不存在（基于机制推导）。
- 编码会改变 payload 的语义与长度；例如对已经 URL 编码的值再做一次编码，服务端可能不会按原值解析（基于机制推导）。
- 编码器只作用于 payload 值，不改变请求模板的其余部分；需要同时编码参数名时，把编码器放在对应的 `-z`/`-w` 上（基于机制推导）。
- 完整编码器清单以 `wfuzz -e encoders` 与所用版本文档为准。

## 6.2 链式编码器与载荷配对

### 6.2.1 机制

多个编码器可以链式组合：`-` 分隔多个编码器选项，`@` 表示把编码器按链式顺序应用；`sha1-sha1@none` 是示例中的链式写法。`-m zip` 则把两个 payload 逐行配对，而不是做笛卡尔积。

### 6.2.2 怎么用

```bash
# Apply several encoders to the same payload source
wfuzz -z list,1-2-3,sha1-sha1@none http://example.com/FUZZ

# Pair usernames and passwords line-by-line instead of trying the full cartesian product
wfuzz -w users.txt -w passwords.txt -m zip \
  -d 'username=FUZZ&password=FUZ2Z' http://example.com/login
```

### 6.2.3 条件与失败场景

- `@` 链中编码器的应用顺序会影响结果；`sha1-sha1@none` 的语义需用小样本确认（基于机制推导）。
- `-` 分隔的多个编码器会产生多个候选值，结果数量随之增加；不要把编码器数量误当成 payload 数量（基于机制推导）。
- `-m zip` 要求两个词表逐行对应；长度不一致时按较短词表截断（基于机制推导）。
- 编码与配对可以同时使用；先验证单个编码器的输出，再叠加 `-m zip`，便于定位问题（基于机制推导）。

# 0x07 认证与登录爆破

## 7.1 登录表单与 OTP 爆破

### 7.1.1 机制

登录爆破把用户名、密码或 OTP 放在表单字段、JSON 字段或认证头中，用响应状态码、响应体关键字或长度差异判断成功。单 payload 可以用同一个词表覆盖多个字段；双 payload 用 `FUZZ` 与 `FUZ2Z` 分别对应两个词表，`-m zip` 时逐行配对；JSON 场景需显式设置 `Content-Type`，OTP 场景用 `range` 生成六位数字。

| 变体 | 判定方式 | 关键参数 |
|---|---|---|
| POST，单列表 | 响应体正则隐藏失败 | `--hs "Login name"` |
| POST，双列表 | 状态码显示成功 | `--sc 200`、`FUZZ`/`FUZ2Z` |
| POST，双列表 zip | 状态码显示成功 | `-m zip` |
| GET，双列表 | 响应体字符串显示成功 | `--ss "Welcome "`、`-p`、`-b` |
| JSON / OTP | 字符数相对基线隐藏 | `--hh BBB`、`range`、`-H` |

### 7.1.2 怎么用

#### POST，单列表，按响应体正则隐藏

```bash
wfuzz -c -w users.txt --hs "Login name" -d "name=FUZZ&password=FUZZ&autologin=1&enter=Sign+in" http://zipper.htb/zabbix/index.php
# Here we have filtered by regex in the response body
```

单列表时两个 `FUZZ` 共用同一个词表值，即用户名与密码取相同 payload（基于机制推导）。示例路径 `/zabbix/index.php` 指向 Zabbix 登录页，产品相关攻击面见 [Zabbix](../../CMS,%20SaaS%20&%20Managed%20Platforms/Zabbix/README.md)。

#### POST，双列表，按状态码显示

> 注：`wfuzz.py` 原文如此，疑为旧名或笔误；其余配方使用 `wfuzz`。

```bash
wfuzz.py -c -z file,users.txt -z file,pass.txt --sc 200 -d "name=FUZZ&password=FUZ2Z&autologin=1&enter=Sign+in" http://zipper.htb/zabbix/index.php
# Here we have filtered by code
```

#### POST，双列表，`zip` 逐行配对

```bash
wfuzz -c -w users.txt -w passwords.txt -m zip --sc 200 \
  -d 'username=FUZZ&password=FUZ2Z' http://example.com/login
```

#### GET，双列表，按字符串显示，带代理与 Cookie

```bash
wfuzz -c -w users.txt -w pass.txt --ss "Welcome " -p 127.0.0.1:8080:HTTP -b "PHPSESSIONID=1234567890abcdef;customcookie=hey" "http://example.com/index.php?username=FUZZ&password=FUZ2Z&action=sign+in"
```

#### JSON API 登录 / OTP 爆破

```bash
wfuzz -c -z range,000000-999999 --hh BBB \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","otp":"FUZZ"}' \
  http://example.com/api/verify
```

### 7.1.3 条件与失败场景

- 成功判定依赖固定字符串（`Login name`、带尾随空格的 `Welcome`）或状态码；目标页面改版后字符串会失效，先确认实际响应（基于机制推导）。
- `-d` 默认按表单提交；JSON 场景必须显式 `-H 'Content-Type: application/json'`，并保证 JSON 引号转义正确（源 JSON 示例如此）。
- 两个 `-w` 的顺序决定 `FUZZ`/`FUZ2Z` 的对应关系：第一个对应 `FUZZ`，第二个对应 `FUZ2Z`（基于机制推导）。
- `-m zip` 逐行配对，不是全组合；词表行数不一致时按较短词表截断（基于机制推导）。
- JSON OTP 配方使用 `--hh BBB` 但没有显式 `FUZZ{...}` 基线标记；wfuzz 2.4.7 与 3.1.x 会在启动时报 `Bad options: specify a baseline value when using BBB`。把 JSON 值改为 `"otp":"FUZZ{000000}"` 可建立基线；否则改用 `--hc` 或去掉 BBB。
- OTP `range,000000-999999` 的前导零是否保留，取决于版本对 range payload 的格式化；先用小范围确认（基于机制推导）。
- 登录爆破容易触发账户锁定、验证码、MFA 与 IP 封禁；控制并发、使用授权测试账户，并观察失败响应变化（基于机制推导）。
- 代理与 Cookie 只改变请求路径，不改变成功判定；代理不可用时请求会失败，先验证 `-p` 连通性（基于机制推导）。

## 7.2 HTTP Basic 与 NTLM 认证爆破

### 7.2.1 机制

`--basic FUZZ:FUZ2Z` 把两个 payload 作为用户名与密码做 HTTP Basic 认证；`--ntlm 'domain\FUZZ:FUZ2Z'` 在 NTLM 认证中使用域名、用户名与密码。两条配方都用 `--ss "Welcome"` 显示成功响应，并经过本地代理。

### 7.2.2 怎么用

```bash
wfuzz -c -w users.txt -w pass.txt -p 127.0.0.1:8080:HTTP --ss "Welcome" --basic FUZZ:FUZ2Z "http://example.com/index.php"
```

```bash
wfuzz -c -w users.txt -w pass.txt -p 127.0.0.1:8080:HTTP --ss "Welcome" --ntlm 'domain\FUZZ:FUZ2Z' "http://example.com/index.php"
```

### 7.2.3 条件与失败场景

- Basic 认证的凭据按 `user:pass` 组合后编码传输；用户名或密码含冒号时会影响解析，先确认格式（基于机制推导）。
- NTLM 的 `domain\FUZZ:FUZ2Z` 中反斜杠与冒号是分隔符；域名固定时按示例保留，用户名/密码词表分别对应 `FUZZ`/`FUZ2Z`（基于机制推导）。
- NTLM 依赖运行环境的认证支持；不同平台或库版本可能不可用，失败时先确认依赖（基于机制推导）。
- 认证失败可能返回 401、403 或自定义页面；`--ss "Welcome"` 只适用于成功页含该字符串的目标，换目标要改判定（基于机制推导）。
- 域账户爆破同样会触发锁定与审计告警；控制尝试次数与速率（基于机制推导）。

# 0x08 目录、路径与参数爆破

## 8.1 目录与 REST 路径爆破

### 8.1.1 机制

把 `FUZZ` 放在 URL 路径中，用词表枚举目录、文件与 REST 端点；`--hc 404` 隐藏未找到的响应，或用 `--sc` 白名单只显示关心的状态码。目录/文件枚举中 `403` 表示资源存在但无权限访问，因此常被列入白名单；`202` 表示请求已被接受，`204` 表示成功但无内容。

### 8.1.2 怎么用

先准备 Arjun 的参数词表（参考资料 [4]），再用它爆破 REST 路径：

```bash
wfuzz -c -w /tmp/tmp/params.txt --hc 404 https://domain.com/api/FUZZ
```

目录与文件枚举使用 dirbuster 词表并白名单状态码：

```bash
# Filter by whitelisting codes
wfuzz -c -z file,/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt --sc 200,202,204,301,302,307,403 http://example.com/uploads/FUZZ
```

Arjun 词表是参数名词表，示例把它用于 `/api/FUZZ` 路径爆破；这种用法是否适配目标，需要按实际 API 结构评估（基于机制推导）。

### 8.1.3 条件与失败场景

- 目标对所有未知路径返回 200/302 或自定义错误页时，`--hc 404` 无效，需要 3.2 的 `BBB` 基线（基于机制推导）。
- `403` 列入白名单表示「存在但无权访问」；如果目标对所有路径都返回 403，白名单会放大噪声（基于机制推导）。
- 词表路径依发行版与安装位置而异；`/usr/share/seclists/...` 与 `/usr/share/wordlists/SecLists/...` 两种写法在示例中都出现过，按环境替换。
- 扩展名枚举不在源配方中；wfuzz 没有 `--ext` 选项（`wfuzz --help` 无此项，传入会报 `option --ext not recognized`），需要把扩展名直接加入词表，或另备一份带扩展名的词表（基于机制推导）。
- 高并发目录爆破会产生大量 404 与日志；控制 `-t` 与速率，避免触发 WAF（基于机制推导）。

## 8.2 递归发现

### 8.2.1 机制

`-R 2` 让 wfuzz 对已发现的目录复用同一 payload，继续向下探测最多 2 层；配合 `--sc` 白名单状态码，把发现的目录作为下一层起点。递归深度由 `-R` 指定；URL 拼接与去重由 wfuzz 处理，具体规则需按版本确认（基于机制推导）。

### 8.2.2 怎么用

```bash
# Reuse the same payload inside discovered directories up to depth 2
wfuzz -c -w /usr/share/seclists/Discovery/Web-Content/common.txt \
  -R 2 --sc 200,301,302,307,403 http://example.com/FUZZ
```

### 8.2.3 条件与失败场景

- 递归会把每次命中的目录当作新的 fuzz 起点，请求量按深度和命中数放大；先用 `-R 1` 小范围观察（基于机制推导）。
- 如果白名单包含表示「软 404」的状态码，递归会沿噪声目录继续扩散（基于机制推导）。
- URL 拼接规则需按版本确认；带 query、尾斜杠或重写规则的目标可能拼出非预期路径（基于机制推导）。
- 递归结果需要去重与人工复核；同一路径可能在多个层级重复出现（基于机制推导）。

## 8.3 路径参数爆破

### 8.3.1 机制

路径参数（matrix parameter）用 `;` 分隔，URL 中写作 `%3B`。示例把 `FUZZ` 同时放进参数名与参数值，形如 `/path%3BFUZZ=FUZZ`，并用 `--hw 11` 按词数隐藏基线响应，保留词数不同的结果。

### 8.3.2 怎么用

```bash
wfuzz -c -w ~/git/Arjun/db/params.txt --hw 11 'http://example.com/path%3BFUZZ=FUZZ'
```

### 8.3.3 条件与失败场景

- `%3B` 解码后是 `;`，但并非所有服务器都支持路径参数；目标框架不解析时，所有请求可能返回同一响应（基于机制推导）。
- `--hw 11` 的 11 来自特定目标的基线；换目标必须重新确认词数，否则会隐藏全部结果或保留噪声（基于机制推导）。
- 本节的词表路径 `~/git/Arjun/db/params.txt` 与 8.1 的 `/tmp/tmp/params.txt` 不一致；两者都是示例，按本机词表位置替换。
- 同一个 `FUZZ` 会同时替换参数名与参数值，每个 payload 只产生一条请求；分析结果时要看实际 URL，区分是参数名命中还是参数值命中（基于机制推导）。
- 路径中的特殊字符需要正确编码；直接把 `;`、`=`、`&` 写进 URL 可能被代理或框架提前拆分（基于机制推导）。

## 8.4 全参数自动 Fuzz

### 8.4.1 机制

`-V allvars` 自动遍历 URL 中已有的 GET 参数，把 payload 逐个应用到每个参数；`-V allpost` 对 POST 请求体做同样的事。使用 `-V` 时不需要在请求中手工放 `FUZZ`；示例再用 `--ss 'SQL|syntax|warning'` 显示响应中包含 SQL/语法/警告关键词的结果，用于筛出注入候选。

### 8.4.2 怎么用

```bash
# Bruteforce every GET parameter value without placing FUZZ manually
wfuzz -c -z file,/usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt \
  -V allvars --hc 404 'http://example.com/index.php?file=1&page=2&lang=en'

# Same idea for POST bodies
wfuzz -c -z list,"1'-2'-3'" -V allpost \
  -d 'username=admin&password=test&otp=000000' \
  --ss 'SQL|syntax|warning' http://example.com/login
```

### 8.4.3 条件与失败场景

- `-V` 一次只允许一个 payload；同时给多个 payload 会报错（基于机制推导）。
- 自动参数 fuzz 会逐个替换参数值，其他参数保持不变；参数顺序与编码方式可能影响结果。同一参数名重复出现时，wfuzz 会直接报错 `It is not possible to use all fuzzing with duplicated parameters.`，需先去重（2.4.7/3.1.0 实测）。
- 请求量等于 payload 数乘以参数个数；参数多时先用小词表验证（基于机制推导）。
- `--ss 'SQL|syntax|warning'` 是宽泛正则，正常页面也可能命中；命中后要人工确认，不要直接当作注入结论（基于机制推导）。
- `-V allvars` 只覆盖 GET，`-V allpost` 只覆盖 POST 请求体；路径参数、请求头与 JSON 深层字段不在自动遍历范围内（基于机制推导）。
- 参数重复与污染变体的进一步测试见 [Parameter Pollution](../../Other%20Helpful%20Vulnerabilities/Parameter%20Pollution/README.md)。

# 0x09 请求头、vhost 与 HTTP 方法

## 9.1 Cookie、User-Agent 与 Host（vhost）爆破

### 9.1.1 机制

`-H` 可以把 `FUZZ` 放进任意请求头。Cookie 爆破替换 Cookie 值，User-Agent 爆破替换 UA 字符串，Host 爆破替换主机名以发现虚拟主机；`--ss "Welcome "` 用来显示成功响应，`--hc 400,404,403` 用来隐藏这些错误码。

### 9.1.2 怎么用

Cookie，带代理：

```bash
wfuzz -c -w users.txt -p 127.0.0.1:8080:HTTP --ss "Welcome " -H "Cookie:id=1312321&user=FUZZ"  "http://example.com/index.php"
```

User-Agent，带代理：

```bash
wfuzz -c -w user-agents.txt -p 127.0.0.1:8080:HTTP --ss "Welcome " -H "User-Agent: FUZZ"  "http://example.com/index.php"
```

Host / vhost，带并发限制：

```bash
wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt \
  --hc 400,404,403 -H 'Host: FUZZ.example.com' -u http://example.com -t 100
```

### 9.1.3 条件与失败场景

- 通配符 vhost（所有子域都解析到同一站点）会让每个 Host 都返回相同页面；需要基线过滤或比较响应差异（基于机制推导）。
- `--ss "Welcome "` 依赖目标成功页包含该字符串；换目标要改判定条件（基于机制推导）。
- Host 头在 HTTP 与 HTTPS、正向代理与反向代理下的处理不同；`-u` 指定 URL 与 `-H 'Host: ...'` 的组合要按实际链路验证（基于机制推导）。
- `-t 100` 是高并发示例；DNS/虚拟主机爆破容易触发限速或封禁，按目标承受能力降低（基于机制推导）。
- Host 头与 vhost 的通用攻击面（路由、缓存、重定向）见 [Special HTTP Headers](../../Web%20Servers%20%26%20Middleware/Special%20HTTP%20Headers/README.md)。

## 9.2 Host + 显式 IP（反向代理 / 错误路由检查）

### 9.2.1 机制

`--ip 10.10.10.10` 让 wfuzz 连接指定 IP，但保留 URL 中的主机名；配合 `-H 'Host: FUZZ.example.com'`，可以在不改变 DNS 的情况下把不同 Host 的请求送到同一后端，用于检查反向代理路由、错误路由与 vhost 行为。`--hc BBB` 用基线响应隐藏默认站点。

### 9.2.2 怎么用

```bash
wfuzz -c -w vhosts.txt --ip 10.10.10.10 \
  --hc BBB -H 'Host: FUZZ.example.com' http://example.com/
```

通配符 vhost 与 recon 边界情况的完整方法论见 external recon methodology（待建）。

### 9.2.3 条件与失败场景

- `--ip` 的帮助文本写作 `host:port`；实测 2.4.7/3.1.0 都接受 `IP` 或 `IP:PORT`，省略端口时固定按 80 连接（不会沿用 URL 的端口）。HTTPS 目标应写 `--ip 10.10.10.10:443`，只写 IP 会连到 80 端口。
- HTTPS 场景下显式 IP 可能与 SNI/证书校验冲突；连接失败或证书告警时先确认协议与校验设置（基于机制推导）。
- `--hc BBB` 需要基线；源命令没有 `FUZZ{...}` 基线标记，wfuzz 2.4.7 与 3.1.x 会在启动时报 `Bad options: specify a baseline value when using BBB`。需在 Host 头或 URL 中补基线标记，例如 `-H 'Host: FUZZ{invalid}.example.com'`，否则改用 `--hc 404` 等固定值。
- 目标 IP 不可达、被防火墙限制或不是同一后端时，Host 差异不会反映为响应差异（基于机制推导）。
- 显式 IP 只改变连接目的地，不改变 URL 的主机名、SNI 或应用层的 Host；三者在不同代理配置下可能被分别处理（基于机制推导）。

## 9.3 HTTP 方法枚举

### 9.3.1 机制

`-X FUZZ` 把 HTTP 方法名作为 payload，用文件词表或内联列表枚举方法。示例只列 `GET`、`HEAD`、`POST`、`TRACE`、`OPTIONS`，并用 `--sc 200` 显示返回 200 的方法。

### 9.3.2 怎么用

使用文件词表：

```bash
wfuzz -c -w methods.txt -p 127.0.0.1:8080:HTTP --sc 200 -X FUZZ "http://example.com/index.php"
```

使用内联列表：

```bash
wfuzz -z list,GET-HEAD-POST-TRACE-OPTIONS -X FUZZ http://testphp.vulnweb.com/
```

### 9.3.3 条件与失败场景

- 不同方法可能返回 200、204、301、302、401、403、405 或 501；只用 `--sc 200` 会漏掉「存在但被拒绝」的方法（基于机制推导）。
- 内联列表以 `-` 分隔元素；元素本身不能包含 `-`（基于机制推导）。
- WebDAV 方法（`PROPFIND`、`PROPPATCH`、`MKCOL`、`PUT`、`DELETE` 等）不在源列表中；需要时自行加入词表，相关攻击面见 [WebDAV & PUT Method](../../Web%20Servers%20%26%20Middleware/WebDAV%20%26%20PUT%20Method/README.md)。
- 方法覆盖头（如 `X-HTTP-Method-Override`）可能让被禁用方法经 POST 生效；方法枚举结果要结合覆盖头测试一起看（基于机制推导）。
- 405/501 的差异可帮助判断服务器是否识别方法；把状态码基线一并记录（基于机制推导）。

# 0x0A 防御与工具

## A.1 检测

wfuzz 产生的流量在单条请求上通常完全合法，检测重点应放在请求模式与结果分布上（基于机制推导）：

- 同一来源在短时间内对同一路径或参数发送大量排列组合请求，路径段、参数值或 Header 值来自词表。
- 大量 404/403/401 响应中夹杂少量 200/302，或同一端点的响应长度、词数出现规律性差异。
- Host 头在短时间内大量变化，且目标 IP 固定；或同一 URL 主机名与连接 IP 不一致。
- 同一路径出现多种 HTTP 方法（`GET`、`HEAD`、`POST`、`TRACE`、`OPTIONS` 等）的连续探测。
- 登录端点出现大量失败认证、Basic/NTLM 认证头或固定 OTP 位数的请求。
- WAF、反向代理与应用的访问日志中出现大量连接失败、DNS 解析错误、超时、连接重试或异常并发。

单条请求难以判定恶意；应结合来源、时间窗口、请求相似度与后续认证结果做关联分析（基于机制推导）。

## A.2 加固

根本思路是限制尝试次数，并减少可被枚举利用的响应差异（基于机制推导）：

- **认证端点**：限速、账户锁定、验证码、MFA；对 OTP 校验做次数限制与失效时间；不要返回可区分「用户不存在/密码错误」的详细信息。
- **路径与目录**：统一未知路径的响应，避免软 404；关闭目录列表；对敏感目录做独立访问控制。
- **参数与请求头**：对未知参数、异常 Host、异常 Cookie/UA 做日志与限速；不要在错误页面中回显内部路径或调试信息。
- **HTTP 方法**：只启用业务需要的方法，其余返回 405；禁用不必要的 WebDAV 方法。
- **vhost 与代理**：为未知 Host 配置明确的默认站点或拒绝策略；不要让通配符解析把所有 Host 都落到同一应用；代理层校验 Host 与后端路由。
- **监控与告警**：对高频 404/403、Host 头遍历、方法枚举、失败认证与异常并发设置阈值告警；保留足够日志用于回溯。
- **WAF/限速**：基于来源、路径与请求模式做速率限制；注意 WAF 只能提高成本，不能替代认证与访问控制。

上述措施是通用加固方向，不针对某个 wfuzz 版本或漏洞；具体阈值应结合业务流量基线设定（基于机制推导）。

## A.3 工具

| 工具 | 用途 | 获取 / 备注 |
|---|---|---|
| **wfuzz** | 本文主角：Web 模糊测试、过滤、编码器、配方重放 | `sudo apt install wfuzz` 或 `pip install -U wfuzz`；官方仓库 [3]；Releases [1]；高级用法文档 [2] |
| **fuzzhttpbypass** | 只有链接，未说明用途与用法 | [5] |
| **SecLists / dirbuster** | 命令引用的词表来源 | 按发行版安装位置替换命令中的示例路径 |

wfuzz 的安装与验证见 2.2；`-e encoders`、`-e printers` 可列出当前版本支持的编码器与输出格式。fuzzhttpbypass 只有链接，没有命令或说明，使用前需自行评估其维护状态与适用性。

## 参考资料

- [1] Wfuzz - Releases：https://github.com/xmendez/wfuzz/releases
- [2] Wfuzz documentation - Advanced usage：https://wfuzz.readthedocs.io/en/latest/user/advanced.html
- [3] Wfuzz 官方仓库：https://github.com/xmendez/wfuzz
- [4] Arjun parameters wordlist（原 params.txt 路径已 404；默认词表为 arjun/db/large.txt，另有 small.txt/medium.txt）：https://raw.githubusercontent.com/s0md3v/Arjun/master/arjun/db/large.txt
- [5] fuzzhttpbypass：https://github.com/carlospolop/fuzzhttpbypass（源未展开）