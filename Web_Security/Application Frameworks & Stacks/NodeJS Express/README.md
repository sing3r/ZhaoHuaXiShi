---
attack_surface: [认证/授权绕过, 注入类, 配置缺陷]
impact: [身份伪造, 权限提升, 信息泄露, 可用性破坏]
risk_level: 高
---

# NodeJS Express — Express 框架与中间件链攻击面

> 关联文档：[Mass Assignment](../../Other%20Helpful%20Vulnerabilities/Mass%20Assignment/README.md) · [Prototype Pollution](../../User%20input/Reflected%20Values/Prototype%20Pollution/README.md) · [SSTI](../../User%20input/Reflected%20Values/SSTI/README.md) · [Reset Forgotten Password Bypass](../../User%20input/Bypasses/Reset%20Forgotten%20Password%20Bypass/README.md) · [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Express 是 Node.js 上以中间件链组织请求处理的 Web 框架；本文覆盖框架核心之外的常见中间件攻击面——Cookie 签名（`cookie-parser` / `express-session`）、查询与表单嵌套解析（`qs` / `urlencoded`）、反向代理信任（`trust proxy`）、会话生命周期、HTTP 方法覆盖（`method-override`）、重定向辅助函数（`res.location()` / `res.redirect()`）与 Multer 多部分解析。典型攻击链是：先用响应头、Cookie 前缀与错误文案确认 Express 及中间件，再从签名、解析、代理信任、会话、方法隧道、重定向或上传解析中选点，达到认证绕过、对象注入与权限提升、密码重置/缓存投毒、开放重定向或进程阻塞。本文名词：`s:` 签名 Cookie、`j:` JSON Cookie、`trust proxy`（信任反向代理转发头）、method override（用 `POST` 隧道其它 HTTP 方法）、`qs` 嵌套解析与 `append-field` 字段名解析。

## 1.1 攻击面

确认 Express 后，重点应放在中间件链上：大多数有意思的漏洞来自解析器、代理信任、会话处理和 HTTP 方法隧道，而不是框架核心本身。

| 位置 | 安全假设 | 失效后果 | 章节 |
|---|---|---|---|
| `cookie-parser` / `express-session` 签名 | 不知道 secret 就无法修改 Cookie | 弱 secret 被猜中后重签 Cookie → 认证绕过 | 0x03 |
| `qs` / `express.urlencoded` 嵌套解析 | 解析结果只是普通标量字段 | 对象注入 → Mass Assignment、NoSQL 注入、原型污染 | 0x04 |
| `trust proxy` 与转发头 | 转发头由受信反向代理覆写 | `X-Forwarded-*` 伪造 → 密码重置/绝对 URL 投毒、IP 白名单绕过 | 0x05 |
| `express-session` 生命周期 | 登录会轮换 SID，会话状态不可伪造 | Session fixation、旧密钥继续验签、MemoryStore 不稳定 | 0x06 |
| `method-override` | 边缘层与路由看到的方法一致 | HTTP 方法隧道 → 隐藏路由、`req.method` 检查与 CSRF 绕过 | 0x07 |
| `res.location()` / `res.redirect()` / `serve-static` | 白名单检查后的 URL 解释不变 | 畸形 URL 绕过白名单、开放重定向、旧模板反射 | 0x08 |
| Multer / `append-field` | 字段名解析与大小限制按预期生效 | 进程阻塞 DoS、`limits.fileSize` 绕过 | 0x09 |

## 1.2 分类依据

本文按被滥用的中间件或配置划分技术，而不是按单一漏洞类型划分：同一段嵌套解析逻辑可能同时通向 Mass Assignment、NoSQL 注入与原型污染，同一组转发头也可能同时影响密码重置链接与缓存键。

| 分类轴 | 关键组件/配置 | 主要技术 | 章节 |
|---|---|---|---|
| Cookie 签名 | `cookie-parser`、`express-session` | secret 爆破、Cookie 重签 | 0x03 |
| 查询/表单解析 | `qs`、`express.urlencoded({ extended: true })` | 嵌套对象注入 | 0x04 |
| 代理信任 | `app.set("trust proxy", ...)` | `X-Forwarded-*` 伪造 | 0x05 |
| 会话管理 | `express-session` | fixation、密钥轮转、`saveUninitialized`、`MemoryStore` | 0x06 |
| 方法隧道 | `method-override` | header/query 覆盖值（body 需自定义 getter） | 0x07 |
| 重定向 | `res.location()`、`res.redirect()`、`serve-static` | 白名单绕过、开放重定向、旧模板 XSS | 0x08 |
| 上传解析 | Multer、`append-field` | 字段名 DoS、`fileSize` 绕过 | 0x09 |

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

侦察阶段可用的 Express 指标：

- `X-Powered-By: Express`，或提及 `express`、`body-parser`、`qs`、`cookie-parser`、`express-session`、`finalhandler` 的栈回溯
- 带 `s:`（签名 Cookie）或 `j:`（JSON Cookie）前缀的 Cookie
- 形如 `connect.sid` 的会话 Cookie
- 隐藏表单字段或查询参数，如 `_method=PUT` / `_method=DELETE`
- 错误页面泄露 `Cannot GET /path`、`Cannot POST /path`，`body-parser` 的 `Unexpected token`，或查询解析期间的 `URIError`

| 指标 | 验证方式 | 反例与误判 |
|---|---|---|
| `X-Powered-By: Express` 或框架栈回溯 | `curl -sI https://target.example/` 查看响应头；触发错误后查看响应体 | 该头可被应用关闭或被反向代理剥离；栈回溯通常只在开发模式出现 |
| Cookie 前缀 `s:` / `j:` | 查看登录前后的 `Set-Cookie` 与浏览器 DevTools 中的 Cookie | 前缀约定可被其它签名或序列化实现借用，需结合 `connect.sid` 等信号 |
| 会话 Cookie 名 `connect.sid` | 观察登录响应中的 `Set-Cookie` | 会话 Cookie 名可配置，改名后该指纹消失 |
| `_method=PUT` / `_method=DELETE` | 查看 HTML 隐藏字段与前端 JS 请求；发送带 `_method` 的 `POST` 观察路由行为 | 覆盖来源与参数名可配置；未启用中间件时该字段无效果 |
| 错误文案 `Cannot GET /path`、`Cannot POST /path`、`Unexpected token`、`URIError` | `curl -s https://target.example/does-not-exist`；向 JSON 端点发送畸形体；向查询参数发送畸形编码 | 错误页可被自定义或代理替换；`Unexpected token` 也可能来自其它 JSON 解析器 |

上述验证命令与反例是基于指纹机制的保守补充（基于机制推导）；不要只凭单一信号下结论。

支持 Brotli 的请求体解析器还涉及解压路径上的块切换状态破坏，见 Brotli block-switch decoder state corruption（待建）。

## 2.2 前置条件与限制

| 前置条件 | 说明 | 不满足时 |
|---|---|---|
| 对应中间件已启用 | `cookie-parser` 带 secret、`express-session`、`method-override`、`express.urlencoded({ extended: true })`、Multer 上传路由 | 对应技术没有攻击面 |
| `trust proxy` 已启用或信任跳数过多 | 且反向代理不覆写 `X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-For` | 转发头被代理剥离或覆写，无法伪造 |
| 已知或可猜的 Cookie secret | 或应用保留的旧轮换密钥仍在 secret 数组中 | 爆破与重签不成立 |
| 登录流程接受登录前 SID 且不轮换 | Session fixation 的核心条件 | 登录后 SID 改变，旧 Cookie 失效 |
| 解析结果进入应用状态或渲染 sink | 嵌套对象被合并、持久化、反射或传入模板 | 仅解析出嵌套对象不足以利用 |
| 漏洞版本 | Express 4 < 4.19.2、Express 5 预发布版 < beta.3；Multer < 2.3.0（2.3.0 起需同时配置 limits.fieldArrayIndexLimit，默认 Infinity）；`serve-static` < 1.16.0 或 >= 2.0.0 且 < 2.1.0 | 已修复版本且 Multer 已配置 `limits.fieldArrayIndexLimit` 时对应问题不成立；Multer 2.3.0 默认 `Infinity` 时大索引 DoS 仍成立 |
| 上传路由的 `fileFilter` 为异步 | 且上传其余部分有效，才能触发 `limits.fileSize` 绕过 | 同步 filter 或先安装限制时不成立 |
| 指纹无强误判 | 响应头可关闭/伪造，错误文案可定制，Cookie 前缀可仿冒 | 单凭指纹可能误判为 Express |

---

# 0x03 Cookie 签名测试

## 3.1 `cookie-monster` 与签名 Cookie

### 3.1.1 机制

`cookie-monster` 工具自动化测试候选 Express.js Cookie secret，并在 secret 已知后重签 Cookie 值<sup>[3]</sup>。

Express 常见两种有用的 Cookie 格式：

- `s:<value>.<sig>`：由 `cookie-parser` 或 `express-session` 处理的签名 Cookie
- `j:<json>`：由 `cookie-parser` 自动解析的 JSON Cookie

若 `cookie-parser` 收到签名 Cookie 且签名无效，取出的未签名值会变成 `false`，而不是攻击者提供的字符串。当应用提供 secret 数组时，验证会按顺序尝试每个 secret，因此保留的轮换密钥仍能验证旧签名<sup>[4]</sup>。

### 3.1.2 怎么用

单条 Cookie，指定名称：

```bash
cookie-monster -c eyJmb28iOiJiYXIifQ== -s LVMVxSNPdU_G8S3mkjlShUD78s4 -n session
```

`-c` 传入 Cookie 的数据值，`-s` 传入该 Cookie 的签名值，`-n` 指定 Cookie 名；候选 secret 由 `-w` 字典提供（缺省使用工具自带的 `assets/secrets.lst`）。

使用自定义字典：

```bash
cookie-monster -c eyJmb28iOiJiYXIifQ== -s LVMVxSNPdU_G8S3mkjlShUD78s4 -w custom.lst
```

`-w` 指定字典文件。

使用批量模式测试多条 Cookie：

```bash
cookie-monster -b -f cookies.json
```

`-b` 启用批量模式，`-f` 从 JSON 文件读取多条 Cookie。

批量模式叠加自定义字典：

```bash
cookie-monster -b -f cookies.json -w custom.lst
```

已知 secret 后可编码并签名新 Cookie：

```bash
cookie-monster -e -f new_cookie.json -k secret
```

`-e` 编码并签名，`-f` 指定输入 JSON，`-k` 传入已知 secret。批量文件与字典的字段格式以工具仓库<sup>[3]</sup>为准；判定成功的直接标准是工具给出的 secret 能重签 Cookie 并被目标接受。

### 3.1.3 条件与失败场景

- 需要一枚目标签名的 Cookie 样例，以及候选 secret 的来源（字典或已知值）。若 secret 为强随机值且不在字典内，爆破不成立。
- 对 `cookie-parser`，签名无效时取值为 `false`，这阻断了直接向签名 Cookie 注入任意值；利用点是猜中或恢复 secret 后重签。
- 应用使用 secret 数组时，旧轮换密钥仍可验证旧签名；轮换后未清理旧密钥会扩大攻击窗口<sup>[4]</sup>。
- 官方文档中未见两者需要额外区分的签名格式版本差异——cookie-parser 1.4.x 以 `s:` 前缀标识签名 Cookie、校验失败取值为 `false`、secret 数组按序尝试<sup>[4]</sup>；express-session 的 secret 数组仅第一个用于签名、全部用于验证<sup>[5]</sup>。
- 猜中 secret 后可伪造应用信任的 Cookie；具体影响取决于 Cookie 承载的身份或状态字段。

---

# 0x04 查询字符串与 URL-Encoded 解析器滥用

## 4.1 `qs` 嵌套解析

### 4.1.1 机制

Express 目标在把攻击者可控的键解析为嵌套对象时变得值得关注：

- `req.query` 可配置不同解析器，包括 `qs`
- `express.urlencoded({ extended: true })` 对 `application/x-www-form-urlencoded` 使用 `qs` 风格解析
- 若解析出的对象被合并进应用状态，嵌套解析可带出对象注入、Mass Assignment、NoSQL 注入与原型污染链；原型污染的服务端黑盒检测方法见 PortSwigger 研究<sup>[2]</sup>。

Express 5 将 **query** 默认解析器从 `extended` 改为 `simple`：除非应用恢复 extended 解析，`?user[role]=admin` 是字面键。这不改变 `express.urlencoded({ extended: true })`，表单体中的嵌套键仍可被解析<sup>[7]</sup>。若解析后的数据进入渲染 sink，EJS 等 Node.js 模板引擎的识别与利用见 [SSTI](../../User%20input/Reflected%20Values/SSTI/README.md)。

### 4.1.2 怎么用

可直接尝试的 payload：

```bash
# Mass assignment style probe
curl 'https://target.example/profile?role=admin&isAdmin=true'

# Nested object / qs syntax
curl 'https://target.example/search?user[role]=admin&filters[name][$ne]=x'

# URL-encoded body against express.urlencoded({ extended: true })
curl -X POST 'https://target.example/api/update'   -H 'Content-Type: application/x-www-form-urlencoded'   --data 'profile[role]=admin&filters[$ne]=x'
```

若应用反射或持久化解析后的对象，利用细节见 [Mass Assignment](../../Other%20Helpful%20Vulnerabilities/Mass%20Assignment/README.md) 与 [Prototype Pollution](../../User%20input/Reflected%20Values/Prototype%20Pollution/README.md)（Express gadget 专页待建）。

针对 Express 还值得额外发送以下测试：

- 深层嵌套，观察解析器限制、超时或 400/413 差异
- 重复键，观察应用保留第一个值、最后一个值还是数组
- 括号语法 `a[b][c]=1`、点语法 `a.b=1`，以及 `__proto__` / `constructor[prototype]` payload

### 4.1.3 条件与失败场景

- 影响成立的前提是解析出的嵌套对象被反射、持久化或合并进应用状态；仅解析出嵌套对象不足以利用。
- Express 5 默认的 `simple` 解析器使 query 中的括号成为字面键；应用显式恢复 extended 解析，或使用 `urlencoded({ extended: true })` 时仍可嵌套。
- `extended: false` 不产生嵌套对象，是直接的失败场景。
- 解析器上限可导致 400/413，深层嵌套也可能表现为超时或连接中断，这些差异可用于判断解析器行为。
- 具体上限随解析路径与版本变化：`body-parser` 1.20.3+ / 2.x（Express 4.20.0+ 与 Express 5）的 `express.urlencoded({ extended: true })` 默认 `parameterLimit: 1000`（超出返回 413）、`depth: 32`（超出返回 400 `The input exceeded the depth`）；1.20.2（Express 4.19.2 所带）的 extended 解析使用 `depth: Infinity`，不会因深度返回 400。Express 4 的 `req.query` extended 解析使用 qs 默认值（`depth: 5`、`parameterLimit: 1000`、`arrayLimit: 20`），超限默认不抛错：`parameterLimit` 静默丢弃超出参数，`depth` 把余下键作为字面键，`arrayLimit` 把超限数组转为对象。
- 即使解析成功，Mass Assignment、NoSQL 注入与原型污染仍需要后续 sink（模型绑定、查询构造或对象合并）。

---

# 0x05 `trust proxy` 滥用

## 5.1 转发头信任

### 5.1.1 机制

若应用使用 `app.set("trust proxy", true)` 或信任跳数过多，Express 会从转发头推导与安全相关的值。若反向代理不覆写这些头，客户端可以直接伪造<sup>[1]</sup>。

受影响的属性：

- `req.hostname`：来自 `X-Forwarded-Host`
- `req.protocol`：来自 `X-Forwarded-Proto`
- `req.ip` / `req.ips`：来自 `X-Forwarded-For`

### 5.1.2 怎么用

该配置可用于：

- 密码重置投毒与绝对 URL 投毒
- 绕过基于 IP 的白名单、速率限制或审计追踪
- 影响依赖 `req.protocol` 的应用中的 `secure` Cookie 处理与 HTTPS 专用逻辑
- 当应用用转发的 host/proto 头模板化绝对链接时，投毒重定向或可缓存响应

```http
POST /reset-password HTTP/1.1
Host: target.example
X-Forwarded-Host: attacker.example
X-Forwarded-Proto: https
X-Forwarded-For: 127.0.0.1
Content-Type: application/json

{"email":"victim@target.example"}
```

检查生成的链接、重定向位置、日志或访问控制决策是否使用了攻击者提供的值。密码重置链接投毒的完整链路见 [Reset Forgotten Password Bypass](../../User%20input/Bypasses/Reset%20Forgotten%20Password%20Bypass/README.md)；转发头影响缓存键与缓存响应时见 [Cache Poisoning & Cache Deception](../../Proxies/Cache%20Poisoning%26Cache%20Deception/README.md)。

### 5.1.3 条件与失败场景

- 前提是应用启用 `trust proxy` 且反向代理未覆写转发头；反代剥离或覆写 `X-Forwarded-Host`、`X-Forwarded-Proto`、`X-Forwarded-For` 时伪造失败。
- 应用必须把 `req.hostname`、`req.protocol`、`req.ip` / `req.ips` 用于安全决策（生成链接、访问控制、限速、审计、Cookie 属性），否则只产生无效输入。
- 本文只展开 `app.set("trust proxy", true)` 与信任跳数过多两种前提；`true`、数字跳数、IP/子网与自定义函数各取值的精确语义，以及 `req.ip` / `req.ips` 的取值规则，官方文档<sup>[1]</sup>给出的语义是——`true` 取 `X-Forwarded-For` 最左值；`false`（默认）直接使用 `req.socket.remoteAddress`；IP/子网或数组按受信代理排除，取最靠近应用的不可信地址；数字 n 表示最多信任 n 跳（`req.socket.remoteAddress` 为第 1 跳，其余从 `X-Forwarded-For` 右向左取，0 表示无反代）；也可传自定义函数。`req.ip` / `req.ips` 基于 socket 地址与 `X-Forwarded-For`，从第一个不可信地址开始。
- 反向代理正确覆写转发头且应用只信任固定跳数时，客户端额外注入的头不进入最终取值。

---

# 0x06 `express-session` 测试要点

## 6.1 会话生命周期

### 6.1.1 机制

常见 Express 部署使用 `express-session`：它对会话标识符 Cookie 进行签名，但把真实会话状态存储在服务端。

### 6.1.2 怎么用

值得检查的项目：

- **Session fixation**：使用登录前的 Cookie 进行认证，验证登录后 SID 是否保持不变
- **弱 secret 轮转**：某些部署使用旧 secret 数组验证 Cookie，因此之前有效的签名可能继续有效
- **`saveUninitialized: true`**：应用会存储新的但未修改的会话，增加匿名会话数量。它本身不会造成 fixation，但会提供预认证 SID，使“登录后未轮换 SID”的失败更容易测试
- **`MemoryStore`** 有意不适用于生产：官方文档说明它在多数情况下会泄漏内存、无法扩展到一个进程以上，只用于调试与开发<sup>[5]</sup>；作为进程内存储，进程或容器重启会丢失会话（机制推论）。

实用的 fixation 流程：

1. 从目标获取匿名会话 Cookie
2. 将该 Cookie 发送给受害者，或自己用它进行认证
3. 检查登录是否把认证状态绑定到现有 SID
4. 若绑定，在另一个浏览器会话中重放同一 Cookie

若应用在认证后不轮换或重新生成会话，测试认证状态是否仍绑定到登录前选择或获知的 SID。`req.session.regenerate()` 是中间件内置的轮换原语<sup>[5]</sup>。

### 6.1.3 条件与失败场景

- 前提是应用使用 `express-session`，且登录流程接受登录前的 SID；登录后调用 `req.session.regenerate()` 或等价轮换时 fixation 失败。
- `saveUninitialized: true` 只为 fixation 提供预认证 SID，本身不构成 fixation；应用不轮换 SID 才是根因。
- `MemoryStore` 在多进程、负载均衡或重启场景下会丢失会话或产生不一致行为；这不直接造成 fixation，但会让会话测试结果不稳定。
- 弱 secret 轮转的影响取决于旧密钥是否仍在数组中，以及旧签名对应的 SID 在服务端是否仍有效。
- Cookie 的 `HttpOnly`、`Secure`、`SameSite` 属性与部署协议是否匹配，可结合 [Cookies Hacking](../../User%20input/HTTP%20Headers/Cookies%20Hacking/README.md) 的检查方法一并核对。

---

# 0x07 Method Override 隧道

## 7.1 HTTP 方法覆盖

### 7.1.1 机制

某些 Express 应用使用 `method-override` 来隧道化 HTML 表单无法原生发送的 HTTP 动词。启用后，应始终测试能否通过前端、WAF 或 CSRF 逻辑假定只接受 `POST` 的路由，走私危险方法。

### 7.1.2 怎么用

通过 header 覆盖：

```http
POST /users/42 HTTP/1.1
Host: target.example
X-HTTP-Method-Override: DELETE
Content-Type: application/x-www-form-urlencoded

confirm=yes
```

通过查询参数覆盖：

```http
POST /users/42?_method=PUT HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded

role=admin
```

值得关注的影响：

- 通过仅允许 `POST` 的边缘控制，到达隐藏的 `PUT` / `PATCH` / `DELETE` 路由
- 绕过仅检查 `req.method` 的路由专用中间件
- 当应用只验证外层请求方法时，通过 CSRF 触发状态变更 handler

官方 `method-override` 中间件默认只检查原始 `POST` 请求（`options.methods: ['POST']`），因此应优先发送带 header、query-string 覆盖值的 `POST` 请求<sup>[6]</sup>。覆盖值也可来自 body 中的 `_method` 字段，但官方文档只在自定义 getter 函数示例中读取 `req.body._method`，并要求先用 body-parser 等中间件解析请求体、且在 `methodOverride()` 之前调用；默认 getter（`X-HTTP-Method-Override`）不读取 body，因此默认配置下 body 覆盖不生效<sup>[6]</sup>。

### 7.1.3 条件与失败场景

- 前提是目标启用了 `method-override`，且被覆盖后的方法能匹配到实际路由；原始请求不是 `POST` 时，默认配置不会执行覆盖。
- 边缘层限制允许的方法、WAF 归一化方法、应用同时校验 CSRF token 或路由级授权时，隧道失败。
- 覆盖参数名、header 名与允许的原始方法都可配置；未见 `_method` 或 `X-HTTP-Method-Override` 不代表中间件未启用。
- 若用户输入在 Express 应用中进入 `eval`、`new Function`、`vm` 等 sink，见 Server-Side JavaScript Injection（待建）。

---

# 0x08 Redirect Helper URL 处理

## 8.1 `res.location()` / `res.redirect()`

### 8.1.1 机制

当应用把用户可控的 URL 传给 `res.location()` 或 `res.redirect()` 时，应比较校验后的值与返回的 `Location` 头及浏览器落点。在 Express 4 < 4.19.2 与 Express 5 预发布版 < beta.3 中，`res.location()` 会在应用白名单检查之后才编码畸形 URL；改变后的解释可能绕过原本正确的白名单<sup>[8]</sup>。通用 URL 解析器与白名单测试见 [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md)。

还应检查重定向响应体与 `Content-Type`。较旧的 `res.redirect()` 响应会把目标渲染进 HTML `<a href="...">` 链接；HTML 转义没有在那里中和 `javascript:` scheme，执行需要受害者在重定向完成前看到并点击链接，因此仅反射本身不构成 XSS 证明<sup>[9]</sup>。较旧的 `serve-static` 目录重定向使用相同的响应模板模式，但要求攻击者能控制进入该中间件的 URL<sup>[9]</sup><sup>[10]</sup>。

### 8.1.2 怎么用

```bash
curl -i --path-as-is 'https://target.example/login?next=javascript:alert(1)'
```

发送后对比三处：应用声称校验过的值、响应中的 `Location` 头、浏览器实际落点。对 `javascript:` 与其他 scheme，还要检查响应体是否把它放进可点击的链接模板。

### 8.1.3 条件与失败场景

- 前提是用户可控 URL 进入 `res.location()` 或 `res.redirect()`，且应用存在白名单检查或重定向模板；无用户控制时该问题不成立。
- 白名单绕过依赖脆弱版本与畸形 URL 在编码前后的解释差异；已修复版本上同一输入不再绕过。
- 旧 `res.redirect()` 模板的脚本执行需要受害者看到并点击链接，且发生在重定向完成前；仅注入 `javascript:` 而不被点击不等于 XSS。
- `serve-static` 的受影响版本为 < 1.16.0 或 >= 2.0.0 且 < 2.1.0（修复于 1.16.0 / 2.1.0）<sup>[10]</sup>；该路径还要求攻击者能控制进入中间件的 URL。
- 应用在编码与解析之后再做校验、或只允许固定目标时，白名单绕过失败。

---

# 0x09 Multer 多部分解析器检查

## 9.1 `append-field` 与 `fileFilter`

### 9.1.1 机制

在使用 Multer < 2.3.0 的 Express 上传路由上，多部分字段名可触发 `append-field` 解析。在同一个基名上，一个很大的数字括号索引后接非数字键，会导致稀疏数组被转换为对象并遍历其完整长度，从而阻塞进程<sup>[11]</sup>。

对于限制文件大小的路由，应比较正常超大上传与一个让异步 `fileFilter` 决策变慢的上传。在 Multer < 2.3.0 中，文件流可能在 filter 回调安装限制监听器之前就超过 `limits.fileSize`，上传可能被接受<sup>[12]</sup>。确认标准是超大文件是否被持久化或处理，而不仅是端点返回 `200`；该条件需要异步 filter 且上传其余部分有效。

有源码访问时，检查解析器与 filter 配置，并核对部署的依赖版本。Node.js 代码审查工具页覆盖更广的包扫描，见 [Code Review Tooling](../../APIs,%20Buckets%20%26%20Integrations/Code%20Review%20Tooling/README.md)；聚焦版本检查的命令是<sup>[13]</sup>：

```bash
npm ls express multer append-field serve-static
```

### 9.1.2 怎么用

- 先用小索引探测路由是否接受字段名解析，例如 `items[0]` 与 `items[name]`；确认安装版本应依赖源码访问，而不是向线上服务发送会阻塞进程的索引<sup>[11]</sup>。
- 对文件大小限制，比较普通超大上传与慢异步 `fileFilter` 上传，并检查文件是否被持久化或处理，而不是只看 `200` 响应<sup>[12]</sup>。
- 有源码时查看 Multer 的 parser 与 filter 配置；部署侧用上面的 `npm ls` 命令核对 `express`、`multer`、`append-field`、`serve-static` 版本<sup>[13]</sup>。

### 9.1.3 条件与失败场景

- 前提是目标使用 Multer < 2.3.0 且存在 multipart 上传路由；升级到 2.3.0 后仍需显式配置 `limits.fieldArrayIndexLimit`（默认 `Infinity`），配置后大索引 DoS 不成立；异步 `fileFilter` 的文件大小绕过在 2.3.0 已修复。
- 字段名阻塞需要攻击者控制 multipart 字段名；`items[0]`、`items[name]` 这类小索引只用于探测接受性，不应向线上服务发送会阻塞进程的大索引。
- `fileSize` 绕过需要异步 `fileFilter`，且上传其余部分有效；同步 filter 或在流开始前安装限制时不成立。
- 端点返回 `200` 不代表文件被接受；应以文件是否落盘、是否进入后续处理为准。
- 上传路由通常需要认证或特定权限，未授权访问时无法触达解析器。

---

# 0x0A 防御与工具

## A.1 检测

以下检测项由本文机制推导（基于机制推导），用于日志、WAF 与代码审查，不是某一漏洞的固定签名：

| 检测点 | 信号 |
|---|---|
| 代理信任 | 来自非受信来源的 `X-Forwarded-Host` / `X-Forwarded-Proto` / `X-Forwarded-For`；密码重置邮件或重定向中的主机名与目标域不一致 |
| 方法覆盖 | `POST` 请求携带 `_method` 或 `X-HTTP-Method-Override`；同一路径出现与声明方法不符的 `PUT` / `PATCH` / `DELETE` 副作用 |
| 嵌套解析 | query 或 body 中出现 `a[b][c]`、`__proto__`、`constructor[prototype]`、`[$ne]` 等键；应用收到非预期的对象类型字段 |
| Cookie 签名 | 登录前后 SID 不变；旧轮换密钥仍能验证旧 Cookie；同一 SID 在多个 IP 或设备上复用 |
| 重定向 | 校验值与 `Location` 头不一致；响应体把 `javascript:` 或外部 URL 放进 `<a href>` 模板 |
| 上传解析 | multipart 字段名含大数字括号索引后接非数字键；异步 `fileFilter` 下超大文件仍被持久化 |

代码审查可搜索以下模式：`app.set("trust proxy"`、`method-override`、`extended: true`、`res.redirect(req.`、`res.location(req.`、异步 `fileFilter`，以及以数组形式配置的 `secret`。部署侧用 `npm ls express multer append-field serve-static` 核对版本<sup>[13]</sup>。

## A.2 加固

以下加固项由本文机制推导（基于机制推导）；版本相关项以官方文档为准。

| 措施 | 理由 |
|---|---|
| 显式配置 `trust proxy`，只信任已知反向代理或固定跳数；反向代理覆写或剥离 `X-Forwarded-*` | 防止客户端伪造 `req.hostname`、`req.protocol`、`req.ip` / `req.ips`<sup>[1]</sup> |
| 使用强随机 Cookie secret；轮换后从数组中移除旧 secret | 旧密钥继续验签会保留攻击窗口<sup>[4]</sup> |
| 登录成功后调用 `req.session.regenerate()`；不要依赖 `saveUninitialized: true` 提供安全性；生产环境使用共享会话存储而非 `MemoryStore` | 防止 Session fixation，并避免多进程/重启导致的会话不一致<sup>[5]</sup> |
| 使用 `express.urlencoded({ extended: false })`，或在合并前对嵌套键做白名单与类型校验；不要把解析出的对象直接合并进应用状态 | 减少 Mass Assignment、NoSQL 注入与原型污染面；原型污染检测思路见<sup>[2]</sup> |
| 禁用 `method-override`，或在边缘层限制允许的方法并同时校验 CSRF token 与路由级授权 | 消除 HTTP 方法隧道，避免只检查 `req.method` 的逻辑被绕过<sup>[6]</sup> |
| 重定向目标在 URL 编码与解析之后再做校验，优先使用固定目标或严格白名单；不要用用户 URL 渲染旧版 `<a href>` 响应模板 | 防止白名单绕过、开放重定向与旧模板中的 `javascript:` 链接触发<sup>[8]</sup><sup>[9]</sup> |
| 升级到已修复版本：Express 4 >= 4.19.2、Express 5 预发布版 >= beta.3、Multer >= 2.3.0（并配置 `limits.fieldArrayIndexLimit` 为业务所需最小索引，默认 `Infinity`）；`serve-static` >= 1.16.0（2.x 线 >= 2.1.0） | 消除对应版本中的解析与编码缺陷 |
| 上传路由使用同步 `fileFilter`，并在流开始前设置 `limits.fileSize`；不要以 `200` 判定上传成功 | 防止异步 filter 下的文件大小限制绕过<sup>[12]</sup> |

## A.3 工具

| 工具 | 用途 | 入口 |
|---|---|---|
| cookie-monster | 测试候选 Cookie secret、批量测试与重签 Cookie | 参考资料 [3] |
| curl | 发送带 `--path-as-is` 的重定向探测与各类 header/query 探测 | 系统命令 |
| `npm ls` | 核对 `express`、`multer`、`append-field`、`serve-static` 的部署版本 | 参考资料 [13] |
| Node.js 代码审查工具 | 依赖审计与源码扫描（nodejsscan、RetireJS 等） | [Code Review Tooling](../../APIs,%20Buckets%20%26%20Integrations/Code%20Review%20Tooling/README.md) |
| PortSwigger 服务端原型污染黑盒检测方法 | 在不触发 DoS 的前提下探测服务端原型污染 | 参考资料 [2] |

## 参考资料

- [1] [Express behind proxies - Express.js](https://expressjs.com/en/guide/behind-proxies.html)
- [2] [Server-side prototype pollution: Black-box detection without the DoS - PortSwigger Research](https://portswigger.net/research/server-side-prototype-pollution)
- [3] [DigitalInterruption/cookie-monster](https://github.com/DigitalInterruption/cookie-monster)
- [4] [Express.js - cookie-parser middleware](https://expressjs.com/en/resources/middleware/cookie-parser.html)
- [5] [Express.js - express-session middleware](https://expressjs.com/en/resources/middleware/session.html)
- [6] [Express.js - method-override middleware](https://expressjs.com/en/resources/middleware/method-override.html)
- [7] [Express - Upgrade to Express v5](https://expressjs.com/en/guide/migrating-5/)
- [8] [Express.js Open Redirect in malformed URLs](https://github.com/expressjs/express/security/advisories/GHSA-rv95-896h-c2vc)
- [9] [Express.js Security Audit 2024](https://ostif.org/wp-content/uploads/2024/10/expressjs-2024-security-audit-report.pdf)
- [10] [serve-static template injection that can lead to XSS](https://github.com/expressjs/serve-static/security/advisories/GHSA-cm22-4g7w-348p)
- [11] [Multer oversized array index in field names](https://github.com/expressjs/multer/security/advisories/GHSA-535w-7cp7-47q4)
- [12] [Multer async fileFilter file-size limit bypass](https://github.com/expressjs/multer/security/advisories/GHSA-qvfw-j98x-7q72)
- [13] [npm ls command](https://docs.npmjs.com/cli/v11/commands/npm-ls/)