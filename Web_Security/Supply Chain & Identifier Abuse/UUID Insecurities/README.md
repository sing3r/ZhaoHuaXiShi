---
attack_surface: [认证/授权绕过, 密码学误用, 信息泄露]
impact: [身份伪造, 权限提升, 信息泄露]
risk_level: 高
prerequisites:
  - HTTP 协议与 UUID 文本格式基础
  - Burp Suite 或同类代理的抓包、重放与响应比对
  - 密码重置流程与 Token 生命周期理解
related_techniques:
  - password-reset
  - account-takeover
  - idor
  - rate-limit-bypass
  - broken-access-control
difficulty: 中级
tools:
  - sandwich
  - Burp Suite UUID Detector
---

# UUID Insecurities — 可预测标识符与 Sandwich Attack

> 关联文档：[Reset Forgotten Password Bypass](../../User%20input/Bypasses/Reset%20Forgotten%20Password%20Bypass/README.md) · [IDOR](../../Other%20Helpful%20Vulnerabilities/IDOR/README.md) · [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md) · [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

UUID（Universally Unique Identifier）是用于在无中心协调的情况下唯一标识信息的 128 位编号，常用作数据库键、文档 ID 与会话标识[[1]](https://versprite.com/resources/blog/universally-unique-identifiers/)；它主要保证唯一性，不保证保密性，也不能代替访问控制检查[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)。当 UUID 被当作密码重置链接中的凭据时，生成方式的可预测性就会变成攻击入口：UUID v1 由时间戳、时钟序列和节点值构成，攻击者若取得两枚夹住受害者请求时间窗的 UUID，就能把受害者 UUID 压缩到可枚举区间；完整攻击链为：用自己的账号取得第一枚 UUID → 触发受害者重置 → 再取得第二枚 UUID → 枚举两值之间的候选并逐个访问重置链接 → 命中后重置受害者密码。本文涉及的名词：版本位 `M`、变体位 `N`、time_low、时钟序列（clock sequence）、节点（node）与 Sandwich Attack。

## 1.1 攻击面

UUID 在系统中的三类典型位置，决定了不同的攻击面：

| 位置 | 安全假设 | 失效后果 |
|---|---|---|
| 凭据（密码重置链接、会话 ID） | UUID 难以猜测，拿到即可用 | 账户接管、身份伪造 |
| 对象引用（URL、API 参数、数据库键） | UUID 不可枚举 | 配合授权缺失形成 IDOR、批量数据泄露 |
| 元数据（日志、响应、前端包） | UUID 不含敏感信息 | 泄露生成时间、节点（可能为 MAC）与业务结构 |

核心原则：**唯一性不等于保密性，也不等于授权**。即使 UUID 完全随机，也不能用它替代服务端授权检查[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)；UUID v1 的实现还可能使用 MAC 地址并暴露系统信息[[1]](https://versprite.com/resources/blog/universally-unique-identifiers/)。对象引用型风险（标识符可枚举与对象级授权的关系）详见 [IDOR](../../Other%20Helpful%20Vulnerabilities/IDOR/README.md)。

## 1.2 分类依据

RFC UUID 的常规文本形式由五组共 32 个十六进制数字构成[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)。按生成方式，UUID 的可预测性可分为以下几类：

| 版本 | 生成依据 | 可预测性 | 说明 |
|---|---|---|---|
| v1 | 时间戳 + 时钟序列 + 节点值 | 时间相邻的样本可界定区间 | 实现可能使用 MAC 地址并暴露系统信息 |
| v2 | 由 v1 派生的 DCE Security 变体 | 随实现而定 | 现行 RFC 9562 未规范 |
| v3 / v5 | 命名空间与名称的哈希值，v3 用 MD5、v5 用 SHA-1 | 相同输入产生相同 UUID（基于机制推导） | 若命名空间与名称可猜，UUID 可被复现 |
| v4 | 合规 CSPRNG 生成的 122 个随机位 | 随机 | 猜测风险取决于生成器质量与 Token 生命周期，不只是名义格式 |

范围说明：本文覆盖 v1–v5；v6/v7/v8 源未展开，不在本文范围内。

版本与变体占据固定位。以如下模板为例：

```text
xxxxxxxx - xxxx - Mxxx - Nxxx - xxxxxxxxxxxx
12345678 - abcd - 1a56 - a539 - 103755193864
```

- `M` 的位置表示 UUID 版本；上例中第三组 `1a56` 的首位为 `1`，因此是 UUID **v1**。
- `N` 的位置表示 UUID 变体；上例中第四组 `a539` 的首位为 `a`。

因此，拿到任意 UUID 后先读 `M` 位，就能判断它属于时间型（v1）、名称哈希型（v3/v5）还是随机型（v4），再决定是否值得尝试时间区间枚举。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

第一步是在流量、邮件与响应中定位 UUID 形态的字符串。常规文本形式为 8-4-4-4-12 的十六进制分组，可用如下正则匹配：

```text
[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}
```

第二步是读版本位：取第三组的第一个十六进制字符 `M`，其数值即版本号——`1` 对应 v1，`3`/`5` 对应 v3/v5，`4` 对应 v4，`2` 对应 v2。第四组首位是变体位 `N`，用于判断 UUID 变体。

第三步是确认使用场景。密码重置邮件中的链接、URL 路径与查询参数、JSON 响应、会话 Cookie、前端 JS 包与日志都是 UUID 的常见落点（基于机制推导）。其中只有“该 UUID 同时充当凭据”时，可预测性才会直接变成账户接管风险；若只是对象引用，则应回到对象级授权检查，参见 [IDOR](../../Other%20Helpful%20Vulnerabilities/IDOR/README.md)。

在 Burp Suite 中，UUID Detector 扩展会被动报告 HTTP 请求中的 UUID/GUID[[4]](https://portswigger.net/bappstore/65f32f209a72480ea5f1a0dac4f38248)，并对所有报告的 UUID 标注版本；v1/v2 会以中危问题给出可从 UUID 提取的信息（v1 列出时间戳、时钟序列与节点 MAC，v2 说明其由时间戳、时钟序列、domain ID 与 node 生成）[[5]](https://github.com/PortSwigger/uuid-detector)，适合在大量请求中快速筛出 v1。需要特别注意：`M=4` 只说明格式为 v4，不保证随机源合规；若多个样本呈现递增、固定前缀或重复模式，应收集更多样本做随机性分析。

## 2.2 前置条件与限制

| 条件 | 说明 | 不满足时 |
|---|---|---|
| 目标以 UUID v1 生成安全 Token | 典型场景为密码重置链接 | v4 合规 CSPRNG 时区间枚举不可行；v3/v5 属另一类确定性问题 |
| 攻击者可控制至少一个账号并触发自己的重置 | 用于取得区间两端样本；若应用允许短时间内重复重置，可复用同一账号 | 无法构造夹逼区间 |
| 能触发受害者重置 | 知道受害者邮箱或用户名 | 无法把受害者 UUID 放入区间 |
| 三次请求由同一生成源处理 | 同一 node、同一 clock sequence | 样本与受害者 UUID 不可比 |
| 受害者请求落在两次采样之间 | 请求顺序与处理顺序一致 | 受害者 UUID 在区间之外 |
| 枚举期间 Token 仍有效 | 未过期、未使用 | 命中前链接失效 |
| 重置端点无有效速率限制或封禁 | 攻击能否规模化的关键前提 | 枚举被限速、封禁或 WAF 拦截 |

---

# 0x03 可预测 UUID 的利用

## 3.1 Sandwich Attack

### 3.1.1 机制

UUID v1 由 60 位时间戳、14 位时钟序列和 48 位节点值构成[[1]](https://versprite.com/resources/blog/universally-unique-identifiers/)。时间戳以 100 ns 为单位，文本形式中第一组 `time_low` 是时间戳的低 32 位，变化最快；`time_mid`、`time_hi_and_version` 承接更高位[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)。时钟序列用于在时钟回拨或节点变化时避免重复[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)，节点值通常是 MAC 地址[[1]](https://versprite.com/resources/blog/universally-unique-identifiers/)，也可能是随机值[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)。

在同一个生成进程、同一 node 与同一 clock sequence 下，连续生成的 v1 UUID 按时间单调递增。攻击者观测到：

```text
UUID_A = 99874128-7592-11e9-8201-bb2f15014a14   ← 受害者请求之前
UUID_V = ?                                      ← 受害者，未知
UUID_B = 998796b4-7592-11e9-8201-bb2f15014a14   ← 受害者请求之后
```

若 UUID_V 的生成时间落在 UUID_A 与 UUID_B 的生成时间之间，则其时间戳也落在两者之间，UUID_V 很可能位于 A、B 构成的区间内（并非必然）。候选区间的大小由两次采样之间的时间差决定，生成速率只影响区间内实际出现的 UUID 数量；示例中两个 UUID 仅第一组不同，`0x998796b4 - 0x99874128 = 0x558c`，即 21,900 个 100 ns 刻度，约 2.19 ms——该差值仅为示意，真实窗口由请求间隔、排队与实现决定，不能直接当作利用规模。

若区间内 `time_mid` 等高位保持不变，枚举时只需遍历 `time_low` 的取值；若 `time_low` 发生回绕，则需向 `time_mid` 进位，不能只改第一组。

### 3.1.2 怎么用

假设一个 Web 应用使用 UUID v1 生成密码重置链接，按以下五步执行：

1. **初始设置**
   - 攻击者控制两个邮箱：`attacker1@acme.com` 与 `attacker2@acme.com`。
   - 目标邮箱为 `victim@acme.com`。
2. **执行**
   - 攻击者为 `attacker1@acme.com` 触发密码重置，收到包含 UUID 的重置链接，假设 UUID 为 `99874128-7592-11e9-8201-bb2f15014a14`。
   - 紧接着为受害者 `victim@acme.com` 触发重置，然后迅速为 `attacker2@acme.com` 触发。
   - 若应用允许短时间内多次重置，第一枚样本所用的 `attacker1@acme.com` 可以再次使用；为缩短采样窗口，原文建议使用 Turbo Intruder 或 racepwn 等工具加快发送重置请求[[1]](https://versprite.com/resources/blog/universally-unique-identifiers/)。
   - 攻击者收到第二个账号的重置链接，假设 UUID 为 `998796b4-7592-11e9-8201-bb2f15014a14`。
3. **分析**
   - 攻击者现在拥有两枚时间相近的 UUID（第一组分别为 `99874128` 与 `998796b4`）。基于时间型 UUID 的顺序性，受害者账号的 UUID 很可能落在这两个值之间。
4. **暴力枚举**
   - 攻击者使用工具在两值之间生成候选 UUID，并逐个访问密码重置链接进行测试，例如 `https://www.acme.com/reset/<generated-UUID>`。
   - 若 Web 应用没有充分的速率限制或阻断，攻击者可以快速测试区间内的所有可能 UUID。
5. **获得访问**
   - 一旦发现受害者重置链接的正确 UUID，攻击者即可重置受害者密码，未经授权访问其账号。

`acme.com`、上述邮箱与两个 UUID 均为虚构示例值。

工具输入与输出：

```bash
./sandwich.rb <UUID1> <UUID2> [-o <FILEPATH>] [-m "<MACHINE1>,<MACHINE2>,<MACHINE3>"]
```

`sandwich` 是一个 Ruby 脚本（要求 Ruby >= 3），自动完成两枚 UUIDv1 之间的候选生成；从 GitHub 仓库获取后按上述命令运行：两个 UUID 为必填的区间端点，`-o` 指定输出文件，`-m` 指定要生成文件的机器列表；未指定时默认写入 `uuids_list.txt`[[3]](https://github.com/Lupin-Holmes/sandwich)。逐个访问候选链接属于在线枚举，命中后即进入 [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md) 的账户接管路径；重置 Token 的其他生命周期问题见 [Reset Forgotten Password Bypass](../../User%20input/Bypasses/Reset%20Forgotten%20Password%20Bypass/README.md)。

### 3.1.3 条件与失败场景

| 条件 / 变化 | 结果 | 说明 |
|---|---|---|
| 目标使用 v1 以外的版本 | Sandwich 不成立 | v4 合规 CSPRNG 不可枚举；v3/v5 由 namespace/name 决定，属确定性问题 |
| 样本与受害者由不同 node 生成 | 区间不能约束受害者 | 多实例、多 worker、容器重建都可能更换 node |
| clock sequence / node 变化 | 原有候选集不含新字段值 | 时钟回拨、重启或节点变化会改变这些字段，需要重新采样；若因时钟回拨，时间戳顺序也会反转 |
| 受害者请求未落在两次采样之间 | 受害者不在区间 | 并发、队列、重试与负载均衡都会改变顺序 |
| 区间跨越 time_low 回绕 | 只枚举第一组会漏 | 需要向 time_mid 进位 |
| 重置 Token 一次性或短时效 | 命中前链接失效 | 枚举必须在有效期内完成 |
| 重置端点有限速、封禁或 WAF | 枚举中断 | 这是规模化利用的关键前提；绕过思路见 [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md) |
| 邮件中的 UUID 不是链接里的 Token | 枚举的不是正确凭据 | 数据库记录 ID 与 Token 可能是两个不同 UUID |
| 生成器每次重新播种或随机 node | v1 单调性不成立 | 实现差异会破坏区间假设 |

即使表中条件全部满足，也只能说受害者 UUID 很可能在区间内；枚举完成前目标 Token 被新请求覆盖、链接被使用或已过期，都会导致失败。

---

# 0x04 防御与工具

> 以下检测与加固条目为基于机制的推导；核心原则直接来自 UUID 的定位——唯一性不等于保密性，也不等于授权。

## 4.1 检测

1. **版本识别**：在密码重置邮件、API 响应与代理流量中枚举 UUID，读取第三组首位判断版本；用 UUID Detector 在 Burp 中被动报告 UUID/GUID，并自动标注版本（v1/v2 同时列出可提取的时间戳、时钟序列与节点）[[4]](https://portswigger.net/bappstore/65f32f209a72480ea5f1a0dac4f38248) [[5]](https://github.com/PortSwigger/uuid-detector)。
2. **枚举行为监控**：对重置端点按会话、账号与 IP 统计请求速率；关注大量相邻或小范围递增 UUID 的访问、404/410 尖峰，以及单个来源在短时间内遍历同一区间。
3. **Token 生命周期审计**：确认重置链接中的凭据是 UUID 还是独立随机 Token；若为 UUID，检查版本与生成方式，并对同一账号连续触发两次重置，观察 UUID 是否呈时间递增。
4. **代码与配置审计**：排查密码重置、邀请链接、会话等安全敏感路径是否调用 v1 生成器；确认 v4 的随机源是否合规，而不是只看版本位为 4。

## 4.2 加固

1. **不以 UUID 充当秘密或授权凭据**：服务端在每次对象访问前执行授权检查；UUID 只能是标识符，不能替代访问控制。
2. **重置 Token 改用 CSPRNG**：使用合规生成器产出的 v4 UUID（122 个随机位）[[2]](https://www.rfc-editor.org/rfc/rfc9562.html) 或同等熵的专用随机 Token；不要从时间戳、MAC 地址或可预测输入派生。
3. **绑定与生命周期**：Token 在服务端绑定账号，一次性使用，设置短有效期，使用后立即失效；数据库只存哈希值。
4. **速率限制与阻断**：按账号和 IP 双重限速，对同一端点的区间遍历行为封禁并告警。
5. **减少暴露**：不要把 v1 UUID 放进用户可见的重置链接、API 响应或日志；若内部排序需要 v1，对外使用独立的非秘密标识符。
6. **名称哈希型注意输入熵**：v3/v5 若用于 Token，命名空间与名称不能来自可猜信息（基于机制推导）。
7. **随机版本也要验证生成器**：v4 的不可猜测性取决于随机源是否合规（RFC 9562 §6.9），不能只看版本位为 4[[2]](https://www.rfc-editor.org/rfc/rfc9562.html)；Token 有效期则是部署侧的通用要求。

## 4.3 工具

| 工具 | 用途 | 在攻击链中的位置 |
|---|---|---|
| `sandwich` | 在两枚观测到的 UUIDv1 之间自动生成候选（Ruby >= 3 脚本） | 3.1.2 第 4 步枚举[[3]](https://github.com/Lupin-Holmes/sandwich) |
| Burp Suite UUID Detector | 被动报告 HTTP 请求中的 UUID/GUID，标注版本并提取 v1/v2 的时间戳、时钟序列与节点；通过 BApp Store 安装（v1.0，2017-02-23） | 2.1 侦察与 3.1.3 版本判断[[4]](https://portswigger.net/bappstore/65f32f209a72480ea5f1a0dac4f38248) [[5]](https://github.com/PortSwigger/uuid-detector) |

两者分工不同：UUID Detector 只做识别与版本标注（v1/v2 同时给出可提取的时间戳、时钟序列与节点），不参与候选生成；`sandwich` 只处理已确认的 v1 区间。

---

## 参考资料

- [1] [VerSprite — Universally Unique IDentifiers (UUIDs) Are Yours Secure?](https://versprite.com/resources/blog/universally-unique-identifiers/)
- [2] [RFC 9562 — Universally Unique IDentifiers (UUIDs)](https://www.rfc-editor.org/rfc/rfc9562.html)
- [3] [Lupin-Holmes/sandwich](https://github.com/Lupin-Holmes/sandwich)
- [4] [PortSwigger BApp Store — UUID Detector](https://portswigger.net/bappstore/65f32f209a72480ea5f1a0dac4f38248)
- [5] [PortSwigger/uuid-detector — 源码与 README](https://github.com/PortSwigger/uuid-detector)