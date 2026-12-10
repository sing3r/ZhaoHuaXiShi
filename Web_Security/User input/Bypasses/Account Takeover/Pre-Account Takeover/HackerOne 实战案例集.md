---
attack_surface: [认证/授权绕过, 配置缺陷, 信息泄露, 竞态/时序]
impact: [身份伪造, 权限提升, 信息泄露, 完整性破坏]
risk_level: 严重
prerequisites:
  - HTTP 协议与注册/找回流程理解
  - OAuth 2.0 / SSO 基础
  - 多会话测试环境
related_techniques:
  - account-takeover
  - oauth-to-account-takeover
  - registration
  - password-reset
difficulty: 中级
tools:
  - curl / Burp Suite
  - 数据分析（CSV 筛选）
---

# HackerOne 实战案例集 — 预注册与预劫持类账户接管

> 关联文档：[Pre-Account Takeover 总览](./README.md) · [USENIX 2022 实证研究](./账号预劫持实证研究%20USENIX%20Security%202022.md) · [Account Takeover](../README.md) · [OAuth to Account Takeover](../OAuth%20to%20Account%20Takeover.md)

> **数据来源与核实程度**
> - **报告号 / 平台 / 标题 / 赏金**：取自开源已披露报告索引 `reddelexc/hackerone-reports` 的 `data.csv`（截至整理时共 14,972 条），为**已核实数据**；
> - **正文 / 摘要与译文**：分两档。**精读条目**（2.1、2.2、2.4）取到了 `https://hackerone.com/reports/{id}.json` 的 `vulnerability_information` 字段，为**完整正文**；**其余条目**取自报告页 `og:description` 元数据（HackerOne 报告页为客户端渲染，正文需登录/JS 才能完整读取，此处仅取到元数据字段，**部分被截断**，截断处标 `…`）；
> - **2.4 另附平台源码核实**：该条结论已逐项对照 GitLab 公开仓库（`gitlab-org/gitlab`）的 commit 与当前源码，出处见正文与参考资料；
> - 凡未取到摘要的报告，仅列标题与译名，**不臆造攻击细节**。

---

# 0x01 一个重要的检索发现

**在 HackerOne 上检索 `pre-hijacking` / `pre-registration` 会得到 0 条结果。**

论文造的学术术语并没有被漏洞平台沿用。这类漏洞在平台上是以**功能化标题**披露的，常见措辞为：

```
email verification bypass       unverified email
email confirmation bypass       registration to the same email address
email change without verification
```

同时也有直接使用 **"Pre account takeover"** 字样的少数报告（见 2.5 Bumble）。

**检索配方**（基于 `data.csv`）：下载数据集后按下述正则交叉过滤，再按 `bounty` 排序：

```python
import csv, re
rows = list(csv.DictReader(open('data.csv', encoding='utf-8')))

pats = {
  '未验证邮箱':      r'unverified email|email not verified|without verif',
  '确认/验证绕过':   r'(email|e-mail) (confirmation|verification) bypass|bypass.{0,25}(email|e-mail) (confirmation|verification)',
  '账号合并/关联':   r'link(ed|ing)? (account|email)|external login|federated',
  '注册相关接管':    r'(takeover|take over|hijack).{0,40}(regist|signup|sign-up|sign up|email)',
  'pre 关键词':      r'\bpre[- ]?account|pre[- ]?regist|non[- ]?verif',
}
for k, p in pats.items():
    hits = sorted([r for r in rows if re.search(p, r['title'], re.I)],
                  key=lambda r: float(r['bounty'] or 0), reverse=True)
    print(f"\n== {k} ({len(hits)}) ==")
    for r in hits[:15]:
        print(f"  ${float(r['bounty'] or 0):>8,.0f} | {r['program'][:16]:<16} | {r['title'][:95]} | {r['link']}")
```

---

# 0x02 场景 A — 联邦合并 / 未验证邮箱 + 外部登录

对应 [总览 2.2 场景 A](./README.md#22-场景-a预注册--联邦登录静默合并)：平台在"邮箱相同"时把联邦身份**自动合并**到预注册账号。

## 2.1 Shopify #1018489 — $1,600 ⭐ 最贴合场景 A

| 项 | 内容 |
|----|------|
| 平台 | Shopify（`accounts.shopify.com`） |
| 赏金 | **$1,600** |
| 研究者 | [saltymermaid](https://hackerone.com/saltymermaid) |
| 提交 / 披露 | 2020-10-25 / 2022-04-13 |
| 链接 | <https://hackerone.com/reports/1018489> |
| 原标题 | Ability to connect an external login service for unverified emails/accounts at accounts.shopify.com |
| 译名 | **可为未验证的邮箱/账户连接外部登录服务** |
| 平台定性 | **Medium**（非 Critical，原因见 2.1.4） |
| 缺陷分类 | Improper Authentication - Generic |
| 正文获取方式 | `https://hackerone.com/reports/1018489.json` 的 `vulnerability_information` 字段 |

> ⭐ 这是本地检索到的最直接的**场景 A** 证据：**一个未验证的账号可以绑上外部登录（OAuth）**——这正是场景 A / B 共同依赖的那个"预绑 OAuth"残留因素的真实落地形态。

### 2.1.1 漏洞点：界面拦了，服务端没拦

Shopify 界面明确写了这条规则（原文）：

> **You do not have an external login service connected to your Shopify ID. Please verify your email address to connect a login service.**

译：**你的 Shopify ID 尚未连接任何外部登录服务。请先验证你的邮箱地址，然后再连接登录服务。**

**但这条规则只做在了前端。** 服务端端点 `POST /accounts/{id}/external-login/1` 并不校验邮箱是否已验证——研究者用浏览器开发者工具往页面里注入一个链接，就能绕开界面直接调用它。

这是典型的 **UI 层做了限制、服务端不校验**（Improper Authentication）。

### 2.1.2 复现步骤（原文逐条 + 解释）

| # | 原文步骤 | 解释 |
|---|---------|------|
| 1 | 在 `partners.myshopify.com` 用**受害者的邮箱**创建一个新账号（研究者用的是自己的别名 `saltymermaid+victim@wearehackerone.com`） | 抢注。此时账号处于"未验证"状态；用自己可控的别名是标准的自测做法 |
| 2 | 账号创建成功，进入个人资料页 `https://accounts.shopify.com/accounts/{account_id}` | |
| 3 | 在"外部登录服务"区块（或页面任意位置）用开发者控制台注入 `<a href="/accounts/{victim_account_id}/external-login/1" data-method="post">Connect to Google</a>`，把 `{victim_account_id}` 换成 URL 里的账号 ID | 伪造一个"连接 Google"按钮，**绕开界面限制**直接打那个端点 |
| 4 | 点击注入的链接 → 跳到 Google 授权页 | |
| 5 | 登录或新建一个 Google 账号 → 成功后会被重定向回该账号 | OAuth 绑定完成 |
| 6 | 注意：**邮箱尚未验证，外部登录却已经加上了** | 漏洞确认 |
| 7 | 换一个浏览器打开 `partners.shopify.com/organizations`，输入受害者邮箱 → 出现 **"Log in with Google"** 按钮 → 可用它登入这个"后门"账号 | 证明后门确实可用 |

> ⚠️ 第 3 步原文把 `{victim_account_id}` 说成"受害者的账号 ID"，措辞有歧义。从上下文看，它指的就是第 1 步那个**用受害者邮箱创建的后门账号**在 URL 里的 ID。研究者以非英语母语写作，此处表述不严谨，不应据此理解为"可以给任意他人的账号绑定 OAuth"。

### 2.1.3 完整攻击链与时序

> 📌 本节的链路展开属于**本仓库的分析**；报告本身只写到"后门账号"与"访问店铺"，未展开下面的时序。

```mermaid
sequenceDiagram
    participant A as 攻击者
    participant S as Shopify
    participant V as 受害者

    A->>S: ① 用受害者邮箱抢注（未验证）
    S-->>V: 发送「确认你的邮箱」邮件
    Note over A,S: 账号A = 受害者邮箱 · 未验证 · 密码在攻击者手中

    A->>S: ② 注入链接绕开前端限制，调用 external-login 端点
    S-->>A: 绑定成功（攻击者的 Google 账号）
    Note over A,S: ★ 访问权在这一步就已成立，与受害者是否行动无关

    alt 受害者点了确认邮件（认领）
        V->>S: 确认邮箱
        S-->>V: 账号A 合法化（已验证）
        Note over A,S: ⚠ 认领动作不清除已绑定的第三方登录
        A->>S: ④ 用 Google 登录
        S-->>A: 进入账号A（与受害者共用）
    else 受害者不理会
        Note over A,S: 账号A 停在未验证，攻击者仍能用 Google 登录
    end
```

**终态**：受害者在自己以为属于自己的账号里，**一直留着攻击者的一份持久访问权**。攻击者通常不会去改密码把对方挤出去——那会立刻暴露；他要的是长期静默地待在里面。这与场景 A / B 的终态是同一种形态。

### 2.1.4 三个容易搞错的点

**① 报告里那个邮箱不是受害者的，是研究者自己的测试别名**

`saltymermaid+victim@wearehackerone.com` 中，`wearehackerone.com` 是 HackerOne 提供给白帽的域名，`saltymermaid` 是研究者本人，`+victim` 是子地址别名。他是在**用自己的邮箱模拟受害者做自测**——既证明漏洞，又不动真实用户数据。真实攻击中这一步换成**受害者的真实邮箱**。

**② 受害者不是"注册"，而是"认领"**

账号**已经存在**。受害者拿自己的邮箱去注册，只会被告知"该邮箱已被注册"，无法"通过注册让账户合法"。他能做的只有两种：点确认邮件，或走找回密码——两者都叫**认领**。

**③ 攻击者的访问权不是受害者给的（最关键）**

常见误解是"受害者注册之后，攻击者才拿到控制权"。实际是：**攻击者在第 ② 步绑完 Google 之后就已经能登录了**。受害者的动作带来的是**升级**，不是**授权**：

```mermaid
graph LR
    subgraph M1["常见误解"]
        X1["受害者注册"] --> X2["账户才合法"] --> X3["攻击者获得控制权"]
    end
    subgraph M2["实际情况"]
        Y1["攻击者抢注 + 绑 Google"] --> Y2["访问权已成立"]
        Y2 --> Y3{"受害者是否认领?"}
        Y3 -->|认领| Y4["账号合法化<br/>攻击者访问权升级"]
        Y3 -->|不理会| Y5["停在未验证<br/>攻击者访问权仍在"]
    end
```

**一句话概括**：受害者做了什么、或者不做什么，**访问权都在**；认领改变的只是这个账号在平台眼里的"合法性等级"。

这条报告真正的价值，在于它给出了 **"预绑 OAuth"这个残留因素的实际落地形态**——先让一个不属于自己的身份标识挂在账号上，再等平台在某个时点承认它。这正是场景 A（联邦静默合并）与场景 B（预绑 OAuth 残留）共同依赖的原语。

### 2.1.5 影响、定性与延伸推测

研究者自评（译）：

> 为未验证的账号通过外部登录服务创建**后门登录账号**，可能导致重要信息泄露。我认为这种情况发生的概率**较低**，因为受害者在收到 Shopify 的确认邮件后应该会提高警惕；但在某些情况下，这可能导致重要的信息泄露。

平台给的是 **Medium**，而非 #300305 那样的 Critical：

| 指标 | 值 | 说明 |
|---|---|---|
| 基础评级 | **Medium** | |
| Attack Complexity | **High** | 需手工构造请求 / 注入页面元素 |
| **User Interaction** | **Required** | 需要受害者"配合"（如忽略确认邮件） |
| Scope | Unchanged | 未越出原组件 |
| Confidentiality / Integrity | Low / Low | |
| Availability | None | |

**与 2.2 的对比是本节最有教学价值的点**：

| | **#1018489（本节）** | **#300305（2.2）** |
|---|---|---|
| 缺陷本质 | **界面拦了、服务端没拦**（缺失授权校验） | **TOCTOU 竞态** |
| Attack Complexity | High | **Low** |
| User Interaction | **Required** | **None** |
| 平台评级 / 赏金 | Medium / **$1,600** | **Critical 10.0 / $15,250** |

同样是"未验证账号 + 外部登录"这一组合，**仅仅因为能否自动、无交互地完成，赏金差了近十倍**。这解释了为什么本报告被评为 Medium：它的利用需要一个"受害者不作为"的前提，而 #300305 完全不需要任何人配合。

**延伸推测（本仓库推断，两份报告均未记载）**：把本节与 2.2 串起来看，**#1018489 可能是 #300305 的前置**。

```mermaid
graph LR
    A["报告 1018489<br/>抢注 + 绑攻击者 Google"] --> B["等受害者自己点确认"]
    B --> C["得到「邮箱已验证」<br/>且邮箱等于员工邮箱的 partner 账号"]
    C --> D["添加 managed store<br/>触发自动转换"]
    D --> E["报告 300305 的结果<br/>员工账号被转成 collaborator"]
```

#300305 需要"一个**邮箱已验证**、且邮箱等于某员工邮箱的 partner 账号"，研究者是用**竞态**硬造出来的；而 #1018489 提供了另一条路——**等受害者自己把邮箱验证掉**。

不过 Shopify 在修 #300305 时已加上"**所有协作者请求都须管理员批准**"，这条纵深防御把整条链一并摁死了，所以两者今天都无法照原样复现。

## 2.2 Shopify #300305 — $15,250 — TOCTOU 竞态确认任意邮箱 ⭐⭐

| 项 | 内容 |
|----|------|
| 平台 | Shopify（`partners.shopify.com`） |
| 赏金 | **$15,250** |
| 研究者 | [cache-money](https://hackerone.com/cache-money)（Tanner） |
| 提交 / 披露 | 2017-12-24（平安夜）/ 2018-02-07 |
| 链接 | <https://hackerone.com/reports/300305> |
| 原标题 | Ability to bypass partner email confirmation to take over any store given an employee email |
| 译名 | **可绕过合作伙伴邮箱确认，在已知员工邮箱的前提下接管任意商店** |
| 平台定性 | **Critical，CVSS 10.0** |
| 缺陷分类 | **Time-of-check Time-of-use (TOCTOU) Race Condition** |
| 前置报告 | [#270981](https://hackerone.com/reports/270981)（Shopify 在该报告中解释了"自动转换"的设计意图） |
| 正文获取方式 | `https://hackerone.com/reports/300305.json` 的 `vulnerability_information` 字段 |

> ⭐ 与 2.1 同属 Shopify，同样落在"**平台按邮箱匹配 → 账号被自动并入**"这条主线上；区别在于它的突破口不是合并逻辑本身，而是**让平台相信一个不属于你的邮箱归属于你**。

### 2.2.1 先厘清四个角色

| 角色 | 是什么 | 存在位置 |
|---|---|---|
| **Partner（合作伙伴）** | **主体 / 组织**。代理商、开发者、自由职业者注册的账号 | `partners.shopify.com` 上的 Partner 账号 |
| **Store（店铺）** | 商家的独立站 | 商家的 `xxx.myshopify.com` |
| **Staff（员工账号）** | 店铺里的**登录账号** | 店铺后台 Settings → Users |
| **Collaborator（协作者）** | **一种权限关系 / 角色**，不是独立主体 | 店铺后台 Settings → Users 中与 staff 并列显示 |

**关键：Partner 是"你是谁"，Collaborator 是"你在某个店铺上是什么身份"。**

```mermaid
graph LR
    P["Partner 账号<br/>主体 · 你是谁"]
    P -->|"在店铺A上的身份"| C1["Collaborator"]
    P -->|"在店铺B上的身份"| C2["Collaborator"]
    P -->|"在店铺C上的身份"| C3["Collaborator"]
```

> 从店铺管理员视角：后台 Users 列表里 `staff`（自家雇员）与 `collaborators`（给外部 Partner 开的访问权）并列。所以店家日常说"这人是我们的 collaborator"，指的其实是"某个 Partner 在我们店铺上的那个身份"。

**这条报告里被"转换"的不是攻击者的 Partner 账号，而是受害店铺里的员工账号：**

```mermaid
graph LR
    A["攻击者的 Partner 账号<br/>邮箱 = 员工邮箱（由竞态通过验证）"]
    A -->|"在 managed_stores 添加该店铺"| T["触发 Shopify 的「自动转换」逻辑"]
    T -->|"按邮箱匹配"| S["店铺里的员工 Staff 账号"]
    S -->|"就地转换"| C["Collaborator 账号<br/>挂到攻击者的 Partner Dashboard 下"]
```

由此才能理解为何这算**接管**而非"新增一个账号"：若是新建，受害者的员工账号还在原地；而这里是**把受害者自己的账号改造掉了**——这正是 "converted" 一词的分量，也是 CVSS 中 User Interaction 为 None 的原因。

### 2.2.2 被利用的"正常功能"

研究者引用 Shopify 在 #270981 中的说明：

> 设计意图是：当某个 partner 在该店铺**已经有一个有效的用户账号**时，他的协作者请求可以**被自动接受**，该用户账号会被**转换**成协作者账号。

```mermaid
graph TD
    Q{"Partner 账号的邮箱<br/>== 店铺里某员工账号的邮箱?"}
    Q -->|是| M["Shopify 认为「这就是同一个人」"]
    M --> A["【自动】把该员工账号转换成 collaborator<br/>挂到 Partner 面板下"]
    A --> N["全程无需商家同意<br/>—— 这是设计如此，不是 bug"]
    Q -->|否| X["走正常的协作者请求流程"]
```

**注意**：漏洞不在"自动转换"（那是正常功能），而在**邮箱确认环节**。

### 2.2.3 攻击者的推理链

```mermaid
graph TD
    S1["要触发自动转换<br/>需要让 Partner 账号邮箱 == 员工邮箱"]
    S1 --> S2["但 Partner 账号的邮箱必须验证"]
    S2 --> S3{"能验证别人的邮箱吗?"}
    S3 -->|不能| S4["死路"]
    S3 -->|除非……| S5["我能用一个自己不拥有的邮箱通过验证"]
    S5 --> S6["那就去找「邮箱验证」本身的破绽"]
    S6 --> S7["突破口：TOCTOU 竞态"]
```

研究者自述（译）：

> 读完 Shopify 对 #270981 的总结几遍后，我复现了这个预期行为。看清它怎么工作之后，我意识到**核心要研究的是"自动转换"那一环**。要让转换成立，你需要在 partner 账号上**确认一个店铺员工的邮箱**。……**bug 出在邮箱确认环节**，它让我能通过竞态条件在 partner 账号下**确认任意邮箱**。

### 2.2.4 突破口：TOCTOU 竞态

研究者原话（译）：

> 这个 bug 的原理是：**对你拥有的邮箱去点验证端点**的同时，**把你的邮箱改成受害者的邮箱**。可能要试几次，但最终你的邮箱会被改掉**并且**处于已验证状态——因为（没有正确地）使用数据库事务。

**为什么并发会产生一个"不可能的状态"**

```
T1 = 点"确认邮箱"链接发出的请求
T2 = 提交"改邮箱"发出的请求
两个请求在服务端都不是一步完成，而是「先读、后写」两步：
    ① = 读数据库（把账号记录查出来）
    ② = 写数据库（更新字段）

T1：① 读出账号当前邮箱 → 与链接携带的邮箱比对，一致才继续
    ② 把 verified 写成 true

T2：① 读出账号当前记录
    ② 把 email 写成 victim@brand.com，并把 verified 写回 false   ← 关键
```

用**时序图**看这次交错会更清楚——注意 T1 的「写」落在了 T2 的「写」**之后**：

```mermaid
sequenceDiagram
    participant T1 as T1 确认邮箱请求
    participant DB as 数据库中的账号记录
    participant T2 as T2 改邮箱请求

    T1->>DB: ① 读：当前邮箱 = A（攻击者自己的）
    DB-->>T1: 校验通过 ✓
    Note over T1,T2: ← 竞态窗口：T1 尚未写入，T2 挤了进来

    T2->>DB: ① 读：账号记录
    T2->>DB: ② 写：email = victim，verified = false
    T1->>DB: ② 写：verified = true<br/>（沿用的是刚才那次校验的旧结论）

    Note over T1,DB: 最终：email = victim 且 verified = true
```

```
正常顺序：
T1①    T1②               ← verified = true
              T2①  T2②   ← email = victim，verified 又被重置为 false
最终：email = victim，verified = false   → 攻击失败

竞态成功（T2 的写插进 T1 的两步之间）：
T1①  ←──读出 email = A（攻击者自己的），token 校验【通过】✓
        T2①  T2②  ←──改邮箱落地：email = victim，verified = false
T1②  ←──把 verified 写成 true
最终：email = victim@brand.com 且 verified = true   → 攻击成功
```

**要害**：T1② **不会重新读一遍**，它拿着 T1① 那次"邮箱是 A、校验通过"的**旧结论**直接去写 `verified = true`——而此刻账号上的邮箱早已换成 victim。

```
Time of Check = T1①  检查的时刻，当时邮箱 = A        ✓ 合法
Time of Use   = T1②  使用这个结论的时刻，此时邮箱 = victim
                     中间的 T2② 把被检查的对象换掉了
```

> ⚠️ **推断说明**：`T1/T2 ①②` 是为讲清 TOCTOU 而引入的记法，报告原文没有这些记号；Shopify 的服务端实现亦未公开。该读写顺序的依据是一个必要条件——**T2 必须会把 `verified` 重置掉**，否则漏洞退化为简单逻辑缺陷（先验证、再改邮箱即可），根本不需要竞态，研究者也不会把它归类为 TOCTOU。

### 2.2.5 复现步骤（原文逐条 + 解释）

| # | 原文步骤 | 为什么要这么做 |
|---|---------|--------------|
| 1 | 创建一个店铺账号，并邀请一名员工 | 造出受害者，让店铺里存在一个绑定目标邮箱的员工账号 |
| 2 | 接受该员工邀请（研究者注明"可能非必需，我没测"） | 让员工账号进入生效状态 |
| 3 | 以攻击者身份登录/创建 Partner 账号 | 准备施法主体 |
| 4 | 进入 `partners.shopify.com/[ID]/settings`，把邮箱改成**自己拥有的**邮箱 | 取得一封**合法**的确认链接 |
| 5 | 去自己邮箱拿到**确认链接，但先不点** | 把"通行证"攥在手里等时机 |
| 6 | 回 Partner 账号，把邮箱改成**员工的邮箱**，但**拦截请求先不放行** | 用 Burp 挂起请求，准备制造竞态 |
| 7 | **关键**：改邮箱接口要跑 **1100–2500ms**，得把这个延迟算进去。放行请求 → **等几毫秒** → 在另一标签页点第 5 步那封确认链接 | 让 T2 的写落在 T1 的检查与写入之间 |
| 8 | 做对了，你现在**确认了一个自己并不拥有的邮箱** | 目的达成 |
| 9 | 访问 `partners.shopify.com/[ID]/managed_stores`，添加该店铺 → 你就有访问权了 | 触发"自动转换"，员工账号被转成你的 collaborator |

**为什么是 1100–2500ms**：改邮箱要发邮件（SMTP），是慢操作。这个耗时既是需要计算的偏移量，也正因为窗口够长（1 秒多），让并发利用变得相当宽裕。

**研究者自证的证据**：Partner 账号 `698396` 的邮箱显示为已验证的 `cache@hackerone.com`——而那个邮箱他根本不可能验证（属于 HackerOne 员工）。用它作 PoC，既证明漏洞又不去碰真实商家数据。

### 2.2.6 影响与定性

因为整条链里**攻击者唯一需要知道的只有员工邮箱**，CVSS 给出满分：

| 指标 | 值 |
|---|---|
| 基础分 | **10.0（Critical）** |
| Attack Vector | Network |
| Attack Complexity | **Low** |
| Privileges Required | **None** |
| **User Interaction** | **None** ← 商家/员工无需做任何事 |
| Scope | **Changed** |
| Confidentiality / Integrity | High / High |

"无需任何用户交互"的价值在于：员工账号被转成 collaborator 时**商家不会收到确认请求**，自然也不会察觉。

### 2.2.7 修复

Shopify（Peter Yaworski）的总结（译）：

> 我们把该 bug 定位为**更改与验证邮箱地址逻辑中的竞态条件**。修复方式是：**在这些操作期间锁定数据库记录**，并且**要求店铺管理员批准所有的协作者请求**。

1. **锁数据库记录** → 把 T1①②、T2①② 变成串行/原子，堵死竞态（治本）；
2. **所有协作者请求都需管理员批准** → 干掉"自动转换"这条静默路径（纵深防御）。即便将来邮箱验证再出问题，商家也会被要求确认，攻击不再无声。

> 注意修复方式是**加锁**而非在代码里补一个 `if` 判断——只要读写仍是分开的两步，窗口就还在。

研究者补充：漏洞在**平安夜**提交，**12 小时内** Shopify 即上线修复。

### 2.2.8 与"预注册/预劫持"的关系

| | 预劫持（场景 A/B） | 本报告 |
|---|---|---|
| 攻破的点 | 账户**创建 / 认领**流程的所有权判定 | **邮箱验证本身** |
| 手法 | 利用流程设计缺陷（合并、残留因素） | **TOCTOU 竞态** |
| 共性 | 都是"让平台相信某个不属于你的身份标识归属于你" | 同 |

**更准确地说，它是预劫持的"使能器"**——正因如此，案例集才把"邮箱验证 / 解析缺陷"单列成一类（见 [0x05](#0x05-使能器--邮箱验证--解析缺陷)）：这类缺陷本身未必直接接管账号，但它拆掉了别人账号上的锁。

## 2.3 Zendesk #235139 — Twitter SSO 允许未验证邮箱注册

| 项 | 内容 |
|----|------|
| 平台 | Zendesk |
| 赏金 | 未记录（0） |
| 链接 | <https://hackerone.com/reports/235139> |
| 原标题 | Twitter SSO allows unverified e-mail registration, leads to Slack and social media hijacks |
| 译名 | **Twitter SSO 允许未验证邮箱注册，进而导致 Slack 及社交媒体账号被劫持** |

（未取到报告摘要，仅列标题与译名。）

**要点**：标题点明了**影响扩散链**——一个站点的未验证邮箱注册缺陷，会顺着 SSO 传导到下游其他平台（Slack 等）。

## 2.4 GitLab #922456 — $3,000 — OAuth 授权绕过邮箱验证 ⭐ 唯一拿到官方修复 commit 的一条

| 项 | 内容 |
|----|------|
| 平台 | **GitLab**（`gitlab.com`）——报告里它是**身份提供方（IdP）**，真正丢账号的是下游站点 |
| 赏金 | **$3,000** |
| 研究者 | [cache-money](https://hackerone.com/cache-money)（Tanner）——**即 2.2 Shopify #300305 的同一位研究者** |
| 提交 / 披露 | 2020-07-13 / 2020-10-01 |
| 链接 | <https://hackerone.com/reports/922456> |
| 原标题 | Ability to bypass email verification for OAuth grants results in accounts takeovers on 3rd parties |
| 译名 | **可绕过 OAuth 授权的邮箱验证，导致第三方账户被接管** |
| 平台严重性 | **High**（该评级由报告者给出，见 `severity.author_type: User`） |
| 缺陷分类 | **Authentication Bypass Using an Alternate Path or Channel**（CWE-288） |
| 影响面 | 所有以 GitLab 作为登录方式、且**按邮箱归并账号**的第三方站点（报告以 `laravelshift.com` 为 PoC） |
| 正文获取方式 | `https://hackerone.com/reports/922456.json` 的 `vulnerability_information` 字段（**本次取到全文，非截断摘要**） |
| 官方修复 | commit [`ea0de5fb`](https://gitlab.com/gitlab-org/gitlab/-/commit/ea0de5fb04d6e8f94833e247de4973fcc2c0dd20) *Verify confirmed email for OAuth Authorize POST endpoint*（2020-07-14 编写 / 07-21 合并） |

> ⭐ 这是本批案例里**唯一一条同时拿到完整正文与官方修复 commit** 的报告——所以下文的机理**不需要推断**，每一处都能在 GitLab 的公开仓库里逐行核对。就"可核实程度"而言，它比 2.1、2.2 都更硬。
>
> ⭐ 更值得注意的是：它的缺陷形态与 [2.1 Shopify #1018489](#211-漏洞点界面拦了服务端没拦) **逐字同构**——**界面拦了、服务端没拦**。两条报告相隔 9 个月、分属两个平台、由不同研究者独立发现，却踩在同一个写法错误上（见 2.4.8）。

### 2.4.1 视角切换：被攻破的不是目标站，是它信任的 IdP

2.1 与 2.2 攻的都是**平台自己的**注册 / 验证流程。这一条不一样：**GitLab 是身份提供方，真正丢账号的是下游站点。**

```mermaid
graph LR
    U["用户"] -->|"用 GitLab 登录"| RP["第三方站点（RP）<br/>laravelshift.com"]
    RP -->|"重定向到授权页"| GL["GitLab（IdP）"]
    GL -->|"返回 code<br/>换取用户信息（含 email）"| RP
    RP -->|"按 email 归并 / 建号"| AC["该站账号"]
```

报告原文点破了这个模型：

> This behavior can frequently lead to account takeovers in 3rd parties since they often use the email as an identifier, and **fold all OAuth/manually created accounts into one**.
>
> 译：这种行为**频繁导致第三方账户被接管**，因为它们常常**把邮箱当作身份标识**，并**把所有 OAuth 创建的账号与手工创建的账号归并成同一个**。

**"按邮箱归并"——这正是本仓库 [场景 A](./README.md#22-场景-a预注册--联邦登录静默合并) 依赖的那套合并逻辑。** 2.4 补充了一个 2.1/2.2 没覆盖的维度：这套逻辑的危险不止于"攻击者抢注后等受害者来认领"；只要**上游有任何一个 IdP 能被诱导着断言一个它并不拥有的邮箱**，同一个账号就会被人从侧面推开。

### 2.4.2 三个角色

| 角色 | 是谁 | 在本报告里的位置 |
|---|---|---|
| **IdP（身份提供方）** | GitLab | **被攻破的一方**。攻击者在这里让"未验证邮箱"冒充"已验证邮箱" |
| **RP（依赖方 / 目标站）** | LaravelShift | **真正丢账号的一方**。它信任了 GitLab 的断言 |
| **受害者** | LaravelShift 上的既有用户 | 账号本来是用 **GitHub / Bitbucket** 登录建的，与 GitLab 毫无关系 |

**这条链最阴的地方在于：受害者甚至不需要有 GitLab 账号。** 攻击者只要知道他的邮箱，就能在 GitLab 上"替他"建一个——而受害者不会收到任何通知，因为他从来不用 GitLab，自然也无从对账。

### 2.4.3 漏洞点：`only: [:new]`

GitLab 的授权端点由 Doorkeeper 实现，**同一个 URL 按 HTTP 方法分成两个动作**：

| 请求 | 动作 | 干什么 |
|---|---|---|
| `GET /oauth/authorize` | `:new` | 渲染"是否授权"的**同意页** |
| `POST /oauth/authorize` | `:create` | 用户点"授权"后**真正签发 code** |

GitLab 早在 2020-05-22 就加了一道邮箱校验，但写法是：

```ruby
before_action :verify_confirmed_email!, only: [:new]
```

**`only: [:new]` —— 只拦了渲染同意页的那一步。**

```mermaid
graph LR
    R["/oauth/authorize"] --> M{"HTTP 方法"}
    M -->|GET| N[":new 渲染同意页"]
    M -->|POST| C[":create 真正签发 code"]
    N --> GN["✅ verify_confirmed_email!<br/>未验证 → 报错中止"]
    C --> GC["❌ 无任何校验<br/>未验证照发 code"]
    GC --> T["第三方拿到 code<br/>并信任随之而来的 email"]
```

研究者原话：

> It's possible to play the `/oauth/authorize` request directly to bypass the `Verify the email address in your account profile before you sign in.` prompt.
>
> 译：**可以绕过那句提示，直接打 `/oauth/authorize` 这个请求。**

> 📌 那句提示语的出处已核实：它是 Doorkeeper 的 i18n 文案，键名 `doorkeeper.errors.messages.unconfirmed_email`，原文为 `Verify the email address in your account profile before you sign in.`，**至今仍留在 GitLab 仓库的 `config/locales/doorkeeper.en.yml` 里**。也就是说，研究者看到的这句报错、和修复后挡住 POST 的这句报错，是同一句话。

### 2.4.4 复现步骤（原文逐条 + 解释）

| # | 原文步骤 | 解释 |
|---|---------|------|
| 1 | 用一个随机邮箱注册 GitHub 或 Bitbucket 账号，再用它登录 `https://laravelshift.com/`（原文括注：**我们在种一个受害者账号**） | 造受害者。LaravelShift 支持多家 IdP 登录，用 GitHub 建号即可——**关键是这个账号与 GitLab 无关**，正好还原真实受害者的处境 |
| 2 | 换一个浏览器，用**同一个邮箱**注册一个新的 GitLab 账号，**但绝不去确认它** | 抢注。此时 GitLab 账号处于"未验证"状态，且邮箱归攻击者这个账号占用 |
| 3 | 在该浏览器里访问 LaravelShift，点 **"Sign in with GitLab"** → 你会落在一个页面上，被告知**邮箱未验证就不能完成这次 OAuth 授权** | 界面确实拦住了——**这一步是给人看的**。同时记下 URL 里的 `state` 参数 |
| 3.5 | 在 Burp 里改写成下面这个直接打 GitLab 的请求（替换成自己的 Cookie、CSRF token 与 `state`） | **本报告的核心一步**：把浏览器走的那条 GET 同意页路径，换成**直接 POST**。见下方原始请求 |
| 4 | 该请求**成功返回 302**，重定向到 LaravelShift 并**带上 `code`** | 绕过生效——`:create` 分支上根本没有人检查邮箱 |
| 5 | 访问那个 302 的目标 URL → **你被登进了第 1 步那个"受害者"账号** | 原文点明原因：*"This works since the GitLab email is assumed to be trusted and validated."*（**因为 GitLab 返回的邮箱被默认为可信且已验证**） |

**报告里的原始请求**（逐参数解释见下）：

```http
POST /oauth/authorize HTTP/1.1
Host: gitlab.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 354
DNT: 1
Connection: close
Cookie: [COOKIES]

utf8=%E2%9C%93&authenticity_token=[CSRF TOKEN]&client_id=6dd35c52b02a99eca3454505c4b1f1fa761ad1125bcdccdbc1c290877ef25093&redirect_uri=https%3A%2F%2Flaravelshift.com%2Fauth%2Fgitlab%2Fcallback&state=[STATE VALUE FROM URL]&response_type=code&scope=&nonce=
```

| 参数 | 作用 | 攻击者从哪来 |
|---|---|---|
| `authenticity_token` | Rails 的 CSRF 令牌 | **自己**那个未验证 GitLab 会话里就有——攻击者是以"自己"的身份在操作，不是 CSRF |
| `client_id` | 标识要授权给哪个第三方应用 | 公开值，就是 LaravelShift 在 GitLab 注册的应用 ID |
| `redirect_uri` | 授权码回哪里 | 必须与该应用注册值一致（Doorkeeper 会校验） |
| `state` | 防 CSRF 的会话绑定值，**由 LaravelShift 生成** | 第 3 步点击"Sign in with GitLab"后从 URL 里抄 |
| `response_type=code` | 走授权码模式 | 固定 |

> ⚠️ **容易看漏的一点**：`state` 来自**攻击者自己**在 LaravelShift 上的会话。整条链里，攻击者从头到尾都是"以自己的身份、在自己发起的会话里"操作——他没有伪造任何东西，只是**换了一条服务端没有设防的路径**去完成它。这就是 CWE-288（Alternate Path or Channel）的本义。而 LaravelShift 校验 `state` 通过，随后把**这个会话**登进了受害者的账号。

### 2.4.5 完整攻击链与时序

```mermaid
sequenceDiagram
    participant V as 受害者
    participant A as 攻击者
    participant GL as GitLab（IdP）
    participant RP as LaravelShift（目标站）

    Note over V,RP: 前置：受害者早已用 GitHub / Bitbucket 在该站建过账号<br/>该账号的标识就是 victim@x.com

    V->>RP: 用 GitHub 登录
    RP-->>V: 归属受害者的 LaravelShift 账号（email = victim@x.com）

    Note over A,GL: —— 攻击开始：攻击者唯一需要知道的就是 victim@x.com ——

    A->>GL: ① 用 victim@x.com 注册 GitLab 账号，绝不点确认邮件
    GL-->>A: 账号建立 · 邮箱【未验证】· 会话已登录

    A->>RP: ② 点击「Sign in with GitLab」
    RP-->>A: 302 到 gitlab.com/oauth/authorize，并下发 state
    A->>GL: ③ GET /oauth/authorize
    GL-->>A: ❌ 渲染错误页「请先验证邮箱地址再登录」
    Note over A,GL: 界面拦住了 —— 但守卫只覆盖 new 这一步

    A->>GL: ④ 改写为 POST /oauth/authorize（带自己的 CSRF token 与 state）
    Note over A,GL: ★ 这次落进 create 分支，无人校验邮箱

    GL-->>A: 302 到 LaravelShift 回调，携带 code

    A->>RP: ⑤ 带 code 访问该回调
    RP->>GL: 用 code 换 access_token，再拉取用户信息
    GL-->>RP: email = victim@x.com
    RP-->>A: ⚠ 按 email 归并 → 把攻击者登进【受害者的账号】

    Note over V,RP: 受害者侧：无邮件、无通知、密码没变<br/>他的账号只是多了一个他不知道的登录方式
```

**终态**：攻击者拿到了受害者 LaravelShift 账号的完整会话。而受害者那边**什么都没发生**——没收到邮件，密码没被改，登录记录里也看不出异常。攻击者同样不会去改密码（那会立刻暴露），他要的是长期静默的访问权。

### 2.4.6 影响为什么能扩散到整条信任链

研究者自己在报告里给出了横向扩展的方向：

> It should also be possible to use this technique to get into internal company using pages that just look for `@domain.com` in the email before allowing them access.
>
> 译：**同样的手法也应该可以用来进入企业的内部页面——那些只看邮箱里有没有 `@域名.com` 就放行的页面。**

这句话点出了这类缺陷的真实半径：

```mermaid
graph TD
    B["GitLab 的 :create 分支<br/>缺一道邮箱校验"] --> R1["所有信任 GitLab 的第三方站点<br/>（按邮箱归并账号）"]
    B --> R2["内部系统 / 管理后台<br/>（按邮箱域名后缀放行）"]
    B --> R3["任何把 IdP 返回的 email<br/>当作已验证事实的下游"]
    R1 --> I["一条 IdP 侧绕过 = 一大片下游同时失守"]
    R2 --> I
    R3 --> I
```

**RP 侧想自救也不容易**：它必须拿到"这个邮箱验证过没有"这个断言才行。GitLab 的 OIDC 文档确实提供了这个断言——`email_verified`（boolean，**ID Token 与 userinfo 端点都会返回**，已核实）。但报告没有说明 LaravelShift 走的是 OIDC 还是普通的 OAuth2 + OmniAuth 用户信息接口，因此**"接入方本可自行校验 email_verified"属于本仓库的推断**，实际以接入方的实现为准。真正无争议的结论是研究者那句：接入方**默认**了 GitLab 会替它把好这道关。

### 2.4.7 影响与定性

| 指标 | 值 | 说明 |
|---|---|---|
| 平台严重性 | **High** | 由报告者评定（`severity.author_type: User`） |
| 赏金 | **$3,000** | |
| 攻击者所需 | **仅受害者的邮箱地址** | 与论文的威胁模型完全一致 |
| 用户交互 | **None** | 受害者全程什么都不用做，甚至不需要知道 GitLab 存在 |
| 影响范围 | **Scope 已越出 GitLab 本身** | 危害落在第三方站点上 |

**注意与 2.1 的定价差异**：2.1 那条 Shopify 同类缺陷只拿到 $1,600 / Medium，因为它的利用需要一个"受害者不作为"的前提。而这条**不需要任何人配合**——攻击者自己就能把整条链跑完，所以它换来的是 High 与 $3,000。**同样是"服务端漏了一道校验"，赏金差在两倍上下，差别就在"要不要等别人"。**（更大的一跳见 2.2：完全无交互的竞态拿到 $15,250。）

### 2.4.8 修复：把 `only: [:new]` 删掉

这条报告的修复时间线**可以精确到天**，且全部可在 GitLab 公开仓库核对：

| 时间 | 事件 |
|---|---|
| 2020-05-22 | GitLab 先修了 GET 那一侧：commit [`bc42ef72`](https://gitlab.com/gitlab-org/gitlab/-/commit/bc42ef7295101d1d8bdd2c47a0174c6e6ce9fec4) 引入 `verify_confirmed_email!`——**但写成了 `only: [:new]`** |
| 2020-07-13 | cache-money 提交 #922456 |
| 2020-07-14 | **报告次日**，修复代码即编写完成 |
| 2020-07-21 | commit [`ea0de5fb`](https://gitlab.com/gitlab-org/gitlab/-/commit/ea0de5fb04d6e8f94833e247de4973fcc2c0dd20) 合并 |
| 2020-09-08 | GitLab 同意公开 |
| 2020-10-01 | 报告披露 |

**修复 diff —— 只有一行：**

```diff
- before_action :verify_confirmed_email!, only: [:new]
+ before_action :verify_confirmed_email!
```

**修复 commit 的原话**：

> Similar to the recent change to require email confirmation/verification for the OAuth Authorize GET (`:new`) endpoint, require the same for the OAuth Authorize POST (`:create`) endpoint. **This will prevent forcing a POST request to authenticate to an external service with an unconfirmed email address.**
>
> 译：与此前要求 OAuth 授权 **GET（`:new`）**端点必须确认邮箱的改动类似，现在对 OAuth 授权 **POST（`:create`）**端点施加同样要求。**这将阻止"强行构造 POST 请求、用一个未验证的邮箱去登录外部服务"。**

校验函数本身（今天仍在 GitLab master 上）：

```ruby
def verify_confirmed_email!
  return if current_user&.confirmed?

  pre_auth.error = :unconfirmed_email
  render "doorkeeper/authorizations/error"
end
```

**这条修复最值得记住的一点**：它不是"新增了一道校验"，而是**"把已有的一道校验从 UI 路径补到 API 路径上"**。`only: [:new]` 这种写法本身就是漏洞温床——**只要守卫是按"页面"而不是按"动作"划定的，被漏掉的那个动作就是漏洞**。这与 2.1 的"界面拦了、服务端没拦"是同一件事的两种写法；把它当作一条审计规则：

> 🔍 **审计口诀**：看到一个 `before_action ... only: [...]` / `if (页面) { 校验 }`，先把**同一个 URL 的其它 HTTP 方法**列出来，逐个打一遍。

### 2.4.9 与"预劫持"的关系：预注册可以发生在**信任链的上游**

| | 2.1 / 2.2 | **2.4（本节）** |
|---|---|---|
| 攻击者在哪里抢注邮箱 | **目标站自己**的账号 | **上游 IdP**（GitLab）的账号 |
| 目标站账号归谁 | 攻击者预建的（等受害者认领） | **本来就是受害者的** |
| 受害者的角色 | 需要"入场"（认领 / 被合并） | **完全不出场**，甚至不知道 IdP 存在 |
| 攻破的环节 | 目标站的注册 / 邮箱验证 | **IdP 的 OAuth 授权端点** |

```mermaid
graph TB
    subgraph S1["2.1 / 2.2 —— 在【目标站】预注册"]
        A1["攻击者"] -->|"用 victim@x.com 抢注"| T1["目标站账号<br/>（等受害者日后认领）"]
    end
    subgraph S2["2.4 —— 在【上游 IdP】预注册"]
        A2["攻击者"] -->|"用 victim@x.com 抢注"| I2["GitLab 账号<br/>（邮箱未验证）"]
        I2 -->|"OAuth 断言该邮箱可信"| T2["目标站账号<br/>（本来就是受害者的）"]
    end
```

**与论文手法⑤的关系要分清**：论文的 **⑤ Non-Verifying Identity Provider** 指的是"IdP **本身就不验证**邮箱，目标站却把它的断言当真"。本条**更进一层**——GitLab 是一个**正常会验证邮箱**的 IdP，攻击者绕过的是它**自己那道校验的执行路径**。对目标站来说结果一样（收到一个不该信的 email），但根因在 IdP 的实现缺陷，而非其策略缺失。

**所以它的定位是**："邮箱验证 / 解析缺陷"这一**使能器**类别（见 [0x05](#0x05-使能器--邮箱验证--解析缺陷)）中最具杠杆效应的一种——**攻破一个 IdP，等于同时攻破所有信任它的 RP**。

## 2.5 Rockstar Games #1235008 — 通过关联第三方账号接管

| 项 | 内容 |
|----|------|
| 平台 | Rockstar Games |
| 链接 | <https://hackerone.com/reports/1235008> |
| 原标题 | Social Club Account Takeover Via RGL And Steam/Epic Linked Account |
| 译名 | **经由 RGL 与 Steam/Epic 关联账号接管 Social Club 账户** |

（未取到摘要。）**要点**：**已关联的第三方账号**是接管路径——与"残留因素"思路一致。

## 2.6 Bumble #1074047 — 标题直接使用 "Pre account takeover"

| 项 | 内容 |
|----|------|
| 平台 | Bumble（报告涉及 Badoo） |
| 链接 | <https://hackerone.com/reports/1074047> |
| 原标题 | Misconfigured oauth leads to **Pre account takeover** |
| 译名 | **OAuth 配置不当导致预注册账户接管** |

**报告摘要译文**：

> 在测试 Badoo 时我注意到，用户可以使用 SMAL（Google、MSN、VKontakte、Odnoklassniki、Yandex、Mail.Ru）来创建并登录 Badoo 账户。目前 Badoo 有两种注册方式：
> ① 通过邮箱注册；
> ② 通过 Google / MSN / VKontakte / Odnoklassniki / Yandex / Mail.Ru 的 OAuth 登录。
> 现在……

> ⭐ **这是本地唯一一条标题中直接出现 "Pre account takeover" 的已披露报告**，用词与论文术语吻合。摘要被截断在关键处（"Now…"之后正是攻击链的展开），建议登录 HackerOne 查看正文。

---

# 0x03 场景 B — 认领不彻底 / 残留因素

对应 [总览 2.3 场景 B](./README.md#23-场景-b纯经典预注册受害者自行认领)：受害者自行认领账号后，攻击者预植的因素未被清理。

## 3.1 U.S. Dept of Defense #3324823 — 未验证的邮箱变更 + 会话处理不当 ⭐

| 项 | 内容 |
|----|------|
| 平台 | U.S. Dept of Defense |
| 赏金 | 未记录（0） |
| 链接 | <https://hackerone.com/reports/3324823> |
| 原标题 | Account Takeover via Unverified Email Change and Improper Session Handling |
| 译名 | **经由未验证的邮箱变更与不当的会话处理实现账户接管** |

**报告摘要译文**：

> 你好，
>
> 在 ██ 上测试期间，我注意到一个**更改账户邮箱后会话处理**的问题。当我**把邮箱改为一个尚未注册的邮箱**时，系统**未做适当验证就接受了该变更**。如果受害者之后用该邮箱在网站上注册，我**已有的会话并不会**……

> ⭐ **这条是本批案例中与论文手法④ Unexpired Email Change + 手法② Unexpired Session 最精确的对应**：攻击者先发起邮箱变更（未验证），受害者后来用该邮箱注册时，攻击者的**旧会话依然有效**。摘要截断在"我的已有会话并不会……"，后半句（推测为"失效"）需查正文确认。

## 3.2 New Relic #1089467 — $2,048 — 邮箱变更 + 忘记密码

| 项 | 内容 |
|----|------|
| 平台 | New Relic |
| 赏金 | **$2,048** |
| 链接 | <https://hackerone.com/reports/1089467> |
| 原标题 | Account Takeover via Email ID Change and Forgot Password Functionality |
| 译名 | **经由邮箱变更与忘记密码功能实现账户接管** |

（未取到摘要。）**要点**：**邮箱变更 + 找回密码**的组合，正是场景 B 的标准回归路径。

## 3.3 New Relic #1021232 — $300 — 利用受害者的"废弃邮箱"

| 项 | 内容 |
|----|------|
| 平台 | New Relic |
| 赏金 | **$300** |
| 链接 | <https://hackerone.com/reports/1021232> |
| 原标题 | Account takeover by using abandoned email id of victim which has already been changed to new by victim himself |
| 译名 | **利用受害者自己已更换掉的"废弃邮箱"实现账户接管** |

（未取到摘要。）**要点**：这是"预注册"思路的**反向应用**——受害者主动把绑定邮箱换成新邮箱后，**旧邮箱被释放回命名空间**，攻击者随即用该旧邮箱注册，把废弃标识重新变回可用入口。

## 3.4 Khan Academy #538800 — 未确认账户的邮箱变更（含 CSRF）

| 项 | 内容 |
|----|------|
| 平台 | Khan Academy |
| 链接 | <https://hackerone.com/reports/538800> |
| 原标题 | Account takeover by changing email |
| 译名 | **通过更改邮箱实现账户接管** |

**报告摘要译文**：

> `/signup/email` 端点允许用户在**确认账户邮箱之前**更改邮箱。该端点**未做 CSRF 防护**。因此，任何**尚未"确认"的账户**都可以通过以下步骤被接管：
> 1. 攻击者取得一个未与……关联的新邮箱地址……

> **要点**：把"未确认账号可以改邮箱"这一**状态机缺陷**与 CSRF 组合——受害者的账号在"未确认"窗口期完全暴露。

## 3.5 U.S. Dept of Defense #2194928 — 找回密码直接下发临时密码

| 项 | 内容 |
|----|------|
| 平台 | U.S. Dept of Defense |
| 链接 | <https://hackerone.com/reports/2194928> |
| 原标题 | Full account takeover of any user through reset password |
| 译名 | **经由密码重置实现对任意用户的完整账户接管** |

**报告摘要译文**：

> 你好，团队
>
> 我检查了这个 URL `https://██████`，注意到当你请求**忘记密码**时，**网站会在忘记密码的响应中直接返回临时密码**……
> 我的密码在响应中为：`███`
>
> PoC：
> ```
> POST /__852585b6003eba25.nsf/forgotpassword.html?OpenForm&Seq=1 HTTP/1.1
> Host: www.██████
> Cookie: _ga=
> ```

> **要点**：这里的问题是**重置凭据在响应体中回显**（国内乌云时代同类的"短信验证码回显"），攻击者只需知道邮箱即可直接接管——**与"仅需邮箱地址"的威胁模型完全一致**。

## 3.6 Radancy #240821 — 仅凭邮箱即可接管任意账号

| 项 | 内容 |
|----|------|
| 平台 | Radancy |
| 链接 | <https://hackerone.com/reports/240821> |
| 原标题 | Ability To Takeover any account by Emaill. |
| 译名 | **仅凭邮箱即可接管任意账户** |

（未取到摘要，标题原文含拼写错误 "Emaill"。）

---

# 0x04 纯经典预注册 — 同一邮箱抢注

对应 [总览 2.3 场景 B](./README.md#23-场景-b纯经典预注册受害者自行认领) 的"占位"环节。

## 4.1 QIWI #1224008 — 用同一邮箱地址注册

| 项 | 内容 |
|----|------|
| 平台 | QIWI |
| 链接 | <https://hackerone.com/reports/1224008> |
| 原标题 | Account Takeover through registration to the same email address |
| 译名 | **经由"用同一邮箱地址注册"实现账户接管** |

> ⭐ 标题即论文**手法① Classic** 的直白描述。**这是本地最贴合"纯经典预注册"的一条已披露报告。**

## 4.2 Liberapay #361194 — 未验证账户 + 注册功能

| 项 | 内容 |
|----|------|
| 平台 | Liberapay |
| 链接 | <https://hackerone.com/reports/361194> |
| 原标题 | Liberapay Non Verified Account Takeover with signup feature |
| 译名 | **Librapay 借注册功能实现的未验证账户接管** |

**报告摘要译文**：

> 你好，
>
> 我发现了你们网站注册功能的一个奇怪行为，它可以升级为账户接管，但仅在一个**有限的时间窗口内**……
>
> **问题**：当新用户在 <https://en.liberapay.com/> 注册账户时，他**只需输入邮箱地址**，系统**并未说明会发送验证……**

> **要点**：注意"**仅在一个有限时间窗口内**"——这正是预注册攻击的**时间窗口**特征。

## 4.3 Acronis #906790 — 未验证邮箱导致的账户接管

| 项 | 内容 |
|----|------|
| 平台 | Acronis |
| 链接 | <https://hackerone.com/reports/906790> |
| 原标题 | Account Takeover on unverified emails in File Sync & Share |
| 译名 | **File Sync & Share 中未验证邮箱导致的账户接管** |

**报告摘要译文**：

> **摘要**
> File Sync & Share 中的"改名"功能本应只用于更改 File Sync & Share 中的名称。但其使用的 **API 端点同时允许把邮箱改成任意邮箱，而无需验证该邮箱**。**登录邮箱保持不变**，但 File Sync & Share 应用内的邮箱……

> **要点**：典型的"**改了邮箱但不验证**"——攻击者把自己的应用内邮箱改成受害者邮箱，为后续认领/找回埋点。

## 4.4 Eternal (Zomato) #245408 — $1,000 — 仅凭邮箱地址登录任意账户

| 项 | 内容 |
|----|------|
| 平台 | Eternal（Zomato） |
| 赏金 | **$1,000** |
| 链接 | <https://hackerone.com/reports/245408> |
| 原标题 | Login to any account with the emailaddress |
| 译名 | **仅凭邮箱地址即可登录任意账户** |

**报告摘要译文**：

> **简介**
> 攻击者**只需提供一个邮箱地址**，即可获得 Zomato 应用的有效访问令牌。因此，Zomato 上的**任何账户都可以仅凭邮箱地址被完全访问**。
>
> **端点**
> `/v2/auth.json`
>
> **影响**
> 严重（Critical），**无需任何用户交互**，攻击者即可访问……

> ⭐ **威胁模型完全一致**：论文假设"攻击者只知道受害者邮箱地址"，而这条报告正是"仅凭邮箱即可登录"的极端形态（$1,000）。

---

# 0x05 使能器 — 邮箱验证 / 解析缺陷

这类本身是"验证绕过"，但常被用作预注册攻击的**跳板**：邮箱未被规范化或被错误标记为已验证，会让"同一个邮箱"在系统里存在多个身份，或直接绕过占用检查。

| 报告 | 平台 | 赏金 | 原标题 / 译名 | 摘要译文（节选） |
|------|------|------|--------------|----------------|
| [#815085](https://hackerone.com/reports/815085) | **HackerOne** | **$3,750** | Account creation with invalid email addresses / email is accepting % and %0d%0a line termination characters<br>**用非法邮箱地址创建账户 / 邮箱参数接受 `%` 与 `%0d%0a` 换行符** | HackerOne 注册功能的 email 参数存在配置缺陷。**邮箱地址参数除正常地址外还接受 `%` 与 `%0d%0a` 字符**。用此技巧可创建 HackerOne 用户账户，但无法完成验证，因为**这些非法地址无法被验证**…… |
| [#1551176](https://hackerone.com/reports/1551176) | Reddit | **$5,000** | Able to bypass email verification and change email to any other user email<br>**可绕过邮箱验证并将邮箱改为任意其他用户的邮箱** | 报告者发现在请求中**添加额外字段 `email`** 即可**绕过邮箱验证**，从而**以他人名义接受广告团队邀请**，并**冒充被邀请者的身份**…… |
| [#30975](https://hackerone.com/reports/30975) | X / xAI | **$560** | Improper Verification of email address while saving Account Settings<br>**保存账户设置时对邮箱地址验证不当** | 注册 Twitter 广告后进入 ads.twitter.com/accounts 的"账户设置"；**输入任意邮箱地址并保存，邮箱即被成功更新**。**系统不会发送任何验证邮件**以确认该邮箱确实被更新…… |
| [#574962](https://hackerone.com/reports/574962) | X / xAI | **$560** | Verify any unused email address<br>**可验证任意未使用的邮箱地址** | （正文为一段视频链接：<https://www.youtube.com/watch?v=ia-dfcUgztA>） |
| [#265987](https://hackerone.com/reports/265987) | Weblate | 0 | Add another email address without verification<br>**无需验证即可添加另一个邮箱地址** | 正常情况下，要向 Weblate 账户关联另一个邮箱，用户必须拥有该邮箱并点击验证链接。然而我发现了一个问题：**允许在不点击验证链接的情况下添加另一个邮箱地址**…… |
| [#302731](https://hackerone.com/reports/302731) | Mavenlink | 0 | Users email can be changed without verification<br>**用户邮箱可未经验证即被更改** | 一个接受用户资料更新的 API 端点同时接受邮箱字段。研究者发现一个 bug：**此前已验证的邮箱可以通过该端点被更新，却不会被重新标记为未验证**…… |
| [#2305880](https://hackerone.com/reports/2305880) | Nextcloud | 0 | Email not verified when changing afterwards on apps.nextcloud.com<br>**apps.nextcloud.com 上事后更改邮箱时不验证** | 邮箱验证绕过是 Web 应用中一类危险的漏洞。攻击者可绕过底层应用使用的控制机制（邮箱验证、OTP、验证码、2FA 等），**从而完成完整的账户接管**…… |
| [#1272305](https://hackerone.com/reports/1272305) | Stripe | 0 | Without verifying email and activate account, user can perform all action which are not supposed…<br>**未验证邮箱、未激活账户即可执行本不应允许的操作** | 研究者发现，**无需验证账户邮箱地址**即可访问 livemode 控制台的**部分功能**。相关 livemode 功能在 UI 中被禁用，但**可在后端被访问**。接到报告后，Stripe 开展了内部…… |

---

# 0x06 原文存档 — Shopify #300305（英文原档）

> 本条的**完整攻击机制**（四个角色的关系、TOCTOU 读写交错时序、复现步骤、CVSS 指标、修复措施）已在 [2.2 Shopify #300305](#22-shopify-300305--15250--toctou-竞态确认任意邮箱-) 展开。本节只保留**英文原文**与一处存疑数据，供引用核对。

| 项 | 内容 |
|----|------|
| 平台 | Shopify |
| 赏金 | **$15,250** |
| 研究者 | @cache-money |
| 链接 | <https://hackerone.com/reports/300305> |
| 原标题 | Ability to bypass partner email confirmation to take over any store given an employee email |
| 译名 | **可绕过合作伙伴邮箱确认，在已知员工邮箱的前提下接管任意商店** |

**平台方（Shopify）官方摘要原文**：

> @cache-money reported it was possible to bypass the email verification process in our Partners Dashboard. Doing so would have allowed a Partner to request access to a store under an email address the Partner did not own. If the store had a staff account associated with that email address, the staff account would have been automatically converted to a "collaborator" account and added to the…

**中文翻译**：

> @cache-money 报告称，可以**绕过我们合作伙伴面板（Partners Dashboard）的邮箱验证流程**。这样做将允许一位合作伙伴**用一个自己并不拥有的邮箱地址**去申请访问某个商店。**如果该商店存在一个与该邮箱地址关联的员工账号，该员工账号会被自动转换为"协作者（collaborator）"账号，并被加入到**（攻击者的商店中）……

**研究者自述（英文原文）**：

> The bug works by hitting the email validation endpoint for an email you own, at the same time as changing your email to a victim's. It might take a few tries, but eventually your email will be changed and be validated due to not (properly) using a DB transaction.

**平台方对根因与修复的说明（英文原文）**：

> We tracked down the bug to a race condition in the logic for changing and verifying email addresses. We fixed it by locking the database record during those actions and requiring store administrators to approve all collaborator requests.

> ⭐ 这条与 [总览 2.2 场景 A](./README.md#22-场景-a预注册--联邦登录静默合并) 的"**合并即带毒**"同构：**平台在"邮箱相同"这一唯一依据下，把已存在的账号自动并入攻击者控制的实体**。区别在于攻破点：这里绕过所有权证明的手段是**竞态条件**，详见 2.2。

## 6.1 一条存疑的数据

同一平台的 [#910300](https://hackerone.com/reports/910300)（原标题：*Email Confirmation Bypass in your-store.myshopify.com which leads to privilege escalation*，译：**your-store.myshopify.com 的邮箱确认绕过，导致权限提升**）：

- 一篇中文转载文章称该报告获得 **$22,500** 奖励；
- 但 `data.csv` 中该报告的 `bounty` 字段为 **0**，且报告页仅能取到标题。

> ⚠️ **两个来源不一致，此处按"存疑"记录，未采信任何一方。** 需要准确金额时请登录 HackerOne 查看原始报告。

---

# 0x07 案例速查表

| # | 报告 | 平台 | 赏金 | 归类 |
|---|------|------|------|------|
| 1 | [1018489](https://hackerone.com/reports/1018489) | Shopify | $1,600 | **场景 A** — 未验证邮箱 + 外部登录 |
| 2 | [235139](https://hackerone.com/reports/235139) | Zendesk | — | **场景 A** — Twitter SSO 未验证注册 |
| 3 | [922456](https://hackerone.com/reports/922456) | GitLab | $3,000 | **场景 A / 精读** — OAuth 授权绕过邮箱验证（详见 2.4） |
| 4 | [1235008](https://hackerone.com/reports/1235008) | Rockstar Games | — | **场景 A** — 关联第三方账号 |
| 5 | [1074047](https://hackerone.com/reports/1074047) | Bumble | — | **场景 A** — 标题即 "Pre account takeover" |
| 6 | [3324823](https://hackerone.com/reports/3324823) | U.S. DoD | — | **场景 B** — 未验证邮箱变更 + 会话 |
| 7 | [1089467](https://hackerone.com/reports/1089467) | New Relic | $2,048 | **场景 B** — 邮箱变更 + 忘记密码 |
| 8 | [1021232](https://hackerone.com/reports/1021232) | New Relic | $300 | **场景 B** — 利用废弃邮箱 |
| 9 | [538800](https://hackerone.com/reports/538800) | Khan Academy | — | **场景 B** — 未确认账户可改邮箱 + CSRF |
| 10 | [2194928](https://hackerone.com/reports/2194928) | U.S. DoD | — | **场景 B** — 重置密码回显临时密码 |
| 11 | [240821](https://hackerone.com/reports/240821) | Radancy | — | **场景 B** — 仅凭邮箱接管 |
| 12 | [1224008](https://hackerone.com/reports/1224008) | QIWI | — | **经典预注册** — 同一邮箱注册 |
| 13 | [361194](https://hackerone.com/reports/361194) | Liberapay | — | **经典预注册** — 未验证账户 + 注册功能 |
| 14 | [906790](https://hackerone.com/reports/906790) | Acronis | — | **经典预注册** — 未验证邮箱 |
| 15 | [245408](https://hackerone.com/reports/245408) | Eternal (Zomato) | $1,000 | **经典预注册** — 仅凭邮箱登录 |
| 16 | [300305](https://hackerone.com/reports/300305) | Shopify | **$15,250** | **场景 A / 精读** — TOCTOU 竞态确认任意邮箱（详见 2.2） |
| 17 | [815085](https://hackerone.com/reports/815085) | HackerOne | $3,750 | 使能器 — 邮箱解析 |
| 18 | [1551176](https://hackerone.com/reports/1551176) | Reddit | $5,000 | 使能器 — 验证绕过 |
| 19 | [30975](https://hackerone.com/reports/30975) | X / xAI | $560 | 使能器 — 改邮箱不验证 |
| 20 | [574962](https://hackerone.com/reports/574962) | X / xAI | $560 | 使能器 — 验证任意未使用邮箱 |
| 21 | [265987](https://hackerone.com/reports/265987) | Weblate | — | 使能器 — 添加邮箱不验证 |
| 22 | [302731](https://hackerone.com/reports/302731) | Mavenlink | — | 使能器 — 改邮箱不重置验证状态 |
| 23 | [2305880](https://hackerone.com/reports/2305880) | Nextcloud | — | 使能器 — 事后改邮箱不验证 |
| 24 | [1272305](https://hackerone.com/reports/1272305) | Stripe | — | 使能器 — 未验证邮箱仍可访问功能 |

---

## 参考资料

- [reddelexc/hackerone-reports — 已披露报告索引（data.csv 为本文数据来源）](https://github.com/reddelexc/hackerone-reports)
- [HackerOne Hacktivity — 已披露报告检索](https://hackerone.com/hacktivity)
- [USENIX Security 2022 — Pre-hijacked accounts](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan)
- [挖洞经验｜邮件验证劫持 Shopify 商店账户测试（腾讯云社区转载）](https://cloud.tencent.com/developer/article/2274336)

**2.4（GitLab #922456）的源码级出处** —— 均为 `gitlab-org/gitlab` 公开仓库：

- [commit `bc42ef72` — Require confirmed email address for GitLab OAuth authentication](https://gitlab.com/gitlab-org/gitlab/-/commit/bc42ef7295101d1d8bdd2c47a0174c6e6ce9fec4)（2020-05-22，引入校验，但写成 `only: [:new]`）
- [commit `ea0de5fb` — Verify confirmed email for OAuth Authorize POST endpoint](https://gitlab.com/gitlab-org/gitlab/-/commit/ea0de5fb04d6e8f94833e247de4973fcc2c0dd20)（2020-07-14 编写 / 07-21 合并，**本报告的修复**）
- [当前 `app/controllers/oauth/authorizations_controller.rb`](https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/controllers/oauth/authorizations_controller.rb)（`verify_confirmed_email!` 至今在位）
- [GitLab 文档 — GitLab as OpenID Connect identity provider（`email_verified` 断言清单）](https://docs.gitlab.com/integration/openid_connect_provider/)