---
attack_surface: [认证/授权绕过, 配置缺陷, 竞态/时序]
impact: [身份伪造, 机密性破坏, 完整性破坏, 信息泄露]
risk_level: 严重
prerequisites:
  - 账户创建 / 密码重置 / 联邦登录流程理解
  - OAuth 2.0 / OIDC 基础
related_techniques:
  - account-takeover
  - oauth-to-account-takeover
  - registration
  - password-reset
difficulty: 高级
tools:
  - 无（本文为论文整理）
---

# 账号预劫持实证研究 — USENIX Security 2022 论文整理

> 关联文档：[Pre-Account Takeover 总览](./README.md) · [HackerOne 实战案例集](./HackerOne%20实战案例集.md) · [Account Takeover](../README.md)

> **来源说明**：本文基于论文**摘要原文**（USENIX 官方页面）直译，并整合中文解读文章对**五类攻击手法**的转述。论文全文（PDF / 幻灯片 / 演讲视频，USENIX 开放获取）未逐页通读，因此文中凡属"二手转述"或"待原文核对"的部分均已显式标注，请勿把标注内容当作论文原文引用。

---

# 0x01 论文元数据

| 项 | 内容 |
|----|------|
| **标题** | Pre-hijacked accounts: An Empirical Study of Security Failures in User Account Creation on the Web |
| **中文译名** | 预劫持账户：Web 用户账户创建安全缺陷的实证研究 |
| **作者** | Avinash Sudhodanan（独立研究者）；Andrew Paverd（微软安全响应中心 MSRC） |
| **会议** | 第 31 届 USENIX Security Symposium（USENIX Security '22），2022 年 8 月 |
| **地点** | Boston, MA |
| **页码** | 1795–1812 |
| **ISBN** | 978-1-939133-31-1 |
| **出版方** | USENIX Association |
| **官方页面** | <https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan> |

**BibTeX**

```bibtex
@inproceedings {281384,
    author    = {Avinash Sudhodanan and Andrew Paverd},
    title     = {Pre-hijacked accounts: An Empirical Study of Security
                 Failures in User Account Creation on the Web},
    booktitle = {31st USENIX Security Symposium (USENIX Security 22)},
    year      = {2022},
    isbn      = {978-1-939133-31-1},
    address   = {Boston, MA},
    pages     = {1795--1812},
    url       = {https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan},
    publisher = {USENIX Association},
    month     = aug
}
```

> 📌 **常见引用错误**：网络上不少二手文章把本文标注为 **arXiv:2111.08105**。经核对，该 arXiv 编号对应的是另一篇完全无关的西班牙语网络工程论文（*El impacto del buffer en la calidad de servicio*，cs.NI）。**引用请以 USENIX 官方页面为准。**

---

# 0x02 摘要（原文 + 译文）

## 2.1 英文原文

> The ubiquity of user accounts in websites and online services makes account hijacking a serious security concern. Although previous research has studied various techniques through which an attacker can gain access to a victim's account, relatively little attention has been directed towards the process of account creation. The current trend towards federated authentication (e.g., Single Sign-On) adds an additional layer of complexity because many services now support both the classic approach in which the user directly sets a password, and the federated approach in which the user authenticates via an identity provider.
>
> Inspired by previous work on preemptive account hijacking [Ghasemisharif et al., USENIX SEC 2018], we show that there exists a whole class of account pre-hijacking attacks. The distinctive feature of these attacks is that the attacker performs some action before the victim creates an account, which makes it trivial for the attacker to gain access after the victim has created/recovered the account. Assuming a realistic attacker who knows only the victim's email address, we identify and discuss five different types of account pre-hijacking attacks.
>
> To ascertain the prevalence of such vulnerabilities in the wild, we analyzed 75 popular services and found that at least 35 of these were vulnerable to one or more account pre-hijacking attacks. Whilst some of these may be noticed by attentive users, others were completely undetectable from the victim's perspective. Finally, we investigated the root cause of these vulnerabilities and present a set of security requirements to prevent such vulnerabilities arising in future.

## 2.2 中文翻译

> 用户账户在网站和在线服务中的普遍存在，使账户劫持成为一个严重的安全问题。尽管此前的研究已经探讨了攻击者获取受害者账户访问权的各类技术手段，但**相对而言，很少有研究关注"账户创建"这一过程**。当前向联邦身份认证（如单点登录 SSO）发展的趋势又增加了一层复杂性：许多服务如今同时支持**传统方式**（用户直接设置密码）和**联邦方式**（用户经由身份提供方 IdP 完成认证）。
>
> 受此前"先发式账户劫持（preemptive account hijacking）"工作 [Ghasemisharif 等，USENIX SEC 2018] 的启发，我们证明**存在一整类账户预劫持攻击**。这类攻击的显著特征是：**攻击者在受害者创建账户之前就执行了某些动作**，从而使攻击者在受害者创建/恢复账户之后能够轻易获得访问权。在"攻击者只知道受害者电子邮件地址"这一现实假设下，我们识别并讨论了**五种**不同的账户预劫持攻击类型。
>
> 为确认此类漏洞在真实环境中的普遍程度，我们分析了 **75 个流行服务**，发现其中**至少 35 个**易受一种或多种账户预劫持攻击。其中一些漏洞可能被警觉的用户察觉，而**另一些从受害者视角完全无法察觉**。最后，我们调查了这些漏洞的**根本成因**，并提出了一组**安全需求**，以防止此类漏洞在未来出现。

---

# 0x03 研究动机与定位

## 3.1 研究空白：账户"创建"阶段被长期忽视

论文指出，既往的账户劫持研究集中在账户**已存在**之后（凭据窃取、会话劫持、密码重置缺陷、OAuth 实现缺陷等），而**账户创建过程本身**受到的关注少得多。论文把研究焦点前移到"账户诞生之前"。

## 3.2 联邦认证带来的复杂性

论文特别强调：现代服务**同时支持**两条建号路径——

| 路径 | 英文 | 特征 |
|------|------|------|
| 传统方式 | classic | 用户直接设置密码 |
| 联邦方式 | federated | 用户经由 IdP（Google / Facebook / Microsoft 等）认证 |

这两条路径在**同一份用户记录**上汇合，正是"合并（Merge）"类攻击的温床——平台必须回答一个问题：**当联邦身份声称的邮箱，与一个已存在的（可能未验证的）传统账号的邮箱相同时，该合并还是该拒绝？** 论文的工作正是系统性地揭示平台在回答这个问题时的失败。

## 3.3 前序工作

- **Ghasemisharif et al., USENIX SEC 2018** — "先发式账户劫持（preemptive account hijacking）"：论文明确说明本文受其启发。阅读本文时建议一并参考。

---

# 0x04 威胁模型

论文设定的攻击者能力**刻意保守**：

| 项 | 设定 |
|----|------|
| 攻击者已知 | **仅受害者的电子邮件地址** |
| 攻击者不需要 | 密码、会话、令牌、社工、木马 |
| 邮箱来源（现实推断） | 数据泄露事件后在暗网被打包转售的邮箱库；公开信息（企业邮箱命名规律等） |
| 攻击者目标 | 在受害者建号后，获得对**同一账户**的持久访问权 |

> 论文摘要原文明确写的是 "a realistic attacker who knows only the victim's email address"（一个只知道受害者邮箱地址的现实攻击者）——这一点是本类攻击最具威胁性的地方：**攻击门槛极低、可完全批量化**。

---

# 0x05 五类账户预劫持攻击

> ️ 本节为论文分类经**中文解读文章转述**后整理（未逐字核对论文原文），名称以论文英文术语为准。

## 5.1 ① Classic-Federated Merge — 经典的联合归并

**机制**：如今许多在线服务平台都会让用户选择——是使用**联合身份**（例如 Gmail 账户）登录，还是使用 Gmail 地址**创建新账户**。显然，如果攻击者已使用受害者的 Gmail 地址完成注册，那么受害者在使用 Gmail 账户登录时，就**可能进入同一个账户**，进而遭受后续攻击。

**要点**：平台按"邮箱相同"判定为同一人，却没有校验**谁对那个邮箱完成了验证**。

## 5.2 ② Unexpired Session Identifier — 未过期的会话身份

**机制**：攻击者使用受害者邮箱事先创建账户，并**持续保持一个活跃会话**。当受害者创建账户并重置密码时，由于平台**并未将攻击者从活跃会话中注销**，攻击者仍保留对该账户的控制权。

**要点**：密码轮换 ≠ 会话作废。

## 5.3 ③ Trojan Identifier — 木马身份

**机制**：攻击者事先创建账户，并为该账户添加**可被进一步恢复的选项**，例如另一个电子邮件地址或电话号码。那么，虽然受害者可以重置该账户的密码，**攻击者仍可使用账户恢复选项重新获得控制权**。

**要点**：这是五类中最隐蔽的一条——受害者改了密码、开了 2FA，依然可能被攻击者用自己预设的恢复邮箱一键找回。

## 5.4 ④ Unexpired Email Change — 未过期的电子邮件更改

**机制**：攻击者事先创建账户并**启动了电子邮件地址的更改请求**。他们当然会收到一个用于更改账户邮箱的链接，但**他们没有完成该过程**。此时受害者开始重置账户密码，但**此举并不能使攻击者先前收到的链接失效**。据此，攻击者仍可使用该链接来控制账户，包括重置密码等行为。

**要点**：进行中的身份变更请求，必须在所有权转移时被作废——否则它是一枚延时炸弹。

## 5.5 ⑤ Non-Verifying Identity Provider — 无需验证的身份提供方

**机制**：攻击者使用**无需邮件地址验证的提供方**来创建账户。当受害者使用相同电子邮件地址注册时，**等于协助攻击者完善了该新账户**。此后，双方也就使用同一个账户进行后续访问操作。

**要点**：问题出在 **IdP 侧不验证邮箱**，而目标站又把 IdP 返回的邮箱声明当作"已验证"事实全盘接受。

---

# 0x06 实证结果

论文对真实环境的测量结论（摘要直接给出）：

| 指标 | 数值 |
|------|------|
| 分析的服务总数 | **75 个流行服务** |
| 至少易受一种预劫持攻击 | **≥ 35 个** |
| 论文归纳的攻击类型数 | **5 种** |

## 6.1 可察觉性差异（最值得关注的一点）

论文原文强调：

> Whilst some of these may be noticed by attentive users, **others were completely undetectable from the victim's perspective**.

即：**部分漏洞可能被警觉的用户察觉，而另一些从受害者视角完全无法察觉**——后者正是场景 A（联邦静默合并）这类手法的特征：受害者既没收到"邮箱已注册"的提示，也没有任何异常可循。

## 6.2 被点名的受影响服务

据中文解读文章转述，被点名的平台包括：

- **LinkedIn**
- **Instagram**
- **WordPress**
- **Dropbox**

> 论文称已通知所有被发现存在此类漏洞的公司，但（至少在解读文章成文时）**尚不清楚有哪家已采取足够措施**防范此类攻击。

## 6.3 危害面

据解读文章归纳，一旦被预劫持，攻击者可：

1. 访问账户内的任何信息，并据账户类型进一步推断受害者的更多个人信息；
2. **若从邮件提供方角度发起**，可冒充受害者身份，并顺藤摸瓜染指与之绑定的**支付平台资金**；
3. 以被盗金额或账户控制权**勒索赎金**。

---

# 0x07 根因与安全需求

论文摘要说明：作者**调查了这些漏洞的根本成因，并提出了一组安全需求以防止此类漏洞在未来出现**。

> ⚠️ **待原文核对**：论文提出的"安全需求"具体条目清单在摘要中并未展开，本地尚未通读论文全文（PDF 见下方官方链接），因此这里不臆造条目。可先参考 [总览文档的防御章节](./README.md#0x05-防御策略) 中由本项目归纳的对应措施（认领即清场、未验证账号不占坑、IdP 验证结果不得追溯使用等），并在读完原文后回填论文的原始表述。

**获取全文**（USENIX 开放获取，会议开始后对所有人免费）：

-  [Download Sudhodanan PDF](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan) — 官方页面内的 PDF 下载
-  [View the slides](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan) — 演讲幻灯片
- 🎬 Presentation Video — 官方页面内的演讲视频

---

# 0x08 对本项目实践的启示

| 启示 | 落地动作 |
|------|---------|
| 攻击门槛极低（仅需邮箱） | 测试时用一次性邮箱/别名模拟受害者，可批量化验证 |
| 部分手法受害者完全无感 | 评估影响时不能以"用户会察觉"作为缓解理由 |
| 联邦登录是重灾区 | 优先测试同时支持"传统注册"与"第三方登录"的目标 |
| 认领链路是核心 | 围绕密码重置/邮箱验证做"残留因素"逐条验证（见总览 4.3） |
| 论文已给出安全需求 | 读完 PDF 后回填至 0x07 |

---

## 参考资料

- [USENIX Security 2022 官方页面（PDF / slides / video）](https://www.usenix.org/conference/usenixsecurity22/presentation/sudhodanan)
- [Ghasemisharif et al., USENIX SEC 2018 — 前序工作：Preemptive Account Hijacking](https://www.usenix.org/conference/usenixsecurity18/presentation/ghasemisharif)
- [详解"账号预劫持"的概念、原理和防范措施（51CTO 译 / 搜狐转载，译者：陈峻；原文作者：Elliot Nesbo）](https://www.sohu.com/a/563865443_185201)
- [一文了解"账号预劫持"](https://nic.ccrw.edu.cn/info/1022/3131.htm)
- [HackerOne 实战案例集（本目录）](./HackerOne%20实战案例集.md)