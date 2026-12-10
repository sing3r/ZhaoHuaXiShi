---
attack_surface: [信息泄露, 配置缺陷, 认证/授权绕过]
impact: [信息泄露, 机密性破坏, 完整性破坏]
risk_level: 高
prerequisites:
  - 目标使用 AWS S3 托管静态资源、备份或数据对象
  - 可对目标域名做 DNS 查询与资源抓取
  - 授权范围内进行桶名猜测与匿名 HTTP 访问
related_techniques:
  - bucket-takeover
  - subdomain-takeover
  - information-disclosure
difficulty: 初级
tools: [awscli, S3Scanner, AWSBucketDump, BucketLoot, s3-account-search, s3dns, dig]
---

# AWS S3 Unauthenticated Enumeration — 公开桶发现、账号归属枚举与桶名接管

> 关联文档：[Web API Pentesting](../Web%20API%20Pentesting/README.md) · [Domain Subdomain Takeover](../../Other%20Helpful%20Vulnerabilities/Domain%20Subdomain%20Takeover/README.md) · [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md)

---

# 0x01 原理与分类

S3 桶的访问控制落在 bucket policy 与 ACL 上，而桶名在整个 AWS 的全局命名空间中唯一。未认证枚举利用的正是这两点：请求本身不需要目标账号的凭据，响应差异——公开列表、`Access Denied`、`NoSuchBucket`、`PermanentRedirect`——就足以拼出桶是否存在、开放到什么程度、位于哪个 region、属于哪个账号；桶名若已无人注册，还会引出接管问题。

## 1.0 TL;DR

S3 未认证枚举指**不持有目标账号凭据**，仅凭 HTTP 请求、DNS 解析与公开数据判断桶是否存在、是否允许匿名读写、位于哪个 region、属于哪个 AWS 账号的一组技术；它本身是侦察，命中公开桶或未注册桶名时才升级为数据泄露或接管。

核心攻击链：

```text
页面资源 / DNS / 第三方桶库得到候选桶名 → 拼出路径式或虚拟主机式端点 → 匿名请求区分公开列表、AccessDenied、NoSuchBucket → 读取对象 key 与内容 → 需要归属时用 s3:ResourceAccount 逐位枚举账号 ID，或用 expected-bucket-owner 验证候选账号 → 发现被引用但未注册的桶名则评估接管
```

本文特有的术语：

- **桶（bucket）**：S3 的顶层容器，名称在所有 AWS 账号间全局唯一；这个共享命名空间既是枚举面，也是接管面的来源。
- **匿名请求**：不带 SigV4 签名的请求；`aws s3 ls --no-sign-request` 即此类。
- **路径式 / 虚拟主机式寻址**：`s3.amazonaws.com/<bucket>` 与 `<bucket>.s3.amazonaws.com` 两种端点形式。
- **`s3:ResourceAccount`**：S3 条件键，按「桶所属账号」匹配，而不是按「请求者账号」匹配。
- **`x-amz-expected-bucket-owner`**：请求头，声明期望的桶所有者账号；不匹配时返回 403。
- **Email Grantee ACL**：通过邮箱授予 ACL 权限的旧机制，2025-10-01 起停用，相关枚举手法成为历史。

## 1.1 攻击面

一个桶或对象之所以是 **public**，是因为其最终生效的 policy 或 ACL 对公众授予了访问权。匿名 `s3:ListBucket` 会暴露对象 key；公开的 `s3:GetObject` 即使禁用了 list，也能暴露单个对象。企业的常见错误是把权限开放给所有人，或开放给「任意 AWS 账号的认证用户」——后者实际等同于对任何拥有 AWS 账号的人开放。即使策略如此放宽，桶自身的 ACL 仍可能限制部分动作，因此每个动作都要分别验证，不能把「桶是 public」当成「所有操作都能做」。

| 攻击面 | 成立条件 | 攻击者能得到什么 |
|--------|----------|------------------|
| 匿名列桶 | policy/ACL 对公众授予 `s3:ListBucket` | 对象 key 清单（首次响应至多 1,000 个 key） |
| 匿名读对象 | 对公众授予 `s3:GetObject`，即使 list 被禁 | 已知 key 的对象内容 |
| 对任意 AWS 账号开放 | 授权给所有账号或 "Any Authenticated AWS User" | 任何有 AWS 账号的人都能访问 |
| 桶名命名空间 | 桶名全局唯一且可被猜测、可被页面引用 | 存在性判断；未注册名称可被抢注 |
| 账号元数据 | `s3:ResourceAccount` 条件键、`expected-bucket-owner` 头 | 桶所属账号 ID 的逐位枚举或确认 |
| 区域元数据 | DNS PTR、错误 region 的 `PermanentRedirect` | 桶所在 region 与正确端点 |

判定公开性时，还要看账户或桶上的公开访问阻止设置：它会让看起来公开的策略不生效（[链-26](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)）。S3 访问控制的完整模型（ACL、bucket policy、Block Public Access、访问点）不在本文展开，本文只覆盖与未认证枚举直接相关的判定点。

## 1.2 分类依据

各技术按「回答什么问题」和「攻击者需要什么访问条件」两条轴划分：

| 类别 | 回答的问题 | 需要的访问条件 | 章节 |
|------|------------|----------------|------|
| 公开性判定 | 桶是否允许匿名 list/get | 无凭据 | 0x03 |
| 桶名发现 | 目标可能使用哪些桶名 | 无凭据（OSINT）或低噪声爆破 | 0x04 |
| 区域定位 | 桶位于哪个 region | 无凭据 | 0x05 |
| 账号归属（历史） | 某邮箱是否关联 AWS 账号 | 一个可修改 ACL 的桶及相应权限（机制已停用） | 0x06 |
| 账号 ID 枚举 | 桶属于哪个账号 | 一个能访问目标桶或对象的 IAM role | 0x07 |
| 账号确认 | 候选账号是否为桶主 | 调用者持有 `s3:ListBucket` | 0x08 |
| 桶名接管 | 被引用的桶名能否被抢注 | 一个 AWS 账号（仅限授权评估，不实际抢注） | 0x09 |

标题中的 unauthenticated 描述的是技术起点：0x03–0x05 不需要任何凭据；0x06 需要攻击者能修改某个桶的 ACL，0x07 与 0x08 则需要攻击者持有 AWS 身份（一个可用的 role，或对桶的 list 权限）。把这些前提混在一起，会高估「匿名」的覆盖范围，也会漏掉「有账号就能测」的部分。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

先判断目标是否把资源放在 S3 上，以及桶名可能从哪里泄漏。可用的线索按获取成本排列：

1. **页面与流量**：用 wappalyzer 一类浏览器插件看技术栈；用 Burp 爬虫或手工浏览，页面加载过的资源都会留在 History 里，资源域名直接暴露存储后端。
2. **资源域名的两种形状**：

   ```text
   http://s3.amazonaws.com/[bucket_name]/
   http://[bucket_name].s3.amazonaws.com/
   ```

   前者是路径式寻址，把桶名放在路径第一段；后者是虚拟主机式寻址，把桶名放在主机名前缀。

3. **CNAME**：`resources.domain.com` 可能 CNAME 到 `bucket.s3.amazonaws.com`，顺着 CNAME 链就能读出桶名。
4. **被动 DNS**：[s3dns](https://github.com/olizimmermann/s3dns) 通过分析 DNS 流量被动识别 S3、GCP、Azure 的存储桶，会跟踪 CNAME 与解析链，适合低噪声侦察。
5. **公开桶库**：[buckets.grayhatwarfare.com](https://buckets.grayhatwarfare.com/) 收录了大量已被发现的公开桶，可直接检索目标相关名称。
6. **训练示例**：虚拟主机式访问要求桶名与桶域名一致，可访问 `flaws.cloud.s3.amazonaws.com`（[链-06](http://flaws.cloud.s3.amazonaws.com/)）验证这一形式；配套靶场是 [flaws.cloud](http://flaws.cloud/) 与 [flaws2.cloud](http://flaws2.cloud)。

桶端点本质上是 HTTP API，端点识别与响应差异对比的通用手法可参见 [Web API Pentesting](../Web%20API%20Pentesting/README.md)。

## 2.2 前置条件与限制

- **公开性以最终生效的策略为准**：bucket policy、ACL 以及账户/桶级的公开访问阻止设置共同决定请求能否通过；看到策略文本「像公开」不等于实际可读，必须用请求验证。
- **list 与 get 是两项独立权限**：公开 list 会交出 key；只公开 get 时，仍需要先获得 key（页面资源、错误信息、第三方库）。
- **匿名与「任意账号」是两种测试**：`--no-sign-request` 测所有人权限；`--profile` 用攻击者自己的 AWS 凭据测 "Any Authenticated AWS User" 权限，二者结论不能互相替代。
- **首次响应上限**：允许匿名列桶时，首次响应最多返回 1,000 个对象 key（[链-30](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ListingKeysUsingAPIs.html)）；枚举完整清单需要分页。
- **请求量与封禁风险**：桶名爆破与账号 ID 枚举都会产生成批请求，可能触发速率限制或来源封禁；只在授权范围内进行，并控制并发，通用手法见 [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md)。
- **region 影响端点**：桶端点与 Website 端点的主机名都带 region；构造请求前应先确定 region（0x05）。
- **0x07 的额外门槛**：账号 ID 枚举需要一个能访问目标桶或对象的 role；没有这个前提就没有可观测的成功/失败信号。

# 0x03 公开桶识别与匿名列举

## 3.1 端点形态

| 形态 | 模板 / 示例 | 说明 |
|------|-------------|------|
| 路径式 | `http://s3.amazonaws.com/[bucket_name]/` | 桶名位于路径第一段 |
| 虚拟主机式 | `http://[bucket_name].s3.amazonaws.com/` | 桶名位于主机名前缀；要求桶名与桶域名一致 |
| 区域桶端点 | `flaws.cloud.s3-us-west-2.amazonaws.com` | 指定 region 的桶访问端点 |
| 网站端点 | `flaws.cloud.s3-website-us-west-2.amazonaws.com` | 静态网站托管端点 |

通用虚拟主机式模板：

```text
https://{user_provided}.s3.amazonaws.com
```

把 `{user_provided}` 替换为桶名即可。CLI 枚举时，如果桶没有自定义域名，只写桶名（例如 `s3://<BUCKETNAME>`），不要把整段 AWS S3 域名拼进去。两种寻址方式的官方说明见 [Virtual hosting of general purpose buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html)。

## 3.2 浏览器判定与响应形态

最快的初判是把桶 URL 直接放进浏览器：私有桶常见响应是 `Access Denied`；允许匿名列桶的桶会返回 `ListBucketResult`，首次响应最多带 1,000 个对象 key。

原文此处为两张截图，分别展示公开桶的 XML 列表与私有桶的 `AccessDenied` 响应；图未随快照保留，以下按上下文转述响应结构（示例值为占位，不是目标实际响应）。

公开桶的列表响应形如：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix></Prefix>
  <Marker></Marker>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>example-key.txt</Key>
    <LastModified>2026-01-01T00:00:00.000Z</LastModified>
    <ETag>"00000000000000000000000000000000"</ETag>
    <Size>123</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
</ListBucketResult>
```

私有桶的拒绝响应形如：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>AccessDenied</Code>
  <Message>Access Denied</Message>
  <RequestId>EXAMPLEREQUESTID</RequestId>
  <HostId>EXAMPLEHOSTID</HostId>
</Error>
```

判定看 `Code` 与是否出现 `Contents/Key`：出现 key 即为可列；`AccessDenied` 只说明该请求被拒，不代表桶不存在。

## 3.3 CLI 匿名列举

`aws s3 ls` 支持未签名请求、命名 profile、递归列举与显式 region（[链-31](https://docs.aws.amazon.com/cli/latest/reference/s3/ls.html)）：

```bash
#Use --no-sign-request for check Everyones permissions
#Use --profile <PROFILE_NAME> to indicate the AWS profile(keys) that youwant to use: Check for "Any Authenticated AWS User" permissions
#--recursive if you want list recursivelyls
#Opcionally you can select the region if you now it
aws s3 ls s3://flaws.cloud/ [--no-sign-request] [--profile <PROFILE_NAME>] [ --recursive] [--region us-west-2]
```

四个开关的作用：

- `--no-sign-request`：匿名请求，检查 Everyone 权限。
- `--profile <PROFILE_NAME>`：用指定 AWS 凭据签名，检查 "Any Authenticated AWS User" 权限。
- `--recursive`：递归列出前缀下的对象。
- `--region`：显式指定 region，避免默认 region 与桶所在 region 不一致。

## 3.4 条件与失败场景

- **`AccessDenied`**：桶存在但当前身份无权执行该操作；匿名请求被拒不代表桶不可读，若对象级 `s3:GetObject` 公开，已知 key 仍可读取。
- **`NoSuchBucket` / 404**：通常表示该桶名当前未被注册，或桶已被删除；但无权限的请求也可能被 403 掩盖，需结合匿名与签名两种请求判断。若确认名称不存在，这一状态也是桶名接管评估的起点（0x09）。
- **超过 1,000 个 key**：首次响应只给部分结果，需按 `IsTruncated` 与 `NextContinuationToken` 继续分页；只看到前 1,000 个 key 时不要断言「桶里只有这些」。
- **公开访问阻止设置**：账户或桶上的 Block Public Access 会让看起来公开的 policy 不生效；判定必须以实际请求结果为准。
- **CLI 版本差异**：`aws s3 ls` 的可用参数随 CLI 版本变化；以目标环境的 `aws s3 ls help` 为准。
- **后续利用**：确认桶公开且可列后，可用 [BucketLoot](https://github.com/redhuntlabs/BucketLoot) 自动搜索敏感信息。

# 0x04 桶名发现：OSINT 与爆破

## 4.1 从页面与 DNS 生成候选

发现桶名的起点是 2.1 收集到的线索。把资源 URL、CNAME 目标与页面里的域名整理成候选列表，再按 S3 的命名形态展开：

- 路径式资源 `s3.amazonaws.com/<bucket>/...` 直接给出桶名。
- 虚拟主机式资源 `<bucket>.s3.amazonaws.com` 的 host 前缀就是桶名。
- CNAME 指向 `bucket.s3.amazonaws.com` 时，CNAME 目标的前缀就是桶名；自定义域名访问要求桶名与域名一致。
- 对目标公司名、产品名、子域名做变体：保留原点分形式、把点换成连字符、按点拆成独立词，再与词表做排列。

爆破的命中率取决于词表与目标命名习惯，不保证覆盖；发现阶段应把 OSINT 与爆破结果合并去重后再进入 0x03 的开放判定。

## 4.2 爆破与扫描工具

可用于发现与扫描桶的常用工具：

| 工具 | 用途 |
|------|------|
| [S3Scanner](https://github.com/sa7mon/S3Scanner) | 桶名爆破与扫描 |
| s3-inspector（原仓库已删除，2026-12-10 核） | 桶扫描 |
| [AWSBucketDump](https://github.com/jordanpotti/AWSBucketDump) | 桶名爆破，仓库内含潜在桶名词表 |
| [flumberbuckets](https://github.com/fellchase/flumberboozle/tree/master/flumberbuckets) | 桶名词表 |
| [bucky](https://github.com/smaranchand/bucky) | 桶扫描 |
| [teh_s3_bucketeers](https://github.com/tomdev/teh_s3_bucketeers) | 桶扫描 |
| [Rhino Security Labs 的 S3 工具集](https://github.com/RhinoSecurityLabs/Security-Research/tree/master/tools/aws-pentest-tools/s3) | S3 测试工具集合 |
| [s3crets_scanner](https://github.com/Eilonh/s3crets_scanner) | 桶内敏感信息扫描 |
| [CloudHunter](https://github.com/belane/CloudHunter) | 云存储桶发现 |

这些工具的参数与维护状态会变化，使用前以各自当前文档为准。

## 4.3 词表生成与扫描脚本

下面这段脚本先把两份公开词表合并，再按目标域名与子域生成排列，最后交给 s3scanner 扫描：

```bash
# Generate a wordlist to create permutations
curl -s https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt > /tmp/words-s3.txt.temp
curl -s https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt >>/tmp/words-s3.txt.temp
cat /tmp/words-s3.txt.temp | sort -u > /tmp/words-s3.txt

# Generate a wordlist based on the domains and subdomains to test
## Write those domains and subdomains in subdomains.txt
cat subdomains.txt > /tmp/words-hosts-s3.txt
cat subdomains.txt | tr "." "-" >> /tmp/words-hosts-s3.txt
cat subdomains.txt | tr "." "\n" | sort -u >> /tmp/words-hosts-s3.txt

# Create permutations based in a list with the domains and subdomains to attack
goaltdns -l /tmp/words-hosts-s3.txt -w /tmp/words-s3.txt -o /tmp/final-words-s3.txt.temp
## The previous tool is specialized increating permutations for subdomains, lets filter that list
### Remove lines ending with "."
cat /tmp/final-words-s3.txt.temp | grep -Ev "\.$" > /tmp/final-words-s3.txt.temp2
### Create list without TLD
cat /tmp/final-words-s3.txt.temp2 | sed -E 's/\.[a-zA-Z0-9]+$//' > /tmp/final-words-s3.txt.temp3
### Create list without dots
cat /tmp/final-words-s3.txt.temp3 | tr -d "." > /tmp/final-words-s3.txt.temp4http://phantom.s3.amazonaws.com/
### Create list without hyphens
cat /tmp/final-words-s3.txt.temp3 | tr "." "-" > /tmp/final-words-s3.txt.temp5

## Generate the final wordlist
cat /tmp/final-words-s3.txt.temp2 /tmp/final-words-s3.txt.temp3 /tmp/final-words-s3.txt.temp4 /tmp/final-words-s3.txt.temp5 | grep -v -- "-\." | awk '{print tolower($0)}' | sort -u > /tmp/final-words-s3.txt

## Call s3scanner
s3scanner --threads 100 scan --buckets-file /tmp/final-words-s3.txt  | grep bucket_exists
```

原文该行末尾为 `...temp4http://phantom.s3.amazonaws.com/`：命令的输出重定向目标与 URL 粘连，疑为原文残留。脚本其余部分保持原样，包括注释中的拼写与 `s3scanner` 的旧参数写法——工具当前语法需另行核对。

## 4.4 条件与失败场景

- **速率与封禁**：脚本使用 `--threads 100`，请求量很大；在真实目标上可能触发限速、封禁或告警。降低并发、拉长间隔，并确认授权范围。
- **误报**：自定义域名、wildcard DNS 或 CDN 回源会让域名解析看起来像桶；判定仍以 0x03 的响应为准。
- **工具过时**：`s3scanner --buckets-file` 等参数可能随版本变化；跑之前先用工具的当前帮助确认。
- **词表覆盖**：公开词表只覆盖常见命名，目标使用随机后缀或内部命名时命中率很低；把 OSINT 线索并入词表比单纯扩大字典更有效。
- **法律边界**：桶名爆破会主动向第三方资产发请求，只做授权范围内的测试。

# 0x05 Region 定位

## 5.1 region 的作用与入口

桶端点与 Website 端点都按 region 构造主机名，错误 region 的请求可能被重定向到正确端点。AWS 支持的区域列表见 [S3 endpoints and quotas](https://docs.aws.amazon.com/general/latest/gr/s3.html)。拿到桶名后，先确定 region，再拼端点。

## 5.2 By DNS

对桶域名做 `dig`，再对解析出的 IP 做反向 `nslookup`：

```bash
dig flaws.cloud
;; ANSWER SECTION:
flaws.cloud.    5    IN    A    <S3-IP>

nslookup <S3-IP>
Non-authoritative answer:
<S3-IP-reverse>.in-addr.arpa name = s3-website-<region>.amazonaws.com.
```

反查名里出现 `website` 时，`s3-website-<region>` 就给出了 region。随后可以访问静态网站端点 `flaws.cloud.s3-website-us-west-2.amazonaws.com`，或桶端点 `flaws.cloud.s3-us-west-2.amazonaws.com`。

限制：该方法依赖 PTR 记录；返回的 IP 与反查名可能随时间变化。PTR 缺失、被 CDN 遮蔽或落在其他 AWS 分区时，改用 5.3 的试探法。Website 端点的细节见 [Website endpoints](https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html)，虚拟主机式寻址见 [Virtual hosting](https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html)。

## 5.3 By Trying

不知道 region 时，可以用一个 region 的端点去访问，让 S3 自己报出正确端点：如果桶实际位于 `bucket.s3.amazonaws.com`，而你请求的是 `bucket.s3-website-us-west-2.amazonaws.com`，S3 可能返回 `PermanentRedirect`，响应中给出正确 endpoint。

原文此处为一张截图，展示错误 region 请求返回的 `PermanentRedirect` 与正确端点；图未随快照保留，以下按上下文转述响应结构（示例值为占位）。

```xml
<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>PermanentRedirect</Code>
  <Message>The bucket you are attempting to access must be addressed using the specified endpoint. Please send all future requests to this endpoint.</Message>
  <Endpoint>example-bucket.s3.us-west-2.amazonaws.com</Endpoint>
  <Bucket>example-bucket</Bucket>
  <RequestId>EXAMPLEREQUESTID</RequestId>
  <HostId>EXAMPLEHOSTID</HostId>
</Error>
```

判定看 `Code` 是否为 `PermanentRedirect`，以及 `Endpoint` 里的正确主机名。客户端是否自动跟随重定向取决于客户端实现，不能假设请求一定停在第一跳；未签名请求下的表现也以实际响应为准。官方错误响应说明见 [Error - Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html)。

# 0x06 Email Grantee：历史账号枚举

## 6.1 机制与停用状态

早期有一种判断邮箱是否关联 AWS 账号的方法：在自己有权限修改 ACL 的桶上，尝试把该邮箱作为 grantee 授予 ACL 权限。若邮箱能映射到 AWS 账号，授权请求会得到相应结果；若不能映射，则失败——这个差异被用作账号存在性判据。该技术的背景见 [Things you wish you didn't need to know about S3](https://www.plerion.com/blog/things-you-wish-you-didnt-need-to-know-about-s3)。

Amazon S3 已于 2025-10-01 停止支持 Email Grantee ACL；使用邮箱 grantee 的请求现在返回 HTTP 405。因此这是**历史技术**，旧资料里的 `put_bucket_acl` 示例不应再使用。PutBucketAcl 的当前说明见 [PutBucketAcl](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAcl.html)。

## 6.2 条件与失败场景

- **当前不可用**：2025-10-01 之后，带邮箱 grantee 的 ACL 请求返回 405；看到旧命令报 405，应判断为机制停用，而不是权限配置问题。
- **历史结论的适用性**：旧文章里的枚举结果与命令只反映停用前的行为，不能直接套到当前环境。
- **替代方法**：本文不提供停用后的邮箱枚举替代；遇到以 Email Grantee 为核心的旧流程，按失效处理。

# 0x07 s3:ResourceAccount 账号 ID 枚举

## 7.1 条件键机制

`s3:ResourceAccount` 是一个 S3 条件键（常见于 bucket policy），它**按 S3 桶所在的账号**限制访问，而其他账号类策略条件通常按「请求方主体所在的账号」判定。由于策略条件可以使用**通配符**，攻击者可以一次只验证账号 ID 的一位数字，逐位拼出完整账号。该技术由 [Cloudar 的文章](https://cloudar.be/awsblog/finding-the-account-id-of-any-public-s3-bucket/) 与 [Conditional Love](https://www.plerion.com/blog/conditional-love-for-aws-metadata-enumeration) 展开，条件键的官方说明见 [Bucket policy examples using condition keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html)。

机制上，攻击者持有的 role 需要先能访问目标桶或对象；在该 role 的会话策略或相关策略里，把 `s3:ResourceAccount` 与 `StringLike` 前缀通配（例如 `12345678901*`）绑定，再观察请求通过与否：通过说明桶所属账号以该前缀开头，不通过则换下一个候选。按 12 位账号、每位 10 个候选估算，最坏约 120 次请求即可定位；请求量与成本随位数线性增长，实际还受速率限制与策略条件影响。以上请求量估算基于机制推导，源未给出。

## 7.2 工具与命令

[s3-account-search](https://github.com/WeAreCloudar/s3-account-search) 自动化了上述过程，运行前提是一个能访问目标桶或对象的 role：

```bash
# Installation
pipx install s3-account-search
pip install s3-account-search
# With a bucket
s3-account-search arn:aws:iam::123456789012:role/s3_read s3://my-bucket
# With an object
s3-account-search arn:aws:iam::123456789012:role/s3_read s3://my-bucket/path/to/object.ext
```

同一思路还可用于使用 IAM 授权的 API Gateway 与 Lambda URL、Data Exchange 数据集，以及已知键名的 tag 值。原始研究与自动化工具分别是 [Conditional Love for AWS Metadata Enumeration](https://www.plerion.com/blog/conditional-love-for-aws-metadata-enumeration) 与 [conditional-love](https://github.com/plerionhq/conditional-love/)。

## 7.3 条件与失败场景

- **必须有可访问的 role**：没有能访问目标桶或对象的 role，就没有可观测的通过/失败信号；这不是纯匿名技术。
- **请求量**：逐位枚举会产生成批请求，可能触发速率限制或在 CloudTrail 中留下明显模式；在授权范围内控制节奏。
- **结果边界**：拿到账号 ID 只是归属元数据，不等于拿到该账号的访问权限；它可与 0x08 的确认结果互相校验。
- **策略差异**：条件键的判定依赖目标桶侧与调用方侧策略的实际组合；换一个桶或 role 时，先确认同样的条件键是否被评估。

# 0x08 expected-bucket-owner 确认归属

## 8.1 请求头语义

在拥有列桶权限时，`x-amz-expected-bucket-owner` 请求头可以测试候选账号是否为桶主：账号 ID 不匹配时返回 `403 AccessDenied`；账号匹配且调用者持有 `s3:ListBucket` 时，列举操作成功。该方法的背景见 [Things you wish you didn't need to know about S3](https://www.plerion.com/blog/things-you-wish-you-didnt-need-to-know-about-s3)，CLI 参数说明见 [list-objects-v2](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-objects-v2.html)。

## 8.2 命令与判定

```bash
aws s3api list-objects-v2 \
  --bucket <bucket-name> \
  --expected-bucket-owner <candidate-account-id>
```

判定规则：

- 列举成功 → 候选账号是桶主，且调用者有 `s3:ListBucket`。
- `403 AccessDenied` → 候选账号不匹配，或调用者缺少 list 权限；两种情况都会返回 403，不能只凭一次 403 断定「不是桶主」。
- `404 NoSuchBucket` → 桶名不存在，不是归属问题。

## 8.3 条件与失败场景

- **前置权限**：调用者必须持有目标桶的 `s3:ListBucket`；没有 list 权限时，正确账号也会得到 403，形成假阴性。
- **403 的二义性**：不匹配与权限不足共用 403；要先用一个已知正确的账号（或已知错误的账号）建立基线，再解读候选账号的结果。
- **操作范围**：该判定针对 list 场景；对对象级请求或其他 API 是否同样适用，需要单独验证。
- **CLI 支持**：`--expected-bucket-owner` 是否可用取决于 CLI 版本；以目标环境帮助为准。

# 0x09 桶名接管

## 9.1 机制（基于机制推导，源未展开）

> 以下机制基于 S3 桶名全局唯一这一事实推导，源未展开。

S3 桶名在所有 AWS 账号间共享一个全局命名空间：一个名称同时只能被一个账号注册。某个桶被删除后，它的名称通常在一段时间后重新变为可注册状态；任何 AWS 账号都可能创建同名桶。若应用仍然引用一个已被删除、尚未重新注册的桶名（硬编码在 HTML、JavaScript、配置文件或客户端里），攻击者就可以注册同名桶，并让它返回自己控制的内容。用户浏览器访问的仍是应用信任的那个 URL，但内容已经换了主人。

这与子域接管同源：都是「引用了一个已不存在的全局名称」。相关手法见 [Domain Subdomain Takeover](../../Other%20Helpful%20Vulnerabilities/Domain%20Subdomain%20Takeover/README.md)。

## 9.2 前置条件与影响

接管成立需要同时满足：

1. 应用引用的桶名当前未被注册（原桶已删除，或从未创建）。
2. 攻击者能得知该桶名（页面资源、错误信息、配置泄漏、第三方桶库）。
3. 攻击者拥有一个可创建桶的 AWS 账号，且目标名称未被 AWS 保留或占用。
4. 受害者仍会加载该桶提供的资源（脚本、样式、图片、JSON 数据等）。

影响取决于资源类型：

- 前端脚本被替换 → 攻击者脚本在应用页面上下文执行，可读取页面数据、冒充用户操作。
- 样式、图片或下载内容被替换 → 钓鱼、误导或恶意文件分发。
- 应用从桶拉取 JSON/配置 → 攻击者可返回任意数据，影响下游逻辑。

## 9.3 验证边界

授权测试中，验证到「引用的桶名返回 `NoSuchBucket` / 404」即可作为接管风险证据；**不要为了验证而注册不属于自己的桶名**——注册行为本身就会占用他人命名空间，可能构成实际接管。把证据、引用位置与影响面写进报告，交由桶名所有者处理。

检测思路：对应用中引用的桶资源做周期性请求，出现 `NoSuchBucket` / 404 时告警；关注前端资源加载失败与第三方脚本 404。

# 0x0A 防御、检测与工具

## 10.1 检测

> 以下检测建议基于已述机制推导，源未给出。

| 观测点 | 信号 | 对应技术 |
|--------|------|----------|
| S3 Server Access Logs | 匿名 `ListBucket`/`GetObject` 请求、来自异常 IP 的 200/403、短时高频列举 | 0x03、0x04 |
| CloudTrail 数据事件 | 外部主体对桶对象的 `GetObject`、`ListObjects`；反复被拒的请求 | 0x03、0x07 |
| CloudTrail 管理事件 | `PutBucketAcl`、`PutBucketPolicy`、`DeleteBucket` 等变更 | 0x06、0x09 |
| 应用 / CDN 日志 | 曾正常工作的桶资源开始返回 `NoSuchBucket` / 404 | 0x09 |
| 桶策略条件 | 单一外部主体对同一桶反复触发 403，且请求模式呈逐位试探 | 0x07 |
| ACL 请求 | 带邮箱 grantee 的 `PutBucketAcl` 返回 405 | 0x06（历史） |

如已启用 GuardDuty S3 Protection，可把其发现与上述日志对照；具体告警名称与覆盖范围以当前 AWS 文档为准。

## 10.2 加固

> 以下加固建议由上述机制推出，源未给出；具体配置以 AWS 当前文档为准。

- **默认阻止公开访问**：不需要公开托管的桶，在账户与桶两级启用 Block Public Access；需要公开时，只对明确的前缀与对象开放。
- **拆开 list 与 get**：不要对公众授予 `s3:ListBucket`；只读对象时按前缀授予 `s3:GetObject`，并假定已知 key 的对象仍可能被读取。
- **避免「任意认证用户」授权**：不要把权限授予所有 AWS 账号或 "Any Authenticated AWS User"；跨账号访问绑定到具体主体。
- **统一策略入口**：尽量用 bucket policy 管理访问，避免 ACL 与 policy 两套规则叠加；历史 ACL 授权要清理。
- **客户端校验桶主**：需要读取固定桶的客户端或服务，可使用 `x-amz-expected-bucket-owner` 校验目标账号，降低被误导到同名桶的风险。
- **维护桶名清单**：把代码、配置、前端资源里引用的桶名纳入清单，删除桶前确认没有引用；定期检查引用是否返回 `NoSuchBucket`。
- **日志与保留**：为敏感桶启用 Server Access Logs 与 CloudTrail 数据事件，保留足够时长，用于回溯匿名访问与账号枚举。
- **Email Grantee 清理**：确认没有遗留的邮箱 grantee ACL；旧自动化脚本应按 405 报错下线。

## 10.3 工具

- **桶发现与扫描**：[S3Scanner](https://github.com/sa7mon/S3Scanner)、s3-inspector（原仓库已删除）、[AWSBucketDump](https://github.com/jordanpotti/AWSBucketDump)、[bucky](https://github.com/smaranchand/bucky)、[teh_s3_bucketeers](https://github.com/tomdev/teh_s3_bucketeers)、[Rhino Security Labs S3 工具集](https://github.com/RhinoSecurityLabs/Security-Research/tree/master/tools/aws-pentest-tools/s3)、[CloudHunter](https://github.com/belane/CloudHunter)。
- **敏感信息与词表**：[BucketLoot](https://github.com/redhuntlabs/BucketLoot)、[s3crets_scanner](https://github.com/Eilonh/s3crets_scanner)、[flumberbuckets](https://github.com/fellchase/flumberboozle/tree/master/flumberbuckets)。
- **被动 DNS 与公开桶库**：[s3dns](https://github.com/olizimmermann/s3dns)、[buckets.grayhatwarfare.com](https://buckets.grayhatwarfare.com/)。
- **账号归属**：[s3-account-search](https://github.com/WeAreCloudar/s3-account-search)、[conditional-love](https://github.com/plerionhq/conditional-love/)。
- **训练环境**：[flaws.cloud](http://flaws.cloud/)、[flaws2.cloud](http://flaws2.cloud)。

工具只列到名称与用途；安装、参数与输出格式以各项目当前文档为准。

## 参考资料

| 编号 | 名称 | 地址 |
|------|------|------|
| 链-01 | FLAWS.cloud | http://flaws.cloud/ |
| 链-02 | FLAWS2.cloud | http://flaws2.cloud |
| 链-03 | BucketLoot | https://github.com/redhuntlabs/BucketLoot |
| 链-04 | S3DNS | https://github.com/olizimmermann/s3dns |
| 链-05 | Public Buckets by Grayhatwarfare | https://buckets.grayhatwarfare.com/ |
| 链-06 | flaws.cloud S3 虚拟主机式示例 | http://flaws.cloud.s3.amazonaws.com/ |
| 链-07 | S3Scanner | https://github.com/sa7mon/S3Scanner |
| 链-08 | s3-inspector（原仓库已删除，2026-12-10 核） | https://github.com/clario-tech/s3-inspector（HTTP 404） |
| 链-09 | AWSBucketDump | https://github.com/jordanpotti/AWSBucketDump |
| 链-10 | flumberbuckets | https://github.com/fellchase/flumberboozle/tree/master/flumberbuckets |
| 链-11 | bucky | https://github.com/smaranchand/bucky |
| 链-12 | teh_s3_bucketeers | https://github.com/tomdev/teh_s3_bucketeers |
| 链-13 | Rhino Security Labs S3 工具集 | https://github.com/RhinoSecurityLabs/Security-Research/tree/master/tools/aws-pentest-tools/s3 |
| 链-14 | s3crets_scanner | https://github.com/Eilonh/s3crets_scanner |
| 链-15 | CloudHunter | https://github.com/belane/CloudHunter |
| 链-16 | goaltdns words.txt | https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt |
| 链-17 | AWSBucketDump BucketNames.txt | https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt |
| 链-18 | phantom.s3.amazonaws.com（原文残留） | http://phantom.s3.amazonaws.com/ |
| 链-19 | S3 endpoints and quotas | https://docs.aws.amazon.com/general/latest/gr/s3.html |
| 链-20 | Things you wish you didn't need to know about S3 | https://www.plerion.com/blog/things-you-wish-you-didnt-need-to-know-about-s3 |
| 链-21 | S3 Account Search | https://github.com/WeAreCloudar/s3-account-search |
| 链-22 | Conditional Love for AWS Metadata Enumeration | https://www.plerion.com/blog/conditional-love-for-aws-metadata-enumeration |
| 链-23 | Conditional Love 工具 | https://github.com/plerionhq/conditional-love/ |
| 链-24 | Hacking AWS end-to-end - remastered | https://www.youtube.com/watch?v=8ZXRw4Ry3mQ |
| 链-25 | Finding the Account ID of any public S3 bucket | https://cloudar.be/awsblog/finding-the-account-id-of-any-public-s3-bucket/ |
| 链-26 | Blocking public access to your Amazon S3 storage | https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html |
| 链-27 | Virtual hosting of general purpose buckets | https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html |
| 链-28 | Website endpoints | https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html |
| 链-29 | Error - Amazon S3 API Reference | https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html |
| 链-30 | Listing object keys programmatically | https://docs.aws.amazon.com/AmazonS3/latest/userguide/ListingKeysUsingAPIs.html |
| 链-31 | ls - AWS CLI Command Reference | https://docs.aws.amazon.com/cli/latest/reference/s3/ls.html |
| 链-32 | Bucket policy examples using condition keys | https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html |
| 链-33 | list-objects-v2 - AWS CLI Command Reference | https://docs.aws.amazon.com/cli/latest/reference/s3api/list-objects-v2.html |
| 链-34 | PutBucketAcl | https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketAcl.html |
| 链-35 | FLAWS2.cloud（带尾斜杠） | http://flaws2.cloud/ |