---
attack_surface: [认证/授权绕过, 配置缺陷, 客户端利用]
impact: [身份伪造, 权限提升, 远程代码执行, 信息泄露, 完整性破坏, 可用性破坏]
risk_level: 严重
prerequisites:
  - PrestaShop 1.7.x / 8.x 的目录结构与后台入口
  - 已授权的本地文件访问（数据库配置核查）
  - 安装器或 ps_checkout 端点可达性确认
  - 安装器场景需要 Web 服务器可达攻击者控制的 MySQL
related_techniques:
  - xss-cross-site-scripting
  - csrf-cross-site-request-forgery
  - file-upload
  - account-takeover
  - database-config-exposure
difficulty: 中级
tools:
  - curl
  - Burp Suite
  - PrestaXSRF
---

# PrestaShop — 后台 XSS 链、安装器重写与静默登录账号接管

> 关联文档：[XSS](../../User%20input/Reflected%20Values/XSS/README.md) · [CSRF](../../User%20input/Forms-WebSockets-PostMsgs/Cross%20Site%20Request%20Forgery/README.md) · [File Upload](../../Files/File%20Upload/README.md) · [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

PrestaShop 的风险集中在后台信任链、部署残留和第三方支付模块三个位置：后台已有 XSS 可被 CSRF 链放大为模块上传 RCE，未删除的安装器可重写数据库配置并创建管理员，`ps_checkout` 的 ExpressCheckout 则允许未认证攻击者用客户邮箱切换会话。典型攻击链是：后台 XSS → `PSUploadModule()` 借管理员浏览器上传恶意模块 → 持久化代码执行；或部署后 `/install-dev/` 可达 → 安装向导写入攻击者 MySQL → 店面改用替换库并产生管理员账号；或 `POST /module/ps_checkout/ExpressCheckout` → `customerExists()` + `context->updateCustomer()` → 账号接管。关键名词：`parameters.php` / `settings.inc.php`（数据库连接配置）、`PSUploadModule()`（PrestaXSRF 的模块上传工作流）、`install-dev`（源码检出保留的安装器目录）、`ExpressCheckoutAction`（ps_checkout 的静默登录入口）。

## 1.1 攻击面

| 攻击面 | 入口 | 认证要求 | 直接后果 |
|---|---|---|---|
| 后台 XSS → CSRF 链 | 后台页面中的既有 XSS；`PSUploadModule()` | 需要已登录管理员浏览器触发 | 上传恶意模块，持久化代码执行 |
| 本地数据库配置 | `app/config/parameters.php`（1.7+）或 `config/settings.inc.php`（旧版） | 需要已授权的本地文件访问 | 数据库凭据泄露；进一步影响取决于库与备份内容 |
| 暴露安装器 | `/install/`、`/install-dev/` | 部署后通常无需认证 | 重写 `parameters.php`，替换数据库，创建管理员 |
| 支付模块认证缺失 | `POST /module/ps_checkout/ExpressCheckout` | 无需认证 | 当前店面会话切换为任意已注册客户，账号接管 |

## 1.2 分类依据

按信任边界划分，上述四类问题不属于同一层：

- **后台信任链**：PrestaXSRF 不直接提供入口，而是把后台已有的 XSS 当作起点，用 CSRF 链驱动管理员浏览器执行高权限动作。影响上限取决于管理员会话和模块上传能力。
- **部署残留**：安装器与本地数据库配置都属于「部署完成后仍留在磁盘或 Web 根下」的问题。前者是远程可达的配置重写，后者是本地文件访问后的凭据暴露。
- **第三方模块认证缺失**：`ps_checkout` 的 ExpressCheckout 在未登录状态下直接建立客户上下文，问题位于模块的认证判断，而不是 PrestaShop 核心登录表单。

因此，检测顺序应先看部署残留和模块端点，再看后台是否存在可被链式利用的 XSS；不要把「后台目录已改名」当作安装器安全的证据。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

先在店面根路径下探测两个安装器目录。`/install/` 对应发行包，`/install-dev/` 对应源码检出：

```bash
base=https://shop.example
for path in install install-dev; do
  curl -sS -L -o /dev/null -w '%{http_code} %{url_effective}\n' "$base/$path/"
done
```

返回 `200` 只说明路径可达，不能直接判定为安装器。需要确认响应是安装向导（安装步骤、数据库配置表单），而不是店面回退页或通用 200 页面。GET 探测本身不会修改商店；提交安装步骤则可能覆盖数据库设置，只能在授权的一次性环境里做。

其余检查项：

| 检查项 | 位置 | 判断 |
|---|---|---|
| 安装器 | `/install/`、`/install-dev/` | 部署后可达即高风险；9.2 只删除 `/install/`，`/install-dev/` 仍可能保留 |
| 数据库配置 | `app/config/parameters.php`（1.7 及以后）、`config/settings.inc.php`（旧版） | 检查文件权限与可读范围；内容含 `database_user`、`database_password` |
| 支付模块端点 | `POST /module/ps_checkout/ExpressCheckout` | 端点可达且模块版本落在受影响区间时优先测试 |
| 后台调试 profiler | 已发现的后台路径下 | 抓到的管理员请求可能泄露 session 数据与机密；缺少调试工具栏不等于 profiler 关闭 |

Symfony profiler 的测试流程见专题（待建）；关键是不要用「页面没有调试工具栏」否定 profiler 的存在。

## 2.2 前置条件与限制

| 场景 | 前置条件 | 限制与边界 |
|---|---|---|
| PrestaXSRF | PrestaShop 1.7.x 或 8.x；后台存在可执行的 XSS；管理员已登录并会触发链 | 没有后台 XSS 或管理员不触发时链路不成立；模块上传限制需按目标环境核对 |
| 本地数据库配置 | 已授权访问应用文件；知道版本对应的配置文件路径 | 数据库凭据不等同于操作系统登录；数据库或备份可能含账号记录或历史配置 |
| 暴露安装器 | 部署后 `/install/` 或 `/install-dev/` 可达；安装器会话可写；Web 服务器可达攻击者 MySQL | GET 探测不改店；提交步骤才会重写配置；重写可能中断在线商店；原数据库不是初始接管所必需 |
| ps_checkout | 已安装 `ps_checkout` 模块（通常随 PrestaShop 预装）；目标版本在受影响区间；要接管既有账号时受害者是已注册客户 | 无需启用 Express Checkout 功能（受影响版本不检查该开关）；管理员账号独立，不受该流程影响；端点可能返回 `500` 但客户上下文已更新 |

# 0x03 后台 XSS → CSRF → 模块上传 RCE（PrestaXSRF）

## 3.1 PrestaXSRF 的 `PSUploadModule()` 链

### 3.1.1 机制

PrestaXSRF 自动化的是 CSRF 链，不是单独的一个漏洞。它把后台已有的 XSS 作为脚本执行点，在管理员浏览器里串起一系列高权限请求，最终落到 `PSUploadModule()` 工作流：管理员浏览器带着现有会话上传一个恶意模块，模块在服务器上落地后形成持久化代码执行。受影响版本为 PrestaShop 1.7.x 和 8.x。

这条链的关键不在「上传模块」本身，而在「谁来完成上传」：请求由已登录管理员浏览器发出，因此继承了管理员会话与后台权限。XSS 提供执行环境，CSRF 链借管理员会话发出高权限请求，`PSUploadModule()` 负责把恶意模块送进服务器。

### 3.1.2 怎么用

1. 确认目标后台存在可执行的 XSS，并确认管理员会访问被注入的页面。
2. 使用 PrestaXSRF 生成针对 `PSUploadModule()` 的 CSRF 链；具体工作流见工具仓库 [PrestaXSRF 仓库](https://github.com/nowak0x01/PrestaXSRF)，论文 [nowak0x01 论文](https://nowak0x01.github.io/papers/76bc0832a8f682a7e0ed921627f85d1d.html) 把 PrestaXSRF 列为案例之一，并指向该仓库。
3. 管理员浏览器触发链后，恶意模块被上传并安装。
4. 模块代码在服务器上执行，获得持久化代码执行。

后台 XSS 的通用利用与 CSRF 链的构造分别参见 [XSS](../../User%20input/Reflected%20Values/XSS/README.md) 和 [CSRF](../../User%20input/Forms-WebSockets-PostMsgs/Cross%20Site%20Request%20Forgery/README.md)。

### 3.1.3 条件与失败场景

- 目标版本必须是 PrestaShop 1.7.x 或 8.x；版本不符时链路的可用性未经确认。
- 后台必须存在可执行的 XSS；没有 XSS 就没有脚本执行起点。
- 管理员必须已登录并在浏览器中触发链；仅发送 CSRF 请求而没有管理员会话不会生效。
- 模块上传可能受后台权限、模块目录写权限或站点加固影响；这些限制需按目标环境核对。

# 0x04 本地数据库配置文件：路径、权限与凭据边界

## 4.1 `parameters.php` 与 `settings.inc.php`

### 4.1.1 机制

PrestaShop 1.7 及以后把数据库连接设置放在 `app/config/parameters.php`；更早的版本使用 `config/settings.inc.php` [PrestaShop 支持页](https://help-center.prestashop.com/hc/en-us/articles/11332064842258--Database-connection-error-for-your-PrestaShop-store)。文件中的 `database_user` 和 `database_password` 应按秘密处理。拿到数据库凭据不等于拿到操作系统登录；数据库本身或应用备份也可能保存账号记录、历史配置等与调查相关的数据（实践判断，官方支持页未展开）。

这个问题的前提是「已授权访问应用文件」。它更接近部署后的本地凭据暴露，而不是一个无需前置条件的远程漏洞。判断重点有两个：文件是否可被不应读取它的用户读取，以及凭据对应的数据库或备份里有什么。

### 4.1.2 怎么用

在已授权的本地环境中，先确认版本对应的文件，再检查权限和内容：

```bash
# PrestaShop 1.7 及以后
stat -c '%a %U:%G %n' app/config/parameters.php
sed -n '1,120p' app/config/parameters.php

# 1.7 之前的版本
stat -c '%a %U:%G %n' config/settings.inc.php
sed -n '1,120p' config/settings.inc.php
```

关注 `database_user`、`database_password`，以及同文件中的其他连接信息。官方支持页给出的权限基线是文件 `644`、目录 `755`，`777` 等过宽权限会直接扩大凭据暴露面 [PrestaShop 支持页](https://help-center.prestashop.com/hc/en-us/articles/11332064842258--Database-connection-error-for-your-PrestaShop-store)。若文件权限过宽，或备份目录、其他副本中残留了同一文件，应按凭据已泄露处理。

### 4.1.3 条件与失败场景

- 必须先获得对应用文件的本地访问权限；仅凭 Web 请求不能直接读到该文件。
- 路径随版本变化：1.7 及以后用 `app/config/parameters.php`，旧版用 `config/settings.inc.php`。
- 数据库凭据不是操作系统登录凭据；不要由「能连数据库」直接推导「能登录系统」。
- 真正的影响取决于数据库和备份的内容；这类数据可能包含账号记录或历史设置，具体范围取决于目标库与备份。
- 如果文件不可读或权限收紧，本地检查会失败；这不代表远程攻击面不存在，安装器和模块端点仍需单独检查。

# 0x05 暴露安装器：重写数据库配置并接管店面

## 5.1 `/install/` 与 `/install-dev/` 的安装向导

### 5.1.1 机制

部署完成后仍可访问安装器是严重问题，即使后台目录已经改名 [Sansec 研究](https://sansec.io/research/prestashop-installer-takeover)。PrestaShop 9.2 在成功安装后只删除 `/install/`，会保留 `/install-dev/` [devdocs 9.2 变更](https://devdocs.prestashop-project.org/9/modules/core-updates/9.2/)；`/install-dev/` 对应源码检出环境 [devdocs 文件结构](https://devdocs.prestashop-project.org/9/development/architecture/file-structure/)。

安装器的数据库步骤会把 `dbServer`、`dbName`、`dbLogin`、`dbPassword` 存入安装器 session [8.2.x database.php](https://github.com/PrestaShop/PrestaShop/blob/8.2.x/install-dev/controllers/http/database.php)。持有同一 session 时，请求 `?step=process&generateSettingsFile=1` 会调用 `processGenerateSettingsFile()`，用这些值重写 `app/config/parameters.php`——即使商店已经安装过 [8.2.x process.php](https://github.com/PrestaShop/PrestaShop/blob/8.2.x/install-dev/controllers/http/process.php) [Sansec 研究](https://sansec.io/research/prestashop-installer-takeover)。若 Web 服务器能访问攻击者控制的 MySQL 实例，完成向导会在该实例上创建替换的商店数据库和管理员账号，运行中的店面随后使用这个数据库 [Sansec 研究](https://sansec.io/research/prestashop-installer-takeover)。管理员权限还可以通过模块上传承接为代码执行。原始数据库不是初始接管所必需的，但配置重写可能中断在线商店 [Sansec 研究](https://sansec.io/research/prestashop-installer-takeover)。

### 5.1.2 怎么用

1. 用 2.1 的脚本探测 `/install/` 和 `/install-dev/`，确认响应是安装向导而不是店面回退页。
2. 在安装向导的数据库步骤中填入攻击者控制的 MySQL 连接信息。安装器会把这些值存入 session：

| 参数 | 含义 |
|---|---|
| `dbServer` | 数据库服务器地址 |
| `dbName` | 数据库名 |
| `dbLogin` | 数据库用户名 |
| `dbPassword` | 数据库密码 |

3. 保持同一安装器 session，请求关键参数：

```text
?step=process&generateSettingsFile=1
```

该请求调用 `processGenerateSettingsFile()`，把 session 中的数据库设置写入 `app/config/parameters.php`。

4. 完成向导后，攻击者 MySQL 上出现替换的商店数据库和管理员账号，店面切换到该库。
5. 使用新建管理员账号登录后台，再通过模块上传获得代码执行；模块上传的通用风险参见 [File Upload](../../Files/File%20Upload/README.md)。

### 5.1.3 条件与失败场景

- `200` 不是安装器存在的充分证据；必须确认页面是安装向导，而不是店面回退或通用错误页。
- GET 探测不会改变商店；只有提交安装步骤才可能覆盖数据库设置。测试配置重写必须在授权的一次性环境进行，不能在生产店面直接提交。
- 安装器 session 必须保存数据库步骤的值；没有同一 session，`processGenerateSettingsFile()` 不会拿到这些值。
- Web 服务器必须能访问攻击者控制的 MySQL；网络不可达时，替换库和管理员账号无法建立，但配置重写本身仍可能影响店面。
- 重写 `parameters.php` 可能中断在线商店；原始数据库不是初始接管所必需，但不能因此认为操作可回滚。
- PrestaShop 9.2 只删除 `/install/`，`/install-dev/` 仍可能可达；只检查 `/install/` 会漏掉源码检出环境。

### 5.1.4 同一后台路径下的调试 profiler

在已发现的后台路径下，还应检查是否暴露 Symfony profiler。抓到的管理员请求可能泄露 session 数据和机密 [Sansec 研究](https://sansec.io/research/prestashop-installer-takeover)。缺少调试工具栏不能证明 profiler 已关闭；测试流程参见 Symfony profiler 专题（待建）。

# 0x06 ps_checkout ExpressCheckout 静默登录账号接管（CVE-2025-61922）

## 6.1 缺失身份校验的 ExpressCheckout 流程

### 6.1.1 机制

`ps_checkout` 的 Express Checkout 流程缺少身份校验：未认证攻击者只提供客户的邮箱地址，就能把当前店面 session 切换到该客户账号。受影响版本为 `>= 1.3.0, < 4.4.1` 和 `>= 5.0.0, < 5.0.5`；`4.4.1` 与 `5.0.5` 包含修复 [GHSA-54hq-mf6h-48xh](https://github.com/PrestaShopCorp/ps_checkout/security/advisories/GHSA-54hq-mf6h-48xh) [Ananda Dhakal 分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)。

调用链如下：

- 未认证端点：`POST /module/ps_checkout/ExpressCheckout`。
- `ExpressCheckout.php` 接收攻击者 JSON，只检查 `orderID`，构造 `ExpressCheckoutRequest` 并调用 `ExpressCheckoutAction::execute()`。
- 在受影响版本中，若当前没有客户登录，`ExpressCheckoutAction` 会调用 `CustomerAuthenticationAction::execute()`。该流程先执行 `customerExists(<payer_email>)`：命中既有客户时取 `$customer = new Customer($customerId)`，未命中时走 `$customer = $this->createCustomer($expressCheckoutRequest)`；两条路径随后都执行 `context->updateCustomer($customer)`，在没有校验密码或令牌的情况下更新客户上下文 [Ananda Dhakal 分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)。
- 攻击者可控字段是 JSON 中的 `order.payer.email_address`，由 `ExpressCheckoutRequest::getPayerEmail()` 读取。

这类「以邮箱为信任依据、缺少密码或令牌校验」的接管模式，可对照 [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md)。

### 6.1.2 怎么用

1. 收集任意已注册客户的邮箱。管理员账号是独立体系，不受这个流程影响。
2. 向控制器发送未认证 POST，JSON 中带 `orderID` 和受害者邮箱：

```http
POST /module/ps_checkout/ExpressCheckout HTTP/1.1
Host: <target>
Content-Type: application/json
Content-Length: 72

{"orderID":"1","order":{"payer":{"email_address":"victim@example.com"}}}
```

3. 捕获返回的 session cookies。演示流程中，即使端点随后返回 `500`，客户上下文也已经更新，可以访问受害者的店面账号。具体能做什么取决于店面暴露的数据和操作：可能泄露客户个人身份信息，也可能使用账户已有的支付方式完成购买 [Ananda Dhakal 分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)。

### 6.1.3 条件与失败场景

- 目标需已安装 `ps_checkout` 模块（通常随 PrestaShop 预装）；受影响版本不检查 Express Checkout 功能是否启用，无需在设置中开启该功能 [Ananda Dhakal 分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)；端点不可达时无法利用。
- 要接管既有账号，邮箱必须对应已注册客户；但流程对不存在的邮箱不会失败：`customerExists(<payer_email>)` 返回 0 时走 `createCustomer()` 分支，随后同样调用 `context->updateCustomer()`，建立的是新的客户上下文，而不是接管既有账号 [Ananda Dhakal 分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)。
- `orderID` 是端点唯一检查的字段；它是否必须对应真实订单需按目标实现核对。
- 响应状态不能作为失败判据：演示中端点返回 `500` 时客户上下文仍已更新。应检查返回的 session cookies 和后续账号访问结果。
- 管理员账号不受影响；该流程针对的是店面客户账号。
- 影响可能包括 PII 泄露或使用账户已有支付方式下单；更大范围需按店面的实际数据和支付能力判断。

# 0x0A 防御与工具

## A.1 检测

| 检测点 | 方法 | 说明 |
|---|---|---|
| 安装器残留 | 定期请求 `/install/`、`/install-dev/`，确认是否返回安装向导 | 9.2 只删 `/install/`；`/install-dev/` 要单独检查 |
| 数据库配置文件 | 检查 `app/config/parameters.php`、`config/settings.inc.php` 的权限与备份 | 权限过宽或备份残留时按凭据泄露处理 |
| ps_checkout 版本 | 核对模块版本是否落在 `>= 1.3.0, < 4.4.1` 或 `>= 5.0.0, < 5.0.5` | 修复版本为 `4.4.1` 和 `5.0.5` |
| ExpressCheckout 滥用 | 监控 `POST /module/ps_checkout/ExpressCheckout` 的未认证请求与异常 `500` 响应 | 结合返回的 session cookies 和后续账号访问判断 |
| 后台模块上传 | 审计管理员会话中的模块上传行为与来源 | 关注异常模块、异常时间和异常操作链 |
| Symfony profiler | 在后台路径下检查 profiler 端点 | 缺少调试工具栏不能证明 profiler 关闭 |

## A.2 加固

- 安装完成后删除 `/install/` 和 `/install-dev/`，不要只依赖 9.2 的自动清理；后台目录改名不能替代删除安装器。
- 限制 Web 服务器到数据库的网络访问，避免其能连接攻击者控制的 MySQL；安装器场景的接管依赖这条网络路径。
- 收紧 `app/config/parameters.php` 与 `config/settings.inc.php` 的文件权限，清理备份和其他副本中的同一文件；怀疑泄露时轮换数据库凭据。
- 将 `ps_checkout` 升级到 `4.4.1` 或 `5.0.5` 及之后的版本；升级后验证 ExpressCheckout 端点不再接受未认证的客户切换。
- 生产环境关闭 Symfony profiler；若曾暴露，按 session 数据和机密可能泄露处理，轮换相关凭据并检查管理员会话。
- 对后台模块上传实施最小权限和审计；PrestaXSRF 的最终影响依赖管理员会话与模块上传能力。

## A.3 工具

- **PrestaXSRF**：PrestaXSRF 的工具仓库与配套论文，见 [PrestaXSRF 仓库](https://github.com/nowak0x01/PrestaXSRF)、[nowak0x01 论文](https://nowak0x01.github.io/papers/76bc0832a8f682a7e0ed921627f85d1d.html)。
- **curl**：用于安装器路径探测与端点可达性检查，见 2.1 的脚本。
- **Burp Suite**：用于观察 `POST /module/ps_checkout/ExpressCheckout` 的请求、响应与 session cookies。

## 参考资料

- [PrestaShop 官方支持页 — 数据库连接错误](https://help-center.prestashop.com/hc/en-us/articles/11332064842258--Database-connection-error-for-your-PrestaShop-store)
- [GitHub Security Advisory GHSA-54hq-mf6h-48xh — PrestaShop Checkout 账号接管](https://github.com/PrestaShopCorp/ps_checkout/security/advisories/GHSA-54hq-mf6h-48xh)
- [Ananda Dhakal — CVE-2025-61922 技术分析](https://dhakal-ananda.com.np/blogs/cve-2025-61922-analysis/)
- [nowak0x01/PrestaXSRF — 工具仓库](https://github.com/nowak0x01/PrestaXSRF)
- [Elevating Low Vulnerabilities to Critical in CMSs and E-Commerce Platforms — 论文](https://nowak0x01.github.io/papers/76bc0832a8f682a7e0ed921627f85d1d.html)
- [PrestaShop 安装器 process 控制器（8.2.x）](https://github.com/PrestaShop/PrestaShop/blob/8.2.x/install-dev/controllers/http/process.php)
- [PrestaShop 安装器 database 控制器（8.2.x）](https://github.com/PrestaShop/PrestaShop/blob/8.2.x/install-dev/controllers/http/database.php)
- [Sansec — 暴露的 PrestaShop 安装器与 Symfony profiler](https://sansec.io/research/prestashop-installer-takeover)
- [PrestaShop 开发者文档 — 文件结构（9.x）](https://devdocs.prestashop-project.org/9/development/architecture/file-structure/)
- [PrestaShop 开发者文档 — 9.2.x 变更](https://devdocs.prestashop-project.org/9/modules/core-updates/9.2/)
