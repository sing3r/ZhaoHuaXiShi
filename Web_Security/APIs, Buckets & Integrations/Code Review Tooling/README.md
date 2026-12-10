---
attack_surface: [注入类, 配置缺陷, 供应链/依赖]
impact: [远程代码执行, 权限提升, 信息泄露]
risk_level: 高
---

# Source Code Review / SAST Tools — C/C++ 审计要点、SAST 工具与 JavaScript 反混淆

> 关联文档：[命令注入](../../User%20input/Reflected%20Values/Command%20Injection/README.md) · [Flask](../../Application%20Frameworks%20%26%20Stacks/Flask/README.md) · [Angular](../../Application%20Frameworks%20%26%20Stacks/Angular/README.md) · [WordPress](../../CMS,%20SaaS%20%26%20Managed%20Platforms/WordPress/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

源码审查与 SAST 是在不运行目标业务逻辑的前提下，从源代码、编译产物或前端 bundle 中定位注入、内存安全、配置与依赖漏洞的方法；本文覆盖 C/C++ 手工审查要点、AI 辅助审查流水线、通用 SAST 与语言专属工具，以及 JavaScript 产物的发现与反混淆。

实际审查链通常按「拿到代码或产物 → 识别语言与入口 → 手工审查高危 API 模式 → 用 SAST 与污点规则批量收敛 → 人工验证 source→sink 可达性与信任边界 → 对前端产物做发现、美化与反混淆」推进；工具只负责把候选面收敛，是否可利用仍要回到代码路径与数据流上确认。

```text
获取源码/产物 → 识别语言与入口 → 手工审查高危模式 → SAST/污点规则批量筛查 → 人工验证 source→sink 与信任边界 → 前端产物美化/反混淆
```

本文特有的名词：`SAST`（静态应用安全测试，基于 AST、规则或数据流在不执行代码的情况下找缺陷）、`SCA`（软件成分分析，检查依赖中的已知漏洞）、`taint mode`（把不可信输入标为 source、把危险调用标为 sink 的数据流规则）、`SARIF`（静态分析结果的 JSON 交换格式，供代码扫描平台与查看器消费）、反混淆/解包（把压缩、打包或混淆后的 JavaScript 还原为可读结构，可能无法完全还原）。

## 1.1 攻击面

本文讨论的不是某一个漏洞，而是审查方法本身：它的「攻击面」是代码层缺陷类，以及现有工具在这些缺陷类上的覆盖盲区。审查者一旦把工具输出当成结论，或漏掉某一类代码形态，缺陷就会从扫描面下穿过去。

| 审查对象 | 典型缺陷 | 后果 | 章节 |
|---|---|---|---|
| C/C++ 源码 | 非重入 libc 返回缓冲区、解析后原串进 shell、用户可控注册表、Windows 路径处理 | allowlist 绕过、命令注入、内核 DoS/代码执行、权限提升 | 0x03 |
| AI 辅助审查流水线 | 单次全库提示、缺少证据门禁与对抗性验证 | 漏报、误报、结论不可复现 | 0x04 |
| 通用 SAST | 规则覆盖不足、跨文件数据流缺失、建库或语言配置错误 | 漏报，尤见于包装函数与多语言仓库 | 0x05–0x07 |
| 语言与生态工具 | 依赖中的已知漏洞、框架安全反模式 | 供应链攻击、RCE、配置缺陷 | 0x08 |
| JavaScript 产物 | source map 暴露、打包/混淆掩盖端点与密钥 | 端点、密钥、业务逻辑泄露 | 0x09 |

## 1.2 分类依据

本文按三个维度分类：审查方式（人工、SAST、SCA、反混淆）、覆盖范围（多语言平台与语言专属工具）、代码形态（源码与编译产物）。这三个维度决定先做什么、用什么工具、结果如何判读。

| 维度 | 取值 | 说明 | 章节 |
|---|---|---|---|
| 审查方式 | 人工审查 | 按高危 API 模式与数据流人工追踪 | 0x03 |
| 审查方式 | SAST | 规则或污点模式扫描，多语言平台 | 0x04–0x06 |
| 审查方式 | 商业/托管扫描 | 代码或仓库接入云端服务 | 0x07 |
| 审查方式 | SCA | 依赖与锁文件中的已知漏洞 | 0x08 |
| 审查方式 | 反编译/反混淆 | 从 class、jar、bundle 还原可读代码 | 0x08–0x09 |
| 代码形态 | 源码/构建产物 | 决定用编译器、反编译器还是美化器 | 0x02 |
| 覆盖范围 | 多语言与语言专属 | 决定先跑通用规则还是专用工具 | 0x05–0x08 |

社区工具目录（OWASP 的 Source Code Analysis Tools 与 analysis-tools-dev 的 static-analysis）放在 0x0A A.3，作为选型入口；两者以条目为主，收录标准与维护状态口径不一（analysis-tools 用 ⚠️ 标注超过一年未更新或已归档的仓库）。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

代码审查的第一步是确定审查对象与语言边界，而不是先装工具。不同代码形态对应不同的获取方式、指纹和后续工具：

| 代码形态 | 获取与识别 | 可用工具 | 章节 |
|---|---|---|---|
| Git 仓库/源码目录 | 构建文件、文件扩展名、提交历史；CodeQL 建库时指定 `--source-root` | Semgrep、CodeQL | 0x05、0x06 |
| Java JAR/class | 收集发布包与依赖 jar，确认入口类与清单 | JD-Gui、procyon | 0x08.6 |
| .NET 程序集 | 收集 bin 或发布目录，确认目标框架版本 | dnSpy、csc | 0x08.4 |
| JavaScript bundle | Burp 站点树、Wayback、`.js` 与 `.map` 文件 | JS Miner、prettier、反混淆工具 | 0x09 |
| 依赖清单 | `package.json`、lockfile、`requirements.txt`、`Cargo.lock` | yarn/npm/pnpm audit、safety、cargo audit | 0x08 |

语言覆盖决定工具选择：Semgrep 的 GA/Beta/Experimental 语言表见 5.1.2；CodeQL 建库前先对照支持语言列表<sup>[18]</sup>；Insider 只覆盖 Java/Kotlin/Swift/.NET/C#/JavaScript 等有限语言<sup>[26]</sup>。前端产物的发现步骤（Burp 站点树与 WaybackURLs）在 9.1 展开。

## 2.2 前置条件与限制

- **授权与执行边界**：只审查自有或明确授权的代码；扫描器可能执行构建或安装脚本（例如编译型语言建库、`npm install`），不要在存放敏感凭据的生产环境直接运行，优先放进隔离环境（基于机制推导）。
- **运行环境**：本文工具链使用 `brew`、`npm`、`pip`、`cargo` 与 Docker；CodeQL 下载示例是 osx64 bundle，SonarQube 以 Docker 运行，Snyk、Insider 走 npm 或 release 包，需按目标平台准备。
- **许可与代码外发**：CodeQL 用于私有或商业分析前要审阅当前条款；Snyk 的 `snyk code test` 会上传代码；Naxus、DeepSource 属于云端服务；用 LLM 辅助反混淆时，代码会被发送到模型服务，需先确认数据政策（最后一条基于机制推导）。
- **版本固定**：SonarQube 示例用 `sonarqube:latest`，Insider 固定在 2.1.0，CodeQL bundle 示例固定在 2.14.3/osx64；这些都是示例，不代表当前版本或适用平台。
- **覆盖边界**：Semgrep 社区版不跨文件追踪；taint 规则只覆盖直接与函数内流；vvaharness 输出是 triage 候选而非确认漏洞；反混淆可能无法完全还原。
- **维护状态**：Insider 被描述为「looks unmaintained」，Pyt 直接标注 Unmaintained；使用前应确认最后发布与提交时间。
- **结果判读**：工具命中的是候选，不是结论；必须回到可达性、真实校验与信任边界上人工验证（基于机制推导）。

# 0x03 C/C++ 手工审计要点

人工审查 C/C++ 时，优先找那些单独看安全、输出被后续控制流复用时才变得可利用的 API 与模式<sup>[1][2]</sup>。下面四类是本节的检查清单。

## 3.1 非重入 libc 返回缓冲区击穿安全校验

### 3.1.1 机制

一些遗留的网络/字符串 helper 返回指向**静态内部存储**的指针。典型例子是 `inet_ntoa()`：把返回的指针存下来，再调用一次，第二次调用通常会覆盖同一块缓冲区。

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

这类代码会静默击穿 **allowlist / 相等比较**，因为两个指针可能指向同一个最终字符串。

### 3.1.2 怎么用

审查时，凡是返回指针被以下方式使用，就把对应 API 列为可疑：

- 存下来留待后续比较
- 跨分支复用
- 用于策略判断，例如 SSRF 防护或主机 allowlist

优先改用把结果写入调用方提供缓冲区的 API：`inet_ntop`、`snprintf`、带固定边界的显式拷贝。

### 3.1.3 条件与失败场景

- 两个指针可能指向同一块最终字符串，`strcmp` 比较的是同一个缓冲区；具体哪次调用后写、是否受求值顺序或编译器优化影响，取决于实现（基于机制推导）。
- 如果返回值在两次调用之间被拷贝到独立缓冲区，比较才有意义；审查时要确认拷贝发生在第二次调用之前（基于机制推导）。
- 本节未给出受影响平台或 libc 版本；结论按 API 的静态缓冲区语义成立，落地时按目标平台核对。

## 3.2 校验过的输入在 system() / shell-out 中复用

### 3.2.1 机制

常见审查失误是先用解析器校验输入，随后又把**原始字符串**拼进 shell 命令：

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

解析数据**不会**让原始字符串变安全。执行流到达 `system()`、`popen()`、`execl("/bin/sh", ...)` 或类似 shell-backed helper 时，原输入中的元字符仍可能构成**命令注入 / RCE**。

### 3.2.2 怎么用

审查时检查以下序列：

1. 输入被解析或规范化成结构化对象。
2. 用解析后的形式做安全决策。
3. 原始字符串随后被传给 shell。

更安全的模式：

- 完全避免 shell
- 用 `execve()`/`posix_spawn()` 加固定 argv 数组
- 从校验后的规范形式重新构造执行参数，而不是使用原始输入

确认 sink 后的 payload 行为可参见 [命令注入](../../User%20input/Reflected%20Values/Command%20Injection/README.md)。

### 3.2.3 条件与失败场景

- 示例用 `inet_aton` 校验，字符集已被限制；是否可利用取决于真实校验器能否排除 shell 元字符，不能只凭这段代码断定可利用（基于机制推导）。
- 本节未给出真实案例、CVE 或 Windows 变体。
- 如果解析后只使用结构体字段，执行参数又从规范形式重新构造，上述序列不成立；审查时要看第三步到底传了哪个变量。

## 3.3 用户可控注册表/配置源影响内核控制流

### 3.3.1 机制

在 Windows 驱动代码中，**用户选择的注册表路径**或类似配置源不应直接影响特权控制流。审查以下模式：

- `WdfRequestRetrieveInputBuffer` 或 IOCTL 输入提供注册表路径
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` 直接把结果写进栈/局部变量
- 查询到的值用于选择回调、操作模式或其他安全敏感分支

如果攻击者控制了键路径，他们往往不仅控制数据，还能控制**值类型、大小以及存在/不存在的语义**。这可以把「读配置并选择回调」的流程变成**可靠的 DoS**，有时还能变成**内核代码执行原语**。

### 3.3.2 怎么用

审查时关注以下红旗：

- 接受来自用户态的绝对注册表路径
- 没有可信 hive/key 的 allowlist
- 在拷贝进整数或结构体前没有严格的类型/长度校验
- 注册表派生值存为全局变量，之后被用作函数指针、分派选择器或能力标志

### 3.3.3 条件与失败场景

- 结论使用 often/sometimes 一类措辞，未给出具体 CVE、驱动名或 Windows 版本；按红旗逐条核实，不能仅凭模式匹配判定漏洞。
- 注册表值若只用于日志或非安全分支，风险下降；重点是那些影响回调、分派或权限判断的全局值（基于机制推导）。

## 3.4 Windows 路径处理陷阱

### 3.4.1 机制

Windows 用户态审查应显式检查<sup>[1][2]</sup>：

- `CreateProcess*` 调用点与服务定义中的**未加引号路径**问题
- ANSI/Wide 字符不匹配，导致 Unicode 字符在路径规范化过程中变形
- **WorstFit / Best-Fit** 一类问题：ANSI API 把 Unicode 重新解释为分隔符或穿越原语<sup>[3]</sup>

这些问题在路径先以宽字符形式通过校验、随后又被 ANSI API 或命令行拼接消费时尤其相关。

### 3.4.2 怎么用

把路径从输入到消费的每一次形态转换列出来，逐点检查：

| 检查点 | 关注点 |
|---|---|
| `CreateProcess*` / 服务定义 | 路径是否带引号；可执行文件与参数是否可被空格拆开 |
| Wide → ANSI 转换 | 转换发生在校验前还是校验后；是否有字符被重解释 |
| Best-Fit / WorstFit 映射 | Unicode 是否被映射成分隔符、点或穿越序列 |
| 命令行拼接 | 最终传给 ANSI API 的字符串是否与校验时的宽字符形式一致 |

### 3.4.3 条件与失败场景

- 本节未给出受影响 Windows 版本或可复现路径样例；[1][2][3] 提供背景与案例方向。
- 只检查宽字符校验会漏掉后续 ANSI 消费，只检查 ANSI 又会漏掉前面的宽字符路径；两边必须成对核对（基于机制推导）。

# 0x04 Agentic SAST 流水线

## 4.1 分阶段 AI 辅助审查

### 4.1.1 机制

现代 AI 辅助代码审查更适合做成**分阶段流水线**，而不是一次性 `scan this repo` 提示。以 VVAH（Visa Vulnerability Agentic Harness）一类工具为代表的实践是：先威胁建模，再按视角分轮审查，用确定性门禁过滤发现，最后做对抗性验证并输出可被平台消费的报告<sup>[4][5]</sup>。

Project Glasswing 一类大型防御计划也说明前沿模型在漏洞发现中的使用在增加<sup>[6]</sup>；但模型输出仍需基于证据的人工验证才能进入修复（源作者的判断，Glasswing 页面未直接表述）。

### 4.1.2 怎么用

1. **先做威胁建模**：在深入审查前，盘点入口点、资产、信任边界、API 边界、授权路径、污点候选与可达组件。条件允许时，用 CMDB、已知 CVE 或控制项数据补充，让模型优先关注现实攻击路径，而不是孤立的代码异味。
2. **按视角拆分审查**：分别运行访问控制、业务逻辑、密码学、反序列化、IaC、批处理/ETL 或语言特定 sink 的审查轮次，不要只信任一次通用审查。
3. **要求确定性门禁**：只有通过证据完整性、多数投票或重复独立审查等策略检查的发现，才允许提升为候选。
4. **增加对抗性验证**：强制第二轮尝试证明信任边界穿越与可利用性，包括攻击者可控输入、source 到 sink 的可达性、缺失授权、越过的权限边界以及现实影响。
5. **报告利用链，而不只是单点缺陷**：对相关发现去重，映射到 **CWE/CVSS**，并输出 **SARIF**，以便代码扫描与漏洞管理平台消费。

这种流程通常产生更少但**信号更强**的 triage 候选，适合瓶颈在分析师分诊时间、而不是原始发现数量的大仓库。

确定性逐文件覆盖、移动端入口 taskflow、内核模式审计与证据门禁等做法见 AI 辅助源码审查与漏洞验证（待建）。

### 4.1.3 条件与失败场景

- 流水线本身不保证召回率：未给出基准、召回率数据、模型名称与版本、成本与时延。
- 分阶段审查依赖威胁建模的质量；入口点或信任边界漏项时，后续轮次只会围绕错误范围展开（基于机制推导）。
- 输出是 triage 候选，不是确认漏洞；必须人工复核可达性与影响。

## 4.2 vvaharness 快速上手

### 4.2.1 机制

`vvaharness` 是 VVAH 的命令行入口：先建 Python 虚拟环境并从当前目录安装，随后用 `doctor` 检查环境、用 `estimate` 估算目标、用 `scan` 执行扫描。

### 4.2.2 怎么用

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

运行细节：

- `vvaharness scan --resume` 在中断后跳过已完成的检查点。
- 每个目标的输出写在 `<target>/security-scan/` 下，包括 Markdown 报告、`*.sarif` 与 `*_errors.jsonl`。
- 结果应当作 **triage 候选**，不是确认漏洞：这类流水线最擅长给人工审查排优先级，而不是代替人工审查。

### 4.2.3 条件与失败场景

- 未给出 vvaharness 版本、依赖前提、模型配置、成本与时延。
- `--application-id 12345` 是示例值；实际使用时需要目标系统中有效的应用标识（基于机制推导）。
- 输出目录结构以目标路径为根；扫描前确认 `<target>` 在授权范围内，且产物不会落到公开目录。

## 4.3 Naxus AI-Gents

### 4.3.1 机制

Naxus AI-Gents 是 AI 辅助 PR 审查服务，只给出一句结论：有免费包可以审查 PR（原站说法；2026-12-10 核：naxusai.com 已 308 重定向至 axcalon.com，原说法无法在现站核实）<sup>[7]</sup>。

### 4.3.2 怎么用

Naxus 只提供官网入口，没有包名、安装命令或接入文档；使用前需在官网确认功能边界。

### 4.3.3 条件与失败场景

- 只有营销页链接与一句结论，没有文档、版本、价格或数据处理条款。
- 代码会提交给第三方服务；接入前确认代码外发范围与保留策略（基于机制推导）。

# 0x05 Semgrep

## 5.1 Semgrep

### 5.1.1 机制

Semgrep 是**开源**静态分析工具<sup>[8]</sup>，按语言规则匹配代码；taint mode 用于追踪不可信输入（source）到危险调用（sink）的数据流。社区版（CE）不跨文件追踪，这一点直接影响规则结果的判读。

### 5.1.2 怎么用

Semgrep 的用法分三步：先确认目标语言是否在支持列表内，再安装并运行基线扫描，最后按项目特有的 source/sink 写定向污点规则。

#### 支持语言

| 类别 | 语言 |
|---|---|
| GA | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Beta | Kotlin · Rust |
| Experimental | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp |

该表未标注版本或日期，GA/Beta/Experimental 的划分可能随版本变化。

#### 快速上手

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

安装说明见官方 Quickstart<sup>[9]</sup>（代码注释里的 GitHub 锚点 #option-1-getting-started-from-the-cli 已失效）。也可以使用 Semgrep 的 VS Code 扩展，在编辑器内查看结果<sup>[10]</sup>。

#### 定向污点规则

通用扫描漏掉应用特定的 source 或 sink 时，可以写本地污点规则，测试可疑的 source→sink 路径。例如 Flask 的查询参数受攻击者控制，而 `os.system()` 会通过 shell 执行命令；下面的规则用于发现从 `request.args.get()` 进入该 sink 的直接流与函数内流<sup>[11][12][13]</sup>。Flask 请求入口的框架侧测试可参见 [Flask](../../Application%20Frameworks%20%26%20Stacks/Flask/README.md)。

保存为 `flask-shell.yml`：

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

运行 `semgrep scan --config flask-shell.yml /path/to/repo`。把两个 pattern 换成目标应用真实的输入与执行 API，然后逐条检查命中是否可达、是否真有校验。Semgrep 社区版不跨文件追踪，因此干净结果不能排除经由其他文件包装函数的流；需要单独审查这些路径，或改用支持跨文件的分析器<sup>[11][14]</sup>。确认 sink 后的 payload 行为，可参见 [命令注入](../../User%20input/Reflected%20Values/Command%20Injection/README.md)。

### 5.1.3 条件与失败场景

- 安装只给出 `brew` 一种方式，未给出 Semgrep 版本、pip/Docker 安装与规则测试方法。
- `--config auto` 会使用远端规则集，但其联网行为、规则来源与是否上报未说明；在隔离环境使用前先核实（基于机制推导）。
- 社区版不跨文件；规则的 `pattern-sources` 与 `pattern-sinks` 只覆盖直接流与函数内流，包装函数、跨文件调用和多层间接流都可能漏报。
- 语言表未给出日期；C/C++ 处于 Experimental，规则覆盖与解析稳定性需按版本验证。

# 0x06 SonarQube 与 CodeQL

## 6.1 SonarQube

### 6.1.1 机制

SonarQube 有可安装的**免费版本**<sup>[15]</sup>，由 Docker 运行的平台服务与 `sonar-scanner` 命令行组成；扫描结果上传到平台，在 Web 界面查看。

### 6.1.2 怎么用

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### 6.1.3 条件与失败场景

- 示例使用 `sonarqube:latest`，未固定版本；首次登录的 `admin:admin` 或 `admin:sonar` 默认口令是否仍适用取决于版本，需核实，登录后应立即改密（基于机制推导）。
- 未给出 SonarQube 版本、内存要求、数据持久化方式与 scanner 的 CI 用法。
- `sonar-scanner` 只演示 `brew` 安装；其他平台需按官方文档准备。
- 扫描结果上传到本地 `http://localhost:9000`；如果平台暴露在非回环地址，token 与源码会随网络暴露（基于机制推导）。

## 6.2 CodeQL

### 6.2.1 机制

CodeQL CLI 可用于研究与开源用途；用于私有或商业分析前，应审阅当前 GitHub CodeQL 条款。现有资料只给出「review the current GitHub CodeQL terms」一句，没有链接；补充条款原文入口<sup>[69]</sup>。

CodeQL 的工作方式是先 prepare database（生成代码树），再对数据库运行查询并输出 SARIF。

### 6.2.2 怎么用

CodeQL 的用法分三步：安装 CLI、按语言建库、对数据库运行查询并查看 SARIF 结果。

#### 安装

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

下载入口是 CodeQL Action 的 releases 页面<sup>[16]</sup>。上面的下载地址中，`v2.14.3` 与 `osx64` 只是原文示例，不代表当前版本或适用平台<sup>[17]</sup>；其他平台需从 releases 页面选择对应包。

#### 建库

> **提示**：第一步是准备数据库（生成代码树），后续查询都在这棵树上运行。

- 可以让 CodeQL 自动识别仓库语言并建库：

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> **注意**：指定或自动识别出多于一种语言时，这一步可能报错。改用下面的选项。

- 也可以**手动指定仓库和语言**（语言列表见参考文档<sup>[18]</sup>）：

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- 如果仓库使用**多于一种语言**，也可以为每种语言各建一个 DB，逐个指明语言：

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- 还可以让 CodeQL **自动识别所有语言**，并为每种语言建一个 DB；这需要提供 `GITHUB_TOKEN`：

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

原文此处建库路径为 `/tmp/codeql_db`，而下一行注释写 `/path/repo/codeql_db/*`，两处路径不一致；此处照原样保留。

#### 分析

> **提示**：建库完成后，才进入代码分析阶段。

如果选择了多种语言，CodeQL 会在指定路径下为每种语言各建一个数据库。

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

批量处理多个数据库的脚本：

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

结果可以在 sarif-web-component 中可视化<sup>[19]</sup>，或使用 VS Code 的 SARIF viewer 扩展<sup>[20]</sup>。

也可以使用 VS Code 的 CodeQL 扩展在编辑器内查看结果<sup>[21]</sup>：仍需手动建库，之后可以选中任意文件并右键，选择 `CodeQL: Run Queries in Selected Files`。

### 6.2.3 条件与失败场景

- 使用私有或商业分析前，必须按参考资料 [69] 核对当前条款。
- 下载示例固定为 2.14.3/osx64；其他平台、当前版本与校验和均需从 releases 页面确认。
- 编译型语言的建库需要能复现构建，未给出具体 build 命令；无法构建时会得到不完整数据库。
- `GITHUB_TOKEN` 的权限范围、自动语言识别的行为与限额，未说明；不要在共享环境使用高权限 token（基于机制推导）。
- 建库示例的 `/tmp/codeql_db` 与注释 `/path/repo/codeql_db/*` 不一致，脚本化时以实际 `--source-root` 与输出路径为准。

# 0x07 Snyk、Insider 与 DeepSource

## 7.1 Snyk

### 7.1.1 机制

Snyk 有可安装的**免费版本**。Snyk Code 用 `snyk code test` 扫代码，`snyk test` 则扫描依赖<sup>[22][23][24]</sup>。

### 7.1.2 快速上手

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

也可以使用 Snyk 的 VS Code 扩展查看结果<sup>[25]</sup>。

### 7.1.3 条件与失败场景

- `snyk code test` 会**上传代码**，且需要在 `Settings > Snyk Code` 中启用（源注释；默认 SaaS 分析，Snyk Code Local Engine 可无上传部署）。
- 未给出 Snyk 版本、CI 中的 `SNYK_TOKEN`、severity 阈值、退出码与上传数据的保留策略。
- `snyk test [--all-projects]` 与 `snyk code test` 的扫描对象不同，判读结果时不要混用。

## 7.2 Insider

### 7.2.1 机制

Insider 是**开源**工具，但看起来**无人维护**<sup>[26]</sup>。支持语言：Java（Maven 与 Android）、Kotlin（Android）、Swift（iOS）、.NET Full Framework、C#、JavaScript（Node.js）。

### 7.2.2 快速上手

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

上面的 release 包是 2.1.0 的 linux_x86_64 示例<sup>[27]</sup>，使用前应确认架构与版本。

### 7.2.3 条件与失败场景

- 「无人维护」是主观判断，未给出最后提交与发布时间；使用前应自行核对维护状态。
- 只演示 `--tech javascript`，未列出 `--tech` 的完整取值；其他语言需对照支持表与工具帮助确认。
- 未给出校验和、其他平台包、输出判读与依赖要求。

## 7.3 DeepSource

### 7.3.1 机制

DeepSource 对**公开仓库免费**<sup>[28]</sup>。

### 7.3.2 怎么用

DeepSource 只给出定价页入口，没有接入方式或扫描命令；实际使用需按官方文档接入（基于现有信息的限制）。

### 7.3.3 条件与失败场景

- 只有营销页链接与一句结论，没有私有库限制、支持语言、规则集或 CI 集成说明。
- 「公开仓库免费」的具体额度与条款可能变化，接入前核对当前定价页。

# 0x08 语言与生态专用工具

## 8.1 NodeJS

### 8.1.1 机制

Node.js 生态的审查分两路：依赖审计（yarn/npm/pnpm 的 audit 子命令、RetireJS）与代码 SAST（nodejsscan）。nodejsscan 是基于 libsast 与 semgrep 的 Node.js 静态安全扫描器<sup>[29][30][8]</sup>；RetireJS 用于检测带已知漏洞的 JS 库版本<sup>[31]</sup>。

### 8.1.2 怎么用

`yarn` 与 `npm`：

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

`pnpm`：

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

nodejsscan：

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

RetireJS：

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

应用侧的框架测试可参见 [NodeJS Express](../../Application%20Frameworks%20%26%20Stacks/NodeJS%20Express/README.md)。

### 8.1.3 条件与失败场景

- yarn 的「lower versions」与「2+ versions」没有给出具体版本分界；按目标 yarn 版本选择 `yarn audit` 或 `yarn npm audit`。
- nodejsscan 使用 `latest` 标签，未固定版本；扫描方式是上传 zip，代码会进入容器。
- RetireJS 的忽略配置、输出格式与 CI 集成未给出。
- audit 类命令只覆盖依赖，不覆盖业务代码里的注入或授权缺陷；要与 nodejsscan、人工审查配合。

## 8.2 Electron

### 8.2.1 机制

electronegativity 用于发现 Electron 应用中的配置错误与安全反模式<sup>[32]</sup>。

### 8.2.2 怎么用

electronegativity 只给出仓库入口，没有安装命令或运行方式。

### 8.2.3 条件与失败场景

- 未给出安装、用法、检查项清单、版本与 CI 集成。
- 只覆盖 Electron 配置与反模式，不替代对业务代码的审查。

## 8.3 Python

### 8.3.1 机制

Bandit 逐文件构建 AST，并对 AST 节点运行插件，找出 Python 代码中的常见安全问题<sup>[33]</sup>。safety 检查 Python 依赖中的已知漏洞并给出修复建议，可在开发机、CI/CD 与生产环境运行<sup>[34]</sup>。Pyt 已标注 Unmaintained<sup>[35]</sup>。

### 8.3.2 怎么用

Bandit：

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

safety：

```bash
# Install
pip install safety
# Run
safety check
```

Pyt 已标注 Unmaintained，不再推荐新项目使用。

### 8.3.3 条件与失败场景

- 未标注各工具版本；`safety check` 在不同版本中的子命令可能不同，需按目标版本核对（基于现有信息的提示）。
- Bandit 只看 Python 代码模式，不解析依赖；依赖侧由 safety 覆盖。
- Pyt 无人维护；即便沿用，也要预期规则与 Python 版本支持滞后。

## 8.4 .NET

### 8.4.1 机制

dnSpy 的仓库地址与 .NET 编译示例见下<sup>[36]</sup>。

dnSpy 是反编译/调试器，不是 SAST 工具；`csc.exe` 示例只说明如何编译测试代码。

### 8.4.2 怎么用

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

### 8.4.3 条件与失败场景

- 没有给出 .NET 专用 SAST/SCA 工具，也没有 dnSpy 的安装、版本或反编译流程。
- `csc.exe` 路径对应 .NET Framework 4.0 的 64 位目录；其他框架版本需调整路径（基于机制推导）。
- 反编译只能得到可读代码，不等于完成安全审查；仍需按 0x03 与 0x0A 的方法检查。

## 8.5 Rust

### 8.5.1 机制

cargo-audit 用于检查 Rust 依赖中的已知漏洞。unsafe 代码审查与可复现的 Miri 检查见 Rust Basics（待建）。

### 8.5.2 怎么用

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

### 8.5.3 条件与失败场景

- 未给出 cargo-audit 版本、Advisory DB 来源与 CI 集成方式。
- `cargo audit fetch` 只更新 Advisory Database；离线环境需要预先同步。
- cargo-audit 只覆盖依赖，不覆盖 unsafe 代码或业务逻辑缺陷；unsafe 审查见 Rust Basics（待建）。

## 8.6 Java

### 8.6.1 机制

JD-Gui 的仓库地址与 Java 编译、打包、反编译命令见下<sup>[37]</sup>；JD-Gui 用于查看 class/jar 的反编译结果，procyon 在任务表中用于批量反编译。

### 8.6.2 怎么用

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

常用任务：

| 任务 | 命令 |
|---|---|
| 执行 Jar | `java -jar [jar]` |
| 解压 Jar | `unzip -d [output directory] [jar]` |
| 创建 Jar | `jar -cmf META-INF/MANIFEST.MF [output jar] *` |
| Base64 SHA256 | 使用下方命令 |
| 移除签名 | `rm META-INF/*.SF META-INF/*.RSA META-INF/*.DSA` |
| 从 Jar 删除 | `zip -d [jar] [file to remove]` |
| 反编译 class | `procyon -o . [path to class]` |
| 反编译 Jar | `procyon -jar [jar] -o [output directory]` |
| 编译 class | `javac [path to .java file]` |

Base64 SHA256：

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

原文表格的移除签名行写作 `rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA`，其中 `_` 是通配符转写残留，此处按通配符还原为 `*.SF`、`*.RSA`、`*.DSA`；其余 `\[jar]` 一类转义残留也已按正常字符还原。

### 8.6.3 条件与失败场景

- 未给出 JD-Gui、procyon 的安装方式、版本或反编译流程说明。
- 示例 `javac -source 1.8 -target 1.8` 面向 Java 8；更高版本需要调整 source/target（基于机制推导）。
- 仅移除 jar 签名不等于安全审查；签名校验、清单内容与依赖仍需单独检查。
- 未给出 Windows 变体命令；路径与 jar 工具链按目标平台调整。

## 8.7 Go

### 8.7.1 机制

gosec 是 Go 代码的静态安全检查工具<sup>[38]</sup>。

### 8.7.2 怎么用

```bash
https://github.com/securego/gosec
```

### 8.7.3 条件与失败场景

- 只有仓库裸地址，没有安装、运行方式、规则说明或 CI 集成。
- 使用前需按仓库文档确认当前命令与规则集；不要假定与旧版本一致（基于现有信息的提示）。

## 8.8 PHP 与 WordPress

### 8.8.1 机制

Psalm 与 PHPStan 是 PHP 静态分析工具，介绍文章发表在 php magazine<sup>[39][40]</sup>。WordPress 插件安全检查器由 Plugin Vulnerabilities 提供<sup>[41]</sup>。

### 8.8.2 怎么用

- Psalm：见介绍文章<sup>[39]</sup>。
- PHPStan：见介绍文章<sup>[40]</sup>。
- WordPress 插件：使用 Plugin Vulnerabilities 的 Plugin Security Checker<sup>[41]</sup>；插件与主题的通用审计面见 [WordPress](../../CMS,%20SaaS%20%26%20Managed%20Platforms/WordPress/README.md)。

### 8.8.3 条件与失败场景

- Psalm/PHPStan 的两个链接都是 2018/2020 年的二手介绍，不是官方文档；未给出 composer 安装、配置级别、版本与 CI 用法。
- 插件安全检查器只给链接，未说明上传方式、覆盖范围或误报情况；上传插件代码前确认数据政策（基于机制推导）。

## 8.9 Solidity

### 8.9.1 机制

solium 是 npm 上的 Solidity 静态分析包<sup>[42]</sup>。

### 8.9.2 怎么用

solium 只给出 npm 包入口，没有安装或运行命令。

### 8.9.3 条件与失败场景

- 未给出维护状态、安装与用法、规则说明，也未提替代工具。
- 智能合约审计通常还需要人工审查与经济模型分析；单一 linter 不足以覆盖（基于机制推导）。

# 0x09 JavaScript 发现、美化与反混淆

## 9.1 Discovery（资产发现）

### 9.1.1 机制

前端审查从发现 JavaScript 资产开始：站点爬取能得到当前页面加载的脚本，历史 URL 集合能补出已下线或未链接的脚本。

### 9.1.2 怎么用

1. Burp：
   - Spider and discover content
   - Sitemap > filter
   - Sitemap > right-click domain > Engagement tools > Find scripts
2. WaybackURLs<sup>[44]</sup>：
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### 9.1.3 条件与失败场景

- Burp 的爬虫只覆盖被链接或被触发的资源；SPA、动态加载与打包器入口可能漏掉（基于机制推导）。
- WaybackURLs 返回的是历史 URL，可能包含已删除资源；需要逐个确认当前是否可访问。
- source map 的查找不在此步，见 9.3。

## 9.2 Unminimize / Beautify / Prettify

### 9.2.1 机制

压缩后的 JavaScript 变量名与结构被压缩，直接阅读成本高；美化器把代码重新缩进、换行，恢复可读结构，但不改变语义。

### 9.2.2 怎么用

- Prettier Playground<sup>[45]</sup>
- Beautifier.io<sup>[46]</sup>
- OlaJS JavaScript Prettifier（存档）<sup>[47]</sup>
- 另见 9.3 中提到的工具。

### 9.2.3 条件与失败场景

- 在线美化器会把代码上传到第三方；敏感代码应在本地工具或隔离环境中处理（基于机制推导）。
- 未给出各工具的版本；美化不还原变量名、不删除混淆逻辑，后续仍需反混淆或动态分析。

## 9.3 Deobfuscate / Unpack

### 9.3.1 机制

**注意**：可能无法完全反混淆<sup>[43]</sup>。

打包器（webpack 等）与混淆器会把模块包装进运行时，变量名与字符串被替换。反混淆的目标是恢复模块结构、字符串与可读控制流，优先使用已暴露的 `.map` 文件。

### 9.3.2 怎么用

1. 查找并使用 `.map` 文件：
   - 如果 `.map` 文件暴露，可以直接用来反混淆。
   - 通常 `foo.js.map` 对应 `foo.js`，可手动查找。
   - 用 JS Miner 查找<sup>[48]</sup>。
   - 确保执行了主动扫描。
   - 阅读 JS Miner 的 Tips/Notes<sup>[49]</sup>。
   - 如果找到 `.map`，用 Maximize 反混淆<sup>[50]</sup>。
   - 关于 webpack chunk 结构、runtime 注入、React/Vue/Angular 内部实现与 DevTools 工作流，参见 webpack 逆向笔记与相关 JavaScript 研究 gist<sup>[51][52]</sup>。
2. 没有 `.map` 文件时，尝试 JSnice：
   - 参考：JSNice 与 npm 包<sup>[53][54]</sup>。
   - 提示：
     - 使用 jsnice.org 时，点击「Nicify JavaScript」按钮旁的选项，取消勾选「Infer types」，减少注释对代码的干扰。
     - 不要在脚本前留空行，否则可能影响反混淆结果，得到不准确的内容。
3. 更现代的 JSNice 替代品：
   - wakaru<sup>[55]</sup>：JavaScript 反编译器、解包器与反压缩工具；面向现代前端，从打包并转译后的源码恢复原始代码。
   - webcrack<sup>[56]</sup>：反混淆 obfuscator.io、反压缩并解包打包后的 JavaScript。
   - humanify<sup>[57]</sup>：用 LLM 反压缩 JavaScript；模型建议变量与函数名，Babel 负责保持等价代码的结构变换。背景见 The Junkland 的博客<sup>[58]</sup>。
4. 使用 `console.log()`：
   - 找到末尾的返回值，改成 `console.log(<packerReturnVariable>);`，让反混淆后的 JavaScript 被打印而不是被执行。
   - 把修改后（仍然混淆）的 JS 粘贴到 jsconsole<sup>[59]</sup>，在控制台查看反混淆输出。
   - 最后把反混淆输出粘贴到 Prettier Playground<sup>[45]</sup> 美化，便于分析。
   - **注意**：如果看到的仍是打包（但内容不同）的 JS，可能是递归打包，重复上述过程。

### 9.3.3 条件与失败场景

- 可能无法完全反混淆；字符串加密、控制流平坦化与运行时求值都可能残留。
- 递归打包需要多轮处理；每轮都要确认输出是否已从打包器外壳中脱出。
- JSnice 的空行提示属于经验规则，未给出原理与版本条件。
- 在 jsconsole 或本地浏览器执行不可信 JS 前，使用隔离环境；混淆代码可能包含反调试、环境探测或恶意逻辑（基于机制推导）。
- humanify 使用 LLM，代码会被发送到模型服务；敏感代码需先评估数据外发政策（基于机制推导）。

## 9.4 辅助工具

### 9.4.1 机制

除美化与解包外，前端审查还会用到 DOM 动态分析、解码工具与轻量静态检查工具。

### 9.4.2 怎么用

- Burp DOM Invader：DOM 相关漏洞的动态分析工具<sup>[60]</sup>。
- 动态分析走查：DAST JavaScript Dynamic Analysis 视频<sup>[61]</sup>。
- Angular 专项审查背景：nVisium 的「Angular for Pentesters」第 1、2 部分（存档）<sup>[62][63]</sup>；本地 Angular 文档见 [Angular](../../Application%20Frameworks%20%26%20Stacks/Angular/README.md)。
- CyberChef：用于解码、解压与转换捕获的 bundle 数据<sup>[64]</sup>。
- JSHint：轻量 JavaScript 质量/静态检查<sup>[65][66]</sup>。

### 9.4.3 条件与失败场景

- 未给出这些工具的使用步骤与版本；DOM Invader、DAST 视频与 Angular 存档只作为入口。
- JSHint 面向代码质量，不是安全 SAST；不能替代污点规则或人工审查。
- 存档链接与视频可能失效；使用前确认内容与目标版本匹配。

# 0x0A 防御与工具

## A.1 检测

以下检测项由本文机制推导，未在具体代码库或产品上验证；落地时按语言、框架与版本调整。

| 观测点 | 信号 | 对应章节 |
|---|---|---|
| C/C++ 源码 | 同一路径上两次调用 `inet_ntoa()`，或返回指针被 `strcmp` 直接比较 | 3.1 |
| C/C++ 源码 | 解析/校验之后，原始字符串被传给 `system()`、`popen()` 或 `/bin/sh` | 3.2 |
| Windows 驱动 | IOCTL 或 `WdfRequestRetrieveInputBuffer` 提供的注册表路径进入 `RtlQueryRegistryValues` | 3.3 |
| Windows 用户态 | `CreateProcess*` 或服务定义中的未加引号路径；Wide 校验后交给 ANSI API | 3.4 |
| CI/代码扫描 | SAST 结果未进入门禁；依赖 audit 失败被忽略；SARIF 未接入查看器 | 0x05–0x08 |
| 前端发布 | 生产环境暴露 `.js.map`；bundle 中残留端点、密钥或内部注释 | 0x09 |
| 审查流程 | 工具命中未做可达性与真实校验复核，直接被当作漏洞 | 0x04、0x05 |

## A.2 加固

- **安全 API**：用 `inet_ntop`、`snprintf` 或带固定边界的显式拷贝替代返回静态缓冲区的 API；返回值需要跨调用保留时，先拷贝到独立缓冲区（基于机制推导）。
- **避免 shell**：用 `execve()`/`posix_spawn()` 加固定 argv；必须拼接命令时，从校验后的规范形式重新构造参数，而不是使用原始输入。
- **注册表与配置**：对用户可控的注册表路径做 hive/key allowlist；拷贝前校验类型与长度；不要把关卡值长期存为全局函数指针或分派选择器（基于机制推导）。
- **Windows 路径**：`CreateProcess*` 调用点与服务定义统一加引号；校验与消费使用一致的 A/W API；在规范化之后再做路径边界检查（基于机制推导）。
- **工具链**：固定扫描器版本，避免长期使用 `:latest`；SonarQube 首次登录后改密；CodeQL/Snyk 的 token 按最小权限发放；扫描环境与生产凭据隔离。
- **代码外发**：对 Snyk Code、云端 SAST、LLM 辅助工具的代码上传范围做评估；敏感仓库使用本地或私有部署方案（基于机制推导）。
- **前端发布**：不要把带内部端点、密钥或源码内容的 source map 发布到生产；混淆只能提高阅读成本，不能替代访问控制与密钥管理（基于机制推导）。
- **CI 门禁**：把 SARIF 与依赖 audit 结果接入代码扫描平台，按严重度与可达性设置阻断阈值；对新增发现做基线与差异审阅（基于机制推导）。

## A.3 工具

两份工具目录可作为选型起点：OWASP 社区的 Source Code Analysis Tools 与 analysis-tools-dev 的 static-analysis 索引<sup>[67][68]</sup>。两者以条目为主，收录标准与维护状态口径不一（analysis-tools 用 ⚠️ 标注超过一年未更新或已归档的仓库），选择时仍需按语言、开源/商业、CI 集成与代码外发政策核对。

| 类别 | 工具 | 说明 |
|---|---|---|
| 通用 SAST | Semgrep、SonarQube、CodeQL | 规则/污点扫描、建库分析；见 0x05、0x06 |
| 商业/托管 SAST | Snyk、DeepSource、Naxus | 代码或仓库接入云端服务；见 0x04、0x07 |
| AI 辅助审查 | VVAH / vvaharness | 分阶段流水线与 triage 输出；见 0x04 |
| 依赖/SCA | yarn/npm/pnpm audit、RetireJS、safety、cargo audit | 依赖已知漏洞；见 0x08 |
| 语言专用 | Bandit、nodejsscan、electronegativity、gosec、Psalm/PHPStan、solium | 按语言或生态选择；见 0x08 |
| 反编译 | dnSpy、JD-Gui、procyon | .NET 与 Java 产物；见 0x08 |
| 前端分析 | JS Miner、Maximize、JSNice、wakaru、webcrack、humanify、CyberChef、JSHint、DOM Invader | 发现、美化、反混淆与动态分析；见 0x09 |

## 参考资料

- [1] [Trail of Bits 博客 — Master C and C++ with our new Testing Handbook chapter](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Trail of Bits Testing Handbook — C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE — WorstFit: Unveiling Hidden Transformers in Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Visa Vulnerability Agentic Harness（VVAH）仓库](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [VVAH — Architecture](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [Anthropic — Project Glasswing](https://www.anthropic.com/glasswing)
- [7] [Naxus AI-Gents（原站；2026-12-10 核：308 重定向至 axcalon.com，原「免费审 PR」说法已无法在现站核实）](https://www.naxusai.com/)
- [8] [Semgrep 仓库](https://github.com/semgrep/semgrep)
- [9] [Semgrep — Quickstart（CLI 安装）](https://docs.semgrep.dev/getting-started/quickstart)
- [10] [Semgrep — VS Code 扩展](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep)
- [11] [Semgrep — Taint analysis overview](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [12] [Flask — Quickstart](https://flask.palletsprojects.com/en/stable/quickstart/)
- [13] [Python — os.system](https://docs.python.org/3/library/os.html#os.system)
- [14] [Semgrep — Static analysis and rule-writing glossary](https://docs.semgrep.dev/writing-rules/glossary)
- [15] [SonarQube — Downloads](https://www.sonarsource.com/products/sonarqube/downloads/)
- [16] [CodeQL Action — Releases](https://github.com/github/codeql-action/releases)
- [17] [CodeQL bundle v2.14.3 osx64 下载地址（示例）](https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz)
- [18] [GitHub Docs — Preparing your code for CodeQL analysis（含支持语言与 database create）](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/prepare-code-for-analysis#running-codeql-database-create)
- [19] [Microsoft — sarif-web-component](https://microsoft.github.io/sarif-web-component/)
- [20] [VS Code — SARIF viewer 扩展](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer)
- [21] [VS Code — CodeQL 扩展](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql)
- [22] [Snyk — Snyk Code 产品页](https://snyk.io/product/snyk-code/)
- [23] [Snyk CLI — code test](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [24] [Snyk CLI — test](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
- [25] [Snyk — VS Code 扩展](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner)
- [26] [Insider 仓库](https://github.com/insidersec/insider)
- [27] [Insider 2.1.0 linux_x86_64 release（示例）](https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz)
- [28] [DeepSource — Pricing](https://deepsource.com/pricing)
- [29] [nodejsscan 仓库](https://github.com/ajinabraham/nodejsscan)
- [30] [libsast 仓库](https://github.com/ajinabraham/libsast)
- [31] [Retire.js 仓库](https://github.com/RetireJS/retire.js)
- [32] [electronegativity 仓库](https://github.com/doyensec/electronegativity)
- [33] [Bandit 仓库](https://github.com/PyCQA/bandit)
- [34] [safety 仓库](https://github.com/pyupio/safety)
- [35] [Pyt 仓库（源标注 Unmaintained）](https://github.com/python-security/pyt)
- [36] [dnSpy 仓库](https://github.com/dnSpy/dnSpy)
- [37] [JD-Gui 仓库](https://github.com/java-decompiler/jd-gui)
- [38] [gosec 仓库](https://github.com/securego/gosec)
- [39] [Psalm 介绍（php magazine，2018）](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html)
- [40] [PHPStan Pro 介绍（php magazine，2020）](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html)
- [41] [Plugin Vulnerabilities — Plugin Security Checker](https://www.pluginvulnerabilities.com/plugin-security-checker/)（2026-12-10 核：TLS 证书与主机名不匹配，浏览器会告警；存档：https://web.archive.org/web/20251211221013/https://www.pluginvulnerabilities.com/plugin-security-checker/）
- [42] [solium（npm）](https://www.npmjs.com/package/solium)
- [43] [devalias — Deobfuscating / Unminifying Obfuscated Web App / JavaScript Code（Gist）](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app--javascript-code)
- [44] [waybackurls 仓库](https://github.com/tomnomnom/waybackurls)
- [45] [Prettier Playground](https://prettier.io/playground/)
- [46] [Beautifier.io](https://beautifier.io/)
- [47] [OlaJS JavaScript Prettifier（web.archive.org 存档；原站 2026-12-10 已 404）](https://web.archive.org/web/20250208102230/https://olajs.com/javascript-prettifier)
- [48] [Burp JS Miner](https://github.com/PortSwigger/js-miner)
- [49] [Burp JS Miner wiki — Tips/Notes](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)
- [50] [Maximize（npm）](https://www.npmjs.com/package/maximize)
- [51] [devalias — Reverse Engineering Webpack Apps（Gist）](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [52] [devalias — JavaScript 相关 Gist 搜索](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [53] [JSNice](http://jsnice.org/)
- [54] [jsnice（npm）](https://www.npmjs.com/package/jsnice)
- [55] [wakaru](https://github.com/pionxzh/wakaru)
- [56] [webcrack](https://github.com/j4k0xb/webcrack)
- [57] [humanify](https://github.com/jehna/humanify)
- [58] [The Junkland — Using LLMs to reverse JavaScript variable name minification](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
- [59] [jsconsole](https://jsconsole.com/)
- [60] [Burp DOM Invader 文档](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- [61] [YouTube — DAST: JavaScript Dynamic Analysis](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [62] [nVisium — Angular for Pentesters Part 1（web.archive.org）](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [63] [nVisium — Angular for Pentesters Part 2（web.archive.org）](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [64] [CyberChef](https://cyberchef.org/)
- [65] [JSHint](https://jshint.com/)
- [66] [jshint 仓库](https://github.com/jshint/jshint/)
- [67] [OWASP — Source Code Analysis Tools](https://community.owasp.org/Source_Code_Analysis_Tools)
- [68] [analysis-tools-dev — static-analysis](https://github.com/analysis-tools-dev/static-analysis)
- [69] [GitHub — CodeQL Terms and Conditions](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md)
