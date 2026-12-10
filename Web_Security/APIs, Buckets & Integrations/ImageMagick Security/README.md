---
attack_surface: [配置缺陷, 注入类, 协议解析差异]
impact: [远程代码执行, 权限提升, 完整性破坏, 机密性破坏, 信息泄露, 可用性破坏]
risk_level: 高
prerequisites: [不可信图像 / SVG / EPS / PS / PDF 能到达 magick 或 convert, 目标构建保留危险 coder 与 Ghostscript delegate, policy.xml 未按 allowlist 收紧]
related_techniques: [imagetragick, mvg-injection, postscript-delegate-injection, toctou-file-replacement, png-text-chunk-file-read, appimage-search-path-hijack]
difficulty: 中级
tools: [ImageMagick (magick / convert / mogrify / identify), ImageMagick Security Policy Evaluator, Ghostscript, pngcrush / exiv2, firejail / nsjail]
---

# ImageMagick Security — 图像处理链的委托执行、格式分派与策略边界

> 关联文档：[PDF 注入](../../Files/PDF%20Injection/README.md) · [文件上传](../../Files/File%20Upload/README.md) · [公式注入](../../Files/Formula%20Injection/README.md) · [竞态条件](../../User%20input/Bypasses/Race%20Condition/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

ImageMagick 是图像处理库与命令行工具，常驻在上传、缩略图、文档转换与 CI/CD 处理链上；只要不可信的图像、SVG、EPS、PS 或 PDF 能到达 `magick` / `convert`，它就是高价值目标。

一条现代攻击链可以从单张 SVG 开始：`<polyline points>` 把 `&#13;` 注入中间 MVG，`image Over` 加载 `data:image/x-eps` 把 Ghostscript 变成文件落地器，第二条 MVG 行再用 `msl:` 执行磁盘上的 MSL 脚本，最终得到任意文件写；写进 Web 根目录、cron、shell 初始化文件或 `authorized_keys` 通常即可转为 RCE 或持久化。

本文特有的名词：**coder** 是按后缀或签名接手的解码模块（如 PDF、SVG、MSL）；**delegate** 是 ImageMagick 外包给外部程序的执行路径（本文主要是 Ghostscript）；**MVG** 是光栅化 SVG 时生成的中间矢量脚本；**MSL** 是 Magick Scripting Language，`msl:` 是它的协议处理器，`<read>` / `<write>` 可读写文件，`label:@` 把文本文件渲染成图像；**policy.xml** 是按 coder / delegate 名字授权并限制资源的策略文件。

## 1.1 攻击面

ImageMagick 的职责是「把任意格式读进来、再写成任意格式」，因此一次转换会同时经过多个判定器。三个接缝：

| 接缝 | 谁在做决定 | 失败方式 |
|---|---|---|
| coder 选择 | 文件后缀、`mime.xml` 签名表、`policy.xml` 的授权规则 | 后缀、内容与策略给出不同结论，危险 coder 仍被选中 |
| delegate 执行 | `delegates.xml` 中的委托命令行与 delegate 自己的内容嗅探 | coder 被 deny 后，delegate 仍按自己的规则接收并解释字节流 |
| 文件系统副作用 | 临时文件名、输出路径、`msl:` / `label:@` 读写原语 | 转换进程身份可写 / 可读的位置被攻击者控制 |

三类接缝的失败方式互不替代：收紧 coder 不等于 delegate 不可达；delegate 不可达不等于 `label:@` 不能读文件；能读文件不等于读到的内容能回到攻击者手里。

部署面包括上传端点、缩略图 / 预览生成、文档转换服务和 CI/CD 管线。AppImage 发行版的 `AppRun` 搜索路径与高权限定时任务会额外引入本地提权与权限转换面。

## 1.2 分类依据

| 根因 | 本文落点 |
|---|---|
| 配置缺陷 | 0x03 AppImage 搜索路径；0x04 定时任务权限转换；0x0A 策略体系 |
| 注入类 | 0x04 `-authenticate` 值；0x06 SVG → MVG 行注入；0x07 Ghostscript delegate 落地 |
| 协议解析差异 | 0x05 `.pdf` 后缀选中的 coder 与 delegate 自身内容嗅探 |
| 竞态 / 时序 | 0x08 校验字节与按路径名重开之间的 TOCTOU |
| 信息泄露 | 0x09 PNG `tEXt` 的 `profile` 被当文件名读取 |

`attack_surface` 取配置缺陷、注入类、协议解析差异三项。信息泄露同时是影响维度：读到的文件必须能外带才有价值，因此列入 `impact` 而非攻击面。低权可写目录被高权 helper 或定时任务处理，是配置缺陷与注入类之间的放大条件，不是独立根因。

与经典 ImageTragick 的关系：老式载荷的目标是让 shell 元字符进入 delegate 命令行；本文的两条新链分别走「SVG → MVG 行注入 → 二阶段 MSL」与「先校验字节、后按路径名重开」的顺序缝隙。两条路可以共用同一个弱策略环境，但前提条件不共享，判定时必须分开。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

若目标处理不可信图像，先确认还有哪些危险 coder 与 delegate 可用：

```bash
magick -list policy
identify -list format | grep -E 'SVG|MSL|PS|EPS|PDF'
convert -list delegate | grep -iE 'gs|ghostscript'
find / -iname policy.xml 2>/dev/null
```

四条命令分别对应：当前生效的策略条目、SVG / MSL / PS / EPS / PDF 这五类 coder 是否可被列出、Ghostscript 委托是否存在、系统里有哪些 `policy.xml`。命令名与目标安装的主版本有关；执行前先确认 `magick`、`identify`、`convert` 是否存在。是否「危险」不由命令输出单独决定，还要看目标是否真的接收对应格式、以及 delegate 是否可达。

如果应用接受 SVG，而后端只是：

```bash
magick input.svg output.png
```

在弱策略与 Ghostscript delegate 同时存在时，这一行可能就够触发整条链。判断「够不够」看的是上面四条命令给出的可达性信号，而不是输入文件长什么样。

**不要**仅仅为了查看版本号，就在不可信的工作目录里执行 `magick`：执行本身就是危险动作，AppImage 构建下当前工作目录可能被并入搜索路径（0x03），任何一次调用也都可能触发 coder 与 delegate 解析。

## 2.2 前置条件与限制

| 链 | 成立所需 |
|---|---|
| AppImage（0x03） | 目标是 AppImage 构建且版本不高于 `7.1.1-35`；存在更高权限任务 / 服务先 `cd` 进低权可写目录再调用该 AppImage；静态确认打包形态与搜索路径 |
| 定时转换（0x04） | 定时 helper 以自身身份在低权可写上传目录执行 `mogrify -format png *.*`；受影响的 ImageMagick 构建；经 SVG / MSL 到达 PDF delegate 的路径可用 |
| PDF 路由（0x05） | 临时文件后缀为 `.pdf`；Ghostscript delegate 已启用；独立检测器与 Ghostscript 对同一字节流给出不同结论 |
| SVG → MVG（0x06） | SVG 数据进入生成的 MVG 时 LF 与 CR 未被同时归一化；`msl:` 可达；目标路径对转换进程可写 |
| Ghostscript 落地（0x07） | EPS / PS / PDF 委托可达；注入的 MVG 能加载 `data:image/x-eps`；Ghostscript 的临时文件与 `renamefile` 行为如复现环境；`msl:` 可达 |
| 延迟优化（0x08） | 应用先校验字节、之后按同一受攻击者影响的路径名重开；可写目录；`.msvg` 进入内部 MSVG 解析器；delegate 行为匹配；`msl:` 可达 |
| PNG `tEXt`（0x09） | 上传被 ImageMagick 解码并写出新图；处理后的图可下载；ImageMagick 进程能读目标文件 |

共同的入口条件是：不可信内容能到达 `magick` / `convert`，且危险 coder 与 delegate 没有被 allowlist 收紧。各章的条件不共享，任一链要单独判定。

# 0x03 AppImage 工作目录库与配置加载（CVE-2024-41817）

## 3.1 AppImage 搜索路径空条目

### 3.1.1 机制

ImageMagick 的 AppImage 发行版到 `7.1.1-35` 为止，`AppRun` wrapper 在构造搜索路径时，可能在 `LD_LIBRARY_PATH` 或 `MAGICK_CONFIGURE_PATH` 里留下空条目。空条目可能让共享库或配置文件从当前工作目录加载。该问题在 `7.1.1-36` 修复，登记为 CVE-2024-41817。<sup>[4]</sup>

公告针对 **AppImage 构建**；同版本的原生包不构成证据。<sup>[4]</sup>

### 3.1.2 怎么用

本地提权的场景是：一个更高权限的定时任务或服务，在调用受影响的 AppImage 之前，`cd` 进一个低权用户可写的目录。一个先 `cd /path/to/images` 再运行 `magick identify` 的脚本，在该目录可被该用户修改时，是一条有用的线索。

判定前确认：二进制的打包形态、wrapper 中实际生效的搜索路径、目录权限、以及高权执行确实发生。静态文件元数据与 AppImage 类型标记可用于 triage。<sup>[4]</sup><sup>[5]</sup>

### 3.1.3 条件与失败场景

- 该公告针对 AppImage 构建；同版本原生包不是证据。
- 需要「高权执行 + 低权可写工作目录」同时存在；缺高权执行或缺可写目录都断链。
- **不要**为了查版本在不可信工作目录执行 `magick`；执行本身就是危险步骤，应改用静态元数据或包信息。<sup>[4]</sup>

# 0x04 定时转换低权上传：-authenticate 注入（CVE-2020-29599）

## 4.1 定时任务与 mogrify

### 4.1.1 机制

一个定时 helper 会 `cd` 进低权可写的上传目录，然后运行 `mogrify -format png *.*`。它按该目录的内容选择文件，并以 helper 自己的身份处理——文件由低权用户决定，执行以高权身份进行。

在受影响的 ImageMagick 构建中，一个到达 PDF delegate 的 SVG / MSL 文件可以通过 MSL 设置不安全的 `-authenticate` 值；上游讨论 #2851 记录了该参数的 shell 命令注入，SVG / MSL 到达路径见 InsertScript 的分析，登记为 CVE-2020-29599。<sup>[10]</sup><sup>[12]</sup>

### 4.1.2 怎么用

命令行形态是 helper 在目录内执行 `mogrify -format png *.*`。攻击面不在通配符本身，而在被处理的文件：SVG / MSL 到达 PDF delegate 时提供的 `-authenticate` 值可能形成 shell 命令注入。

判定时要同时确认 MSL / PDF coder 策略与 delegate 配置，而不是只看命令里有没有 `*.*`。

### 4.1.3 条件与失败场景

- 确认定时任务的实际 RunAs 身份、文件所有权与可达性、ImageMagick 包与厂商补丁状态、当前生效的 MSL / PDF coder 策略、delegate 配置。
- 通配符、可写目录或版本字符串单独都不构成证据；必须与「实际的高权执行」同时成立。
- 被动枚举应检查任务定义、短 helper 脚本、包元数据与目录权限，**不处理**不可信图像。

# 0x05 .pdf 后缀路由进 PostScript 解释器

## 5.1 coder 选择与 delegate 嗅探

### 5.1.1 机制

必须分开检查两件事：ImageMagick 选中的 coder，以及 delegate 自己的内容嗅探。

当 `.pdf` 后缀把文件导入 ImageMagick 的 PDF 路径时，一个已启用的 Ghostscript delegate 仍可能收到这个文件——即使 ImageMagick 的 PS 模块已被 deny。Ghostscript 随后可以解释不以 `%PDF-` 开头的 PostScript 内容。因此，当 PDF coder 与其 delegate 仍可达时，单靠一条 PS deny 规则并不足够；应确认目标构建上生效的 `policy.xml`、`mime.xml` 与 `delegates.xml`。<sup>[8]</sup><sup>[9]</sup>

### 5.1.2 怎么用

已报告的这条上传流程里，独立的图像检测器把内容判成了 JXL，尽管攻击者控制的临时文件名以 `.pdf` 结尾。关键在字节布局：

- 类 JXL 的签名与 codestream box 以尺寸字节 `0x25` 开头，而 `0x25` 正是 `%`；
- Ghostscript 先忽略前导 NUL 字节，于是剩余的行都成了 PostScript 注释；
- 图像类型检查与非零尺寸检查因此都被满足，随后 `convert` 把 `.pdf` 路径交给 Ghostscript。<sup>[9]</sup>

### 5.1.3 条件与失败场景

这是**格式分歧测试**，不能读成「任何 `.pdf` 上传或任何 JXL 文件都会触发同一条链」。触发需要三个条件同时成立：检测器与转换器对同一字节流给出不同结论、临时名后缀为 `.pdf`、Ghostscript delegate 可达。缺一条就断链。<sup>[9]</sup>

解释器侧的 Ghostscript 沙箱与 CVE 演进见 [PDF 注入](../../Files/PDF%20Injection/README.md) 的 0x07 节；同题的简版见 [公式注入](../../Files/Formula%20Injection/README.md) 的 0x03 节。两处聚焦解释器侧，本节聚焦 coder 与 delegate 的分工。

# 0x06 SVG → MVG 行注入 → msl: 执行

## 6.1 从 SVG 到 MVG

### 6.1.1 机制

ImageMagick 光栅化 SVG 时，会先产出一段中间 **MVG** 脚本。如果攻击者控制的 SVG 数据进入这段生成的 MVG 时，LF 与 CR 没有被同时归一化，一个 XML 编码的回车 `&#13;` 就会变成 MVG 里的一行新语句。<sup>[2]</sup>

实际可用的注入点是 `<polyline points="...">`：points 字符串几乎被原样抄进 MVG，因此这个属性是实用的注入点。<sup>[2]</sup>

最有用的原语是 `image Over X,Y W,H 'URL'`。它不只加载远程 HTTP 资源，还能触发内部 coder 与协议处理器，例如 `data:` 与 `msl:`。<sup>[2]</sup>

若 `msl:` 可达，攻击者就能从磁盘执行 **Magick Scripting Language**，把注入升级为任意文件写。<sup>[2]</sup>

与更早的 ImageTragick 载荷不同：这条链不直接尝试把 shell 元字符塞进 delegate 命令，而是滥用 **MVG 行注入**，再转向**第二阶段 MSL 脚本**。<sup>[2]</sup>

### 6.1.2 怎么用

`<polyline points>` 注入：

```xml
<polyline points="0,0 50,50&#13;image Over 0,0 1,1 'msl:/tmp/payload.msl'&#13;100,0"/>
```

一个 SVG 属性就此变成攻击者可控的 MVG 命令。

`image Over` 原语：

```text
image Over X,Y W,H 'URL'
```

二阶段 MSL（写文件）：

```xml
<image>
  <read filename="xc:red[10x10]"/>
  <write filename="png:/var/www/html/poc.png"/>
</image>
```

### 6.1.3 条件与失败场景

- SVG 数据进入 MVG 时，LF 与 CR 必须没有被同时归一化；只处理其中一种换行时，`&#13;` 才能成为新行。
- `msl:` 必须可达；被策略 deny 时，注入只能做到加载其他允许的 URL。
- `<write>` 目标路径必须对 ImageMagick 进程可写；路径不可写则写文件失败。
- 目标构建必须实际保留对应的 coder / delegate 与写权限；配置不同，链可能停在注入或加载阶段。

# 0x07 Ghostscript delegate 作为文件落地器

## 7.1 EPS / PS / PDF 委托

### 7.1.1 机制

ImageMagick 通常把 EPS / PS / PDF 的活交给 **Ghostscript delegate**。这一点对 SVG 上传同样成立，因为被注入的 MVG 可以加载一段内嵌的 `data:image/x-eps;base64,...` 载荷。<sup>[2]</sup>

在已公开的 **ImagePanick** 复现中，运行于 SAFER 之下的 Ghostscript `10.06.0` 可以被用作文件落地器：<sup>[2]</sup><sup>[3]</sup>

- `.tempfile` 创建一个可写临时文件，同时为该临时路径扩展读 / 写 / 控制的 permit 列表；
- `writestring` 写入攻击者控制的 MSL 字节；
- `renamefile` 把随机临时名改成可预测的文件名，例如 `/tmp/payload.msl`。

随后第二条被注入的 MVG 行加载 `msl:/tmp/payload.msl`，ImageMagick 执行该 MSL，产出任意文件写。写进 Web 根目录、cron 路径、shell 初始化文件或 `authorized_keys`，通常足以取得实用意义上的 RCE 或持久化。<sup>[2]</sup>

### 7.1.2 怎么用

内嵌 EPS 载荷的入口形如：

```text
data:image/x-eps;base64,...
```

落地后的第二条 MVG 行：

```text
msl:/tmp/payload.msl
```

三步操作顺序是 `.tempfile` → `writestring` → `renamefile`；写文件后需要让 MSL 路径可被下一次读取，随机临时名必须收敛成可预测名。

### 7.1.3 条件与失败场景

- EPS / PS / PDF 委托必须可达；delegate 被禁用时，内嵌 EPS 不会被交给 Ghostscript。
- 注入的 MVG 必须能加载 `data:` 形式的 EPS 载荷。
- 复现条件写明为 Ghostscript `10.06.0` 且 SAFER 开启；其他版本或配置是否同样成立需单独验证。
- `msl:` 必须可达，且目标路径可写；否则停在文件落地阶段。

更偏 Ghostscript 解释器侧的注入与沙箱绕过笔记见 [公式注入](../../Files/Formula%20Injection/README.md) 的 0x03 节 与 [PDF 注入](../../Files/PDF%20Injection/README.md) 的 0x07 节。

# 0x08 校验后 TOCTOU：延迟优化与原子替换

## 8.1 先校验字节，后重开路径

### 8.1.1 机制

第二阶段针对这样的管线：先校验上传的**字节**，之后按**临时路径名**重新打开。已报告的流程里，FastImage 检查图像并记录类型之后，`jpegoptim` 才开始运行；一个被大量 APP marker 填充的渐进式 JPEG 让优化过程足够慢，从而给一个并发的 PostScript 上传留出时间，去替换待处理的 `.msvg` 路径。<sup>[9]</sup>

替换**必须**是原子的 `rename`，不能是对已校验文件的截断。已经打开的图像解析器文件描述符继续读旧 inode，而之后 ImageMagick 按路径名打开时看到新 SVG。在该环境中，把替换文件命名为 `.msvg` 会强制 ImageMagick 走**内部 MSVG 解析器**，而不是 `librsvg`；SVG 的 `<image xlink:href="msl:/tmp/payload.msl">` 让一次内部 `ReadImage` 调用 MSL。<sup>[9]</sup>

MSL 可以用 `label:@` 读一个文本文件并渲染成输出图像。在应用最终落盘之前再做一次替换，可以让它发布一张包含此前读到的数据的图像，而不是把结果留在未知的服务器路径上。这是**校验后的文件读 / 写原语**，不是 Ghostscript 沙箱逃逸；它依赖应用在校验之后重新打开同一个受攻击者影响的路径名。<sup>[9]</sup>

### 8.1.2 怎么用

替换后的路径进入内部 MSVG parser 后，MSL 文档可以这样读文件和写输出：<sup>[9]</sup>

```xml
<image>
  <read filename="label:@/etc/passwd"/>
  <write filename="/tmp/output.png"/>
</image>
```

触发 MSL 的 SVG 引用是 `<image xlink:href="msl:/tmp/payload.msl">`；`.msvg` 后缀决定走内部 MSVG 解析器而不是 `librsvg`。<sup>[9]</sup>

操作顺序：

1. 用渐进式 JPEG 加大量 APP marker 拉长 `jpegoptim` 的优化窗口；
2. 并发上传 PostScript，把待处理的 `.msvg` 路径原子 `rename` 成新 SVG；
3. 新 SVG 的 `<image xlink:href="msl:/tmp/payload.msl">` 在按路径名重开时触发 MSL；
4. MSL 用 `label:@` 读文件并用 `<write>` 写出；
5. 在应用最终落盘前再次替换，让输出携带已读数据。

### 8.1.3 条件与失败场景

- 路径名必须受攻击者影响，且所在目录可写；不能完成 `rename` 就断链。
- 必须是原子 `rename`，截断会改变同一 inode，校验方也能看到变化。
- `.msvg` 必须进入内部 MSVG 解析器；外部 `librsvg` 不认 `msl:`；delegate 行为也需与这条链匹配。
- `msl:` 必须可达。
- 应用必须在校验后按同一路径名重开；不重开就没有缝隙。
- 这是校验后的文件读写原语，不是 Ghostscript 沙箱逃逸，不能拿 0x07 的前提代替。

上传校验与重开序列的识别见 [文件上传](../../Files/File%20Upload/README.md)；竞态窗口的构造与打点见 [竞态条件](../../User%20input/Bypasses/Race%20Condition/README.md)。两处提供通用方法，本节的链条还需要 `.msvg` 与 `msl:` 这两个图像处理特定的开关。

# 0x09 PNG tEXt profile 任意文件读（CVE-2022-44268 / CVE-2022-44267）

## 9.1 PNG 文本块与 profile

### 9.1.1 机制

PNG 可以携带 `tEXt` 一类文本块，每块一个 keyword 加一段文本。受影响的 ImageMagick 构建会把 keyword 为 `profile` 的文本块当作**文件名**：解析 PNG 时读取该文件，并把内容作为 raw profile 挂到图像上。当应用写出新图（缩放、缩略图、格式转换）时，profile 会保留在输出里。如果攻击者能下载那个输出，上传就变成了**任意文件读**，权限等同于 ImageMagick 进程。<sup>[6]</sup>

Metabase Q 针对 ImageMagick `7.1.0-49` 报告了该问题，登记为 CVE-2022-44268。<sup>[6]</sup>

同一研究还发现，`profile` 的值为 `-` 时 ImageMagick 会从标准输入读 profile，转换进程可以一直挂住（拒绝服务，CVE-2022-44267）。<sup>[6]</sup>

### 9.1.2 怎么用

前置条件：

- 上传文件被 ImageMagick 解码（`convert`、`magick`、`mogrify` 或某个绑定），并且从中写出了新图；
- 处理后的图（头像、缩略图、预览）可被下载；
- ImageMagick 进程能读目标文件。

构造 PNG 并在本地复现服务端行为：<sup>[7]</sup>

```bash
pngcrush -text a "profile" "/etc/hosts" input.png   # writes pngout.png
exiv2 -pS pngout.png                                 # the tEXt chunk is listed
convert pngout.png processed.png                     # what the vulnerable backend does
identify -verbose processed.png                      # hex blob under "Raw profile type"
python3 -c 'print(bytes.fromhex("<hex from identify>").decode("utf-8"))'
```

黑盒测试：把 `pngout.png` 上传到会缩放或转换图像的位置，下载处理后的副本，对它运行 `identify -verbose`。出现包含十六进制编码文件内容的 raw profile，即确认问题。**profile 缺失单独不能排除**该问题：后端可能走了另一条处理路径、可能读不到所选文件、也可能把元数据剥掉。<sup>[6]</sup><sup>[7]</sup>

### 9.1.3 条件与失败场景

- 三个前置条件缺一不可；能读不能取回，等于没有读。
- profile 缺失不是「不存在」的证明，只说明本次未观察到。
- `profile` 为 `-` 时是独立的 DoS 面，不需要输出可下载，也不需要读目标文件；但仍需 ImageMagick 解析该 PNG（例如缩放 / 缩略图流程）。<sup>[6]</sup>

# 0x0A 防御与工具

## A.1 检测

- **定位所有策略文件**：策略可能分散在不同 ImageMagick 安装中，彼此冲突或覆盖。用命令定位并核对实际生效的策略：<sup>[1]</sup>

```shell
$ find / -iname policy.xml
```

- **确认生效策略**：用 `identify -list policy` 查看当前进程实际加载的策略，而不是只看磁盘上「看得见的那一份」。<sup>[1]</sup>
- **核对 coder / delegate 可达性**：结合 0x02 的四条 triage 命令，确认危险 coder 与 Ghostscript delegate 是否仍可达。

## A.2 加固

### A.2.1 用 allowlist 取代 denylist

历史上 ImageMagick 策略依赖 denylist，点名 deny 某些 coder。ImageMagick `6.9.7-7` 起支持 allowlist：先 deny 全部 coder，再按需放行可信的格式。<sup>[1]</sup>

```xml
  ...
  <policy domain="coder" rights="none" pattern="*" />
  <policy domain="coder" rights="read | write" pattern="{GIF,JPEG,PNG,WEBP}" />
  ...
```

### A.2.2 pattern 区分大小写

policy 里的 pattern 是**大小写敏感**的。coder 与 module 名必须以正确的大写形式出现在策略中，否则会出现非预期的权限。<sup>[1]</sup>

### A.2.3 资源限制

配置不当的 ImageMagick 容易遭受拒绝服务攻击；在 policy 里设置显式资源上限是必要的。<sup>[1]</sup> 源未给出具体限制项与推荐数值，见策略评估器<sup>[11]</sup>与 Doyensec 政策文章<sup>[1]</sup>。

### A.2.4 最小拒绝策略与附加加固

已经提出过一份受限策略模板，重点是严格的资源上限与访问控制，可作为按应用需求裁剪的基线。<sup>[1]</sup> 源未给出完整模板；完整基线见 Doyensec 政策文章<sup>[1]</sup>。策略是否生效用 `identify -list policy` 确认，并按需用评估器细化。<sup>[1]</sup>

针对**不可信上传**，优先使用 **allowlist**。如果不需要 SVG / EPS / PS，直接显式阻断危险 coder，而不是去黑名单具体的坏载荷：<sup>[2]</sup>

```xml
<policy domain="coder" rights="none" pattern="{SVG,EPS,PS,MSL}" />
```

补充硬化：

- 不需要 EPS / PS 支持时，在 `delegates.xml` 里禁用 Ghostscript delegate。<sup>[2]</sup>
- coder 名保持大写，因为 policy 的 pattern 区分大小写。<sup>[1]</sup>
- 不可信 SVG 优先交给专用光栅化器（如 `librsvg`），而不是完整的 ImageMagick + Ghostscript。<sup>[2]</sup>
- 在沙箱中执行转换（`nsjail`、`firejail`、容器、只读文件系统、受限临时目录）。<sup>[2]</sup>

## A.3 工具

| 工具 | 用途 |
|---|---|
| ImageMagick Security Policy Evaluator（Doyensec，<sup>[11]</sup>） | 辅助设计与核查 ImageMagick 安全策略；基于大量研究，目标是让策略稳固且无可利用漏洞<sup>[1]</sup> |
| `identify -list policy` | 确认当前进程实际生效的策略 |
| `find / -iname policy.xml` | 定位策略文件，发现策略碎片化 |

策略设计与审计的进一步细节见 Doyensec 的 ImageMagick Security Policy Evaluator 文章。<sup>[1]</sup>

## 参考资料

- [1] [ImageMagick Security Policy Evaluator（Doyensec）](https://blog.doyensec.com/2023/01/10/imagemagick-security-policy-evaluator.html)
- [2] [ImagePanick: From SVG to RCE Chaining Weak Policies and Bugs in ImageMagick and Ghostscript（Deep Hacking）](https://blog.deephacking.tech/en/posts/imagepanick-from-svg-to-rce-imagemagick-ghostscript/)
- [3] [ImagePanick PoC / Docker lab（e1abrador）](https://github.com/e1abrador/ImagePanick/)
- [4] [ImageMagick AppImage search-path advisory（CVE-2024-41817，GHSA-8rxc-922v-phg8）](https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-8rxc-922v-phg8)
- [5] [AppImage format specification（draft）](https://github.com/AppImage/AppImageSpec/blob/master/draft.md)
- [6] [Metabase Q — ImageMagick: The hidden vulnerability behind your online images（archived）](https://web.archive.org/web/20231219184208/https://www.metabaseq.com/imagemagick-zero-days/)
- [7] [duc-nt — CVE-2022-44268 ImageMagick Arbitrary File Read PoC](https://github.com/duc-nt/CVE-2022-44268-ImageMagick-Arbitrary-File-Read-PoC)
- [8] [Synacktiv — Playing with ImageTragick like it's 2016](https://www.synacktiv.com/publications/playing-with-imagetragick-like-its-2016)
- [9] [A JPEG, a Race, and a Ghost: Breaking Discourse's Image Pipeline](https://www.slcyber.io/research/a-jpeg-a-race-and-a-ghost-breaking-discourses-image-pipeline)
- [10] [ImageMagick 上游讨论 #2851 — Shell injection via PDF password support](https://github.com/ImageMagick/ImageMagick/discussions/2851)
- [11] [ImageMagick Security Policy Evaluator 在线工具入口](https://imagemagick-secevaluator.doyensec.com/)
- [12] [InsertScript — ImageMagick: Shell injection via PDF password](https://insert-script.blogspot.com/2020/11/imagemagick-shell-injection-via-pdf.html)
