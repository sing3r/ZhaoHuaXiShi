---
attack_surface: [认证/授权绕过, 配置缺陷]
impact: [机密性破坏, 完整性破坏, 权限提升, 信息泄露]
risk_level: 高
---

# Firebase Realtime Database — Security Rules 继承、查询形状与 REST 写入边界

> 关联文档：[Web API Pentesting](../Web%20API%20Pentesting/README.md) · [IDOR](../../Other%20Helpful%20Vulnerabilities/IDOR/README.md) · [Mass Assignment](../../Other%20Helpful%20Vulnerabilities/Mass%20Assignment/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Firebase Realtime Database 是 Firebase（BaaS）提供的云端 NoSQL 数据库，数据以 JSON 树存储并实时同步给客户端；移动端与 Web SDK、REST 接口都直连数据库，Firebase Security Rules 是终端用户访问的唯一控制层（项目级 Google OAuth access token 不在此列，见 0x08）<sup>[1]</sup>。

攻击链通常从客户端配置开始：从 APK、`google-services.json`、`GoogleService-Info.plist` 或 Web bundle 取得 `databaseURL`，从数据库调用与代理流量中提取路径名；先对根路径与已知子路径分别发未认证/低权请求，确认是否存在父级拒绝但子级可读的情况；再复现客户端查询并把 `equalTo` 换成其他测试用户标识或去掉 limit；最后用一次性用户测试父级 `.write` 是否继承到 `role` 等授权字段，并用可弃字段测试删除是否跳过 `.validate`。

本文特有的名词：`Security Rules` 是挂在 JSON 树节点上的 `.read`、`.write`、`.validate` 规则，按请求路径求值；`databaseURL` 是形如 `https://<database>.firebaseio.com` 的库地址，随应用分发，本身不是秘密；`ID token` 是终端用户凭据，作为 REST 的 `auth` 参数传入并受规则约束，而 Google OAuth access token 走 `access_token` 参数或 bearer 头<sup>[6]</sup>。

## 1.1 攻击面

Realtime Database 的客户端直接与云端 JSON 树对话，中间没有应用服务器承担鉴权；对于终端用户，规则文件就是唯一的访问控制。规则写错时，任何拿到 `databaseURL` 的人都能按规则允许的形状读写，因此测试对象始终是「某条路径 + 某种请求形状」是否被规则放行。

| 攻击面 | 典型形态 | 后果 | 对应章节 |
|---|---|---|---|
| 未认证读取 | 根或子树 `.read` 放行，或祖先放行后子节点 `false` 收不回 | 私有数据泄露 | 0x04 |
| 查询形状绕过 | 规则只校验 `orderByChild`、`equalTo` 或结果上限，不校验结果归属 | 读到其他用户记录 | 0x05 |
| 写入继承 | 父级 `.write` 放行，子级 `.write: false` 无法收回 | 改写 `role` 等授权字段，权限提升 | 0x06 |
| 删除校验缺口 | `.validate` 对删除后的 `null` 跳过 | 必填字段被删，下游逻辑异常 | 0x07 |
| 凭据混用 | 把 ID token 被拒误当成服务账号也不可读 | 误判规则强度或漏测 | 0x08 |
| 响应误读 | 把 `200` + `null`、索引错误或凭据错误当成规则拒绝 | 漏报或误报 | 0x09 |

这里不涉及 Firestore：Firestore 使用文档/集合模型与另一套 REST 路径（`firestore.googleapis.com`），Realtime Database 使用 JSON 树与 `.json` 后缀；两者的规则语法和端点不同，不能互相套用（基于 Firebase 公开机制）。

## 1.2 分类依据

本文按规则求值的对象分类：读规则在**路径**上求值，查询条件把求值扩展到**查询形状**，写规则沿**父子继承**生效，`.validate` 在**写入结果**上求值，认证则决定规则里 `auth` 的取值。这个划分覆盖子路径读取、查询形状、继承写与删除四类测试动作，也便于把「规则写错」对应到具体的验证动作。

| 分类 | 规则侧根因 | 测试动作 | 章节 |
|---|---|---|---|
| 认证/授权绕过 | 祖先 `.read` 放行，子节点 `false` 无法撤销 | 逐条请求已知子路径 | 0x04 |
| 认证/授权绕过 | 读规则只校验查询形状，未绑定结果归属 | 替换 `equalTo`、去掉 limit | 0x05 |
| 权限提升/完整性破坏 | 祖先 `.write` 放行，字段级 `false` 无效 | 对子路径 `PUT` 授权字段 | 0x06 |
| 完整性破坏 | `.validate` 在删除时为 `null` 被跳过 | 对可弃字段 `DELETE` | 0x07 |
| 配置缺陷 | ID token 与项目级 access token 权限边界不同 | 分别用两种凭据重放 | 0x08 |
| 信息泄露 | 响应语义未区分规则拒绝、无数据与请求错误 | 按状态码 + 响应体判读 | 0x09 |

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

Realtime Database 的 `databaseURL` 与 Web API key 会随应用一起分发。常见提取位置：

| 来源 | 位置/字段 | 提取内容 |
|---|---|---|
| Android APK | `res/values/strings.xml`；`assets/google-services.json` 的 `project_info.firebase_url` | `databaseURL`、项目 ID |
| iOS IPA | `GoogleService-Info.plist` 的 `DATABASE_URL` | `databaseURL` |
| Web 前端 | 打包产物中的 `firebaseConfig.databaseURL` | `databaseURL` |
| 代理流量 | 形如 `*.firebaseio.com/*.json`、`*.firebasedatabase.app/*.json` 的请求 | 端点与路径名 |

端点常见两种形态（基于 Firebase 公开机制）：

| 形态 | 例子 | 说明 |
|---|---|---|
| 经典域名 | `https://<database>.firebaseio.com` | 早期项目的默认 `databaseURL` |
| 区域化域名 | `https://<project>-default-rtdb.<region>.firebasedatabase.app` | 指定区域部署的实例 |

REST 访问在路径后加 `.json`，例如 `https://<database>.firebaseio.com/<path>.json`。`databaseURL` 与 API key 属于公开配置，泄漏它们不等于数据可读；规则才是判定依据（基于 Firebase 公开机制）。项目枚举的完整步骤见 HackTricks Cloud 的 GCP Firebase 枚举指南<sup>[2]</sup>；通用 API 测试方法参见 [Web API Pentesting](../Web%20API%20Pentesting/README.md)。

指纹判定从一条根路径请求开始：`GET https://<database>.firebaseio.com/.json`。返回数据说明根路径可读；返回 `Permission denied` 只说明根路径被拒，不能推断子路径也不可读（见 0x04）。如果拿到 HTML 登录页，或遇到 404、证书错误，先确认端点是否写错，而不是把结果记成规则拒绝。

## 2.2 前置条件与限制

- **授权与测试环境**：写入与删除测试只能在自有或明确授权的测试数据库上进行；优先使用一次性用户和可弃字段，避免改动生产数据。
- **已知端点与路径**：至少需要一个 `databaseURL`；路径名可以来自客户端调用、代理流量或 `?shallow=true` 的键名列表。
- **身份**：未认证请求用于测公开读；低权测试用户用于测登录后的读；需要验证写入时，准备该用户的 Firebase Authentication ID token（获取方式见 0x08）。
- **规则未知时的判读纪律**：父路径 `Permission denied` 不代表子路径不可读；`200` + `null` 不代表读取成功；父级 `.read` 放行时，子级 `false` 不能形成保护<sup>[3]</sup>。
- **凭据边界**：ID token 受规则约束；服务账号签发的 Google OAuth access token 代表项目级权限，通常绕过规则（基于 Firebase 公开机制）。两者不能混用结论（见 0x08）。
- **速率与痕迹**：批量枚举路径会产生大量 401/403 与审计日志；控制请求节奏，避免触发来源封禁，参见 [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md)。
- **默认姿态**：规则未写放行时默认拒绝；发现「默认可读/可写」本身就是配置缺陷，而不是预期行为（基于 Firebase 公开机制）。

# 0x03 端点与路径定位

## 3.1 从客户端产物提取 databaseURL 与路径名

### 3.1.1 机制

Realtime Database 的 SDK 初始化需要 `databaseURL`，应用通常把它写在资源文件、`google-services.json`、`GoogleService-Info.plist` 或 Web 初始化配置里。业务代码随后用路径字符串调用 SDK，例如 `db.ref("profiles")`、`getReference("users")` 或 `ref("orders/<uid>")`；这些字面量就是规则求值时使用的路径。REST 客户端则直接把这些路径拼进 `https://<database>.firebaseio.com/<path>.json`（以上提取位置基于 Firebase 公开机制）。

路径名往往比 `databaseURL` 更有价值：只知道库地址只能测根路径，知道 `profiles`、`users`、`orders` 等节点后才能逐条验证子路径的可见性。路径中的用户标识若可枚举，后续测试还会牵涉对象级授权，参见 [IDOR](../../Other%20Helpful%20Vulnerabilities/IDOR/README.md)。

### 3.1.2 怎么用

1. **Android**：`apktool d app.apk -o app-src`，检查 `res/values/strings.xml`、`assets/google-services.json`；搜索 `firebaseio.com`、`firebasedatabase.app`、`databaseURL`。
2. **iOS**：解包 IPA，读取 `GoogleService-Info.plist` 的 `DATABASE_URL`；同类字符串也可能出现在编译后的二进制或资源中。
3. **Web**：在 JS bundle、source map 与初始化代码中搜索 `databaseURL`、`firebaseio.com`、`firebasedatabase.app`。
4. **流量**：用 Burp 或 mitmproxy 抓客户端请求，筛选含 `.json` 的 URL；记录端点、路径、查询参数与所用身份。
5. **代码路径**：从反编译结果或 bundle 中收集 `ref(`、`getReference(`、`child(` 等调用附近的字符串，整理成待测路径清单。
6. **键名补全**：对已知父路径加 `?shallow=true`，只返回该层键名，便于扩展清单（见 0x04）。

### 3.1.3 条件与失败场景

- 应用可能混淆字符串、从远程配置下发 `databaseURL`，或在运行时拼接路径；静态提取不到时以代理流量为准。
- 同一项目可能有多个数据库实例，项目名与数据库名不一定相同；区域化端点与经典端点的域名不同，不能互相替换。
- API key 可能配置了应用限制或 API 限制；认证请求被拒时先检查 key 与来源限制，不要把结果记成规则拒绝。
- 路径可能包含动态用户标识或 push key；这类路径的可枚举性属于对象级授权问题，不能只按固定字符串处理。
- 不要把 Firestore 的 `projects/<project>/databases/(default)/documents/...` 路径套到 Realtime Database 上；两者端点与数据模型不同。

# 0x04 子路径可读性枚举

## 4.1 根路径被拒后的子路径测试

### 4.1.1 机制

Realtime Database 的规则在**请求所指的路径**上求值，而不是对整棵树做过滤。请求 `/.json` 返回 `Permission denied`，只说明根路径没有放行规则；某个子路径仍可能因为自身或祖先的 `.read` 放行而可读<sup>[3]</sup>。反过来，祖先一旦放行 `.read`，权限会继承到所有后代，子节点写 `.read: false` 也收不回来。

因此有效动作是：从应用的数据库调用中提取路径名，对每条已知路径分别以未认证客户端和低权测试用户请求；只有成功读到本不该读的私有子路径才算发现。

### 4.1.2 怎么用

对每条已知路径发一次带响应头的 GET：

```bash
curl -i 'https://<database>.firebaseio.com/<known_path>.json'
```

`-i` 必须保留：状态码、响应头与响应体要一起看，否则「规则拒绝」「路径无数据」「请求写错」会混成一种结果。测试顺序建议为：

1. 未认证请求根路径，记录响应。
2. 未认证逐条请求已知子路径。
3. 用低权测试用户重复同一组请求。
4. 对比三组结果，标出「父级拒绝、子级成功」与「仅登录用户可读」的路径。

需要扩展键名时，可在已知父路径上只取一层键名（基于机制推导补充）：

```bash
curl -i 'https://<database>.firebaseio.com/<known_path>.json?shallow=true'
```

`shallow=true` 只返回该层键名，值被截断为 `true`；它不能与 `orderBy` 等过滤参数同时使用。

### 4.1.3 条件与失败场景

- **父路径拒绝**：只证明父路径上没有放行规则，不能反推子路径不可读；必须逐条测子路径。
- **子路径读到私有数据**：这是发现；但要确认数据确实属于他人或属于私有业务数据，而不是公开配置。
- **父路径放行**：所有后代都可读，子节点 `false` 无效；此时应按「整棵子树暴露」评估，而不是「部分保护」<sup>[3]</sup>。
- **`200` + `null`**：路径不存在或没有值，不能作为读取成功的证据；结合状态码与响应体判断。
- **凭据问题**：token 过期、无效或缺失会得到认证错误，不是规则拒绝；先刷新 token 再重放（见 0x08、0x09）。
- **速率限制**：批量路径请求可能触发限流或来源封禁；控制节奏，必要时参考 [Rate Limit Bypass](../../User%20input/Bypasses/Rate%20Limit%20Bypass/README.md)。

# 0x05 查询形状约束

## 5.1 裸 GET 被拒、带查询成功

### 5.1.1 机制

同一条路径上，普通 `GET` 可能被拒，而带查询参数的请求可以成功，因为读规则可能检查 `query.orderByChild`、`query.equalTo` 或结果数量上限<sup>[4]</sup>。规则校验的是**查询形状**是否满足条件，而不是返回的记录是否都属于调用者；如果规则只确认「按 `owner` 排序」而没有把 `equalTo` 绑定到 `auth.uid`，调用者就能把 `equalTo` 换成别人的标识。

规则侧可读取的查询成员不止 `orderByChild` 与 `equalTo` 两项，常见对应关系如下（基于 Firebase 公开机制补全）：

| 规则侧成员 | REST 参数 | 含义 |
|---|---|---|
| `query.orderByChild` | `orderBy="<child>"` | 按指定子键排序 |
| `query.orderByKey` | `orderBy="$key"` | 按节点键排序 |
| `query.orderByValue` | `orderBy="$value"` | 按节点值排序 |
| `query.equalTo` | `equalTo=<value>` | 等值过滤 |
| `query.startAt` / `query.endAt` | `startAt` / `endAt` | 范围过滤 |
| `query.limitToFirst` / `query.limitToLast` | `limitToFirst` / `limitToLast` | 结果数量上限 |

### 5.1.2 怎么用

先复现客户端实际使用的查询，再把 `equalTo` 换成另一个测试用户的标识，或去掉结果上限：

```bash
curl -i 'https://<database>.firebaseio.com/<collection>.json?orderBy=%22owner%22&equalTo=%22<test_uid>%22'
```

REST 的 `orderBy` 与字符串 `equalTo` 值需要 JSON 引号；写进 URL 时可以直接写 `"`（整个 URL 用单引号包住），也可以编码成 `%22`<sup>[5]</sup>。测试时按以下顺序推进：

1. 原样复现客户端的查询，确认它通过规则。
2. 把 `equalTo` 换成另一个测试用户的标识。
3. 去掉 `limitToFirst` / `limitToLast`，观察结果集是否放大。
4. 尝试 `orderBy="$key"`、`orderBy="$value"` 与 `startAt` / `endAt` 等形状，确认规则是否只绑定了其中一种。

### 5.1.3 条件与失败场景

- **返回他人记录**：说明规则信任了不足够的查询约束；这是发现。
- **返回权限错误**：该请求被规则拒绝，不是发现；不要把它记成「查询不可用」。
- **规则绑定 `equalTo` 与 `auth.uid`**：这类规则是正确的；换成他人标识只会被拒，不能记成漏洞。
- **未认证仍被挡**：即使查询形状正确，规则里的 `auth != null` 或基于 `auth.uid` 的条件仍可能拒绝未认证请求；需要登录后再测。
- **索引缺失**：REST 以子键排序时，若规则未声明对应的 `.indexOn`，请求可能以 400 失败并提示索引未定义；这是请求形态问题，不是规则拒绝（基于 Firebase 公开机制）。
- **字符串未加引号**：`equalTo` 的字符串值不加 JSON 引号时不会按字符串比较，结果可能是空集或 400；复现失败时先检查编码。
- **只能有一个 `orderBy`**：REST 一次只允许一个排序键，重复指定会报错；返回顺序也不代表规则行为。

# 0x06 写入继承与授权字段

## 6.1 父级 `.write` 放行，子级 `false` 收不回

### 6.1.1 机制

父路径上的 `.write` 放行会继承到后代，子节点写 `.write: false` 不能收回祖先已授予的权限<sup>[3]</sup>。下面的规则中，`profiles/$uid` 允许用户写自己的记录；`role` 上的 `.write: false` 看起来是否决，但由于父级已经放行，`/profiles/<自己的 uid>/role` 仍然可写：

```json
{
  "rules": {
    "profiles": {
      "$uid": {
        ".write": "auth != null && auth.uid === $uid",
        "role": { ".write": false }
      }
    }
  }
}
```

`$uid` 是该层路径键的捕获变量，`auth.uid` 来自请求携带的凭据。这条规则只约束「路径里的 uid 等于自己的 uid」，并没有约束该节点下允许写哪些字段；因此 `role` 子节点上的 `false` 无法形成字段级保护。若应用把数据库里的 `role` 当作权限来源，这条路径就是提权链。

### 6.1.2 怎么用

把测试用户的 Firebase Authentication **ID token** 作为 REST 的 `auth` 参数传入；Google OAuth access token 则用 `access_token` 参数或 bearer 头<sup>[6]</sup>。在授权测试库上，先保存原值，再对子路径发 `PUT`：

```bash
curl -i -X PUT -H 'Content-Type: application/json' --data '"admin"' \
  'https://<database>.firebaseio.com/profiles/<test_uid>/role.json?auth=<test_id_token>'
```

操作顺序：

1. `GET` 读出 `role` 及其兄弟节点的原值并保存。
2. 用一次性测试账号写入自己的记录，只改目标字段。
3. 检查响应，并观察依赖该字段的下游效果：重新登录、刷新 token、调用需要更高权限的接口，确认服务端是否采信新值。
4. 还原原值，再 `GET` 一次确认兄弟节点未被误删。

`PUT` 会替换目标位置上的全部内容；对父路径发 `PUT` 会删除请求中未出现的兄弟节点，因此目标必须是子路径<sup>[7]</sup>。

### 6.1.3 条件与失败场景

- **应用是否信任该字段**：只有应用把数据库中的 `role`、`isAdmin`、`plan` 一类值用于权限判断时，写入才构成提权；否则只是完整性问题。
- **`.validate` 仍可能拒绝**：即使 `.write` 放行，相关 `.validate` 规则也可能否定这次写入（见 0x07）<sup>[4]</sup>。
- **写到他人路径**：`auth.uid === $uid` 会把写入限制在自己的 uid 下；测试他人路径通常会被规则拒绝。
- **token 失效**：ID token 过期或无效会返回认证错误；先刷新再重试。
- **测试纪律**：只在授权测试库写入，先存原值、后还原；不要对生产环境的父路径发 `PUT`。
- **同类问题**：客户端可控字段直接落到持久层，与 [Mass Assignment](../../Other%20Helpful%20Vulnerabilities/Mass%20Assignment/README.md) 属同一类风险。

# 0x07 删除与 `.validate`

## 7.1 删除为 `null` 时校验被跳过

### 7.1.1 机制

`.validate` 规则在 `.write` 授权成功之后才运行，但只对非 `null` 值求值；删除（新值为 `null`）时，被删值自身的 `.validate` 会被跳过<sup>[4]</sup>。如果「必填字段」的约束只写在它自己的 `.validate` 上，删掉该字段就可能绕过校验。

删除后祖先记录是否仍非空，决定后续行为：祖先变 `null` 时，整条 validate 链可能被跳过；祖先仍非空时，祖先上的 `.validate` 仍会求值，可能拒绝这次删除<sup>[4]</sup>。

### 7.1.2 怎么用

在一个可弃测试字段上单独验证删除：

```bash
curl -i -X DELETE \
  'https://<database>.firebaseio.com/profiles/<test_uid>/<test_field>.json?auth=<test_id_token>'
```

检查 DELETE 是否成功、响应是否为 `null`，再观察应用在字段缺失时的行为：读取、结算、权限判断是否落进未定义分支。测试时分别构造两种结果：

1. 删除后祖先变为 `null`：观察整条 validate 链是否被跳过。
2. 删除后祖先仍非空：观察祖先的 `.validate` 是否拒绝删除。

### 7.1.3 条件与失败场景

- **祖先仍非空**：祖先上写了 `newData.hasChildren([...])` 一类校验时，删掉必填子字段会让结果记录不满足祖先校验，整笔删除被拒<sup>[4]</sup>。
- **祖先变 `null`**：被删值自身的 `.validate` 被跳过，删除可能成功；这正是需要单独测试的路径。
- **应用是否依赖该字段**：删除成功但应用不依赖该字段时，影响有限；若下游逻辑假定字段必然存在，则属于完整性破坏。
- **加固落点**：把不变量放在授予写权限的那一级 `.write`（例如 `newData.hasChildren(['<required_field>'])`）或非空祖先的 `.validate` 上，而不是只放在被删子节点的 `.validate` 上；子级 `.write` 不能撤回父级授权。
- **测试纪律**：只用可弃字段，删除前记录原值，测试后恢复。

# 0x08 REST 认证与凭据边界

## 8.1 ID token 与服务账号 access token

### 8.1.1 机制

REST 接口接受两类凭据，含义不同<sup>[6]</sup>：

| 凭据 | 放在哪里 | 代表谁 | 与规则的关系 |
|---|---|---|---|
| Firebase Authentication ID token | `?auth=<ID_TOKEN>` | 某个终端用户 | 受 Security Rules 约束 |
| Google OAuth2 access token（服务账号签发） | `Authorization: Bearer <ACCESS_TOKEN>` 或 `?access_token=<ACCESS_TOKEN>` | 项目级权限 | 通常可直接读写，绕过规则 |

ID token 表达「我是这个用户」，服务账号 access token 表达「我是这个项目的管理者」；前者受规则约束，后者通常可绕过规则（基于 Firebase 公开机制）。规则里的 `auth` 来自 ID token；自定义 claims 会出现在 `auth.token` 下，规则可以用 `auth.token.<claim>` 做判断（基于 Firebase 公开机制）。ID token 有效期较短，过期后需要刷新或重新登录；access token 的权限范围取决于签发时的 scope。

### 8.1.2 怎么用

获取测试用户的 ID token 可以通过 Firebase Authentication 的 REST 登录接口（基于 Firebase 公开认证机制补充）：

```bash
curl -s -X POST \
  'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=<web_api_key>' \
  -H 'Content-Type: application/json' \
  --data '{"email":"<test_user_email>","password":"<test_user_password>","returnSecureToken":true}'
```

响应中的 `idToken` 就是后续请求的 `?auth=` 值；`refreshToken` 可用于在过期后换取新的 ID token。其中 `<web_api_key>` 取自应用配置或 Firebase 控制台的项目设置。拿到 token 后，把它代入 0x06、0x07 的请求；若使用服务账号，则改为 `Authorization: Bearer` 或 `?access_token=`。

### 8.1.3 条件与失败场景

- **混用结论**：用 ID token 测「项目级全读写」会得到规则允许或拒绝的结果，但这不能说明服务账号能否读写；反过来，access token 成功也不证明规则宽松。
- **token 过期**：ID token 通常在一小时内过期；过期后请求会返回认证错误，先刷新再重放，不要记成规则拒绝（基于 Firebase 公开机制）。
- **claims 未刷新**：自定义 claims 变更后，旧 token 仍带旧 claims；需要重新签发 token 才能看到新值。
- **token 泄漏**：把 ID token 放在 URL 中可能进入代理日志、浏览器历史或 Referer；测试环境之外避免长期保留，账号接管的后续路径可参考 [OAUTH to Account takeover](../../External%20Identity%20Management/OAUTH%20to%20Account%20takeover/README.md)。
- **服务账号凭据**：不要把服务账号 JSON 或私钥放进客户端；一旦泄漏，攻击者可以绕过规则直接读写整个数据库。
- **API key 限制**：Web API key 可能配置了应用或 API 限制；登录请求被拒时先检查 key 与来源，不要直接归因于规则。

# 0x09 响应判读与测试闭环

## 9.1 状态码、响应体与复算

### 9.1.1 机制

REST 请求的结果要同时看 HTTP 状态码与响应体。规则拒绝的响应体带 `Permission denied` 字样；凭据问题则提示 token 过期或无效。`GET` 的 `200` + 数据表示读取成功，`GET` 的 `200` + `null` 只表示路径没有值；`DELETE` 成功的响应也是 `200` + `null`（见 9.1.3）。缺少 `.indexOn` 时，按子键排序的查询可能返回 400 并提示索引未定义；端点写错则可能是 404。单看状态码容易把「请求写错」「凭据过期」「规则拒绝」混为一谈。索引错误、404 与 5xx 的判读基于 Firebase REST 公开行为推导。

测试闭环则是：先取基线，再施加变更，回读确认，最后还原并记录证据。没有基线和还原，就无法区分「本来就如此」与「测试造成的改变」。

### 9.1.2 怎么用

| 观测 | 应读成 | 下一步 |
|---|---|---|
| `200` + 数据 | 读取成功 | 确认数据是否属于他人或属私有 |
| `GET` `200` + `null` | 路径无数据 | 不能作为暴露证据 |
| `DELETE` `200` + `null` | 删除成功 | 需结合请求方法判断 |
| 响应体含 `Permission denied` | 规则拒绝 | 换路径、换查询形状或换身份重测 |
| token 过期/无效提示 | 凭据问题 | 刷新或重新登录后重放 |
| 400 + 索引提示 | 缺 `.indexOn` | 换查询键，或让索引就位后重测 |
| 400 + 其他 | 请求形态错误 | 检查路径、参数与 JSON 引号 |
| 404 | 指定的数据库不存在 | 回到端点定位 |
| 5xx | 服务端错误或实例暂不可用 | 重试，不作权限结论 |

一次完整的验证按以下顺序执行：

1. 用未认证、低权、本人三种身份对同一路径发基线请求。
2. 记录状态码、响应体与响应头，保存写入前的原值。
3. 只改变一个变量（路径、查询形状、身份或写入值），重放。
4. 回读目标路径与兄弟节点，确认变更范围。
5. 还原数据，再次回读确认。
6. 把请求与响应（脱敏 token）留作证据。

### 9.1.3 条件与失败场景

- **状态码不唯一**：不同端点、不同错误来源可能返回 401 或 403；以响应体中的 `Permission denied` 与 token 提示区分，不要只凭状态码下结论（基于 Firebase 公开机制）。
- **`null` 歧义**：路径不存在、值为 `null`、删除成功都会返回 `null`；必须结合请求方法与上下文。
- **索引错误**：把 400 索引错误当成规则拒绝会漏掉本可通过的查询；反过来把「索引没建」记成漏洞也不对。
- **速率限制**：大量请求可能触发限流；测试矩阵要控制规模。
- **证据与清理**：记录时脱敏 ID token 与 access token；测试结束确认所有临时写入与删除都已还原。

# 0x0A 防御与工具

## A.1 检测

- **规则审计**：检查浅层节点是否存在 `.read: true` / `.write: true`，以及这些放行下方是否还有子节点写 `false`；子节点的 `false` 不能撤销祖先授权（基于机制推导）<sup>[3]</sup>。
- **查询规则审计**：读规则使用 `query.orderByChild` 或 `query.equalTo` 时，确认 `equalTo` 是否绑定到 `auth.uid` 或其他服务端可信值；只校验排序键不校验归属，等于把结果集交给调用者（基于机制推导）<sup>[4]</sup>。
- **授权字段审计**：`role`、`isAdmin`、`plan` 等字段是否只允许管理员写入；若它们位于用户可写的子树下，检查是否有独立的 `.validate` 或单独的受控子树（基于机制推导）。
- **删除不变量审计**：检查必填字段的约束是否只写在自身 `.validate` 上；删除时该规则会被跳过，应改为授予写权限的那一级 `.write` 中的 `newData.hasChildren([...])` 或非空祖先的校验（基于机制推导）<sup>[4]</sup>。
- **运行时探测**：用未认证与低权身份分别请求根路径、已知子路径、带查询的路径；对可弃字段执行写入与删除，观察响应差异（基于机制推导）。
- **日志监控**：关注集中出现的 `Permission denied`、对 `role`/`isAdmin` 等字段的写入、对必填字段的删除，以及异常来源的批量 `.json` 请求（基于机制推导）。

## A.2 加固

- **不要在浅层放行再指望子节点收回**：需要限制子路径时，不要在该子路径上写放行，而不是写了再否掉；读写的放行都会级联到后代<sup>[3]</sup>。
- **查询放行同时绑定归属**：使用查询条件放行读时，把排序键与 `equalTo` 一起校验，例如 `query.orderByChild === 'owner' && query.equalTo === auth.uid`；只校验其中一项不足以限制结果集<sup>[4]</sup>。
- **隔离授权字段**：把 `role`、`isAdmin`、`plan` 一类字段移到只有管理员可写的子树，或在写入规则中用 `.validate` 限定取值与可写身份（基于机制推导）。
- **为删除写不变量**：用授予写权限的那一级 `.write` 的 `newData.hasChildren([...])` 或非空祖先的 `.validate` 保证必填字段不被删除；不要只依赖被删字段自身的 `.validate`（基于机制推导）<sup>[4]</sup>。
- **按排序形态声明索引**：REST 按子键排序时在对应层级声明 `.indexOn`；按值排序时把 `.value` 写进 `.indexOn`；`orderBy="$key"` 使用节点键，通常无需额外声明。这样既改善性能，也避免把「缺索引 400」误读成规则拒绝（基于机制推导）。
- **区分两类凭据**：客户端经 REST 访问时只使用 Firebase Authentication 的 ID token；服务账号凭据只留在服务端，绝不能打包进客户端。规则测试与线上访问使用同一类凭据，避免结论错位<sup>[6]</sup>。
- **规则单测与回归**：用 Firebase Local Emulator Suite 加载规则文件，对「未认证/低权/本人 × 读/写/删 × 裸查询/带查询」写断言；规则每次变更后重跑同一组请求并比对结果（基于机制推导）。

## A.3 工具

| 工具 | 用途 | 说明 |
|---|---|---|
| curl | 发送 REST 请求 | `-i` 保留状态码与响应头；`?auth=` 传 ID token |
| apktool | 解包 Android APK | 提取 `strings.xml`、`google-services.json` 与代码中的路径 |
| MobSF | 移动应用静态分析 | 可报出 Firebase URL 等线索，仍需手工请求确认 |
| Burp Suite / mitmproxy | 抓取客户端请求 | 记录端点、路径、查询参数与身份 |
| Firebase Local Emulator Suite | 本地加载并测试 Security Rules | 对路径、身份、操作组合写断言 |
| Firebase Console Rules Playground | 在线模拟规则判定 | 适合快速验证单条规则，不替代真实请求 |

## 参考资料

- [1] [Firebase Documentation — Realtime Database](https://firebase.google.com/docs/database)
- [2] [HackTricks Cloud — GCP Firebase enumeration](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-services/gcp-firebase-enum.html)
- [3] [Firebase Docs — Core Security Rules syntax](https://firebase.google.com/docs/database/security/core-syntax)
- [4] [Firebase Docs — Conditions in Security Rules](https://firebase.google.com/docs/database/security/rules-conditions)
- [5] [Firebase Docs — Retrieving data with REST](https://firebase.google.com/docs/database/rest/retrieve-data)
- [6] [Firebase Docs — Authenticate REST Requests](https://firebase.google.com/docs/database/rest/auth)
- [7] [Firebase Docs — Saving Data with REST](https://firebase.google.com/docs/database/rest/save-data)