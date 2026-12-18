---
attack_surface: [客户端利用, 注入类, 供应链/依赖]
impact: [信息泄露, 身份伪造, 远程代码执行]
risk_level: 中
prerequisites:
  - Vue 2 / Vue 3 组件、指令与模板语法基础
  - 客户端渲染与 SSR 的差异
  - 浏览器 HTML 解析、CSP 与 Cookie/SameSite 基础
related_techniques:
  - client-side-template-injection
  - xss-cross-site-scripting
  - prototype-pollution
  - open-redirect
  - csrf
  - clickjacking
  - supply-chain-attack
difficulty: 中级
tools:
  - browser-devtools
  - burp-suite
  - curl
  - npm
---

# Vue / Nuxt — Vue.js XSS Sink、SSR 解析差异与生态风险

> 关联文档：[Client Side Template Injection](../../User%20input/Reflected%20Values/Client%20Side%20Template%20Injection/README.md) · [XSS](../../User%20input/Reflected%20Values/XSS/README.md) · [Prototype Pollution](../../User%20input/Reflected%20Values/Prototype%20Pollution/README.md) · [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md) · [CSP Bypass](../../User%20input/HTTP%20Headers/CSP%20Bypass/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Vue.js 是渐进式 JavaScript 前端框架，用模板指令把数据绑定到 DOM；Nuxt 是构建在 Vue 之上的 SSR 元框架，但本篇主要覆盖 Vue.js，Nuxt 未展开，只在 9.2 保留指针。典型攻击链是：不可信数据进入 `v-html`、URL 属性、动态组件等 HTML sink，或攻击者控制模板源码、动态属性名与 SSR 对象键，浏览器或服务端渲染器把输入解释为标记与表达式；当模板在服务端执行时，客户端 XSS 可升级为远程代码执行（RCE）。本文名词：sink 指数据最终写入 HTML 或执行上下文的出口，CSTI（客户端模板注入）指用户输入被当作模板语法求值，SSR（服务端渲染）指模板在服务器上执行并返回完整 HTML，`v-bind="attrs"` 对象展开指把对象键值序列化为元素属性。

## 1.1 攻击面

Vue 的安全边界可以按「数据 → HTML」「模板源码」「属性名 / 事件名」「生态组件」四层划分。Vue 默认对插值 `{{ }}` 做 HTML 转义，普通文本绑定通常不构成 sink；一旦应用显式使用 `v-html`、把用户字符串绑定到 URL 属性，或把不可信标识符交给 `<component :is>`，数据就跨过了转义边界。模板层相反：指令表达式会被编译进 render 函数，模板源码可控即等于代码可控；在 SSR 下同一份模板在服务器执行，后果从 XSS 升级为 RCE。属性名层是 SSR 特有的接缝：`v-bind="object"` 展开时对象键会成为属性名，服务端渲染器的键名黑名单与浏览器解析器之间存在差异。生态层包括 `vue-i18n` 的翻译数据、`vue-router` 的导航参数以及 Vue CLI 的传递依赖。

| 层 | 可控输入 | 典型 sink / 组件 | 主要后果 |
|---|---|---|---|
| 数据 → HTML | 用户字符串、存储的 JSON | `v-html`、`href` / `src` 绑定、`<component :is>` | XSS、开放重定向、组件暴露 |
| 模板源码 | 用户可修改的模板或表达式 | `v-on` 表达式、遗留 filter、SSR `template` | XSS；SSR 下 RCE |
| 属性名 / 事件名 | 对象键、动态参数名 | `v-bind:[attr]`、`v-on:[event]`、`v-bind="attrs"` | XSS（SSR 下可零交互）、绕过白名单 |
| 生态组件 | 翻译包、导航参数、依赖包 | `vue-i18n`、`vue-router`、Vue CLI / node-ipc | 原型污染、开放重定向、供应链执行 |

## 1.2 分类依据

本文按「输入到达哪个解释器」分类，而不是按 CVE 编号或产品名堆叠：

| 分类 | 判定依据 | 代表技术 | 触发前提 |
|---|---|---|---|
| 客户端 HTML sink | 数据进入 innerHTML 或属性解析 | `v-html`、URL 属性绑定、动态组件 | 应用把不可信数据交给 sink；URL 属性通常还要用户点击 |
| 模板 / 表达式求值 | 输入被当作模板或表达式源码 | `v-on`、filter eval、SSR 模板 | 模板源码可控；SSR 时在服务端执行 |
| 属性名 / 事件名解析 | 属性名或事件名被当作可执行 / 可渲染的名字处理 | 动态参数名、CR 属性名拆分、小写事件属性 | 名字可控；SSR 路径还需对象键展开与特殊字节保留 |
| 生态组件与供应链 | 第三方包或组件处理不可信数据 | `vue-i18n`、`vue-router`、node-ipc | 受影响版本、数据流可达、依赖链存在 |
| 通用 Web 防护 | 与框架无关的浏览器 / HTTP 配置 | CSRF、点击劫持、CSP | 常规 Web 部署条件 |

版本边界只在已知处标注：`@vue/server-renderer` 的 3.5.x 稳定分支影响至 3.5.41（修复于 3.5.42），3.6.0-rc.0–rc.5 也受影响（修复于 3.6.0-rc.6），`vue-i18n` 的 escapeParameterHtml 属性上下文 XSS（GHSA-x8qp）修复版本为 9.14.5、10.0.8、11.1.10；handleFlatJson 原型污染（GHSA-p2ph）为 9.14.3、10.0.6、11.1.2；其余技术不给出完整版本矩阵，利用前应按部署的 Vue 版本、构建方式和渲染路径实测。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

下列指纹用于判断页面是否使用 Vue / Nuxt，以及渲染发生在客户端还是服务端；均由机制推导，需以实际响应验证（基于机制推导）。

- **HTML 标记**：Vue 3 挂载容器通常带 `data-v-app`；Vue 2 SSR 根元素带 `data-server-rendered="true"`；Vue 3 SSR 片段使用 `<!--[-->` 与 `<!--]-->` 注释锚点。页面源中出现未渲染的 `v-if`、`v-html` 等指令字符串时，可能说明该段由客户端模板或静态内容产生。
- **构建资源**：脚本路径或文件名包含 `vue.runtime`、`vue.global`、`vue.esm-browser` 等构建名；Nuxt 常见 `_nuxt/` 资源前缀、`__NUXT__` 或 `__NUXT_DATA__` 内联脚本。
- **运行时对象**：在浏览器控制台检查挂载容器的 `__vue_app__`（Vue 3）与 `__VUE_DEVTOOLS_GLOBAL_HOOK__`；Nuxt 页面还可检查 `window.__NUXT__`。
- **Bundle 与 source map**：下载前端 bundle 与 `*.map` 文件，搜索 `v-html`、`innerHTML`、`template:`、`createSSRApp`、`eval(`、`new Function`、`$t(`、`window.location` 与 `v-bind="`，定位 sink 与数据流。
- **SSR 判定**：用 `curl` 或 `view-source:` 查看 hydration 前的首字节响应；SSR 页面在禁用 JavaScript 时仍返回完整 HTML，并可能内联序列化后的数据 payload。

## 2.2 前置条件与限制

利用前需要区分「数据可控」与「数据到达解释器」：Vue 的默认插值会转义，仅把 payload 存进 data 不会执行。以下限制决定每条链是否成立：

- **客户端 sink**：`v-html` 需要应用把不可信字符串交给它；URL 属性绑定通常要用户点击或触发导航；严格 CSP 可拦截内联事件处理器与 `javascript:` 导航，但 CSP 不能替代消毒。
- **模板源码**：`v-on` 表达式、filter eval 与 SSR `template` 只在模板源码可控时成立；只控制 data 值不构成注入。
- **SSR 解析差异**：CR 属性名拆分要求原始 CR 进入 HTML 响应并被浏览器规范化；客户端 Vue 走 `setAttribute()`，会拒绝这类名字。反向代理、WAF、压缩层是否保留 CR 需实测。
- **小写事件属性**：依赖 SSR 对象展开、元素类型、浏览器焦点行为与 CSP，且与 CR 拆分是两条独立路径（键名不含非法字符）。
- **版本边界**：`@vue/server-renderer` 的 3.5.x 稳定分支影响至 3.5.41（修复于 3.5.42），3.6.0-rc.0–rc.5 也受影响（修复于 3.6.0-rc.6）；`vue-i18n` 的 escapeParameterHtml 属性上下文 XSS（GHSA-x8qp）修复版本为 9.14.5、10.0.8、11.1.10；handleFlatJson 原型污染（GHSA-p2ph）为 9.14.3、10.0.6、11.1.2；其余版本范围按部署版本核对。
- **示例写法**：正文保留的示例使用 Vue 2 的 `new Vue` 挂载方式；Vue 3 对应 `createApp`，相同指令的机制一致（基于机制推导）。
- **供应链**：node-ipc 事件发生在开发机依赖链，不等于生产服务器被直接攻陷。

---

# 0x03 HTML 渲染 sink：v-html 与动态组件

## 3.1 v-html 指令

### 3.1.1 机制

`v-html` 把字符串按原始 HTML 写入元素，底层走 `innerHTML`。通过该路径插入的 `<script>` 元素通常不会执行（惰性），但活动属性与元素——例如图片的 `onerror`——仍可产生 XSS。不要把未消毒的用户输入传给 `v-html`。<sup>[1]</sup><sup>[3]</sup><sup>[13]</sup>

### 3.1.2 怎么用（payload 原样）

```html
<div id="app">
  <div v-html="htmlContent"></div>
</div>
<script>
  new Vue({
    el: '#app',
    data: {
      htmlContent: '<img src=x onerror=alert(1)>'
    }
  })
</script>
```

### 3.1.3 条件与失败场景

触发条件是应用把攻击者可控字符串传给 `v-html`，且输入未按 HTML 上下文消毒。失败场景：发送 `<script>alert(1)</script>` 时脚本通常不执行，需改用事件属性（如 `onerror`）；严格 CSP 若禁止内联事件处理器，`onerror` 也可能被拦截（基于机制推导）。防御上应在渲染前用 DOMPurify 一类 HTML 消毒器处理完整字符串，而不是只过滤 `<script>`。相关客户端注入面见 [XSS](../../User%20input/Reflected%20Values/XSS/README.md)。

## 3.2 动态组件 `<component :is>`

### 3.2.1 机制

`:is` 接受组件标识；若标识来自不可信输入，可能暴露本不应对用户开放的组件。含 `<script>` 的字符串不会被自动当作内联模板编译；服务端被攻陷需要另一条「把攻击者输入当模板源码」的路径。

### 3.2.2 怎么用（payload 原样）

```html
<component :is="userChoice"></component>
<!-- userChoice must be restricted to an allowlist of intended components -->
```

### 3.2.3 条件与失败场景

触发条件是应用允许用户选择组件标识且解析范围超出预期。失败场景：把 `<script>` 直接塞进字符串不会触发模板编译，因此「注入脚本标签」不是有效路径；真正风险是调到不该暴露的组件，或后续把该字符串送入模板编译。`userChoice` 必须限制在预期组件的白名单内。不同 Vue 版本对字符串 `:is` 的解析可能存在差异，测试时以部署版本为准。

---

# 0x04 URL 属性绑定与开放重定向

## 4.1 v-bind 绑定 src / href

### 4.1.1 机制

把用户字符串绑定到带 URL 的属性（`href`、`src`、`xlink:href`、`formaction` 等）时，`javascript:alert(1)` 这类 payload 会在链接被跟随时执行。<sup>[2]</sup><sup>[3]</sup>

### 4.1.2 怎么用（payload 原样）

```html
<div id="app">
  <a v-bind:href="userInput">Click me</a>
</div>
<script>
  new Vue({
    el: '#app',
    data: {
      userInput: 'javascript:alert(1)'
    }
  })
</script>
```

### 4.1.3 条件与失败场景

关键前置是「链接被跟随」——多数浏览器不会在绑定赋值时执行 `javascript:`，需要用户点击或触发导航；`data:`、`vbscript:` 等 scheme 的可用性取决于浏览器与上下文。失败场景：应用或 CSP 限制了 `javascript:` 导航，或目标属性不是可导航 URL。防御上应对 scheme 做白名单（只允许 `https:`、相对路径等），而不是黑名单枚举危险 scheme（基于机制推导）。

## 4.2 vue-router 开放重定向

### 4.2.1 机制

应用有时把未校验的 `next` 值交给 `window.location` 或外部导航 helper，形成开放重定向。对应用包装器与动态 URL 属性，保留 `router.push`、`<router-link>` 与 `javascript:` 目的地作为测试输入；但 Vue Router 的导航通常以路由为中心，不要假定裸 router 会接受所有外部 scheme——应验证部署版本与规范化路径。<sup>[6]</sup>

### 4.2.2 怎么用（payload 原样）

```js
window.location.assign(this.$route.query.next) // DANGER: validate origin/scheme
```

### 4.2.3 条件与失败场景

优先在服务端把短标识映射到已批准目的地；如果必须接受 URL，使用 allowlist 而不是 denylist。<sup>[6]</sup> 失败场景：`$route.query.next` 为空、被规范化成站内路径、或被路由守卫拦截。Vue Router 各版本对 `javascript:` 与外部 URL 的实际处理不同，需按部署版本验证。相关通用问题见 [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md)。

---

# 0x05 模板源码求值：指令表达式、eval 与 SSR 模板

## 5.1 v-on 与用户可控 handler

### 5.1.1 机制

如果攻击者控制 Vue 模板，`v-on:click="..."` 这类指令表达式会成为编译后 render 函数中的代码。仅把字符串 `alert(1)` 存进 data 属性并不会把它当 JavaScript 执行；危险条件是模板源码不可信。<sup>[3]</sup>

### 5.1.2 怎么用（payload 原样）

```html
<div id="app">
  <!-- Dangerous if an attacker controls this template expression: -->
  <button v-on:click="alert(document.domain)">Click me</button>
</div>
<script>
  new Vue({
    el: '#app',
    data: {}
  })
</script>
```

### 5.1.3 条件与失败场景

失败场景：只控制 data 值而不控制模板时，表达式不会执行；运行时编译被禁用或 CSP 禁止 `eval` / `new Function` 时，动态模板可能无法编译（构建方式与 CSP 条件基于机制推导）。模板可控的入口、CSTI payload 与版本相关编译器 gadget 见 [Client Side Template Injection](../../User%20input/Reflected%20Values/Client%20Side%20Template%20Injection/README.md)。

## 5.2 遗留 filter / render function 中的 eval

### 5.2.1 机制

遗留 filter 若拼接 render 字符串，或对用户数据调用 `eval` / `new Function`，会形成另一条 XSS 向量；应改用 computed 属性。<sup>[14]</sup>

### 5.2.2 怎么用（payload 原样）

```js
Vue.filter('run', code => eval(code))   // DANGER
```

### 5.2.3 条件与失败场景

触发条件是用户数据实际流入 `eval` / `new Function` 的参数；仅定义 filter 而不被不可信数据调用不构成漏洞。过滤器属于遗留机制，测试时需确认部署版本与构建方式。失败场景：CSP 禁止 `unsafe-eval` 时 `eval` 被拦截，但拼接字符串导致的模板注入仍可能成立。

## 5.3 SSR 不可信模板（XSS → RCE）

### 5.3.1 机制

SSR 时模板在服务器上执行；注入用户 HTML 可把 XSS 升级为完整 RCE。`vue-template-compiler` 存在 CVE-2024-6783（2.x，经原型污染的客户端 XSS，Vue 2 已 EOL），它说明模板编译器是攻击面，但不能单独证明 SSR 下的 RCE；SSR 升级为 RCE 的依据是官方安全指南的「不可信模板」规则。<sup>[3]</sup>

### 5.3.2 怎么用（payload 原样）

```js
// DANGER – never do this
const app = createSSRApp({ template: userProvidedHtml })
```

### 5.3.3 条件与失败场景

触发条件是应用把攻击者输入当作模板源码（例如 `createSSRApp({ template: userProvidedHtml })`）；把用户输入绑定到 data 或 `v-html` 与「当模板源码」是不同路径，后者才会在服务端编译执行。`vue-template-compiler` 的具体 CVE 编号与受影响版本 CVE-2024-6783（影响 vue-template-compiler 2.0.0–2.7.16，Vue 2 已 EOL；Vue 3 已修复）；该 CVE 是经原型污染的客户端 XSS，不是 SSR RCE 的直接证明。Vue CSTI payload 与版本相关编译器 gadget 见 [Client Side Template Injection](../../User%20input/Reflected%20Values/Client%20Side%20Template%20Injection/README.md)；本条与客户端 CSTI 的边界在于执行位置是服务器。

---

# 0x06 动态属性名 / 事件名与 SSR 解析差异

## 6.1 动态属性名与事件名（v-bind:[attr] / v-on:[event]）

### 6.1.1 机制

在 `v-bind:[attr]` 或 `v-on:[event]` 中使用用户提供的属性名 / 事件名，会扩大攻击面并可能绕过应用白名单。Vue 有自己的属性 / 事件处理逻辑，CSP 仍然生效；不要假定每个 `on*` 名称都会变成原生 handler，应按部署的 Vue 版本验证行为。

### 6.1.2 怎么用（payload 原样）

```html
<img v-bind:[userAttr]="payload">
<!-- userAttr = 'onerror', payload = 'alert(1)' -->
```

### 6.1.3 条件与失败场景

前置条件：部署版本支持动态参数语法，且应用允许用户控制参数名。失败场景：Vue 的属性 / 事件处理拦下非预期名称、应用侧白名单过滤、CSP 阻止内联处理器；不同版本的可利用性不同，需实测。不要只测 `onerror`，同时覆盖 `onfocus`、`onclick` 等事件名与 `href`、`src` 等属性名。

## 6.2 SSR 对象 v-bind 的 CR 属性名拆分

### 6.2.1 机制

审计 SSR 时，要测试用 `v-bind="attrs"` 展开的对象的**键**，而不只是值。`@vue/server-renderer` 3.5.x 至 3.5.41（以及 3.6.0-rc.0–rc.5）在检查动态属性名时使用的黑名单漏掉了回车符（`U+000D`）。攻击者可控的键中若含原始 CR，该字节会进入 HTML 响应；浏览器把 CR 规范化为 LF，并把一个本意是单个名字的属性拆成多个属性。当来自 CMS、表单构建器、API 或存储 JSON 的对象被展开到元素上时，这可能形成零交互 XSS。公告发布时未列出修复版本。<sup>[9]</sup>

### 6.2.2 怎么用（payload 原样）

```js
// Reaches <input v-bind="attrs"> during SSR
const attrs = {
  ['x\rautofocus\ronfocus']: 'alert(document.domain)'
}
// Browser parses: x="" autofocus="" onfocus="alert(document.domain)"
```

### 6.2.3 条件与失败场景

这是**仅限 SSR** 的解析器差异：客户端 Vue 使用 `setAttribute()`，会拒绝这样的名字。应把键经真实输入路径送入（例如 JSON `"x\rautofocus\ronfocus"`），在 hydration 之前检查原始响应字节，并验证中间层是否保留 CR。代码审计应同时追踪属性名与值进入 `v-bind="object"` 或等价 render function props 的路径。<sup>[9]</sup> 修复版本为 3.5.42（3.6 分支为 3.6.0-rc.6）；GitHub Advisory Database 的审核条目与 OSV 均列出该修复，v3.5.42 起 `unsafeAttrCharRE` 已包含 `\u000d`。仓库安全公告页仍显示 Patched versions: None。

## 6.3 SSR 对象绑定中的小写事件属性

### 6.3.1 机制

Vue 3 SSR 中，`ssrRenderAttrs()` 会跳过 `isOn()` 识别为事件 prop 的键。该谓词识别 `onClick`，但不识别 `onfocus` 这类小写 HTML 事件名。应用若把攻击者可控对象的**键和值**展开进 `v-bind="attrs"`，就可能把小写事件处理器渲染进服务端 HTML。<sup>[11]</sup><sup>[12]</sup>

### 6.3.2 怎么用（payload 原样）

把下列测试对象展开到 `<input>` 上：

```js
// 传给 v-bind="attrs" 的测试对象
const attrs = {
  autofocus: '',
  onfocus: 'alert(1)'
}
```

检查原始 HTML 响应，再在启用脚本的情况下加载该响应。

### 6.3.3 条件与失败场景

结果取决于元素、浏览器焦点行为与 CSP；客户端 Vue 渲染走不同路径。该测试与上面的 CR 属性名拆分是两条独立路径：键中不含非法字符。失败场景：浏览器不自动聚焦、CSP 拦截内联事件处理器、服务端渲染路径不展开对象键。该结论来自源码级分析；截至 2026-12-10 未检索到对应的正式公告或 CVE，`isOn()` 在 v3.5.41、v3.5.47 与 v3.6.0-rc.2 中行为相同（识别 onClick、不识别 onfocus），使用 `ssrRenderAttrs` 展开攻击者可控键的 Vue 3 SSR 版本均具备该条件。

---

# 0x07 vue-i18n 原型污染与 HTML 上下文混淆

## 7.1 flat-JSON resolver 原型污染

### 7.1.1 机制

`vue-i18n` 的 flat-JSON resolver 曾接受 `__proto__` 路径，向 `Object.prototype` 写入属性。应追踪攻击者能否提供 locale 对象或远程翻译包，再寻找被污染属性到达的二级 gadget；不要只把写入本身当作代码执行。<sup>[4]</sup>

### 7.1.2 怎么用（payload 原样）

```js
handleFlatJson({ '__proto__.polluted': 'yes' })
console.log(({}).polluted) // "yes" on affected versions
```

### 7.1.3 条件与失败场景

前置条件：使用受影响版本、flat-JSON 解析路径可达、攻击者能提供含 `__proto__` 键的对象。失败场景：修复版本拒绝了该路径、输入在到达 resolver 前被清洗、或没有可用的二次 gadget。修复版本为 9.14.3、10.0.6、11.1.2（CVE-2025-27597）；受影响范围：vue-i18n >=9.1.0 <9.14.3、>=10.0.0-alpha.1 <10.0.6、>=11.0.0-beta.0 <11.1.2（@intlify/vue-i18n-core 自 9.2.0 起）；相关通用机制见 [Prototype Pollution](../../User%20input/Reflected%20Values/Prototype%20Pollution/README.md)。

## 7.2 escapeParameterHtml 与最终翻译串

### 7.2.1 机制

不要把 `escapeParameterHtml: true` 当作**最终翻译串**的消毒器。受影响的 `vue-i18n` 版本会把插值参数按文本转义，但当翻译把参数放进 HTML 属性、且结果再传给 `v-html` 时，仍可能产生可执行标记。远程管理的翻译与低权限 locale 编辑场景尤其相关。<sup>[10]</sup>

### 7.2.2 怎么用（payload 原样）

```html
<!-- message: <img src=x onerror="{payload}"> -->
<p v-html="$t('warning', { payload: 'alert(document.domain)' })"></p>
```

### 7.2.3 条件与失败场景

应审计每一条 `$t()` / `t()` 流入 `v-html` 的路径，并在明确策略下消毒完整渲染结果。对应公告把 9.14.5、10.0.8、11.1.10 列为各维护分支的首个修复版本。<sup>[10]</sup> 失败场景：`v-html` 只渲染静态翻译、参数未进入属性上下文、或输出经过完整 HTML 消毒。

---

# 0x08 通用 Web 漏洞与安全头陷阱

## 8.1 CSRF（Axios / fetch）

### 8.1.1 机制

SPA 仍需要有意的 CSRF 防御。`SameSite=Lax` 或 `Strict` 能阻挡许多跨站请求携带 Cookie，但覆盖范围取决于请求方法、导航上下文、浏览器行为，以及兄弟子域是否被攻击者控制。<sup>[7]</sup>

### 8.1.2 怎么用（payload 原样）

```js
axios.post('/api/transfer', data, {
  headers: { 'X-CSRF-TOKEN': token }
})
```

### 8.1.3 条件与失败场景

失败场景：`SameSite=Lax` 下顶层 GET 导航仍携带 Cookie；`SameSite=None` 必须配合 `Secure`，跨站场景重新暴露；应用只对部分方法校验 Token。检测时应确认 Token 的生成、绑定与校验位置，以及 axios 是否真的从页面或 Cookie 读取并发送 Token（示例只演示了发送）。相关攻击面见 [Cross Site Request Forgery](../../User%20input/Forms-WebSockets-PostMsgs/Cross%20Site%20Request%20Forgery/README.md)，Cookie 配置见 [Cookies Hacking](../../User%20input/HTTP%20Headers/Cookies%20Hacking/README.md)。

## 8.2 点击劫持

### 8.2.1 机制

用 CSP `frame-ancestors` 阻止页面被框架化；`X-Frame-Options` 是有用的遗留回退。两者同时下发属于纵深防御，而不是现代标准浏览器硬性要求。<sup>[8]</sup>

### 8.2.2 怎么用（payload 原样）

```http
X-Frame-Options: DENY
Content-Security-Policy: frame-ancestors 'none';
```

### 8.2.3 条件与失败场景

失败场景：仅发 `X-Frame-Options` 且值被旧浏览器忽略、`frame-ancestors` 被错误拼写或被其他响应头覆盖；同源框架化若业务允许，仍需单独评估点击劫持。检测可在页面加载时由 JavaScript 检查 `window.top !== window.self`，但该脚本本身可被绕过（基于机制推导）。相关通用问题见 [Clickjacking](../../User%20input/HTTP%20Headers/Clickjacking/README.md)。

## 8.3 CSP 陷阱

### 8.3.1 机制

运行时模板编译可能与严格 CSP 冲突。优先使用仅运行时构建（runtime-only）加预编译模板，使应用不需要 eval 类编译；应确认确切的 Vue 版本与构建，而不是盲目添加 `'unsafe-eval'`（基于机制推导）。

### 8.3.2 怎么用（payload 原样）

```http
Content-Security-Policy: default-src 'self'; script-src 'self';
```

### 8.3.3 条件与失败场景

失败场景：应用仍使用完整构建并在浏览器内编译模板，`script-src` 不含 `'unsafe-eval'` 时模板编译失败；反过来，为了「让页面跑起来」加入 `'unsafe-eval'` 会弱化 CSP，使注入的表达式更容易执行。Vue 2 / Vue 3 的构建产物名与 `unsafe-eval` 的确切条件需按部署版本确认。相关绕过面见 [CSP Bypass](../../User%20input/HTTP%20Headers/CSP%20Bypass/README.md)。

---

# 0x09 供应链攻击与 Nuxt 边界

## 9.1 node-ipc 供应链破坏（2022 年 3 月）

### 9.1.1 机制

**node-ipc** 被蓄意破坏的事件——该包经 Vue CLI 的传递依赖被拉入——显示了不受信任的传递依赖如何在开发机上执行恶意代码并破坏文件。应锁定版本并经常审计。<sup>[5]</sup>

### 9.1.2 怎么用（payload 原样）

```shell
npm ci --ignore-scripts   # safer install
```

### 9.1.3 条件与失败场景

前置条件：开发机在构建或运行中加载了受影响版本的 node-ipc，peacenotwar 作为依赖在 node-ipc 被调用时执行（该包没有 `postinstall`）；这是开发环境供应链事件，不等于生产服务器被直接攻陷。`npm ci --ignore-scripts` 能减少安装脚本执行，但挡不住模块被 import 时的副作用，且依赖 `postinstall` 构建的包会失效（基于机制推导）。受影响版本（Snyk）：9.2.2、10.1.1、10.1.2、11.0.0、11.1.0（CVE-2022-23812 覆盖 10.1.1–10.1.2；10.1.1/10.1.2 与 9.2.2 已从 npm registry 撤下）；依赖链：@vue/cli@5.0.1（及 4.5.15）→ @vue/cli-ui / @vue/cli-shared-utils → node-ipc@^9.2.1 / ^9.1.1，5.0.4 起移除该依赖；相关通用问题见 [Dependency Confusion](../../Supply%20Chain%20%26%20Identifier%20Abuse/Dependency%20Confusion/README.md)。

## 9.2 Nuxt 服务端 payload 与数据端点

Nuxt 的 `__NUXT_DATA__` payload 泄露、`_payload.json` 缓存问题与暴露的 Vite dev server 在本文只保留入口名称，不展开利用细节。Nuxt 相关细节参见 SSR Meta-Frameworks（待建）。

---

# 0x0A 防御与工具

## A.1 检测

以下检测项由机制推导，未在具体部署上实测（基于机制推导）：

- **代码审计**：搜索 `v-html`、`v-bind:href` / `:href` / `:src`、`v-bind:[` / `v-on:[`、`template:`（参数来自用户）、`eval(` / `new Function`、`Vue.filter(`、`$t(` / `t(` 流入 `v-html`，以及 SSR 中的 `v-bind="` 对象展开。
- **运行时探测**：向所有反射 / 存储点发送 canary 字符串；对 SSR 页面在 hydration 前抓原始响应，检查属性名中是否出现裸 CR 或异常属性拆分；用小写事件测试对象检查服务端 HTML；用 `{{7*7}}` 类 payload 检测 CSTI（细节见 [Client Side Template Injection](../../User%20input/Reflected%20Values/Client%20Side%20Template%20Injection/README.md)）。
- **依赖检查**：`npm ls vue @vue/server-renderer vue-i18n`、`npm audit`，并检查 lockfile 与安装脚本。
- **响应头检查**：确认 CSP、`X-Frame-Options`、Cookie 的 `SameSite` / `Secure` 配置。

## A.2 加固

| # | 措施 | 落地要点 |
|---|---|---|
| 1 | 在字符串进入 `v-html` 前消毒（DOMPurify） | 对完整 HTML 做上下文合适的消毒，而不是只删 `<script>` |
| 2 | 白名单 scheme、属性、组件与事件 | 禁止把攻击者可控属性名展开到 SSR 元素；`userChoice` 限制到预期组件 |
| 3 | 避免 `eval` 与动态模板 | 用 computed 属性替换遗留 filter；更不让用户输入成为模板源码 |
| 4 | 每周修补依赖并监控公告 | 关注 Vue、`@vue/server-renderer`、`vue-i18n` 与构建工具 |
| 5 | 发送强 HTTP 头（CSP、HSTS、XFO、CSRF） | CSP 不使用 `'unsafe-eval'` 兜底；`frame-ancestors` 与 XFO 同发 |
| 6 | 用审计、lockfile 与签名提交锁定供应链 | 定期 `npm audit`，固定版本并审查安装脚本 |

表中第 1–6 条对应加固清单；以下为基于机制推导的补充：使用 runtime-only 构建与预编译模板，确认版本与构建后再决定是否需要 `unsafe-eval`；对 URL 属性做 scheme 白名单，重定向走服务端短标识映射；`$t()` 结果进入 `v-html` 前消毒完整渲染串；`npm ci --ignore-scripts` 会跳过依赖的构建脚本，依赖 `postinstall` 的包需要另行处理。

## A.3 工具

| 工具 | 用途 | 依据 |
|---|---|---|
| DOMPurify | 消毒进入 `v-html` 的完整 HTML | 加固清单 |
| npm / `npm ci` / `npm audit` | 锁定依赖、检查安装脚本与已知漏洞 | 加固清单 + 机制推导 |
| 浏览器 DevTools | 查看 `__vue_app__`、测试焦点行为、观察控制台 | 机制推导 |
| curl / Burp Suite | 抓取 hydration 前原始响应、检查响应头与 CR 字节 | 机制推导 |

## 参考资料

- [1] [Vue XSS Guide: Examples and Prevention](https://www.stackhawk.com/blog/vue-xss-guide-examples-and-prevention/)
- [2] [Vue JS Security](https://medium.com/@isaacwangethi30/vue-js-security-6e246a7613da)
- [3] [Security | Vue.js](https://vuejs.org/guide/best-practices/security)
- [4] [Vue I18n Allows Prototype Pollution in handleFlatJson (GHSA-p2ph-7g93-hw3m)](https://github.com/advisories/GHSA-p2ph-7g93-hw3m)
- [5] [Alert: peacenotwar module sabotages npm developers in the node-ipc package to protest the invasion of Ukraine](https://snyk.io/blog/peacenotwar-malicious-npm-node-ipc-package-vulnerability/)
- [6] [OWASP - Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [7] [MDN - Secure cookie configuration and SameSite](https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Cookies)
- [8] [MDN - Clickjacking defenses](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Clickjacking)
- [9] [XSS in @vue/server-renderer via missing CR in attribute-name blacklist](https://github.com/vuejs/core/security/advisories/GHSA-g2v6-rqmx-r4w6)
- [10] [vue-i18n's escapeParameterHtml does not prevent DOM-based XSS through tag attributes](https://github.com/advisories/GHSA-x8qp-wqqm-57ph)
- [11] [Vue server renderer source - ssrRenderAttrs()](https://github.com/vuejs/core/blob/v3.5.41/packages/server-renderer/src/helpers/ssrRenderAttrs.ts)
- [12] [Vue shared source - isOn() event-name predicate](https://github.com/vuejs/core/blob/v3.5.41/packages/shared/src/general.ts)
- [13] [MDN — Element.innerHTML（Security considerations）](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML)
- [14] [Vue 3 Migration Guide — Filters](https://v3-migration.vuejs.org/breaking-changes/filters.html)