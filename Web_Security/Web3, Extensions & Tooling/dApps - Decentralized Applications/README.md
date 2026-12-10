---
attack_surface: [客户端利用, 认证/授权绕过, 竞态/时序]
impact: [信息泄露, 身份伪造, 权限提升, 完整性破坏, 可用性破坏]
risk_level: 中
---

# DApps - Decentralized Applications — Web3 DApp 的前端、钱包与后端信任边界

> 关联文档：[XSS](../../User%20input/Reflected%20Values/XSS/README.md) · [Dependency Confusion](../../Supply%20Chain%20%26%20Identifier%20Abuse/Dependency%20Confusion/README.md) · [Race Condition](../../User%20input/Bypasses/Race%20Condition/README.md)

---

# 0x01 原理与分类

## 1.0 TL;DR

DApp（去中心化应用）把部分应用状态或执行放在智能合约或其他 P2P 协议中；生产环境中的 DApp 多是混合系统，链上组件之外还有普通 Web 前端、RPC provider、indexer 与中心化 API，因此「去中心化」描述的是架构属性，既不保证安全，也不意味着没有服务器<sup>[1]</sup>。

攻击链沿信任边界推进：先判定 DApp 属于 API-less、API-enabled 还是 full-scale，再定位前端/钱包/provider、链下后端与链上状态、签名授权、赞助交易这几条边界，寻找「链下组件信任了未经验证的链上输入」或「钱包展示与签名实际效果不一致」的缺口，最后用构造的 calldata、签名、事件或 `UserOperation` 换取资金、链下余额或特权执行。

本文名词：provider 指注入页面的钱包接口对象（如 `window.ethereum`），EIP-6963 是让多个钱包同时被发现的多注入 provider 发现规范，WalletConnect 是钱包与 DApp 之间的会话协议；permit 指 EIP-2612 的链下签名授权，Permit2 是另一套签名授权合约；relayer、bundler、paymaster 分别指代提交交易、打包 `UserOperation`、代付 gas 的角色，`UserOperation` 是账户抽象的交易对象；indexer 把链上事件整理为可查询数据，finality 指区块最终确定、不可回滚的状态，reorg 是链重组。

## 1.1 攻击面

上链改变信任边界，但不自动缩小攻击面：智能合约、前端、钱包/provider 桥、RPC 与索引设施、relayer 以及中心化 API 都需要评估。本篇聚焦 DApp 的前端、钱包/provider 与后端信任边界。按是否依赖中心化 API/后端，Web3 DApp 可分为三类<sup>[1]</sup>：

| 架构 | 组成与信任点 | 典型例子 | 主要评估面 |
|---|---|---|---|
| **API-less** | 不依赖中心化 API/后端，区块链即后端；完全去中心化，可直接通过区块链访问；客户端通过钱包签名交易，通过节点读取链上数据 | 纯链上交互的前端 | 注入 provider、节点读取、前端篡改 |
| **API-enabled** | 核心功能在链上，但依赖中心化 API 收集信息；大部分去中心化；客户端仍通过钱包与链交互 | NFT minting：服务器接收图片上传，客户端用钱包 mint | 图片上传接口、客户端钱包 mint 流程 |
| **Full-scale** | 同时有中心化 API 与后端服务器；可能部分去中心化——客户端可用钱包操作链上，后端通常也能在链上执行操作 | 跨链桥：需要链下组件与不同链上的合约通信以完成资产转移 | 链下组件与多条链上合约的通信、后端链上操作 |

三类架构的区分只说明链下组件有多少，不说明风险高低；风险取决于每条信任边界上是否做了校验。把 DApp 拆成下面几层后，攻击面更清楚：

| 层 | 组件 | 被信任的假设 | 失效后果 | 章节 |
|---|---|---|---|---|
| 前端 | 页面 JS、前端依赖、钱包 SDK、分析脚本、CDN 资源 | 用户看到的交易就是即将签名的交易 | XSS 或供应链篡改 calldata、收款地址、spender、`operation` 类型 | 0x03 |
| 钱包/provider | `window.ethereum`、EIP-6963 发现、WalletConnect 会话 | provider 身份可信、会话 origin 与 metadata 一致、链切换成功 | 钱包仿冒、会话钓鱼、错误网络下签名 | 0x04 |
| 签名授权 | ERC-2612 permit、Permit2、typed data、后端保存的签名 | 签名只用于声明用途，收到签名即动作完成 | 授权被 relayer 延迟兑现、permit-drainer | 0x05 |
| 链下账本/索引 | RPC、webhook、indexer、缓存、消息队列 | 首次看到的事件即最终、事件来自真合约 | reorg 后余额仍在、indexer 投毒、事件重放 | 0x06 |
| 后端交易与资产处理 | 注册/提现/桥入账/计价接口 | 调用受限、合约地址已校验、资产类别识别正确 | 烧 gas、DoS、竞态、假合约入账、假 NFT 计价 | 0x07 |
| 赞助交易/AA | relayer、bundler、paymaster | 只赞助自家前端的预期操作、revert 可回退经济影响 | gas-drain、策略绕过、受害者浏览器代签 | 0x08 |

区块链与交易的基础概念不属于本篇范围，可参见《Blockchain and Crypto-Currencies — Basic Concepts》（待建）。

## 1.2 分类依据

按「哪条信任假设失效」划分，Web3 DApp 的风险可归为七类：

| 分类 | 核心失效 | 本文落点 |
|---|---|---|
| **错误处理的链上交易（Mishandled On-Chain Transactions）** | 格式错误或无限制的交易 API、缺少等待响应与区块确认的逻辑、敏感数据暴露、对失败/revert/内部交易处理不当，允许恶意 calldata 注入 | 0x07 的烧 gas、DoS 与竞态场景 |
| **合约驱动的后端攻击（Smart-Contract-Driven Backend Attacks）** | 合约与数据库之间同步敏感数据而不校验、不检查事件发出者或合约地址、合约漏洞污染后端逻辑 | 0x06 indexer 投毒、0x07.4 合约地址校验 |
| **加密资产操作缺陷（Flawed Crypto-Asset Operations）** | 混淆不同代币类型（native 与 ERC-20）、忽略小数精度、失败转账或内部交易处理不当、接受假币/通缩币/rebase 币/滑点币而不校验，可通过代币元数据注入 payload | 0x07.5 资产类别 |
| **钱包/provider 信任边界失效（Wallet / Provider Trust Boundary Failures）** | 信任 `window.ethereum`、WalletConnect 会话 metadata、切链提示或注入 provider 发现而不校验；恶意扩展、仿冒钱包对象或被控依赖可改写 provider 方法、交易参数、图标或钱包身份，把用户引向攻击者控制的签名流程 | 0x04 |
| **签名式授权滥用（Signature-Based Authorization Abuse）** | 把 `eth_sign`、`personal_sign`、`eth_signTypedData_v4`、`permit` 等链下授权当作「无害」；这些签名可授予 allowance、批准 relayer、授权无 gas 操作或满足后端流程，而用户从未看到链上 approve 交易 | 0x05 |
| **RPC/indexer/finality 假设（RPC / Indexer / Finality Assumptions）** | 假设最新日志、回执或后端索引已经最终确定；依据未确认事件给余额入账、发奖励、解锁桥资产或更新链下状态，可被 reorg、不一致的 RPC 视图或投毒的 indexer 利用 | 0x06 |
| **bundler/relayer/paymaster 滥用（Bundler / Relayer / Paymaster Abuse）** | 赞助交易与账户抽象把部分信任边界移到链下；任何接受任意 `UserOperation`、替用户付 gas 或转发签名执行的 API，都会成为 gas-drain、策略绕过与重放类滥用的目标 | 0x08 |

七类并不互斥：同一漏洞常同时落在多条信任边界上，例如一次 reorg 既会造成链下余额错误，也可能触发后端重复结算。

# 0x02 检测 / 前置条件

## 2.1 侦察与指纹

评估从组件与信任边界入手，以下检查面基于机制推导：

- **判定架构**：观察页面是否只通过钱包与 RPC 读写链上状态，还是另有自建 API。抓取 XHR/fetch 请求，区分读取公开链上数据、上传 metadata、订单/注册/提现等写操作；三类架构的信任点不同，full-scale 还要看后端是否持钥或代发交易。
- **枚举 provider 与钱包**：记录 `window.ethereum` 最终由哪个扩展注入；检查页面是否监听 EIP-6963 的 provider 公告、是否按稳定的钱包元数据固定 provider；多钱包并存时观察页面选择哪个、钱包名称与图标来自哪里、是否原样进入 DOM。
- **检查钱包事件与切链**：审 `accountsChanged`、`chainChanged` 的处理；触发 `wallet_switchEthereumChain` 后拒绝或延迟切换，观察页面是否仍按新链构建交易；检查待签交易中的 `chainId`、`to`、`data`、`value` 是否与页面声明的网络一致。
- **定位签名面**：在前端与后端搜索 `permit`、`permit2`、`eth_signTypedData`、`personal_sign`、`isValidSignature`，以及保存签名供稍后广播的接口；记录每个签名请求的 domain、types、message 与实际 verifier。
- **梳理链下状态**：找入金、桥、奖励、游戏余额的入账时机，确认是首次看到事件还是等待确认数/最终性；检查 indexer、webhook、队列消费者是否校验发出事件的合约地址、是否幂等、能否处理 reorg 回滚。
- **找后端代发与资产处理**：找注册地址、提现、桥入账、NFT/代币计价等接口；观察是否代付 gas、是否校验目标合约地址、是否区分 native、ERC-20 与 NFT 等资产类别。
- **找赞助交易入口**：找 relayer、bundler、paymaster 相关端点，确认其接受的输入是 calldata 还是 `UserOperation`、有哪些策略与额度、revert 后费用如何处理。

## 2.2 前置条件与限制

| 条件 | 说明 | 不满足时 |
|---|---|---|
| 目标存在链下信任决策 | 后端代发/代记账、relayer 兑现签名、sponsor 代付、indexer 入账 | 纯 API-less 且只读公开链上数据的 DApp，相关面不成立 |
| 攻击者可触达入口 | 直接调用 API，或通过 XSS/钓鱼让用户在钱包中签名 | 输入无法进入信任决策 |
| 用户会完成签名/确认 | 钱包会展示交易或 typed data；用户仍可核对并拒绝 | 攻击止步于最后一步 |
| 后端持有可损耗资源 | gas 资金、sponsor 余额、可动用的合约权限或公司私钥 | 影响降为逻辑错误或信息泄露 |
| 链上最终性窗口可被利用 | 入账发生在确认/最终性之前，且存在 reorg 或交易延迟 | 只能观察到已最终确定的状态 |
| 多钱包或可控组件 | 多个 provider 并存、依赖/前端可被篡改、WalletConnect 会话可伪造 | provider 混淆与供应链路径受限 |

# 0x03 Web2 漏洞在 DApp 中的放大

## 3.1 客户端、服务端与供应链

### 3.1.1 机制

Web2 漏洞仍然影响 DApp，但影响方式随架构变化：

- **客户端漏洞**：Web3 DApp 中通常是客户端通过钱包在链上执行操作，因此 XSS 一类能在客户端执行 JS 或篡改页面内容的攻击影响更大——攻击者可以接触钱包，说服用户对链上执行非预期操作。客户端在签名前仍可审核操作，但攻击者若篡改页面内容，可以诱导用户签署一笔执行非预期操作的交易。
- **服务端漏洞**：依赖后端服务器的 DApp 仍存在服务端漏洞，影响取决于架构；攻击者可能在后端找到公司密钥，从而动智能合约中的资金，或实施账号接管，窃取用户的资金或 NFT。
- **供应链失陷**：前端依赖、钱包 SDK、分析脚本或 CDN 托管资源被篡改，在 Web3 中可能是灾难性的。篡改签名弹窗、钱包连接器或交易构建辅助代码，可以在钱包提示出现前悄悄替换 calldata、目标地址、spender 地址或 `operation` 类型。

如果 DApp 不使用后端，或后端只提供公开链上数据或静态页面，攻击面会相应缩小。

### 3.1.2 怎么用

审查时按三个载体分别验证（基于机制推导）：

1. **客户端**：找能把攻击者内容写入签名弹窗附近区域的注入点，例如 [XSS](../../User%20input/Reflected%20Values/XSS/README.md)；确认脚本执行后能访问 provider，并在交易构建到钱包弹窗之间改写 calldata、收款地址、spender 或 `operation` 类型。
2. **服务端**：检查后端是否持有公司密钥或合约权限、是否存在账号接管路径；服务端漏洞的最终影响取决于后端能操作哪些链上资产。
3. **供应链**：审前端依赖、钱包 SDK、分析脚本与 CDN 资源；检查 signing modal、wallet connector、transaction-building helper 是否可被替换，替换后能否在钱包提示出现前改写交易字段。依赖混淆类风险见 [Dependency Confusion](../../Supply%20Chain%20%26%20Identifier%20Abuse/Dependency%20Confusion/README.md)。

### 3.1.3 条件与失败场景

- 客户端注入需要能在钱包弹窗出现前执行并持续篡改页面；钱包仍会展示操作详情，用户核对后拒绝则攻击失败。
- 服务端路径需要后端确实持有可动用资金/权限，或存在可接管的账户；只读后端的影响有限。
- 供应链路径需要被篡改的依赖或 CDN 资源实际加载，且篡改发生在签名流程内；完整性与版本锁定会提高难度。
- DApp 无后端，或后端只提供公开链上数据/静态页面时，服务端与部分供应链面缩小。

# 0x04 钱包、Provider 与钱包发现滥用

## 4.1 注入 provider、钱包发现与会话钓鱼

### 4.1.1 机制

现代 DApp 常把钱包/provider 层当作管道，但它本身就是攻击面：

- **注入 provider 混淆**：历史上许多 DApp 信任 `window.ethereum` 中出现的任何对象；同时安装多个扩展时，「最后一个注入者获胜」（last injector wins）与钱包仿冒成为现实攻击路径。
- **EIP-6963 滥用**：EIP-6963 改善多钱包发现，但规范明确指出 provider 对象篡改（provider-object tampering）、钱包仿冒/操纵（wallet imitation/manipulation），甚至恶意 SVG 图标（malicious SVG icons）都是安全问题<sup>[2]</sup>。测试时检查 DApp 是否按稳定的钱包元数据固定 provider，以及两个被公告的 provider 能否复用或篡改同一标识符。
- **WalletConnect / 会话钓鱼**：应用或钱包若不校验真实 origin 与声明的 metadata，钓鱼域仍能呈现可信的会话请求；「先连钱包、后检查」的流程尤其危险<sup>[3]</sup>。
- **盲切链**：部分流程调用 `wallet_switchEthereumChain` 后立即构建交易，假设切换成功；若应用保留过期的 provider 状态或混用不同链的 RPC，用户会在错误网络上下文下签名。

审查 DApp 时，把钱包连接层当作认证边界：检查 provider 发现、事件处理（`accountsChanged`、`chainChanged`）、切链后的交易构建，以及外部钱包元数据是否未经净化就被反射进 DOM。

签名工作流被篡改与 Safe delegatecall 代理接管的细节见《Web3 Signing Workflow Compromise & Safe Delegatecall Proxy Takeover》（待建）。

### 4.1.2 怎么用

以下检查步骤基于机制推导：

1. 在多钱包环境加载页面，记录 `window.ethereum` 最终指向哪个 provider，以及页面是否监听 EIP-6963 公告、是否按稳定元数据固定 provider。
2. 构造两个公告相同或冲突标识符/元数据的 provider，观察页面选择谁、展示的钱包名称与图标是否可被篡改，元数据是否未经净化进入 DOM。
3. 对 WalletConnect 会话，比较会话请求中的真实 origin 与声明的 metadata，确认应用或钱包会拒绝不一致的请求。
4. 触发 `wallet_switchEthereumChain` 后拒绝、延迟或切到错误链，检查页面是否重新读取 `chainId` 再构建交易，以及 `accountsChanged`、`chainChanged` 后状态是否刷新。
5. 抓取切链后的待签交易，核对 `chainId`、`to`、`data`、`value` 与页面所述网络和操作是否一致。

### 4.1.3 条件与失败场景

- 需要多个钱包/扩展并存，或攻击者能注入/仿冒 provider；单一可信钱包环境下 last injector 问题不成立。
- DApp 若按稳定元数据固定 provider，仿冒或标识符复用会被发现。
- WalletConnect 钓鱼需要应用或钱包缺失 origin 校验；若会话请求校验了真实 origin，钓鱼域无法通过。
- 盲切链需要应用在切换结果未确认时构建交易，或混用不同链的 RPC；正确重读链状态可阻断。
- 用户仍需在钱包中确认；钱包展示真实链与目标时，错误网络交易可能被拒绝。

# 0x05 签名式授权与无 gas 滥用

## 5.1 permit、Permit2 与 typed-data 授权

### 5.1.1 机制

许多 DApp 中最危险的动作已不是链上 `approve`，而是稍后由 relayer 或 router 兑现的链下签名：

- **`permit` / 签名授权**：ERC-2612 允许通过签名消息修改 `allowance`。钓鱼页或被控前端可以让受害者签署一笔授权，随后由任意 relayer 提交<sup>[4]</sup>。
- **Relayer 可选性**：ERC-2612 规范明确说明，relayer 获得一个免费选择权，可以在 `deadline` 之前提交或扣留已签名的 permit；因此「收到签名 == 动作已发生」的后端流程是错误的<sup>[4]</sup>。
- **Typed-data UX 缺口**：钱包可能展示 domain 与字段名，却未解释签名的实际效果，涉及嵌套 calldata、router 或 multicall 时尤其如此。
- **Permit-drainer 模式**：drainer 不请求可见的 `approve`，而请求授权 spender 或 relay 路径的 typed-data 签名。ERC-2612 与 Permit2 的消息格式和 nonce 模型不同，测试重放、deadline 与 spender 绑定时必须先确认具体 verifier<sup>[4]</sup><sup>[5]</sup>。

### 5.1.2 怎么用

测试时在前端与后端搜索 `permit`、`permit2`、`eth_signTypedData`、`personal_sign`、`isValidSignature`，以及任何保存签名供稍后广播的 API；确认 nonce、deadline、链/域分离、spender 绑定与预期执行路径确实在服务端或链上被校验。

在此基础上按以下顺序验证（基于机制推导）：

1. 截获签名请求，记录 domain、types 与 message，确认钱包向用户展示的内容与原始数据一致。
2. 确认 verifier 是 ERC-2612 代币还是 Permit2 合约，并核对对应的 nonce 模型；两者的消息格式与 nonce 模型不同。
3. 检查 `deadline`、`spender`、金额或授权范围与 owner 是否被签名绑定；在其他链、其他 spender 或过期后重放，观察是否被拒。
4. 检查后端是否把「收到签名」当作「已执行」，是否保存签名稍后广播；若保存，确认第三方能否抢先提交该签名。

### 5.1.3 条件与失败场景

- 需要受害者完成签名；钱包虽展示 domain 与字段，但可能不足以解释实际效果。
- nonce、`deadline`、chain/domain 与 spender 绑定分别阻断对应的重放路径；任一校验缺失时，相应的重复提交、过期提交、跨链提交或替换 spender 就可能成立（基于机制推导）。
- ERC-2612 只适用于实现该接口的代币；Permit2 需要目标集成其合约。
- relayer 需要 gas 且 `deadline` 未过；签名被扣留至过期则失效。
- 后端若在广播前校验签名与实际执行路径，drainer 的效果受限。

# 0x06 链下状态、最终性与 Indexer 失步

## 6.1 reorg、RPC split-brain 与事件重放

### 6.1.1 机制

DApp 通常不会为每个动作直接读取原始链上状态，而依赖 RPC provider、webhook、indexer、缓存与消息队列。这带来四类利用机会：

- **Reorg 敏感记账**：后端若在首次看到事件时给存款、桥转账或游戏余额入账，而不是等待足够确认数/最终性，用户就可能从一笔 reorg 后消失的交易取得可花费的链下余额。
- **RPC split-brain**：一个组件用一个 RPC 端点模拟调用，另一个组件却通过不同 provider 监听日志或广播交易；不一致的 mempool 视图、滞后节点或链特定行为可制造竞态或逻辑绕过。
- **Indexer 投毒**：自定义 indexer 若信任每一个发出的事件，或在解码日志时不校验发出合约/地址，就能把攻击者控制的数据导入数据库、排行榜、桥流水线或奖励系统。
- **后端动作不安全重放**：webhook 驱动的机器人、结算 worker 或队列消费者常假设事件处理是幂等的；同一事件在重试或 reorg 回滚后再次投递时，移动资金的动作可能执行多次。

链尖看到的区块不一定已最终确定，因此 indexer 与移动资金的后端必须区分 inclusion 与 finality，并能对重组做对账<sup>[6]</sup>。

### 6.1.2 怎么用

审查时重点看确认数、reorg 回滚、重复投递与事件消费者中的合约地址 allowlist（以下为基于机制推导的验证顺序）：

1. **入账时机**：观察首次看到事件到入账之间的间隔，确认是否等待确认数/最终性；若未等待，测试在 reorg 窗口内能否使用该余额。
2. **RPC 一致性**：比较模拟、日志监听与广播使用的 provider、`chainId` 和块高；在测试链或可回滚环境制造分叉、节点滞后或替换交易，观察组件间的状态差异。
3. **事件来源**：用自己部署的合约发出同名事件或构造日志字段，观察 indexer 是否校验发出事件的合约地址。
4. **重放与幂等**：重复投递 webhook 或重放同一事件，观察消费者是否去重，是否重复执行移动资金的动作。
5. **回滚**：模拟 reorg 或回滚后检查后端是否撤销已入账余额、重新同步索引并补偿下游状态。

### 6.1.3 条件与失败场景

- 后端在确认或最终性之前入账，且余额可立即使用。
- reorg、交易替换或节点滞后实际发生；在最终性之后，单纯等待更多区块即可消除该窗口。
- indexer 不校验发出事件的合约，攻击者又能部署并触发事件。
- webhook 采用至少一次投递、队列重试或存在 reorg 回滚，而消费者没有去重。
- 若等待足够确认数、校验事件来源、幂等去重并对 reorg 对账，上述路径失败。
- full-scale 架构中不同组件使用不同 RPC 时，split-brain 更易出现。

# 0x07 CertiK 场景：链上交易与资产操作失配

以下五个场景来自 CertiK 对 DApp 攻击的归纳<sup>[1]</sup>。

## 7.1 Wasted Crypto in Gas via Unrestricted API

### 7.1.1 机制

场景 `Wasted Crypto in Gas via Unrestricted API`：后端提供一个把 ETH 地址注册到智能合约的接口，且没有限制。攻击者只提交一个 ETH 地址，后端就会调用合约完成注册，由此消耗调用方支付的 gas。

### 7.1.2 怎么用

攻击流程按场景描述为：

1. 攻击者向接口提交一个 ETH 地址。
2. 后端接受地址并代发合约调用，调用消耗平台 gas。
3. 由于接口没有限制，攻击者可反复提交，持续消耗平台的 gas 余额。

### 7.1.3 条件与失败场景

- 后端代付 gas，且接口没有速率限制、白名单、去重或付费要求。
- 注册动作确实产生链上交易并消耗 gas。
- 平台 gas 余额有限时，最终表现为资金浪费或服务停顿。
- 若接口要求鉴权、预付费或地址白名单，成本回到攻击者，场景不成立（基于机制推导）。

## 7.2 DoS: Poor transaction handling time

### 7.2.1 机制

场景 `Poor Transaction Time Handling Leads to DoS`：后端会保持 HTTP 请求打开，直到交易完成。用户并发发送多个 HTTP 请求，就能占满后端资源并造成 DoS。

### 7.2.2 怎么用

1. 找到会同步等待链上交易完成的端点。
2. 并发发送多个请求，使每个请求都保持打开。
3. 后端资源被挂起请求耗尽，正常请求无法处理（基于机制推导）。

### 7.2.3 条件与失败场景

- 后端同步等待交易，且没有超时、队列或并发上限。
- 交易确认时间越长，资源被占用越久。
- 攻击者能并发发起足够多的请求。
- 若改为异步处理、设置超时/限流或快速失败，影响降低（基于机制推导）。

## 7.3 后端与区块链失步：竞态条件

### 7.3.1 机制

场景 `Poor Transaction Time Handling Leads to Race Condition`：游戏中的用户向后端发起提现，后端校验余额并调用合约的 `withdraw()` 释放加密资产；后端虽然在交易确认后才更新游戏内余额，但在发起链上交易前没有锁定用户余额。交易处理期间，用户仍可用同一笔游戏内余额购买道具，提现完成后又拿到加密资产，等于免费获得道具。另一个可能的例子是用同一笔币购买多件物品，因为后端立即发货，而没有等待交易确认、链上余额实际减少。

### 7.3.2 怎么用

1. 发起提现请求。
2. 后端在发起链上交易前没有锁定用户余额；交易确认前余额仍可消费。
3. 用户在确认前用该余额购买道具，或对同一余额发起多笔消费。
4. 链上扣款尚未发生或交易被延迟时，道具已经到账。

### 7.3.3 条件与失败场景

- 后端在发起提现交易前未锁定用户余额，待确认期间余额仍可消费。
- 没有对 pending 余额做锁定或可用性限制。
- 消费与提现可以并发，竞态窗口存在。
- 若确认前余额不可用，或消费串行化并按链上余额扣减，场景不成立（基于机制推导）。
- 同一后端同时处理多笔消费时，与通用竞态条件的手法可以组合，见 [Race Condition](../../User%20input/Bypasses/Race%20Condition/README.md)。

## 7.4 Smart contract address validation

### 7.4.1 机制

场景 `Bridge Backend Lacks Smart Contract Address Validation`：桥后端没有正确校验智能合约地址。攻击者可以部署一个假合约、向其中放入资金，把交易哈希提交给后端；后端误以为用户向真合约转入资金，于是给用户发放代币。

### 7.4.2 怎么用

1. 部署假智能合约。
2. 向假合约放入资金并产生交易。
3. 把该交易哈希提交给桥后端。
4. 后端未核对合约地址，按真实合约的入账逻辑给攻击者发放代币。

### 7.4.3 条件与失败场景

- 后端未校验接收存款的合约是否为项目方合约（金额、代币类型、发送方/接收方等字段可能已校验）。
- 攻击者能部署合约并向其转入资金。
- 桥的入账与放款逻辑依赖用户提交的交易哈希，却未核对接收合约地址。
- 若校验真实合约地址或事件发出者，场景失败（基于机制推导）。

## 7.5 Mishandling of Asset Classes

### 7.5.1 机制

场景 `Mishandling of Asset Classes`：后端把某地址上收到的 ERC-1155 诈骗 NFT 误判为 1 MATIC。攻击者向该地址发送 99 个诈骗 NFT（CertiK 原文 PoC 数量），每枚都能从平台换取 1 MATIC。

### 7.5.2 怎么用

1. 准备 99 个诈骗 NFT（CertiK 原文 PoC 数量）。
2. 将这些 NFT 发送到平台计价/入账所观察的地址。
3. 后端按 1 MATIC/枚计价。
4. 攻击者从平台取得对应数量的 MATIC。

### 7.5.3 条件与失败场景

- 后端按地址中出现 NFT 即计为 MATIC，未区分资产类别与合约真实性。
- 伪造或低价值 NFT 的获取与发送成本低于兑换收益。
- 若后端按合约 allowlist、资产类别（native、ERC-20 与 NFT 等）与独立价格源计价，场景不成立（基于机制推导）。

# 0x08 赞助交易与 AA 后端滥用

## 8.1 relayer、bundler 与 paymaster

### 8.1.1 机制

较新的 DApp 可能暴露 relayer、bundler 或 paymaster API 来赞助用户操作。这些系统在 Web3 执行引擎外引入了一层典型的 Web2 滥用面：

- 若后端签名或赞助任意 calldata 或任意 `UserOperation` 对象，攻击者可将 API 变成烧 gas 的原语或特权执行 oracle。
- 若校验只检查「看起来像我们前端提交的」，XSS 或被控依赖可把受害者浏览器变成攻击者选定赞助动作的签名者。
- 若系统相信后续执行 revert 会撤销经济影响，仍可能被利用，因为 gas 已经花费，或 sponsor 余额已经被扣费。

账户抽象自身的缺陷见《ERC-4337 Smart Account Security Pitfalls》（待建）。

### 8.1.2 怎么用

检查入口与策略（基于机制推导）：

1. 枚举 relayer、bundler、paymaster 端点，确认接受的是 calldata、签名还是 `UserOperation`。
2. 检查赞助策略：目标合约、函数选择器、调用者、单笔/周期额度与 gas 上限；是否只按来源（UA、Referer、前端签名）判断。
3. 提交任意 calldata 或 `UserOperation`，观察是否被赞助、执行了哪些调用、消耗多少 gas。
4. 重放同一签名或 `UserOperation`，确认 nonce 与去重是否阻止重复执行。
5. 在 XSS 或依赖被控的前提下，检查受害者浏览器能否构造并提交攻击者选定的赞助请求。

### 8.1.3 条件与失败场景

- 后端接受任意 calldata/`UserOperation`，或只做弱来源校验。
- sponsor 账户有余额，且 revert 不会退回已花 gas 或已扣费用。
- 攻击者能直接调用 API，或能借助 XSS/供应链在受害者浏览器中发起请求。
- 若目标合约与选择器 allowlist、每用户额度、nonce、重放保护与模拟校验齐全，策略绕过与 gas-drain 受限（基于机制推导）。

# 0x0A 防御与工具

## A.1 检测

检测重点放在「链下组件信任了不该信任的链上输入」与「钱包展示和实际签名效果不一致」两类信号上（基于机制推导）：

- **钱包/provider**：多个 provider 公告相同或冲突的元数据；钱包名称、图标来自外部且未经净化进入 DOM；切链后未重读 `chainId` 就构建交易；WalletConnect 会话的真实 origin 与 metadata 不一致。
- **签名**：出现大量 `permit`/`permit2`/typed-data 请求；签名被保存后延迟广播；nonce、`deadline`、spender、`chainId` 与页面所述不一致；同一签名被重复提交。
- **链下状态**：余额在确认/最终性前入账；事件消费者不校验发出合约；webhook 重复投递；reorg 后未回滚。
- **后端交易**：注册、提现、桥入账端点缺少鉴权、限流或地址 allowlist；gas 消耗异常；HTTP 请求长时间挂起等待交易。
- **赞助交易**：任意 `UserOperation` 被赞助；gas 尖峰；大量 revert 的赞助请求；同一 nonce 被重复提交。

## A.2 加固

根本思路是把每条链下/链上边界都当成不可信输入处理（基于机制推导）：

- **钱包连接层**：按稳定元数据固定 provider；校验 EIP-6963 公告与标识符唯一性；净化钱包元数据后再写入 DOM；切链后重新读取 `chainId`；正确处理 `accountsChanged`、`chainChanged`；WalletConnect 校验真实 origin 与 metadata。
- **签名**：在服务端或链上校验 nonce、`deadline`、链/域分离、spender 与执行路径；不要把「收到签名」当作「已执行」；不保存可被第三方抢先广播的签名；钱包界面应展示签名的实际效果。
- **最终性**：入账等待确认数或最终性；indexer 校验事件发出合约；消费者幂等并去重；能对 reorg 回滚；各组件统一 RPC 与链视图。
- **后端交易**：端点鉴权、限流、目标地址与选择器 allowlist、gas 上限、异步处理与超时；不代发任意 calldata。
- **资产**：区分 native、ERC-20 与 NFT 等资产类别；按合约 allowlist 与独立价格源计价，不按「地址里有资产」计价。
- **供应链**：锁定依赖版本、校验 CDN 资源完整性、审钱包 SDK 与分析脚本；签名弹窗与交易构建代码纳入完整性保护。
- **赞助交易/AA**：限制目标合约与选择器、每用户额度、gas 上限，加入 nonce/重放保护与模拟执行；只赞助预期操作。
- **密钥**：后端不持有超出需要的链上权限，热钱包与冷钱包分离，限制单笔与累计可动用额度。

## A.3 工具

没有单一工具能覆盖全部边界；以下通用手段按机制推导：

| 手段 | 用途 |
|---|---|
| **浏览器开发者工具** | 观察 `window.ethereum` 与 EIP-6963 provider 公告、RPC 请求、`chainId`，以及 DOM 中的钱包元数据。 |
| **HTTP 抓包代理** | 截获签名请求、后端 API、webhook 与赞助交易请求，重放并比对字段。 |
| **源码与依赖审查** | 搜索 `permit`、`eth_signTypedData`、`isValidSignature`、`UserOperation`、`accountsChanged`、`chainChanged` 等关键词，检查依赖与 CDN 资源。 |

## 参考资料

- [1] CertiK – Web2 Meets Web3: Hacking Decentralized Applications：https://www.certik.com/blog/web2-meets-web3-hacking-decentralized-applications
- [2] EIP-6963 – Multi Injected Provider Discovery：https://eips.ethereum.org/EIPS/eip-6963
- [3] WalletConnect – Protect Users from Phishing with the WalletConnect Verify API：https://walletconnect.com/blog/protect-users-from-phishing-with-walletconnect-verify-api-for-web3-apps-and-wallets
- [4] ERC-2612 – Permit Extension for EIP-20 Signed Approvals：https://eips.ethereum.org/EIPS/eip-2612
- [5] Uniswap Permit2 - signature-based token approvals and transfers：https://github.com/Uniswap/permit2
- [6] ethereum.org - Proof-of-stake finality：https://ethereum.org/developers/docs/consensus-mechanisms/pos/#finality