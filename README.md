# DOH-ECH ：私人DOH服务器+HTTPS RR控制器 + ECH注入器

 **个人 DNS-over-HTTPS (DoH) 服务器**:
 
 **1.基于ECH拓展**： 
     智能为 Cloudflare / Meta 站点HTTPS RR 注入 ECH 配置
     
 **2.利用QUIC Client Initial 分片**: 
     Chrome/Firefox以及代理客户端等多已支持，为支持quic协议的网站返回alpn=h3，为指定站点返回alpn:h3,仅ipv6hints的HTTPS记录并屏蔽A记录等
     
---
## 警告
本项目由AI生成，仅供娱乐目的， **不得用于非法用途，请遵守当地法律法规合理学习和使用**，用于违反当地法律法规的非法用途造成的后果与本人本项目无关！

---

## 路由说明

| 路径          | 说明                                                                 |
| ------------- | -------------------------------------------------------------------- |
| `/`           | 前端测试查询页面，提供域名输入、类型选择与高级选项。                      |
| `/api/query`  | JSON API，通过 URL 参数查询并返回结构化结果（支持所有自定义参数）。    |
| `/ech`        | DoH 端点，返回注入 ECH 配置/增强构造的HTTPS RR（支持参数与请求头传参）。          |
| `/doh`        | DoH 端点，纯净上游转发，不作任何修改  |
| `/log`           | 管理员状态接口（需要 `DOH_ADMIN_TOKEN` Bearer 认证）。  
---

> **端点行为说明**
> - `/ech`、`/doh`、`/dns-query` 均为标准 **RFC8484 DoH 端点**：只接受 `POST` + `Content-Type: application/dns-message`，或 `GET ?dns=<base64url>`。缺少 `?dns=` 的 GET 返回 **400**（旧版返回 200 `OK`，会让配置错误的客户端把空响应当成有效结果）。需要 JSON 查询请用 `/api/query`。
> - `/ech` 只合成 **A / AAAA / HTTPS** 三类记录；其余类型（TXT/MX/NS/SRV/CAA/SOA…）原样转发上游，不会被按 A 解析成畸形记录。
> - 未知路径返回 **404 JSON**（旧版会把任意路径都渲染成首页）；支持 `OPTIONS` CORS 预检。
> - 事务 ID 与 EDNS0 OPT 一律在响应时按**当前请求**回写/追加，缓存体固定为「ID=0 且不含 OPT」的规范形式：不会把某个客户端的事务 ID、OPT（含 COOKIE）或 `ip4`/`ip6`/`no6`/`enhance`/`ech` 等参数的结果带给其他客户端。
> - `/ech` 仅对结果与自定义参数无关的静态请求缓存合成的 DNS 结果；`/doh` 直接转发上游完整 DNS 响应，不复用仅由域名和类型决定的自定义缓存。对客户端的 DNS HTTP 响应使用 `Cache-Control: no-store`。
> - 上游返回 NXDOMAIN 时透传 RCODE=3；如果二进制 DoH 的所有上游都失败，返回 DNS SERVFAIL，而非把 HTML 错误页当作 DNS 报文。
## Enhance Mode 功能与使用

### Google / FCM 上游规则同步（2026-11-13）

- 在 `enhance=rule/full` 下扩展 Google 地区域名（如 google.co.jp、google.de、google.com.au）并沿用现有 Google IPv6 增强策略。
- FCM 推送域名（mtalk.google.com、mobile-gtalk.l.google.com、各 alt*-mtalk 等）保留真实 A/AAAA，不套用通用 Google IPv6-only 规则。
- YouTube Music、robinfrontend-pa.googleapis.com、signaler-pa.googleapis.com 和 dl.google.com 使用真实 IPv4，屏蔽 AAAA 与 IPv6 hints；仅在增强模式开启时生效。DNS 策略不能保证目标服务可直接访问。
- 规则按域名具体程度匹配，同一域名的精确规则优先于通配规则；屏蔽策略同时作用于地址记录与合成 HTTPS hints。规则模式下未命中的普通域名保持原始 HTTPS 记录。
- 默认 `enhance=off`、`nocf6=true` 不变；需要 Cloudflare IPv6 的客户端可显式设置 `nocf6=false`，并在实际网络上验证。离线测试覆盖 AAAA 和 HTTPS hints 的开关行为，但不代表真实网络端到端连接已验证。

增强模式是 DoH-ECH 的一项高级功能，允许您为网站主动注入连接优化参数，例如强制 QUIC (HTTP/3)、提供自定义 IP 提示 (IP hints) 以及精确屏蔽 A/AAAA 记录。这不仅能加速网站访问，还能解决某些浏览器因协议偏好导致的连接失败问题。

> **注意**：增强模式规则**不会影响**静态列表中的 Cloudflare/Meta 域名，这些站点的 ECH 注入和优选 IP 逻辑独立运行，仅在规则列表里**特意添加CF/Meta域名规则**时才会生效(优先级:`ips[不为空]`>`cf/meta优选结果`>`ips[空]`)。

### 模式状态
增强模式通过 `enhance` 参数控制，支持以下常用状态：

| 状态 | 值 | 行为 |
|------|----|------|
| **关闭** | `off` (默认) | 不进行任何增强，普通域名保持上游原始记录。 |
| **规则模式** | `rule` | 仅对匹配**规则**的域名生效，未匹配域名保持原样。 |
| **全局模式** | `full` | 对所有普通域名生效。规则匹配的域名优先使用规则 IP，未匹配的从上游获取。 |
| **均衡模式** | `balanced` | 国内外分组原生解析，不强制 ECH、IP 或协议；见下文日常均衡配置。 |

### 增强内容
开启增强模式后，匹配到的域名将获得以下优化：

**自定义 SVCB_PARAM**
- **ALPN 强制**：HTTPS 记录中注入 `alpn="h3,h2"`，引导浏览器优先使用 QUIC (HTTP/3)，失败时可回退 HTTP/2。可通过 `alpn` 参数自定义（如 `h3` 仅 QUIC）。
- **mandatory 指定**：指定哪些 HTTPS 参数必须被客户端理解，否则客户端应忽略整条 HTTPS 记录
- **no-default-alpn** ：强制浏览器绝不能使用 alpn 列表之外的任何“默认”协议作为备选或回退(遗憾：所有浏览器均不支持此参数)
- **IP Hints 注入**：HTTPS 记录中添加 `ipv4hint` 和/或 `ipv6hint`，浏览器可直接尝试这些 IP 建立连接，跳过 A/AAAA 查询。
  
**自定义规则**  
- **A/AAAA 记录屏蔽**：可通过规则标志 `noA` 或 `noAAAA` 完全屏蔽对应类型的 DNS 查询，强制浏览器依赖 hints 或仅使用特定 IP 版本。
-  **读取自定义远程hosts**

### 规则格式
增强模式的核心是**规则**，用于精确指定需要优化的域名及其参数。
#### 内置增强规则模板 (BUILTIN_HINTS)
此文档为 `_worker.js` 中 `BUILTIN_HINTS` 常量的配置指南。所有规则均支持通配符 `*`，且可配置 `noA` / `noAAAA` 标志及 IP 列表或 IPv6 前缀。

```javascript
const BUILTIN_HINTS = {

    // 写法一：对象形式，支持屏蔽标志和 IP 列表
    {
        domains:["*.domain1.com","domain2.com"],
        ips: ["1.2.3.4", "2001:db8::/32"],  // 可使用 IPv6 前缀（/32 等）
        noA: true,                          // 屏蔽 A 记录（仅 IPv6）
        noAAAA: false                       // 允许 AAAA 记录
    }
    //写法二：从远程读取hosts文件
    {
        hosts:["https://hosts1.txt","https://hosts2.json"],
        noA:flase, noAAAA: true
    },
};
hosts文件支持两种格式：
[
  ["8.8.8.8","dns.google"],
  ["8.8.8.8","dns.google"]
]
[
  { "domain":"dns.google","ip":"8.8.8.8"},
  { "domain":"dns.google","ip":"8.8.8.8"}
]

```
#### 通过`rules` 参数或`X-Rules`请求头参数配置
- **域名**：必填，支持通配符 `*.`（匹配所有子域及根域）。可逗号分隔多个域名。
- **IP列表**：可选，多个 IP 用逗号分隔，支持 IPv4/IPv6。留空表示不提供自定义 IP。
- **标志**：可选，使用 `-` 分隔，支持 `noA`（屏蔽 A 记录）、`noAAAA`（屏蔽 AAAA 记录）。可同时使用。

**示例**：
`*.google.com:2001:4860:4827:7700::,142.250.80.78-noA`
`google.com,google.com.hk:-noA-noAAAA`


## 自定义参数

所有参数均可通过 **URL 查询字符串** 或 **HTTP 请求头** 传入（请求头 `X-Ip4` 等）。

| 参数名        | 用途                                                                                     | 示例值                              |
| ------------- | ---------------------------------------------------------------------------------------- | ----------------------------------- |
| `ip4`         | CF 优选IPv4 替换地址                                    | `1.2.3.4,5.6.7.8`                  |
| `ip6`         | CF优选 IPv6 替换地址                                                     | `::1,::2`                           |
| `metaIp4`     | Meta 优选IPv4 替换地址                                                                 | `157.240.1.1`                       |
| `metaIp6`     | Meta 优选IPv6 替换地址                                                                 | `2a03:2880:...`                     |
| `cf`          | 解析优选域名 **仅对CF相关域名生效**        | `example.com,ip2.example.com`       |
| `meta`          | 解析优选域名 **仅对Meta相关域名生效**        | `example.com,ip2.example.com`       |
| `ech`         | 获取CF公共ECH配置的域名（默认 `cloudflare-ech.com`）                                      | `cloudflare-ech.com`               |
| `best` | 全局跟随优选 所有CF/META站点都使用优选IP 默认`false`|（`true`/`false`） | `false` |
| `clientIp` | 自定义 ECS；IPv4 /24、IPv6 /56 规范化网段 | 默认自动获取 | `192.0.2.123` |
| `sub` | CF优选订阅链接 |格式（`ip-https://ip.txt`/ `cf-https://domain.txt` ） |``|
| `exclude` | 返回记录排除指定ip/domain |（`1.1.1.1`/ `cf.cf` ） |``|
| `shuffle` |  乱序返回记录 |默认`true`（`false`/`true` ） |`false`|
| `area` |  指定ip区域 |留空`不过滤`（`area=hk,sg,jp` ） |``|
| `enhance` |  增强模式 |可选`off` `rule` `full` `direct` `balanced`  默认`off`  |``|
| `rules` |  增强模式域名ip匹配规则 |格式`*.domain1,*.domain2:ip1,ip2-noA-noAAAA`（`-noA/AAAA`屏蔽且不返回A/AAAA记录 ） |``|
| `alpn` |  alpn列表 |默认 `h3,h2`     |``|
| `no6` |  全局屏蔽AAAA记录 |默认 `false`     |``|
| `nocf6` |  屏蔽CF AAAA记录 |默认 `true`     |``|

> **ClientIP自动获取逻辑：部分客户端DNS请求获取不到CF-Connecting-IP，请主动填入clientIp**
```
客户端
  │
  │ DoH 请求
  ▼
Cloudflare Edge
  │
  │ 注入 CF-Connecting-IP
  ▼
Cloudflare Worker
  │
  │ 读取 CF-Connecting-IP
  ▼
构造 EDNS Client Subnet (ECS)
  │
  ▼
上游 DNS（Google Public DNS 等）
```

---
## 安全部署（2026-10 安全修复）

本仓库的 `/ech` 是会修改 DNS 应答的实验性解析服务，**不要把它当作透明 DNSSEC 代理或所有网站都能使用的 ECH 加速器**。建议先用 `/doh` 验证兼容性，再按域名启用 `/ech` 和 `enhance=rule`。

### 私有状态接口

在 Cloudflare Workers 的密钥/环境变量中设置 `DOH_ADMIN_TOKEN`（请使用足够长的随机值；不要写入 Git 仓库）：

```sh
npx wrangler secret put DOH_ADMIN_TOKEN
curl -H 'Authorization: Bearer <YOUR_TOKEN>' https://YOUR_WORKER_DOMAIN/log
```

未配置密钥、未附带 Bearer 令牌，均返回 404。公开运行状态不应该暴露订阅地址路径，因为密钥可能出现在路径中。

### 开放远程优选 IP 订阅（显式允许）

出于安全原因，`sub=ip-https://...` 和对应的 `X-Sub` 自定义 URL **默认禁用**。如确需使用，在 Worker 配置 `DOH_ALLOWED_SUB_HOSTS`，其值为你信任的、逗号分隔的**精确域名**，例如 `feeds.example.com,raw.githubusercontent.com`。只允许 HTTPS（默认 443 端口）、拒绝重定向，并对订阅数量及响应大小设上限。该白名单**不是**针对订阅文件路径的权限控制：允许的主机仍可以提供不同路径的内容，请仅信任真正可信的源。

```toml
[vars]
DOH_ALLOWED_SUB_HOSTS = "feeds.example.com"
```

可将该配置放入你的 Wrangler 配置，也可在 Workers 控制台配置环境变量。不要随意将开放的用户内容平台加入允许列表。此前已部署的 `sub` 参数若没有配置此变量，将不会加载外部订阅；默认值是刻意选择的安全回退。

### 其他部署提醒

- 对公网端点配置 Cloudflare WAF 的速率限制、防滥用措施和告警；Worker 内的内存 Map 并不是可靠的跨边缘节点速率限制方案。
- POST 必须使用 `Content-Type: application/dns-message`，请求体最多 65,535 字节；GET `dns` 参数必须符合 base64url 格式。
- 对非 Cloudflare 自有域名，默认保留上游地址记录；`best=true`、`rules`、`ip4` 等显式增强选项仍可能改写连接地址，启用前须验证端到端连通性。
- DNSSEC DO 位、非 IN 类别及多问题查询会尽量以原始二进制查询转发上游，避免自构造结果丢失 DNSSEC 语义。
- 使用 `node --experimental-default-type=module tests/smoke.mjs` 运行基本回归测试。GitHub PR 自动触发 `doh-tests.yml`；通过测试不代表 DNSSEC/ECH 的所有边界情况均已覆盖。
- 不要把其他项目的 APK Release 当成 DoH Worker 发行版；此仓库的 Release 目前还被用于同步 `wxcvm/AdAway` 的更新源。

## 部署步骤

> ⚠️ 本项目是**纯 Worker 项目**（无静态文件），**不要**把 Pages 构建命令设置为 `npx wrangler deploy`，否则会报错 `Could not detect a directory containing static files`。

### 方式一：部署到 Cloudflare Workers（推荐）
- 本地安装 wrangler 后执行（`wrangler.toml` 已配置好 `main = "_worker.js"`）：
  ```bash
  npm i -g wrangler
  wrangler login
  wrangler deploy
  ```
- 或在 [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **创建 Worker** → 粘贴 `_worker.js` 全部内容 → 部署。

### 方式二：部署到 Cloudflare Pages（连接 Git 仓库）
- 进入 [Cloudflare Dashboard](https://dash.cloudflare.com/) → **Workers & Pages** → **Pages** → **创建项目** → 连接本仓库。
- 项目设置关键点（根目录存在 `_worker.js` 时会自动启用 **Advanced Mode 单 Worker 模式**）：
  - **构建命令（Build command）：留空**（不要填 `npx wrangler deploy`）
  - **构建输出目录（Build output directory）：留空**
- 部署完成后，访问分配的域名/绑定的自定义域名即可。

### 2. 使用方法
- **前端网页测试查询**：直接访问首页（`/`），输入域名、选择类型，可展开高级选项填入自定义参数后查询。

- **CF 静态映射范围（默认强制优选 IP）**：仅 Cloudflare 自有域名（cloudflare.com/cloudflare-dns.com/pages.dev/workers.dev）。其他网站默认保留真实 A/AAAA 与 HTTPS 记录；仅在 `best=true` 时尝试动态归属探测与优选增强。
  - **Meta 系**：facebook.com/instagram.com/whatsapp.com/messenger.com/fb.com/meta.com（优先查询域名自己的 ECH 配置，必要时保留短 TTL 的兼容配置）
  - **增强规则（enhance=rule/full）**：Google 系（google.com/youtube.com/googleapis.com/gstatic.com 等 → Google IPv6 直连）、Meta 全家桶 IPv6、Medium、Pinterest
  - **best=true 全局跟随**：任意 CF 托管的网站（自动归属探测）都使用优选 IP + ECH 注入
- **优选 IP 订阅**：`https://你的域名/sub.txt`；将订阅用于 `sub=ip-https://...` 时必须先为 Worker 配置 `DOH_ALLOWED_SUB_HOSTS`，默认不允许从外部 URL 下载。
- **DOH地址(完整参数示例)**：  
  ```
   "https://your-domain.pages.dev/ech?sub=ip-https://bestcf.pages.dev/gslege/Cfxyz.txt&best=true"
  ```
- **配置 DoH 客户端**：  
  -- 将支持ECH的浏览器如Chrome/Firefox 的安全DNS设置为 DoH 地址设置：`https://你的域名/ech`，并可通过 URL 参数传递自定义内容。

  
  -- 使用代理工具：将需要直连的CF站点的域名解析服务器doh设置为`https://你的域名/ech`，并可通过请求头或 URL 参数传递自定义内容。
---
## 注意事项
- **限额**：Cloudflare Workers 的免费配额、子请求额度和缓存能力可能变化，请以当前 Cloudflare 官方文档及账号限制为准；不应将应用层缓存当作抵御大量滥用查询的手段。
- **ECH 有效性**：Cloudflare 的 ECH 从指定域名动态获取，可自定义 `ech` 参数。Meta 优先使用目标域名发布的 ECH；仅已知 Meta 域名允许使用原有兼容配置，TTL 最高 30 秒，并定期重查。`echSource` 为 `dns` 或 `legacy-meta`，后者不保证所有站点长期可用。可使用 `go run scripts/probe-meta-ech.go` 或 GitHub Actions 的 `Meta ECH verification` 进行证书验证与实际 TLS ECH 握手探测，探测不会自动改写生产配置。
- **隐私与安全**：当前上游包含阿里 DNS、DNSPod 和 Cloudflare；国内域名分流至阿里 DNS/DNSPod。客户端 IP 仅转换为 IPv4 /24 或 IPv6 /56 网段后作为 ECS 发送给上游；无法获取有效地址时不发送 ECS。网段仍会透露大致网络位置，因此需考虑隐私需求。可调整 `_worker.js` 顶部的上游配置。
  
## 项目特性

- ✅ **DoH 服务**  
  提供 `/ech`（注入 ECH和enhance mode）和 `/doh`（纯净转发）两个标准 DoH 端点，支持 GET/POST。
- ✅ **多上游竞速**  
  阿里 DNS、DNSPod、Cloudflare 上游根据本地近期延迟与失败记录自适应排序，优先请求表现较好的上游；100ms 后仍未得到有效答案时启动下一家，遇到失败或不完整响应立即切换。国内域名继续使用阿里 / DNSPod，所有配置的上游仍保留作为回退。
- ✅ **长时间运行的规则刷新**  
  国内域名列表和 hosts 规则按有效期刷新，刷新失败保留最近可用数据并短期重试；CDN 归属探测按真实 DNS TTL 与 ECS 网段隔离，避免将混合 IP 记录误判成单一 CDN。
- ✅ **边缘节点本地缓存**  
  使用 Cloudflare Cache API 缓存可复用的正向上游 DNS 结果，按上游组、ECS 网段及 ECH 选择策略隔离；遵守记录 TTL，命中时扣减缓存年龄，不缓存零 TTL 或负应答。缓存仅在所在边缘数据中心复用，不是全球自动复制。
- ✅ **ECS就近解析**  
  默认获取 DoH 客户端 IP（可用 `clientIp` 自定义），向上游仅发送规范化的 IPv4 /24 或 IPv6 /56 网段；按网段及上游策略隔离缓存。ECS 可能帮助就近解析，但不保证最佳连接性能。


### 日常均衡配置（推荐给 AdGuard 和支持 DoH 的浏览器）

使用 `https://你的域名/ech?enhance=balanced&cnEcs=auto`：国内域名优先阿里 DNS / DNSPod，国际域名使用 Cloudflare DNS / Google Public DNS，组内继续使用已有的自适应上游选择。国内组全部失败（SERVFAIL）才回退国际组；真实 NXDOMAIN 或无该类型记录不因此改写。Google/X 已知国际域名优先于国内列表分类。

本模式按原始 DNS 二进制报文转发单问题 IN 查询，包括 A、AAAA、HTTPS/SVCB、CNAME、TXT 与 DNSSEC 请求；不生成随机 IPv6，不固定 CDN 地址，不注入 ECH、不屏蔽 IPv6、不强制协议，也不读取高级地址覆盖或订阅。上游原生 ECH/HTTP3 元数据原样保留。查询台 JSON 与二进制路径使用相同上游分组，但因查询方式不同不保证逐字节/逐记录相同；国内 A/AAAA/HTTPS 查询默认仅在 Cloudflare 判断连接来自中国大陆时，尝试附加 IPv4 /24 或 IPv6 /56 ECS，以改善 CDN 就近调度。`cnEcs=on` 显式开启（也支持境外连接），`cnEcs=off` 关闭额外注入；代理出口可能改变检测到的位置。已有 EDNS 选项（包括 ECS）、DO、签名及复杂报文不改写。对无 OPT 或空 EDNS0 OPT 的普通查询注入 ECS；上游回包校验并移除新增 ECS/OPT，兼容性失败先用原始请求重试国内组，再按原策略回退国际组。国际上游不会收到本服务新注入的 ECS。均衡模式使用国内、国际独立的 isolate 内存缓存（各最多 512 条），普通 A/AAAA/HTTPS 正向响应最长缓存 300 秒且不超过最短记录 TTL；按原始问题及 ECS 网段隔离，命中扣减各记录 TTL 并回写当前事务 ID。国内未注入 ECS 的 AAAA/HTTPS NODATA 响应仅在通过 CNAME 链和 SOA 验证后短期缓存，最多 30 秒且不超过 SOA TTL、SOA MINIMUM 与保留记录的最短 TTL。NXDOMAIN、SERVFAIL、复杂 EDNS、国际负向响应、国际回退及 ECS 失败后的未个性化应答不进入上述缓存；JSON 正向缓存仍按 ECS 网段和上游组隔离。

旧 `/doh`、`/ech` 默认、`enhance=direct/rule/full` 及 X HTTP/3 实验配置保持不变。AdGuard 使用均衡地址后，可保留 DNS 过滤和正常广告拦截；不要求全局关闭 HTTPS 过滤或强制 QUIC。DNS 服务可达性、实际网站连接及 CDN 地理最优仍需在本地验证。

### Google / X 原生直连诊断

- 查询台新增 **Google 直连诊断** 与 **X 直连诊断**，可同时检查 A、AAAA、HTTPS 记录。
- 浏览器安全 DNS 可使用 `https://你的域名/ech?enhance=direct`；该模式仅针对 Google/X 及列出的相关资源域名，优先通过 Cloudflare DNS 返回真实记录，不使用随机 IPv6、hosts 替换或通用 CDN 优选。首选上游失败时回退至既有国际上游；其他域名仍按默认/显式高级策略解析。
- `enhance=rule` 继续保留原 Google IPv6 增强策略，便于对照；`/doh` 保持纯转发。原生直连模式不会为不支持 ECH 的目标伪造 ECH 配置。
- DNS 成功不等于目标可达。关闭系统代理、VPN/TUN 后再测试；不要关闭 TLS 证书验证。Google 可对照 IPv4 和 IPv6，X 若没有 AAAA 则不强制 IPv6。

Windows PowerShell（测试实际直连 HTTPS，绕过显式代理；不自动关闭 TUN/VPN）：

```powershell
$dns = 'https://你的域名/ech?enhance=direct'
curl.exe --noproxy "*" --doh-url "$dns" -6 --connect-timeout 8 --max-time 20 -I https://www.google.com/
curl.exe --noproxy "*" --doh-url "$dns" -4 --connect-timeout 8 --max-time 20 -I https://x.com/
```

HTTP 200/3xx 表示收到网站响应；403/429 也表示 TLS/HTTP 已到达服务，但不代表网页可正常使用。若超时或 TLS 失败，检查本机 IPv6 路由、代理状态及运营商网络。curl 的实际 ECH 能力取决于其 TLS 后端，此命令不保证使用 ECH。


### 本机实测优选（Google / X）

在 Android 的 Termux 或 Windows 的 Python 3 中运行 `scripts/direct-probe.py`。不需要额外 Python 库，不修改网络设置，不上传报告。先关闭代理、VPN、TUN，再运行：

```bash
python direct-probe.py --host www.google.com --host x.com --legacy
```

默认候选来自真实 DNS；`--legacy` 额外检查原 Google IPv6 规则返回的一部分候选。脚本对每个真实地址直接建立 TCP 443、验证 TLS 证书和目标 SNI，再请求 HTTP 首页。仅 2xx/3xx 候选可进入本机配置，按总耗时排列，每域名每地址族最多保留三个；403/429 等仅表明收到 HTTP 响应，不算可用地址。默认不探测任意域名，仅固定的 Google/X 及其相关资源域名。可不指定 --host 检测完整列表。

如果有通过项，脚本会打印 `/ech?enhance=direct&pins=...` 的专属 URL，并在本地写入 `direct-probe-result.json`。若所有地址失败，不生成虚假的成功配置。报告不会自动上传。将输出 URL 填入浏览器安全 DNS；高级设置中的 pins 也支持手动输入。同一 URL 仅指定的域名和地址族使用指定 IP，TTL 30 秒；其他域名及地址族使用原生 DNS，HTTPS 保留原生记录。浏览器可能根据原生 HTTPS hints 选择其他地址。DNS 记录到期不代表自动撤销 URL 中的 pin；网络变化后重新运行并更新 URL。多个候选依赖客户端自己的地址重试机制，服务端不声称能监测客户端网络。脚本使用普通 TLS（不证明 ECH 握手），且不绕过 VPN/TUN 路由。


若关闭代理后连 Doh-ECH 查询接口本身都失败，请先在代理/VPN/TUN 开启、Termux 可访问 DoH 服务时下载候选，再关闭代理实测：

```bash
python direct-probe.py --host www.google.com --host x.com --legacy --prepare
# 关闭代理、VPN/TUN 后：
python direct-probe.py --offline
```

`--prepare` 仅保存候选 IP 到 `direct-candidates.json`，不做连通性判断；`--offline` 直接使用其中的 IP 建立连接，不再请求 DNS 服务。无候选时不会覆盖已有文件。候选来自下载时的网络和 DNS 视角，仍须本机测试，不保证覆盖所有可用地址。

候选获取遇到 HTTP 403、超时或其他 DNS API 失败时，新版脚本自动尝试 Google Public DNS 和 Cloudflare DNS 的 HTTPS JSON 接口获取原生候选，并校验问题域名和记录类型。备用 DNS 不生成旧增强规则地址；若 `--legacy` 获取失败，原生候选仍可继续离线测试。此回退不会修改 Worker 安全规则，也不会证明备用解析器在关闭代理后可访问。


### 独立原生地址池与 HTTP/3 专项

开启代理，仅下载候选（保留旧报告与旧候选文件，另存一份）：

```bash
python direct-probe.py --host www.google.com --host x.com --prepare --expanded --candidates direct-native.json
```

`--expanded` 独立查询 Google Public DNS 和 Cloudflare DNS 的 A/AAAA/HTTPS 记录，合并去重真实地址，保存原始 HTTPS 记录及错误；不调用项目自身的增强规则，不生成随机 IPv6，不上传报告。原生 HTTPS 记录仅用于查看服务宣告，包含 ech 参数也不能证明 ECH 握手已被接受。

关闭代理、VPN/TUN 后：

```bash
python direct-probe.py --offline --candidates direct-native.json --timeout 8
python direct-probe.py --http3-probe --candidates direct-native.json --timeout 12
```

HTTP/3 专项需要能启动且 `curl --version` 的 Features 行包含 HTTP3 的 curl。它以 `--http3-only`、指定 IP 和真实 TLS 主机名进行 QUIC/UDP 443 连接，不降级至 TCP，不关闭证书验证，不跟随重定向；验证实际 HTTP 版本、IP、证书及响应码。每域名每地址族最多两个候选；HTTP/3 专项结果单独写入 `direct-http3-result.json`，不自动生成 DNS pins。客户端不具备 HTTP/3 能力时明确跳过网络测试。仅 HTTP/3 成功不能保证浏览器后续会选择该协议，也不能证明整个网站可用。


### X HTTP/3 浏览器实验配置

当本机 `--http3-probe` 对 x.com 的指定 IPv4 返回 HTTP 2xx/3xx VERIFIED，而 TCP TLS 失败时，可以显式试用 `/ech?enhance=direct&xh3=172.66.0.227`（地址替换成本机最新验证成功值）。仅精确的 x.com A 和 HTTPS 记录被覆盖，TTL 30 秒；HTTPS ServiceMode 1 . alpn=h3,h2 ipv4hint=指定地址，无伪造 ECH，其他域名和记录类型保持原生策略，未配置 xh3 时行为不变。Chrome 的 DNS HTTPS ALPN 路径可尝试首次 QUIC 连接，但浏览器可回退 TCP，也可能忽略 HTTPS 记录；不保证强制 HTTP/3。保留默认 ALPN 兼容性，避免全为 no-default-alpn 的 RRset 被 Chrome 忽略。

将完整 URL 设置为 Chrome 自定义安全 DNS，关闭代理/TUN，重启浏览器或清理 DNS/连接缓存，再访问 https://x.com/。可先在查询台选 X 直连诊断，展开高级设置并填写 xh3，检查 A 与 HTTPS 提示一致。首页成功仍需验证登录、API 与静态资源；不要将该地址自动用于未经实测的其他主机。该配置只基于本机测量，不是公共默认优选。

### 国内就近解析专项

均衡地址保持不变：`/ech?enhance=balanced`。可选 `cnEcs=off` 停止额外网段传递；`cnEcs=on` 在大陆以外也尝试。ECS 是地理提示，不保证上游采纳或获得最快 CDN。内置冷启动国内域名覆盖电商、视频、社交、支付、地图、云服务及常用静态资源，远程 direct-list 继续定期更新。下一步以同一客户端网络的 HTTPS 实测和 TTL/命中率评估为准，不根据 Worker 的境外测速自动固定 CDN IP。

### 查询台显示与国内地址缓存

A/AAAA/HTTPS 并行查询，各自独立显示等待、正常记录、无记录、策略屏蔽或失败。HTTPS 结果包含全部原生记录文本（包括 AliasMode），即使没有 ECH 也可查看；查询台不会伪造缺失记录。国内均衡普通 A/AAAA 缓存命中时返回 `X-Cache: DOMESTIC_HIT`，仅在同一 Worker isolate 中复用；不同节点、复杂查询或过期记录仍按原路径请求上游。缓存不是对客户端实测性能的承诺。

### DoH 客户端缓存与免费请求额度

默认参数的 `/ech`、`/dns-query` GET 固定地址正响应可获得 `Cache-Control: private, max-age=N`，其中 N 不超过 DNS 最短剩余 TTL，且最多 300 秒。POST、个性化参数或请求头、错误响应、非固定地址响应及携带附加记录的响应仍为 `no-store`。不允许共享 HTTP 缓存复用这些 DoH 响应。

此优化仅对遵循 HTTP 缓存的 GET 客户端有效；Worker 内部缓存命中仍计入调用次数。优先使用客户端本地 DNS 缓存并避免重复配置多个相同的上游。实际请求降幅应通过 Cloudflare Workers Analytics 的 UTC 日请求量验证，不以内部缓存命中率替代。

### AdGuard Android：减少实际 DNS 请求次数

优先在客户端复用 DNS 响应，而非单纯增加 Worker 内部缓存。建议在设置 → 常规 → 高级 → 低级设置 → DNS 保护中进行单变量对照测试：

| 设置 | 建议起点 |
| --- | --- |
| DNS 缓存大小 | 由默认 1000 增至 4096；如有容量压力再试 8192 |
| DNS 请求超时 | 保持默认 5000 ms，避免盲目缩短导致备用解析与重试 |
| 已拦截响应 TTL | 保留默认 3600 秒；不人为延长上游正常 DNS TTL |
| ECH 拦截 | 关闭（需要 ECH 时） |
| HTTP/3 DoH | 保留当前设置；有实际网络测试后再调整 |
| 备用 DNS | 保留可用且信任的备用解析；不要把同一个 Worker 同时配置为主备 |

避免并行配置多个指向同一 Worker 的地址。若浏览器自行发送 DoH，先核对 AdGuard 的安全 DNS 过滤模式，再决定是否统一交给本地 DNS 代理；不要为减少请求关闭广告过滤、HTTPS 过滤或 ECH。备用 DNS 可能没有相同的 ECH、地域解析和隐私策略，须自行验证。

按相近使用强度对比两个完整 UTC 日的 `worker-quota.py` 统计，并记录 AdGuard DNS 错误、客户端体验与内存变化。4096/8192 是建议测试值，不是实测最佳值。不同版本的菜单可能变化。参考 [AdGuard Android 官方低级设置](https://adguard.com/kb/adguard-for-android/features/low-level-settings/)。

### 公网入口与防滥用

真正保护 Worker 请求额度需要在 Worker 执行前限制异常请求，而不是仅在 Worker 内返回 403/429。Cloudflare Free zone 提供一条速率限制规则和五条自定义规则；先核对已有规则，不要覆盖既有安全策略。DNS 客户端不能处理浏览器验证码，不建议对 DoH 使用 Challenge。

- 确认所有客户端、探测脚本、预览和备用入口的依赖后，才考虑禁用不需要的 `workers.dev` 入口。
- 在自定义域名的边缘规则上先确认 DNS 真实峰值、共享 NAT、重试行为；避免低阈值误伤正常查询。
- 若唯一免费速率限制规则已被占用，保留原规则，优先考虑客户端缓存及可验证的自定义过滤规则。不自动升级付费套餐。
- 不将令牌写进 URL、仓库或日志。需要鉴权时，先验证客户端支持相应请求头或边缘认证；不要默认要求 AdGuard 发送自定义头。

参考 [Cloudflare WAF 规则额度](https://developers.cloudflare.com/waf/) 与 [workers.dev 配置](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/)。本项目不自动修改 WAF、禁用域名或新增收费资源。

### 部署隔离与上线检查

Cloudflare Workers Builds 的非生产分支构建命令必须是 `npx wrangler versions upload`，不能使用 `npx wrangler deploy`；后者会直接切换正式流量。PR 草稿或未合并状态并不能阻止错误配置的自动部署。默认分支的自动部署策略单独管理，不因修改预览构建而改变。

发布前记录正式 Worker 当前活动版本 ID、测试 Worker 版本 ID 及 Git commit。非生产分支构建完成后，核对正式活动版本未改变，再运行真实 DNS 测试。仅上传版本并不等于已部署到测试 Worker；测试 Worker 应独立发布。全量部署前确认现有 Secret 和绑定保留、回滚版本可用，并比较 DNS RCODE、延迟和实际日请求量。

### 每日 Worker 免费额度检查

使用已有的只读 Account Analytics API Token 和环境变量 `CF_ACCOUNT_ID`、`CF_ANALYTICS_TOKEN`，从 Cloudflare GraphQL 查询账户级 UTC 当日 Worker 调用量，无需调用 DoH 端点：

```bash
python scripts/worker-quota.py
python scripts/worker-quota.py --warn 80 --critical 95 --fail-on-warning
```

默认免费额度为 100000 次/UTC 日，80% 告警、95% 严重、100% 耗尽。支持 `--limit` 自定义额度；输出包含预计剩余量、UTC 重置时间及各 Worker 的调用量。数据是 Analytics 估计值（可能采样、延迟，且不等同于完整计费记录）；最终额度以 Cloudflare Dashboard 为准。API 失败退出码为 2，启用 `--fail-on-warning` 时达到告警阈值退出码为 1。脚本不写入 Cloudflare、不生成 DNS 请求、不保存令牌。新增最近 15 分钟流量监测：默认达到 10000 次触发突增告警（可用 `--burst` 调整）；至少 5 分钟观察窗口内，若按近期速率推算将在 60 分钟内且在 UTC 重置前耗尽额度，也触发告警。速率预测不是承诺，不能识别所有突发或替代边缘限流。

自动执行：将 `CF_ACCOUNT_ID` 和仅具备对应账户 Analytics Read 权限的 `CF_ANALYTICS_TOKEN` 放入 GitHub 仓库 Settings → Secrets and variables → Actions 的 secrets。合并到默认分支后，`Workers quota monitor` 工作流计划每 15 分钟检查一次，也可手动执行。告警时任务失败并生成 Job Summary，可在 GitHub 通知设置中启用 Actions 失败通知。缺少凭据或 API 失败会明确标记监控不可用，而不是显示零请求。定时任务可能延迟，不自动封禁客户端或更改套餐。不要将凭据写入源码。

### 私有运行监控

访问 `/monitor`，输入 Worker 已配置的 `DOH_ADMIN_TOKEN`，读取 `/log` 的统计。未配置或令牌不匹配时 `/log` 返回 404；监控页面本身不包含统计或令牌，令牌不存储、不进入 URL，锁定后清空。通过 Cloudflare Worker 的变量与密钥设置添加同名 Secret（不要写入仓库），无需新数据库。

统计为当前 Worker isolate 自启动累计，可能因实例切换、回收或部署而重置，不能与 Cloudflare 账户 24 小时总览直接比较。客户端 DoH 与内部上游尝试分开；国内外分流仅统计均衡单问题 IN 转发；NOERROR 包含空记录，SERVFAIL/NXDOMAIN 与 HTTP 错误分开。国内地址缓存命中率只计算可缓存请求，跳过另计；JSON 缓存按内部查找计数。上游有效率包含有效负应答，耗时是 Worker 侧等待时间，ECS 兼容应答不保证上游采纳。无样本用 `null` / `—`，不存储查询域名、客户端 IP 或 ECS 网段于指标。现有 `/log` 缓存、域名库和运行信息继续保留。

跨实例总览：在 Cloudflare Dashboard → Workers & Pages → 对应 Worker → Metrics 查看选定时间范围内的请求量、错误及运行指标。这些是 Worker 级聚合，包含非 DoH 路径；HTTP 成功不等于 DNS NOERROR，不能从这些指标推算 DNS RCODE、ECS 成功率或缓存命中率。细分 DNS 指标仍以 `/monitor` 的单实例样本为准。此方式无需额外数据库或每次查询写入。

### 国内普通 EDNS0 性能优化

均衡模式的国内 A/AAAA 正向缓存支持无 OPT 和空 EDNS0 OPT（版本 0、无 DO 和其他选项）。缓存键包含原始问题、OPT 字节及 ECS 网段，不跨 EDNS UDP payload 大小或请求大小写共享；应答保留原有空 OPT，TTL 仅扣减真正的资源记录。Cookie、已有 ECS、DNSSEC DO、非空响应 OPT、负应答及回退仍不缓存。普通国内地址查询收到 NODATA/NXDOMAIN 时继续尝试同组另一解析器，优先含请求类型地址的有效应答；若均无地址，保留真实 CNAME/NODATA/NXDOMAIN（不因 NXDOMAIN 触发国际回退）。该策略不改变国际、复杂 EDNS 或旧模式。在线重复查询记录真实 X-Cache 和往返时间；命中仅保证在同一 Worker isolate 与有效 TTL 内，不能推断手机 CDN 加速。

### 均衡模式：国际地址与原生 HTTPS 缓存

国际 A/AAAA/HTTPS 普通查询采用独立的 512 条 isolate 内正向报文缓存，并与国内缓存共享相同的 TTL、事务 ID 和空 EDNS0 处理规则。命中返回 `X-Cache: INTERNATIONAL_HIT`；国际查询不会注入国内 ECS。仅缓存完整、含请求类型地址的正常应答，不缓存负应答、DNSSEC DO、非空 OPT 或回退结果；国际 HTTPS 仅缓存符合条件的原生 HTTPS/CNAME 应答，国内 HTTPS 仍不缓存。国内外缓存独立计数，`/monitor` 可查看各自的命中率。国际地址查询也优先完整有效地址，国内规则和其他模式不变。缓存降低 DNS 重复查询耗时，不保证实际网站/CDN 连接速度。

### 上游兼容性与 IPv6 验证

上游 `nocf6` 默认值为 `false`，本项目旧模式仍为 `true`；均衡模式保留原生 AAAA/HTTPS 记录，不受旧模式的 `no6`、`nocf6` 影响。不要将上游默认值直接等同于更低延迟。先对照同一客户端网络的 IPv4/IPv6 连通性、DNS P50/P95、证书验证和实际网页加载，再决定是否调整默认配置。Meta AI 等新增域名应独立验证原生解析与服务端 ECH 配置；缺失增强规则不代表原生 DNS 不支持。

性能脚本在 stderr 输出各端点的 DNS 结果分类计数（HTTP 状态、DNS RCODE、传输或解析错误、有效记录、NODATA 等），JSON 样本继续输出到 stdout。汇总不输出原始异常、URL 或客户端地址。在线 A/B 对比的是实际部署版本，不等同于当前 PR 源码测试；应同时检查两端失败率与正向样本构成，不能仅凭平均或中位延迟判断改进。

### 国内外均衡模式实测

在 Windows Python 3 或 Android Termux 中运行：

```bash
python scripts/balanced-probe.py --url 'https://你的域名/ech?enhance=balanced&cnEcs=auto' --rounds 3
```

输出国内外 A/AAAA/HTTPS 二进制 DoH 往返时间、基础 RCODE、截断标志、`outcome`（`noerror`、`nxdomain`、`servfail`、`truncated` 或 `dns_error`）、X-Cache 和 X-DNS-Route（如有），以及当前系统网络的 TCP 连接、TLS 和首字节时间。HTTP 成功但 DNS 返回 SERVFAIL、NXDOMAIN 或截断时，不能算作成功解析；缺少 X-Cache/X-DNS-Route 只代表未观察到该响应头，不能推断缓存未命中或实际分流。首轮不保证冷缓存；只有 X-Cache 明确命中才视为已观察到命中。HTTPS 使用系统 DNS 和当前路由，不保证使用被测 DoH；若要比较 AdGuard 实际体验，先自行确认系统 DNS 路径，保持网络和代理状态一致。脚本不修改配置、不上传报告、不证明 ECH 握手。错误保留在报告中，不计为成功测速。

测速工具可加 `--doh-connect`，额外使用被测 DoH 返回的每种地址族首个地址连接网站，保留原域名 SNI、Host 和证书验证，分别输出 TLS/TTFB 与系统 DNS 基线。此为直接 TCP/TLS 测试，不代表浏览器 QUIC/ECH 或代理路径，也不保证选中最佳 CDN 地址。

可在同一网络交错对照纯转发端点（不修改设备 DNS）：

```bash
python scripts/balanced-probe.py --url 'https://你的域名/ech?enhance=balanced&cnEcs=auto' --baseline-url 'https://你的域名/doh' --rounds 3 --doh-connect
```

`--baseline-url` 交错测量两个 DoH 端点；结合 `--doh-connect` 时分别使用双方返回的 IPv4/IPv6 地址验证 TLS 和 TTFB，而非只比较系统 DNS。只测 DNS 时使用 `--dns-only`，自定义域名使用 `--hosts`（逗号分隔）。两端缓存状态及 ECS 策略可能不同，首轮不是保证冷查询；NODATA 与失败应单独统计，不将其计为成功地址解析。大陆网络与境外网络应分别保存报告，并记录代理状态；AdGuard 实机仍需独立验证。


### 跨实例 DNS 统计（可选）

生产 Worker 默认不启用额外数据采集。需要全局 DNS 指标时，在 Cloudflare Workers & Pages 的对应 Worker → Bindings 添加 Analytics Engine 绑定，变量名 `DOH_ANALYTICS`，数据集 `doh_ech`，保留现有 Secret 和其他绑定。部署包含采集代码的版本后，发送少量正常 DoH 查询，再查看数据集；数据写入可能有延迟。不要为此升级付费计划。免费额度及计费状态以 [官方价格说明](https://developers.cloudflare.com/analytics/analytics-engine/pricing/) 为准。

使用只读 Account Analytics API Token（通过本地环境变量 `CF_ANALYTICS_TOKEN` 和 `CF_ACCOUNT_ID` 提供，不提交仓库、不放入浏览器）：

```bash
python scripts/global-dns-summary.py --sql-only
python scripts/global-dns-summary.py --dataset doh_ech --hours 24
```

全局汇总还按路由给出 `routes`：`domestic`（国内）、`international`（国际）、`domestic_fallback`（国内上游故障后由国际上游应答）、`other`（非均衡模式或 HTTP 错误）、`unclassified`（升级前没有路由标签的历史数据）。此处均为采样估计，不是各地区实测时延，也不会记录域名或客户端 IP。单次 DoH 响应附带 `X-DNS-Route` 用于诊断。

全局工具按采样权重估算请求量、DNS RCODE、缓存命中及平均耗时；缓存命中率分母为全部记录的 DoH 请求，与单实例可缓存请求命中率不同。空窗口返回 null 比例，不代表服务无故障。HTTP 403 表示查询未获授权，不是空数据；检查账号角色、数据集及 Token 权限。绑定未启用时仍使用原有单实例监控，不影响 DNS。移除该绑定即可停止新增采集；历史数据按 Cloudflare 保留策略处理。
