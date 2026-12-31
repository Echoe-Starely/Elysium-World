# DNS 上游健康与域名校验诊断

透明连接只有目标 IP 时，World 可以从 TCP 的 TLS 握手或 UDP 的 QUIC 握手取得候选域名，再用当前配置的 DNS 核验原地址。排查这一步，需要区分服务器是否可达、应答能否用于本次分流，以及最终规则是否准许连接。

## 从哪里看

读取核心 `status` 或有网络读取权限的 `GET /api/v1/world/status`，检查 `diagnostics` 中的以下字段。

| 字段 | 用途 |
| --- | --- |
| `dnsUpstreams` | 当前 DNS 配置的各个上游状态。按配置顺序列出 `primary`、`fallback`、`bootstrap`、`front`、`direct`。另列前 8 个策略池 `rules` 和省略数 `rulePoolsOmitted`。 |
| `dnsVerification.failures` | 当前核心进程内，按 TCP 或 UDP、失败原因、选池原因和地址族归类的 DNS 核验失败。每行有累计数 `count`、最近和最高耗时 `lastMs`、`peakMs`。 |
| `domainRecovery` | 透明 TCP 的域名恢复结果及下述加密 DNS 复核计数。 |
| `udpRecheck` | 透明 UDP 复核次数、答案来源和结果。只记录汇总计数。 |
| `udpPolicyRejections.groups[].dnsFailure` | [透明 UDP 拒绝记录](UDP_REJECTIONS.md)中对应的失败细节。先看来源和增量，再与上游状态对照。没有相关错误时为 `null`。 |

上游状态随 DNS 策略实例重建而重置。不同池中分别配置的相同地址可以有不同状态。比较历史总数前核对 `instance`，比较上游还要核对活动配置和代次。状态响应接近大小上限时，可能省略 `udpRecheck`、TCP 重置详情及其他可选诊断。字段缺失不代表全部正常。新增字段不记录域名、上游地址、URL、原始报错或报文正文。拒绝组仍有来源 IP，分享时请遮盖。

## 透明 UDP 的地址复核

当 UDP/443 的 QUIC 握手提供了可核对的域名，首次解析得到有效公网地址，其中包含目标地址族但缺少原 IP 时，才考虑复核。已匹配的直连不会因复核多发 DNS 查询。明确的 hosts 配置、地址归属冲突、无有效同族答案和不安全的混合应答无法通过复核获得放行。

1. 缓存命中但地址不符时，绕开普通缓存，按同一名称、地址族和现有选池规则重新查询。专用 DNS 和强制备用规则仍限定在指定池中。
2. 正常主池返回了可用的不同地址时，并发模式可核对已配置的备用池，优先复用已完成的备用应答。懒加载模式不会仅因主池地址不同而额外请求备用。新增查询仅使用配置中的加密上游或本机回环解析器。要求备用经代理时，还须有可用代理链且备用池全部支持经链路查询的 DoT。
3. 本轮复核发起备用池查询时，如果最先返回的应答合法、含同族公网地址，但没有原 IP，可再等同池已发出的其他请求，最多 75 毫秒，仍受本轮 220 毫秒总预算限制。不会为此重发查询或改用其他池。首答已经命中、为空、为 NXDOMAIN 或校验失败时不等。复用上一阶段已完成的备用应答时，已取消的请求不会恢复。
4. 只接受一份能单独证明原 IP 的完整应答。问题、别名链、地址族、公网地址与本地链路检查全部通过后，仍检查客户端的域名归属和分流规则。被选池规则过滤的主答只能用于诊断。实际转发始终使用原地址。复核结果不改写普通 DNS 缓存或反向映射。

复核在原恢复期限内最多使用 220 毫秒。全进程最多同时执行 8 个复核，每份策略每秒最多启动 24 次，最多保留 64 个域名与 IP 组合。同一目标的重试合并处理。成功结果的复用不超过最短 TTL 和 2 秒，配置备用经代理时不跨请求复用成功结果。未命中和失败后短暂退避 750 毫秒。已有的备用应答优先于近期缓存。

| `udpRecheck` 字段 | 如何解读 |
| --- | --- |
| `started`、`refresh`、`fallback`、`ready` | 开始复核、绕开缓存查询、正常选池之外额外核对备用池、使用已经完成的备用应答。同一轮可以增加多项，不能相加当作 DNS 请求数。 |
| `primaryFiltered`、`primaryEmpty`、`primaryError` | 绕开缓存重新选池时，主答被过滤、主答无同族地址、主池查询出错后，普通规则选用了备用池。此时 `fallback` 可以为零。 |
| `matched`、`cached` | 本轮核对命中、复用此前的短时成功结果。最终准入还要看 `udpDomainRecovery.admitted`。 |
| `different`、`failed` | 未证明原地址、查询或应答校验失败。均不会新增放行。 |
| `filteredMatch`、`nxDomain`、`noAddress`、`addressMiss` | `different` 的四个互斥原因。依次判断主答严格命中但被过滤且备用未能证明、选中答复为 NXDOMAIN、选中答复无地址、选中答复只含其他地址。 |
| `siblingWait`、`siblingMatched` | 进入同一备用池的等待次数、其中由后续完整应答证明原地址的次数。后者也计入 `matched`，不代表最终策略放行。 |
| `siblingInvalid`、`siblingTimeout` | 后续任务出错或应答校验不通过的次数、同池等待到期次数。一次等待可涉及多台服务器。这些值不能作为业务 UDP 首回包超时次数。 |
| `busy`、`suppressed` | 等待超时或达到资源限制、近期失败后抑制重复复核。 |

比如 `primaryFiltered`、`filteredMatch` 与 `different` 各增加 1 时，应核对主池过滤条件和备用答案。若只有 `addressMiss` 增长，可能是客户端和解析器看到不同的 CDN 地址。已取消、超时或未被选用的应答无法证明目标地址。仅凭这些匿名计数无法判断某个请求属于哪个应用，也无法证明发生了误拒。

## 透明 HTTPS 的地址复核

客户端使用独立 DNS 时，CDN 可能返回不同的地址。当前配置已返回可用的全公网结果、但不含客户端实际连接的 IP 时，World 可以再通过同一代理向 Google 加密 DNS 核对一次。默认仅对 `i.pximg.net` 启用，导入的配置也使用这个默认值。Google 会收到该域名和查询类型。查询不包含客户端地址、网页路径或原目标 IP。

在已有的 `dns` 配置中设置 `tcp-google-doh-domains: []` 可关闭。自定义列表会替换默认值，最多 32 个完整域名，不接受通配符或 IP。旧版核心无法识别此选项。

仅透明 TCP 443 的原始分流因缺少域名或无匹配规则而拒绝、且域名与 `dns.google` 都明确使用同一代理线路时，才尝试复核。直连、UDP、SOCKS 裸 IP、明确拒绝、原上游无有效答案、目标匹配 hosts 或专用 DNS 规则、按配置返回真实地址的域名均不使用这条路径。

复核沿用原查询的 3 秒总时限，严格校验 HTTPS 证书、DNS 问题、别名链和应答地址。只有原 IP 精确命中且应答地址均为可用公网地址时才继续检查客户端的域名归属和当前策略。实际连接仍使用原 IP。复核结果不写入普通 DNS 缓存或客户端域名映射。每份策略最多保留 16 项内存记录，只有域名、IP 和代理路径均相同的成功结果才可复用，有效期不超过应答中最短 TTL 和 10 秒。

检查 `domainRecovery` 的区间增量。发起复核会增加 `tcpRecheckStarted`，命中与复用分别增加 `tcpRecheckMatched`、`tcpRecheckCached`。未包含原地址、请求或校验失败、并发已满分别计入 `tcpRecheckDifferent`、`tcpRecheckFailed`、`tcpRecheckBusy`。复核未能证明原地址时仍按不匹配处理。最终结果应结合 `realVerified`、`realMismatch` 和 `policyRejectDetails` 判断。

## 为什么主 DNS 正常仍会拒绝

1. 按域名明确指定的上游和强制备用域名继续使用指定池。主答案触发地址段或地理过滤时，必须取得符合规则的备用结果。没有有效结果时不使用过期缓存，也不把未验证的 IP 直接放行。
2. 普通并发模式先给主池最多 40 毫秒。若主答案很快且满足规则，就不必发起备用查询。主池查询失败或结果需要过滤时可立即查询备用池。`fallback-lazy-query` 继续按顺序查询。
3. UDP 恢复仍限定在 750 毫秒内。核验阶段最多可使用约 700 毫秒，之前读取握手花掉的时间也计入总预算。主池无响应但备池已有可用结果，或一族已取得原 IP 而另一族迟迟无答时，会尽量沿用原来的半程时限。第一笔完全无答的请求可能比过去多等待约 325 毫秒。普通 TCP 拨号没有改用这个扩展预算。
4. 必须核对原始公网 IP、域名归属和原有分流规则。核验通过后仍可以命中明确拒绝。已放行流的首个 UDP 回包超时另行统计。

## 上游如何恢复

健康检测使用正常查询，不额外发送探测域名。连续两次有效的传输故障进入冷却。预算不足 250 毫秒的超时单独记录，避免用过短的样本判定上游不可达。其他服务器先响应而取消的任务不计为失败。合法的 NXDOMAIN 或空答案能证明服务器有响应，但不能证明目标可用。

| `state` | 含义 |
| --- | --- |
| `unknown`、`healthy` | 还没有成功记录，或已有成功应答且没有连续传输失败。 |
| `degraded` | 已有传输失败，尚可继续查询。 |
| `cooldown` | 暂停此上游，剩余时间见 `retryAfterMs`。连续故障的等待依次为 3、6、12、24、30 秒，之后不再增长。 |
| `probe-ready`、`probing` | 冷却到期，等待真实查询，或正在尝试恢复。A、AAAA 和其他类型各最多一个恢复探测。收到合法应答即恢复正常。 |

对照 `successes`、`timeouts`、`shortTimeouts`、`connectionErrors`、`otherErrors` 与 `consecutiveFailures`，再看 `lastResult` 和 `lastLatencyMs`。`skipped` 统计跳过的上游尝试，`probes` 和 `recoveries` 分别统计恢复探测和恢复成功。一笔域名核验可能同时查两族、多台服务器，不能把这些值相加当作拒绝数。没有流量时不会为了刷新状态主动发请求。

## 如何判断失败原因

`selection` 标出最终返回错误的查询路径。仅看到备用服务器发过请求，无法证明最终需要它。

| `selection` | 含义 |
| --- | --- |
| `primary`、`nameserver-policy` | 使用主池，或命中了指定的域名解析策略。 |
| `fallback-domain` | 域名要求从备用池查询。 |
| `fallback-filtered` | 主池有地址，但触发了地址过滤，需要备用结果。 |
| `fallback-primary-error`、`fallback-primary-empty` | 主池出错或没有可用地址，随后尝试备用池。 |
| `local` | 本地检查或合并后的结果，无法指定某一个上游。`family` 可以为 `combined`，其他查询通常为 `ipv4` 或 `ipv6`。 |

| `reason` | 解释 |
| --- | --- |
| `query-timeout`、`verification-timeout` | 内部查询达到时限，或整次 DNS 核验达到时限。 |
| `cooldown`、`query-busy` | 该池没有可立即尝试的上游，或本地路由查询名额已满。 |
| `transport`、`permission-denied` | 可识别的连接故障或权限错误。 |
| `nxdomain`、`no-address` | 名称不存在，或最终未得到可用地址。 |
| `server-failure`、`server-refused`、`invalid-response` | DNS 服务器返回 SERVFAIL、REFUSED，或应答、HTTPS 传输校验不符合要求。 |
| `unsafe-address`、`local-address`、`other` | 地址未通过安全检查、与本地链路重叠，或其他无法细分的错误。 |

例如，`fallback-domain` 和 `query-timeout` 持续增长，之后转为 `cooldown`，说明指定备用路径不可用并开始退避。先核对相应上游的连接和恢复情况。核验返回其他公网 IP 时仍按原来的 `mismatch` 计数，命中明确拒绝时仍按规则拒绝计数。
