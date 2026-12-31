# DNS 上游健康与域名校验诊断

透明 UDP 连接只有目标 IP 时，World 可以从 QUIC 握手取得候选域名，再用当前配置的 DNS 核验原地址。排查这一步，需要区分服务器是否可达、应答能否用于本次分流，以及最终规则是否准许连接。

## 从哪里看

读取核心 `status` 或有网络读取权限的 `GET /api/v1/world/status`，检查 `diagnostics` 中的以下字段。

| 字段 | 用途 |
| --- | --- |
| `dnsUpstreams` | 当前 DNS 配置的各个上游状态。按配置顺序列出 `primary`、`fallback`、`bootstrap`、`front`、`direct`。另列前 8 个策略池 `rules` 和省略数 `rulePoolsOmitted`。 |
| `dnsVerification.failures` | 当前核心进程内，按 TCP 或 UDP、失败原因、选池原因和地址族归类的 DNS 核验失败。每行有累计数 `count`、最近和最高耗时 `lastMs`、`peakMs`。 |
| `udpPolicyRejections.groups[].dnsFailure` | [透明 UDP 拒绝记录](UDP_REJECTIONS.md)中对应的失败细节。先看来源和增量，再与上游状态对照。没有相关错误时为 `null`。 |

上游状态随 DNS 策略实例重建而重置。不同池中分别配置的相同地址可以有不同状态。比较历史总数前核对 `instance`，比较上游还要核对活动配置和代次。状态响应接近大小上限时，先省略 `dnsUpstreams`，再省略 `dnsVerification`。字段缺失不代表全部正常。新增字段不记录域名、上游地址、URL、原始报错或报文正文。拒绝组仍有来源 IP，分享时请遮盖。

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
