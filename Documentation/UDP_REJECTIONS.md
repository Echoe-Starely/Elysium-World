# 透明 UDP 策略拒绝来源

在 Linux 版 World 的核心 `status` 响应或有网络读取权限的管理接口 `GET /api/v1/world/status` 中，查看 `diagnostics.udpPolicyRejections`。该字段只记录透明 UDP 新建流最终被策略拒绝的决定。客户端重试可能再计一次。同一条流正在排队的数据报不会逐个计入拒绝次数。

## 如何对照卡顿时刻

1. 在播放前、卡顿时和播放后各取一次状态，记下本地采样时间与 `diagnostics.instance`。核心重启后请重新建立基线。
2. 在 `diagnostics.policyRejectDetails` 中选取 `ingress` 为 `transparentUdp` 的条目，按 `reason` 分别计算增量。缺失的原因条目按零处理。
3. 在 `udpPolicyRejections.groups` 中查找手机当时使用的地址。记录新增的分组、计数变化、目标端口、恢复结果和最近一次拒绝时间。只有该分组持续存在时才能用两次计数直接相减。
4. 对照 [UDP 入口诊断](UDP_INGRESS.md) 和 `recentPathEvents`。入口溢出、准入拒绝、策略拒绝和已放行流的首包超时发生在不同阶段，应分别看增量。策略拒绝发生在创建连接编号之前。

`missing-domain` 表示 World 缺少可核验的域名信息，无法确定应使用哪条线路。仅凭 UDP/443、相似时间或同一设备地址，无法确认对应的应用或视频。上游设备若做地址转换，多个终端还可能共用一个来源地址。

## 同时出现 TCP 重置时怎么查

在同一 `diagnostics.instance` 中用连接编号核对 `recentPathEvents` 里 `kind=tcp-reset` 的事件。按 `ageMs` 对齐播放器停顿时刻，先看 `phase` 区分拨号和转发。处于转发阶段时，`relayMs` 表示开始转发到发现错误的毫秒数。代理拨号记录 `recentDials` 如带有重置详情，也使用相同字段。

- `resetSide` 为 `client` 时，错误来自面向客户端的流。为 `upstream` 时，错误来自上游流，可能经过代理或复用隧道。`internal` 表示内部流，`unknown` 表示无法判断。
- `resetOperation` 标出出错的操作，取值为 `connect`、`read`、`write`、`flush`、`shutdown` 或 `unknown`。向客户端写入出错和从上游读取出错对应不同的排查方向。
- 这些标记说明哪个操作报告了错误，无法单独证明是哪台设备先发出 RST。正常半关闭不会计为重置。状态帧过大时可省略新增字段，原有事件仍按历史容量保留。

## UDP 域名恢复

只有在透明 UDP 入口已经判定为 `missing-domain`、原目标为公网 IP、没有已知域名或共享地址冲突时，才尝试从 UDP/443 的 QUIC v1 或 v2 Initial 恢复名称。已有 DNS 归属、明确的 IP 规则和显式拒绝保持原有优先级。该流程不会把陌生地址默认转成直连。

1. 用 rustls 检查 Initial 中的 ClientHello。只读取可见的服务器名称，不读取应用数据。名称可能只是外层名称，不能证明具体应用。
2. 使用当前配置的 DNS 校验名称。正常答案缺少目标地址时，满足条件的流可进行[有限的地址复核](DNS_HEALTH.md)。用于证明的答案必须满足公网限制且精确包含原始 IP。等待期间出现新的冲突归属或策略切换时不能沿用旧结论。
3. 将通过校验的名称用于本次策略判断，直连和代理仍使用原始 IP 和端口。显式拒绝仍会生效。不会把客户端声明的名称加入其他流或设备的映射。

恢复工作由单独的流处理任务执行，共享原有的排队与查询预算，全进程最多同时恢复 16 条流。单次恢复最多 750 毫秒，受更短的现有连接预算约束。握手片段最多等待 50 毫秒，最多检查 4 个数据报，每个不超过 8 KiB，重组上限为 16 KiB。缺少可见名称、无法解析、DNS 结果不一致或资源不足时维持拒绝。遇到同端口的新 QUIC 连接要重新判断。服务器在握手时更换的连接标识只从该流的回包中记录。

核心状态的 `diagnostics.udpDomainRecovery` 与 `udpPolicyRejections.groups[].recovery` 可对照查看。

| 汇总计数 | 拒绝分组中的标记 | 含义 |
| --- | --- | --- |
| `attempted` | `not-attempted` 表示未进入此流程 | 满足初步恢复条件的次数，包含随后遇到名额限制的情况。 |
| `busy` | `busy` | 无可用恢复名额、查询名额或首包存储空间。 |
| `unavailable` | `unavailable` | 缺少可用名称、格式不支持或目标不适合验证。 |
| `timeout` | `timeout` | 等待分片或核验耗尽时间预算。 |
| `lookupFailed` | `lookup-failed` | 当前 DNS 校验未完成。 |
| `mismatch` | `mismatch` | 当前 DNS 答案不符合原始地址或公网要求。 |
| `attributionChanged` | `attribution-changed` | 同一客户端的 DNS 归属在校验期间发生冲突。 |
| `verified` | `verified` | 名称已核实。若最终规则要求拒绝，分组中仍会有记录。 |
| `admitted` | 无拒绝记录 | 重新判断后允许建流。实际收到回复还需核对连接结果。 |

这些计数存在包含关系。重传可能触发新的判断，已取消或仍在验证的请求也可能没有最终结果。分析效果时应同时比较总拒绝、各项原因、实际成功的请求以及实际出口。

## 分组字段

同一来源、目标标识、目标地址族、目标端口、拒绝原因、首包类型、恢复结果和 DNS 失败细节归为一组。最近更新的组排在前面。脚本比较快照时，分组键要包含 `dnsFailure` 下的三个字段。同一目标在超时后进入冷却会产生不同分组。

| 字段 | 读法 |
|---|---|
| `sourceIp` | 路由器实际看到的客户端 IP，不含源端口。用采样时的 DHCP 和邻居记录核对设备。 |
| `destinationId` | 本次核心运行期间、同一来源内的目标地址代号。不同来源或不同进程的代号不可比较。 |
| `destinationFamily`、`destinationPort` | 原始目标的 `ipv4` 或 `ipv6` 及目标端口。 |
| `reason` | 最终拒绝原因，与 `policyRejectDetails` 的原因标记一致。 |
| `quicInitial` | 首个数据报是否符合核心对 QUIC Initial 的初步识别条件。 |
| `recovery` | 本次域名恢复结果。即使为 `verified`，重新判断后的规则仍可能要求拒绝。 |
| `dnsFailure` | DNS 校验失败时列出 `reason`、`selection` 和 `family`。其他情况为 `null`。详见 [DNS 上游健康与域名校验诊断](DNS_HEALTH.md)。 |
| `count` | 本组保留期内累计的拒绝决定数。 |
| `firstAgeMs`、`lastAgeMs` | 从本组首次、最近一次拒绝到生成快照的毫秒数。 |

## 保留与隐私

内存中最多保留 64 组，优先淘汰最久没有更新的组。读取状态或写入新记录时会清除已连续 5 分钟没有新拒绝的组。淘汰或过期组的决定数累计在 `udpPolicyRejections.unretainedCount`，不再保留对应的来源明细。分组和总计数分别采样，并发更新时可能短暂不同步。接近管理响应大小上限时会优先省略此扩展字段，缺失不表示零拒绝。

此功能不记录报文内容、目标域名或原始目标 IP，不向系统日志写入分组内容。分享诊断结果前请遮盖客户端 IP。
