# World 原生节点兼容性

本页说明 World 1.1.21 的 x86-64 完整安装包。旧版用户可在「生态 → Elysium World → 检查更新」中升级。本版改进透明 UDP 的地址复核和代理 HTTP/3 回落，直连 UDP 不参与回落。安装时已有连接可能需要重连。

完整的 x86-64 Linux 构建把客户端编进一个 `world-core` 进程。World 的 Rust 代码负责读取配置、策略选择、解析入口地址、连接生命周期和转发。已有的 Rust 客户端优先使用，部分协议和扩展选项调用静态链接的 [Mihomo v1.19.36 出站库](https://github.com/MetaCubeX/mihomo/tree/v1.19.36/adapter/outbound)。EasyTier SDK 在进程内运行随库提供的 WASM 模块。设备上无需单独启动 Mihomo、sing-box、插件程序或管理浏览器。

SS、VMess 和 WireGuard 使用仓库锁定的 xray-rust 库，TLS 外层使用 meow-transport 和 shaped-rustls，AmneziaWG 使用 mirage-awgtun 和内置的旧版握手处理。完整构建的 Go 依赖和许可证见[模块清单](../crates/world-core/native/THIRD_PARTY_NOTICES.txt)。

## 如何导入

- 现有的 HTTP(S) 订阅地址仍然填在订阅地址栏。订阅返回的内容可以是 Mihomo 格式的 `proxies` 列表、逐行分享链接或这类链接列表的 Base64 编码。
- 导入配置文本时，原生解析器也接受逐行的 `hy2://`、`hysteria2://`、`ss://`、`ssr://`、`vmess://`、`vless://`、`trojan://`、`tuic://` 和 `anytls://`。支持标准和 URL 安全的 Base64，可省略尾部填充。SS 支持 SIP002 用户信息、内置插件参数和旧版整段编码，VMess 支持 Base64 JSON。
- 分享链接只提供节点。无法解析或带未知必要参数的链接会跳过，整份列表没有可解析节点时拒绝。结构检查不会把密码、UUID 和证书作为节点属性返回。请勿把凭据写进节点名称。
- 支持带引号的端口号和协议名大小写变体。没有自定义分组的节点列表在渲染时会生成默认选择组。语法校验通过只表示可以读取，实际可用性还取决于协议参数和对端。
- 自定义完整配置若在顶层写了 `ipv6: false` 或 `hosts`，还需提供 `dns` 策略和可用的 `nameserver`。只导入节点列表时无需添加这些顶层字段。导入时检查格式，启用前还会验证运行配置。

## 转发能力

| 节点 | TCP | UDP | 选项和限制 |
| --- | --- | --- | --- |
| Hysteria2 / HY2 | 支持 | 支持 | QUIC、Salamander、端口跳跃、Brutal / BBR 带宽协商、SNI、内联 CA 和 SHA-256 指纹 |
| Shadowsocks / SS | 支持 | 支持 | AEAD 2017 支持 AES-128/256-GCM、ChaCha20 和 XChaCha20。AEAD 2022 支持 BLAKE3 AES-128/256-GCM、ChaCha20。UDP 使用原生数据报，不走 WS 或 gRPC |
| ShadowsocksR / SSR | 支持 | 支持 | 六种协议，支持常用流密码与 HTTP、TLS 票据混淆 |
| WireGuard | 支持 | 支持 | 单对端或多对端、预共享密钥、AllowedIPs、隧道 DNS、reserved、AmneziaWG |
| Snell | v1 至 v6 | v3 至 v6 | v6 支持 default 与 unshaped。可选 ShadowTLS、Restls 和 JLS |
| TUIC v4 | 支持 | 支持 | Token 认证、原生数据报或 QUIC 单向流 |
| VMess | 支持 | 支持 | AEAD、`alterId: 0`、auto、AES-128-GCM、ChaCha20-Poly1305、authenticated-length、TCP、WS、gRPC 和 XUDP |
| VLESS | 支持 | 支持 | TCP、WS、gRPC、普通 UDP 和 XUDP。原有 REALITY + Vision 仍要求匹配的 TCP 配置，保留 UDP 443 限制 |
| Trojan | 支持 | 支持 | TLS 上的 TCP、WS 和 gRPC |
| TUIC v5 | 支持 | 支持 | UUID 和密码、连接复用、`native` 或 `quic` 数据报、分片重组、BBR / Cubic / New Reno |
| AnyTLS | 支持 | 支持 | 沿用原生会话池和 TLS 验证规则 |
| SOCKS5 | 支持 | 支持 | 独立节点及链式落地，支持用户名和密码、UDP ASSOCIATE |
| HTTP / HTTPS | 支持 | 不支持 | CONNECT、可选认证、独立节点及链式落地，支持 `type: http` 配合 `tls: true` 和 `type: https` |

UDP 取决于所选节点、链路和对端。基础客户端支持 Gun/Tun 单消息流格式、WS 路径、Host、Origin 和 User-Agent。

## 扩展客户端与本地策略

`native-clients` 构建覆盖 [Mihomo v1.19.36 注册表](https://github.com/MetaCubeX/mihomo/blob/v1.19.36/adapter/parser.go)的 25 个远程或组网类型和 4 个本地类型。下表列出增量，使用 Mihomo 格式的 YAML 或 JSON 节点。分享链接仍按上面的列表导入。

| 类型 | 此次对接的配置和转发方式 |
| --- | --- |
| `hysteria` | v1，QUIC 上传与下载带宽、口令和对端证书指纹，TCP 与 UDP |
| `mieru` | TCP、UDP 两种节点传输方式，均测试 TCP 和 UDP 业务 |
| `trusttunnel` | HTTP/2 和 QUIC，内联指纹，TCP 与 UDP |
| `sudoku`、`shadowquic` | TCP 与 UDP，ShadowQUIC 测试原生数据报和流模式 |
| `gost-relay` | 明文或 TLS 传输，用户名和密码，TCP 与 UDP |
| `ssh` | TCP，必须有 `host-key` 公钥列表，并配置密码或内联私钥 |
| `naive` | HTTPS，内联 CA，UDP over TCP v2 |
| `masque` | HTTP/3 CONNECT-IP，双方密钥与 TUN 对端，TCP 与 UDP。上游 `name-cert-verify` 仅为占位，World 拒绝此项 |
| `openvpn` | UDP、TCP 两种隧道，均测试 TCP 和 UDP 业务 |
| `tailscale`、`zerotier`、`easytier` | 只接受本地配置，组网身份与状态保存在路由器。EasyTier 默认关闭额外监听 |
| `direct`、`reject`、`dns` | 仅接收 `name` 和 `type`，DNS 使用 World 当前解析策略 |
| `rematch` | `target-rematch-name` 和 `target-sub-rule`，使用 World 规则语法。最多重匹配 16 轮，循环则拒绝 |

扩展路径也处理已有协议的额外字段，如 HY2 接收窗口、AnyTLS 浏览器指纹、SS 的 UDP over TCP、HTTP 自定义头、SOCKS5 TLS 和 `smux`。TUIC 的 `ip` 必须是地址字面量，实际连接受 World 端点策略约束，未指定 SNI 时使用原始服务器名。拨号按 `ip-version` 过滤或优先排序 World 允许的地址。

- 扩展入口按上游结构标签解码，检查未知字段和嵌套对象。SS 的 `plugin-opts` 和 Snell 的 `obfs-opts` 分别按所选内置插件验证。连接时才创建实际客户端，字段通过校验后仍可能因值、组合或对端而建连失败。
- 完整构建支持节点或策略组作为 `dialer-proxy`。扩展入口的网卡、标记、Realm、独立下行和组网状态选项限本地配置。TLS 凭据和 SSH 私钥使用内联内容。多 peer WireGuard 仍由 World 的实现处理。
- 管理模式默认把持久策略路径的后缀替换为 `.networks` 用作组网目录。可用 `WORLD_NETWORK_STATE_DIR` 指定根目录。未指定策略路径或环境变量时使用 `/var/lib/elysium-world/networks`。节点的 `state-dir` 必须是相对路径，多节点应隔离身份目录。
- 上游结构中出现字段不代表每种取值和组合都经过验证。用 `python3 tooling/world-mihomo-audit.py "$MIHOMO_SOURCE" "$LAB"` 重新生成 `node-options.md` 和 `node-options.json`。

## 新增节点的配置边界

### 链式拨号

在下游节点填 `dialer-proxy`，值为它的前一跳或选择组名称。下面的配置从 `入口` 选择的 SS 节点连接中继，再由中继连接 HY2。示例域名和口令应替换为对应服务端的配置。

```yaml
proxies:
  - {name: A, type: ss, server: a.example, port: 443, cipher: aes-128-gcm, password: replace-a, udp: true}
  - {name: B, type: ss, server: b.example, port: 443, cipher: aes-128-gcm, password: replace-b, udp: true}
  - {name: 中继, type: trojan, server: relay.example, port: 443, password: replace-relay, udp: true, dialer-proxy: 入口}
  - {name: 出口, type: hysteria2, server: exit.example, port: 443, password: replace-exit, udp: true, dialer-proxy: 中继}
proxy-groups:
  - {name: 入口, type: select, proxies: [A, B]}
rules:
  - MATCH,出口
```

策略组和节点合计最多 32 层。循环、缺失前置节点和手动选到 DIRECT 均拒绝。自动选择组离线时链路可暂时处于拒绝状态。切换后新流量按新路径拨号，已建立的流量保留原路径。原有 HTTP(S) 和 SOCKS5 固定落地继续使用原握手和预连接策略。扩展客户端的拨号回调走进程内匿名套接字，原生 Rust 传输使用有界双向管道。每跳都复用 World 的选线和端点策略。

协议组合受下层能力限制。HY2、TUIC、WireGuard、KCP 等需要前一跳能转发 UDP。Snell、Trojan 和启用 UDP over TCP 的 SS 可以通过 TCP 前置承载数据报。IP 隧道会增加封装开销，未给出 MTU 时，链式 WireGuard 与 UDP 模式的链式 OpenVPN 使用 1280。显式 MTU 保留，过大的值可能造成小包正常、大包超时。TUIC v4 的 native 模式没有应用层分片，链式连接的初始 QUIC 数据报大小使用 1320。

OpenVPN 的 TCP 业务在上传结束时向隧道内的独立 TCP 连接传递 FIN，保持回程可读。完整内核收到 SIGTERM 后停止接收新连接，并给已接纳的 TCP 流最多 750 毫秒完成收尾。强制杀进程、掉电或超时后仍有流量时无法保证正常关闭。

### SSR 和 SS 插件

SSR 使用 `type: ssr`。支持 `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1`、`auth_chain_a`、`auth_chain_b`。混淆支持 `plain`、`http_simple`、`http_post`、`random_head`、`tls1.2_ticket_auth` 和 `tls1.2_ticket_fastauth`。后一个名称也执行完整的认证交换。支持 AES-128/192/256 的 CFB 和 CTR、ChaCha20、ChaCha20-IETF、RC4-MD5 和 RC4-MD5-6。`none` 和 `dummy` 仅可配合 auth_chain 使用。旧算法仅用于兼容已有配置。

`protocol-param` 可填认证账号和口令，`obfs-param` 可填逗号分隔的主机名。SSR 分享链接识别 `protoparam`、`obfsparam`、`remarks`。自定义 HTTP 请求头模板、外部脚本和非零 `uot` 不在支持范围。

SS 的 `plugin` 可填 `obfs`、`obfs-local`、`simple-obfs`、`v2ray-plugin`、`gost-plugin`、`kcptun`、`shadow-tls`、`restls` 或 `jls`。前三种名称使用 `plugin-opts.mode` 选择 HTTP 或 TLS 混淆。v2ray-plugin 支持 WebSocket 的 `host`、`path`、`headers`、`tls`、`sni` 与 `mux`，启用 Mux 时每条应用连接使用独立的 Mux.Cool 会话。SS 默认传输独立加密数据报，可按服务端配置选择 `udp-over-tcp` 和版本 1 或 2。simple-obfs 本身不提供证书验证，WSS 使用 TLS 证书验证流程。插件名称与选项均由内置解析器匹配，订阅不能指定可执行文件。

GOST WebSocket 支持普通 WS、TLS 和基于 smux 的多路复用。v2ray-plugin 还支持 `v2ray-http-upgrade` 和 `v2ray-http-upgrade-fast-open`。KCP 使用 `kcptun`，参数包括 `key`、`crypt`、`mode`、`conn`、`mtu`、收发窗口、纠错分片、压缩和 smux 缓冲区。KCP 的 `conn` 至多 128，`mtu` 至多 1500。SIP003 链接中的插件、选项名和分隔符按 URL 编码。链接也可指定 `dialer-proxy`，被引用的名称必须存在于同一份运行配置。每个节点选择一种插件，配合链式拨号、UDP over TCP 或多路复用使用。任意外部插件程序、脚本以及本地证书文件路径不会从订阅中执行或加载。

### TLS 外层

SS 在 `plugin` 中填写名称，在 `plugin-opts` 中填写参数。Snell 直接使用 `obfs-opts`，把名称填入其中的 `mode`。SS 只对 TCP 使用这些插件，原生 UDP 仍走 SS 加密数据报。Snell v3 及以上会把 UDP 封装到同一类外层连接。三种扩展均需与服务端匹配，外层的账号和密钥与节点本身的认证分开填写。

| 名称 | 参数和验证 |
| --- | --- |
| `shadow-tls` | 填写 `host` 和 `version`（默认 2）。v1 仅兼容旧式 TLS 1.2，缺少外层口令认证。v2 和 v3 必须填 `password`。可用 `alpn` 和库支持的 `client-fingerprint`。v3 的 `strict-mode` 要求 TLS 1.3。 |
| `restls` | 需要 `host`、`password`、`version-hint`（`tls12` 或 `tls13`）。可用 `restls-script` 指定记录长度和响应，导入时检查语法。 |
| `jls` | 需要 `host`、`username` 和 `password`，支持 `alpn`。 |

ShadowTLS v1 至 v3 和 Restls 支持 SHA-256 证书指纹 `fingerprint`、`name-cert-verify` 和内联信任根 `ca-str`。Restls 和 JLS 不支持指定浏览器指纹。

ShadowTLS v3 的中继由 `password` 认证。只配置口令或浏览器指纹时沿用中继认证模式。需要验证站点时，在 SS 的 `plugin-opts` 或 Snell 的 `obfs-opts` 内设置以下选项。

- `fingerprint` 固定本次握手的叶证书 DER 的 SHA-256，支持 64 位十六进制或冒号分隔的 32 字节。即使同时设置 `skip-cert-verify: true` 也必须匹配。客户端使用同一条连接完成握手和转发，不做额外的证书预连接。
- 显式 `skip-cert-verify: false` 且无指纹时，验证证书链和主机名。`ca-str` 指定 PEM 格式信任根，与指纹同时设置时两项都要通过。`name-cert-verify` 可指定独立于 SNI 的验证名，与指纹一起用时也检查该名称。
- `client-fingerprint` 选择客户端 TLS 握手特征，不能代替站点证书指纹。`strict-mode: true` 要求 TLS 1.3。

Snell 通过 Restls 建立连接时，World 在首条控制记录中至少请求两条 Restls 响应。这样服务端能在读取请求时完成前两次脚本响应，随后连续写出 Snell 盐值和确认。TCP 建连时先发盐值，再将目标请求和已有的首批应用数据一起发送，避免对端开始预读时仍在交换填充记录。World 保留脚本的目标长度和更大的显式响应数。Mihomo 1.19.34 的默认 Restls 入站和显式脚本 `300~40,400,600` 均可用。

### WireGuard

支持 `type: wireguard` 或 `wg`。本地地址写入 `ip` 和／或 `ipv6`，密钥使用 `private-key`、`public-key` 和可选的 `pre-shared-key`。MTU 为 1280 至 1420，默认 1408。可设置 `persistent-keepalive`。单对端未填写 `allowed-ips` 时按已配置的地址族使用默认路由。

也可以用 `peers` 为同一接口配置最多八个对端，分别填写 `server`、`port`、`public-key`、可选预共享密钥和 `allowed-ips`。多对端必须显式划分目标网段，相同网段不能重复。配置只作用于该节点内的用户态网络栈。启用 `remote-dns-resolve` 时，`dns` 必须提供一至四个隧道可达的 IP 地址。域名解析失败时不会转向系统 DNS。普通 WireGuard 可单独为每个对端配置三字节 `reserved` 数组。

在节点的 `amnezia-wg-option` 对象中填写服务端下发的参数。支持 `jc`、`jmin`、`jmax`、S1 至 S4、H1 至 H4（数字或区间）、I1 至 I5。字段名使用小写。v3 和 v3.1 均设置 `version: 3`，可用 `header-protection-key`、`content-padding-addition`、重协商与保活时间范围、`random-trailers` 和 `disable-cookies`。配置了头部保护时，密钥使用 32 字节的 Base64 表示，四个 S 值都须至少为 12。非零 `reserved` 与 AmneziaWG 不能同时设置。每次握手的额外随机包限制为 128 个，填充、单个握手前附加包和随机包大小受配置的 MTU 限制。出站目标与入站源地址都按最长前缀匹配。

旧版 AmneziaWG 1.5 可显式填写 `version: 1` 或 `version: 1.5`。未填版本时，`j1` 至 `j3`、`itime`、旧标签 `<c>` 或 `<wt 毫秒>` 会启用旧版逻辑。首轮握手优先发送 I 组，`itime` 秒内的再次握手使用 J 组，超过间隔后再发 I 组。只有 J 组时每次都发 J 组。两组均按编号从 1 连续填写，先于 `jc` 个随机包发送。旧版支持 `<b 0x...>`、`<r N>`、`<rc N>`、`<rd N>`、8 字节大端计数器 `<c>` 和时间戳 `<t>`。每组累计等待最多 5000 毫秒。v2、v3 不接受旧版 J 组与 `itime`。

### Snell 和 TUIC

Snell 用 `psk` 认证，`version` 支持 1 至 6。v1 至 v5 可用 `obfs-opts` 配置 HTTP 和 TLS 混淆。v6 默认启用与密钥绑定的记录布局，也可显式选择 `mode: unshaped`。v6 密钥为 12 至 255 字节。World 自行选择填充内容和分块大小，不复刻其他客户端的发包时序。未支持 `unsafe-raw`、跨请求 TCP 复用和 Snell v5 专用 QUIC 转换。

TUIC v4 使用单独的 `token`，v5 同时使用 `uuid` 和 `password`。填入两套认证信息或显式指定不匹配的版本时，节点不可选。v4 链接采用 `tuic://token@server.invalid:443?version=4`。支持 `udp-relay-mode: native` 和 `quic`。未启用 0-RTT。

## HY2 示例

下面使用保留域名和示例值。使用时请替换为服务商给出的字段。只在服务端启用了跳端口、Salamander 或指定带宽时添加相应选项。

```yaml
proxies:
  - name: HY2 示例
    type: hysteria2
    server: node.example.invalid
    port: 443
    password: "example-only"
    sni: node.example.invalid
    alpn: [h3]
    udp: true
    ports: "24443-24445,24448"
    hop-interval: "10-20"
    obfs: salamander
    obfs-password: "example-obfs"
    up: "30 Mbps"
    down: 100
```

- `hy2`、`HY2`、`hysteria-2` 会归一到 `hysteria2`。可识别 `mport`、`hopInterval`、`auth`、`obfs_password`。同一参数的别名与标准名冲突时，节点不可用。
- `ports` 支持单端口、逗号或斜线分隔列表、连字符或冒号范围。端口须在 1 至 65535 之内，范围不能重叠，最多 128 段。跳跃间隔按秒配置，缺省为 30 秒。使用端口列表时，服务器需要将这些端口转发到同一 HY2 服务。
- 带宽数字按 Mbps 读取。下行通过 HY2 的 `Hysteria-CC-RX` 声明给对端。已设置上行带宽、服务端允许固定速率时，World 用两端非零限制中的较小值启动 Brutal。未设上行带宽或对端返回 `auto` 时使用 BBR。每条 QUIC 连接独立采样，按一秒一个时间槽记录最近五秒的确认包和丢失包。满 50 个样本后最多增加 25% 的发送量。可用 `disable-loss-compensation: true` 关闭本端补偿，仍保留统计。丢包只按逐包回调计数，聚合拥塞事件和 ECN 不重复计入。
- Brutal 按目标字节速率、平滑 RTT 和确认比例计算逻辑窗口，最小为一份最大数据报，尚无 RTT 时为 10240 字节。Brutal 直接比较在途字节数和逻辑窗口，等于窗口时允许再发送一份数据报，已构建但尚未计入的报文也占用额度。协商完成后，由 QUIC 层在构造数据报时按实际长度扣减预算，纯 ACK 可直接发出并计入预算。上限取十份最大数据报与四毫秒流量的较大值。参考[官方控制器](https://github.com/apernet/hysteria/blob/master/core/internal/congestion/brutal/brutal.go)和[发送调度](https://github.com/apernet/hysteria/blob/master/core/internal/congestion/common/pacer.go)。
- Brutal 数据包按路径保留最多 64 个已判丢包的记录，清理超过三倍探测超时的历史。时间判丢包含门限相等的时刻。计算包号距离时扣除最近四个刻意跳过的包号中位于该区间内的部分。收到迟到确认后停用包号距离判丢，扣除有界的 ACK 延迟，按航次将时间门限从 9/8 RTT 逐步调至 10/8、12/8、16/8。普通 BBR 和握手保持原策略。行为对照 [apernet/quic-go](https://github.com/apernet/quic-go/blob/2895f039137a/internal/ackhandler/sent_packet_handler.go)。两套 QUIC 的事件循环、定时器和报文组成仍可能导致不同的实际发包序列。
- 默认验证服务器证书。私有 CA 用 `ca-str`，固定指纹用 `fingerprint` 或分享链接的 `pinSHA256`。HY2 显式指定 `skip-cert-verify: true` 会在未提供 CA 和指纹时关闭对端证书校验。给定的 CA、指纹仍须匹配。

## 选择与刷新

首次加载时，无名和非对象记录会被过滤。具名的错误节点保留在运行时列表并标记不可选。当普通选择组的首项无法构建，World 按原顺序查找可用的代理节点，也会检查嵌套选择组。这个过程不会通过选择 DIRECT 或 REJECT 来跳过错误。已保存的手动选线和指定 `dialer-proxy` 的落地受到保护，连接失败不会把它们替换为直连。

节点隔离不修复整篇 YAML 语法错误、重复节点名、缺失的分组引用、循环策略或没有可用出口的代理规则。这些情况仍会导致配置校验失败。自动测速和故障切换组继续使用原有健康检查逻辑。

## 已测范围

使用 1.1.12 安装包中的核心，在隔离网络中测试了 69 种双跳、21 种三跳和 2 种六跳配置。92 种配置都完成了透明 TCP 回包，其中 87 种也完成了透明 UDP 回包。其余 5 种只测 TCP，分别为 Snell v1、Snell v2、TLS 上的 SOCKS5、HTTP 和 SSH。三跳和六跳用例还验证新旧连接切换、服务端先发数据、拒绝直连和 128 KiB 回包。七种插件配置另从 SIP003 分享链接导入后重新转发。测试没有遍历所有节点排列和参数取值。

在隔离的 x86-64 Linux 环境中，World 通过了 30 组 TCP 和 27 组 UDP 透明转发测试。独立对端使用 sing-box 1.14.4。通过 SOCKS5 入口测试时，`type: HY2` 和 `type: hysteria2` 均可转发，`type: https` 和 `type: http` 配合 `tls: true` 也均可转发。

在这 30 组配置中，把一个类型未知且端口无效的节点放在普通选择组首位，后面依次放置有效节点和 DIRECT。每组都经有效节点完成 TCP 回包。测试覆盖的是这些具体配置，未遍历所有参数组合。

## 复现转发测试

在支持 TPROXY 的可丢弃 Linux 环境中，先按 [README](../README.md) 构建 `CORE`。准备 Python 3.12、OpenSSL、iproute2、util-linux、nftables 以及本地的 sing-box 测试对端。用具备创建网络命名空间权限的账户执行。测试证书、UUID 和密码均在临时目录中生成。

```sh
TESTBIN=$(cargo test --locked --manifest-path crates/world-core/Cargo.toml \
  --bin world-core --no-run --message-format=json | python3 -c 'import json,sys
rows = [json.loads(line) for line in sys.stdin]
print(next(r["executable"] for r in rows if r.get("executable") and r["target"]["name"] == "world-core"))')
unshare -n -- python3 -B tests/world_protocol_interop.py \
  --core "$CORE" --sing-box "$SING_BOX" --nft "$(command -v nft)" \
  --udp-tests "$TESTBIN"
```

TCP 成功要求逐字节回包并验证出口来源。透明代理测试使用三个无外网的命名空间，分别运行模拟局域网客户端、World 和独立服务端。目标仅在服务端可达。另用 `--udp-tests` 检查原生 UDP 路由，覆盖普通及大包回传。用 `--mtu 5000` 复测 SS 和 SOCKS5 的 3600 字节数据报，普通 MTU 下测试这些协议的最大载荷为 1250 字节。MTU 参数仅调整 World 到对端的测试链路。

可在命令末尾只写 `hy2 hy2-alias salaman-hop`。其中 HY2 的附加用例包括 Base64 导入、原生配置准备、指纹匹配、错误凭据、错误主机名、错误指纹及带认证的 SOCKS5 双跳。跳端口测试在同一连接上检查两个端口的实际收包记录。

离线规则分流测试需要一份已准备的 `WORLD_DOMESTIC_BOOT`。使用副本，保留原有规则、离线资源和节点选择，在副本的 `hosts` 中把测试域名映射到 `192.0.2.31`，开启 `dns.use-hosts`。运行下列命令时，测试服务器位于另一个网络命名空间。解析策略仍会拒绝路由器自己的地址、回环地址和本地网段。该测试检查九条直连回显的实际来源，另检查两个海外域名仍选择指定落地。没有离线规则样例时，省略 `--domestic-tests "$TESTBIN"` 可独立运行合成 GeoIP 和 DNS 测试。

```sh
unshare --net -- python3 -B tests/world_core_tcp_policy_dns.py \
  --core "$CORE" --domestic-tests "$TESTBIN"
```

## 扩展转发测试

测试需要支持网络命名空间、内核 WireGuard 和 TPROXY 的 Linux 主机。测试程序在隔离的网络空间中运行，临时生成密钥、证书和测试配置。下列路径变量指向已安装的独立测试对端。它们不会打包进 World。

```sh
unshare -n -- python3 -B tests/world_extended_interop.py \
  --core "$CORE" --nft "$(command -v nft)" --mihomo "$MIHOMO" \
  --wg "$(command -v wg)" --ssr "$SSR_ROOT/shadowsocks/server.py" \
  --v2ray "$SS_V2RAY_PLUGIN" --sing-box "$SING_BOX" --additional-checks --repeat 3

unshare -n -- python3 -B tests/world_protocol_interop.py \
  --core "$CORE" --nft "$(command -v nft)" --sing-box "$SING_BOX" \
  --brutal brutal-client brutal-peer brutal-fixed
```

扩展用例使用错误首项、有效节点与 DIRECT 的组合，检查 SOCKS 入口及透明 TCP 和 UDP 回传。`--additional-checks` 还会测试服务端先发数据、分享订阅渲染和候选配置启动、WireGuard 拒绝未授权目标。双对端 WireGuard 用例在两个独立的 Linux 内核接口上分别处理域名查询和应用流量，核对两个接口的收发计数。Snell 连接压力测试可在第一个命令中将 `--repeat 3` 改为 `--repeat 100 snell1 snell2 snell3 snell4 snell5 snell6-default snell6-unshaped`。

第二个命令验证客户端限速、服务端限速和关闭丢包补偿。将 `--loss` 添加到 `--brutal` 前，在客户端出口施加 8 毫秒延迟和 3% 随机丢包。TCP 逐字节核对 512 KiB 的额外传输并计时，UDP 统计 24 次无重试回包。测试结果受链路和机器负载影响。

## 复测插件和组网协议

在 Linux 上用 Rust 1.97 或更新版本、CMake、Make、Perl、C/C++ 编译器和 libclang 构建。完整构建另需 Go 1.27.5 和 GNU binutils。x86-64 Linux 上可运行 `cargo test --locked --manifest-path crates/world-core/Cargo.toml --features native-clients --all-targets`。构建 x86_64 软路由静态版时，安装 Rust 的 `x86_64-unknown-linux-musl` 目标，设置 `ZIG` 指向 Linux 版 Zig 0.14.1 发行目录中的程序，运行 `bash tooling/build-world-core-musl.sh`。脚本使用 Zig 的 musl 头文件和静态 C++ 运行库构建 BoringSSL。若 libclang 不在标准路径，可设置 `LIBCLANG_PATH`，并在 `BINDGEN_EXTRA_CLANG_ARGS` 中传入 LLVM 内置头文件目录。

以下命令从 World 仓库根目录开始。`AWG_SOURCE` 指向独立的 [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tree/1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11) 源码目录。测试辅助程序通过标准输入接收临时参数，仅在对端所在的网络命名空间中创建 TUN。World 本身无需 TUN 或 Go 环境。

```sh
ROOT="$PWD"
LAB="$(mktemp -d)"
AWG_PEER="$LAB/awg-peer"
mkdir "$LAB/legacy" "$LAB/hy"
(cd "$LAB/legacy" && go mod init world-legacy-test &&
  go mod edit -replace "github.com/amnezia-vpn/amneziawg-go/v3=$AWG_SOURCE" &&
  go get github.com/metacubex/amneziawg-go/device_v1@v0.0.0-20260908071407-0c1c6f40ecd7 &&
  go get github.com/amnezia-vpn/amneziawg-go/v3/tun &&
  go build -o "$LAB/awg-legacy" "$ROOT/tests/peers/legacy/main.go")
(cd "$LAB/hy" && go mod init world-hysteria-test &&
  go get github.com/apernet/hysteria/core/v2/server@v2.14.1 &&
  go build -o "$LAB/hysteria" "$ROOT/tests/peers/hysteria/main.go")
(cd "$AWG_SOURCE" && go build -o "$AWG_PEER" "$ROOT/tests/peers/awg.go")
unshare -n -- python3 -B tests/world_extended_interop.py \
  --core "$CORE" --nft "$(command -v nft)" --mihomo "$MIHOMO" \
  --wg "$(command -v wg)" --awg "$AWG_PEER" --awg-legacy "$LAB/awg-legacy" \
  --extensions --additional-checks --repeat 10
```

旧版用例验证 I 组的内容，故意丢弃第一次握手，检查真实重试的 J 组后再转发到独立的 Go 对端。可在前述 HY2 命令中加上 `--hysteria "$LAB/hysteria" --long-brutal` 使用官方 Hysteria 核心服务端并延长传输至 1536 KiB，跨过五秒采样窗口。

`--transparent-repeat` 设置每种配置下重复透明转发的次数。ShadowTLS、Restls 和 JLS 的测试还会检查错误口令或错误指纹、Base64 订阅、候选配置和服务器先发问候。SS 用原生加密 UDP，Snell 用封装在外层连接里的 UDP。WireGuard 的非零保留字节由一个独立适配器核对后交给 Linux 内核 WireGuard。

复测 Snell 和 Restls 的双向建连时，将最后一条测试命令末尾的 `--repeat 10` 改为 `--repeat 250 --greeting-repeat 250 snell-restls12 snell-default-restls12 snell-restls13 snell-default-restls13`。四种组合分别使用自定义与默认客户端脚本，独立服务端始终使用默认脚本。可用 `--delay-ms 15 --repeat 3 --greeting-repeat 32` 在客户端和独立服务端各自的虚拟网卡上注入 15 毫秒延迟。

调试版可设置 `WORLD_TEST_BRUTAL_FEEDBACK=1` 和 `WORLD_TEST_FEEDBACK_DIR`，使用 `--brutal --long-brutal` 记录 1536 KiB 实际传输中的反馈与调度查询。另加 `--loss` 可施加 8 毫秒延迟和 3% 随机丢包，另加 `--reorder` 可施加 12 毫秒延迟和 35% 乱序、50% 相关性。三次运行分别使用空目录保存数值记录。发布构建不包含调试输出。

### 扩展客户端复测

下列命令在隔离的 x86-64 Linux 实验环境中从仓库根目录运行。设定 `CORE`、`NFT`、`MIHOMO`、`SING_BOX`、`OPENVPN` 为完整核心、nft、启用 with_gvisor 的 Mihomo v1.19.36、sing-box 1.14.4 和 OpenVPN 2.6 的绝对路径。测试机另需 OpenSSL、ssh-keygen、iproute2、TUN 和创建网络命名空间的权限。辅助程序和临时身份只用于实验。

```sh
ROOT="$PWD"
LAB="$(mktemp -d)"
export LAB ROOT
cargo test --locked --manifest-path crates/world-core/Cargo.toml --features native-clients --all-targets
(
  cd crates/world-core/native
  go test -mod=readonly -tags netgo,osusergo,with_gvisor .
  for name in client masque easytier zerotier; do
    CGO_ENABLED=0 go build -mod=readonly -o "$LAB/$name" "$ROOT/tests/world_${name}_peer.go"
  done
)
(
  cd "$LAB"
  go mod init fixture.local/tailnet
  go mod edit -require=tailscale.com@v1.106.8
  cp "$ROOT/tests/world_tailnet_peer_test.go" .
  CGO_ENABLED=0 go test -mod=mod -c -o "$LAB/tailnet" .
)
unshare --net -- python3 -B tests/world_extended_interop.py \
  --core "$CORE" --nft "$NFT" --mihomo "$MIHOMO" --clients --additional-checks \
  --client-peer "$LAB/client" --openvpn "$OPENVPN" --masque-peer "$LAB/masque" \
  --easytier-peer "$LAB/easytier" --repeat 5 --transparent-repeat 3 --greeting-repeat 3
unshare --net -- python3 -B tests/world_protocol_interop.py \
  --core "$CORE" --nft "$NFT" --sing-box "$SING_BOX" --clients
unshare --net -- python3 -B tests/world_mesh_interop.py \
  --core "$CORE" --nft "$NFT" --peer "$LAB/tailnet" tailscale
unshare --net -- python3 -B tests/world_mesh_interop.py \
  --core "$CORE" --nft "$NFT" --peer "$LAB/zerotier" zerotier
unshare --net -- python3 -B tests/world_local_outbounds.py --core "$CORE" --nft "$NFT"
```

链式转发使用额外的隔离网络命名空间。下列测试独立验证入口切换、已有连接保持、只允许逐跳到达、插件分享链接导入、服务端先发数据以及透明 TCP 和 UDP。加上 `--chained --sing-box "$SING_BOX"` 也可让上面的扩展测试经由 SS 前置。OpenVPN 默认检查上行半关闭后才返回的响应，另用 `--stop-after-greeting` 检查最后一条回显后立即停机的行为。

```bash
(
  cd crates/world-core/native
  go build -mod=readonly -tags netgo,osusergo,with_gvisor \
    -o "$LAB/plugin-peer" ../../../tests/world_plugin_peer.go
)
unshare --net -- python3 -B tests/world_chain_interop.py \
  --core "$CORE" --nft "$NFT" --sing-box "$SING_BOX" --plugin-peer "$LAB/plugin-peer"
unshare --net -- python3 -B tests/world_chain_interop.py \
  --core "$CORE" --nft "$NFT" --sing-box "$SING_BOX" \
  ss__ss__ss__ss__ss__ss ss__trojan__ss__anytls__ss__hysteria2
```

Tailscale 对端使用本地测试控制面和 DERP，ZeroTier 使用一次性私有网络，EasyTier 使用本地 SDK。测试核对真实载荷和对端来源，未验证公网账号登记、第三方控制台授权或跨公网 NAT 的打洞成功率。

## 性能、持续转发和断网恢复

SOCKS 与透明 TCP 监听器请求 4096 个排队位置，实际队列受内核 `somaxconn` 约束。并发准入和来源限制仍然生效。建连任务在进入双向转发前释放 DNS、策略和握手的临时状态。每个工作线程最多缓存 8 块 16 KiB 的中继缓冲区。读取等待或数据写完后归还，发生写入阻塞时由对应方向持有，直到剩余字节写完。单节点 SS AEAD 2017 上传按两个加密记录的有效载荷限制读取长度，避免把每块数据的末尾拆成一个很小的记录。

HY2 与 TUIC 根据实际发送和 ACK、流或数据报接收进展来决定是否继续复用 QUIC 会话。观察窗口取 1.5 秒与 8 倍平滑 RTT 中的较大值。只有新请求能触发替换，旧流继续持有原会话。单地址重连若已超过这个窗口，又有新请求等待，至多追加一次传输层握手。只有优先完成的可用连接能进入应用层认证。不会重发既有应用数据，也无法让已经丢失对端状态的连接无缝续传。

多线程运行时，未设置上下行速率、没有协商服务端速率上限且未使用端口跳跃的 HY2，以及 TUIC v5，可把并发 TCP 流分到不同的 QUIC 会话。链式拨号到前置服务器的连接保持单会话。每个节点的调度池最多容纳工作线程数的两倍，上限 8 个槽位。每条流在同一个会话中完成，UDP 始终走主会话。主会话空闲时优先使用，只有并发需求才建立额外连接。每 15 秒检查一次空闲槽位。额外握手失败或超过 1.5 秒时，仍未写出目标请求的连接回到主会话，15 秒内暂停扩容。多会话会增加对端看到的连接数。

Linux 的 SOCKS 入口让新连接继承监听套接字的 TCP_NODELAY 设置，直接使用 accept 返回的对端地址。每个监听器连续接收 8 条连接后主动让出调度机会，让已经建立的连接能及时处理握手和第一段数据。Linux 启动转发服务时，World 尝试一次性扩展进程的文件描述符表，减少突发建连时的扩容等待。按每条 TCP 流两个描述符加 64 个备用位置估算，请求的表容量最多为 16,384 项，并受当前进程的软上限约束。临时副本立即关闭，系统上限保持原值。预分配失败时仍可按需扩容。

原生 SS AEAD 2017 的 TCP 接收端使用 512 字节的密文读缓冲，减少短回复分次读取盐值、长度和正文的系统调用。拨号成功和请求头发送完成后才回复 SOCKS 成功，服务端可以先发送问候。

原生 AnyTLS 的直连 TCP 优先使用 16 个独占会话名额。名额用满后，World 把新增流轮流分配到 16 个独立的会话池，池内每个共享 TLS 会话最多容纳 16 条流。这样先前短连接仍在等待回复时，后续并行上传也能使用不同的 TLS 连接。每条流使用独立的递增编号和有界接收队列，最后一条流结束后释放共享会话。UDP 和链式拨号不走这条共享路径。

直接向客户端提供原生 AnyTLS TCP 转发时，前两次实际读到至少 1 KiB 的上传分别最多读 12,000 和 20,768 字节。之后每次最多读 32 KiB。连续读到至少 128 KiB 后，每次最多读 61,433 字节。等待读取时清零连续计数，不重复最初两次的限制。小请求有多少发多少，不等待下一段。原生 AnyTLS 的上行 DATA 帧最多携带 61,433 字节。直接转发的大帧加上 7 字节帧头可放入四条 16 KiB TLS 记录。接收对端 DATA 仍支持完整的 65,535 字节。填充结束后，如果传输层支持向量写入，World 会把帧头和正文一起交给 TLS，遇到背压时只暂存尚未写出的部分。上行一次调度最多连续处理 4 块数据，然后给下行和其他连接处理数据的机会。走队列时下行每次最多读取 32 KiB，两个方向都按实际可读字节立即发送。每个工作线程的大块转发缓冲缓存最多保留两块 32 KiB 和一块 64 KiB。

同一个原生 AnyTLS 会话的下行接收队列已满时，读取任务等待入队的时间不计入隧道的 30 秒写入超时。恢复时继续完成同一次写入。其他会话的等待不会延长这一时限。即使队列一直满，单次写入最长仍为 30 分钟。该保护与客户端写半关闭后的回复计时分别生效。

原生 AnyTLS 直接向 TCP 客户端转发时，等目标确认和本地成功应答完成，再检查该流有没有排队的回复。队列为空时，读取 TLS 的任务可把完整 DATA 帧直接写入客户端，省去一次复制和任务唤醒。写入不会等待套接字变为可写。遇到阻塞、控制帧或短写后，该流余下的内容按顺序走原来的有界队列，已经写出的前缀不会重发。独占会话复用时还要核对流编号，避免旧流的迟到数据进入新流。客户端写半关闭时先停止直接写入，再启动半关闭计时。UDP 和需要额外解码的封装层沿用原有读写过程。

原生 AnyTLS 收到对端 FIN 后结束该流，已接受的上行写入仍需完成，健康的独占会话可复用。客户端的 TCP 写半关闭只表示上行结束。回复长度和并发数不能证明响应已经收齐，因此 World 会继续读取反向数据，包括已经排队或只读了一部分的数据。没有对端 FIN 时，连接和文件描述符会保留更久。每个工作线程最多复用 4 块 AnyTLS 帧缓冲区，每块不超过 64 KiB。

原生 AnyTLS 直连到节点时，独占会话和共享会话在累计下行达到 256 KiB 后，可以一次读取 TLS 当前需要的字节和最多 32 KiB 的后续数据。连续 4 次填满两部分空间后，后续数据的上限增至 64 KiB。读不满或需要等待时恢复为 32 KiB。额外的读取空间只存放尚未交给 TLS 的密文。读取不等缓冲区填满，已收到的尾段会按顺序先交给 TLS。一次向底层 TCP 写入至少 1 KiB 后，重新累计下行数据。每个工作线程最多缓存一块空闲的 64 KiB 读取缓冲区。链式传输继续使用原有的读写路径。

Linux 上，World 在复用共享会话前采样 TCP_INFO。仅当连接此前至少 3 毫秒没有收发正文、没有未确认的数据，并且本次流确认成功且等待达到 4 毫秒时，再取一次样本。中间只允许各收发一个携带数据的 TCP 段，避免把并发请求排队误判成链路变慢。平滑往返时间须超过该连接最小值的 3 倍、比最小值多至少 0.5 毫秒且比本次拨号前增加至少 0.4 毫秒。若 300 毫秒内有两条不同连接都满足这些条件，后续流会按需新建共享会话。正在拨号、传输或等待尾包的流留在原会话，不重发请求。30 秒内至多触发一次。切换后首批新流需等待握手。系统未提供可用统计时，沿用原来的分配策略。

World 的原生 AnyTLS 节点可以设置 `half-close-timeout`，单位为秒。默认值为 30。设置为 1 到 1800 时，客户端写半关闭后，每次读出该流的有效数据都会重新计时。单个 DATA 帧分多次到达时，World 也会记录该流最近收到正文的时间，等到整帧收齐才交付内容。单独的帧头、空 DATA 帧和其他流的正文不会续期。同组慢读造成分发暂停的时间不计入该倒计时。慢读期间同组其他流仍可能等待。到期后 World 发送 AnyTLS FIN。对于可能长时间暂停的响应，设为 0 可关闭这项专用计时，普通 TCP 转发仍受 30 分钟空闲限制。上游未主动关闭时，这会增加长时间占用的连接数。该选项只适用于本节的原生实现。依赖扩展客户端的浏览器指纹等配置使用各自的关闭逻辑。

在 Linux 上显式设为 `half-close-timeout: 0` 时，如果外层直接转发原生 AnyTLS TCP，World 会在客户端写半关闭且等待回复约 30 秒后，尝试为面向客户端的套接字开启 TCP 保活。保活包由内核发送，不会向应用写入字节。只有内核报告套接字已断开，才会因此提前释放等待。客户端仍在读取时，保活检查本身不会按固定秒数截断回复。系统不支持这项检查时仍按原有方式等待。对端的 TCP 状态可能在应用退出后继续存留，实际回收时间取决于双方的内核和网络，不能据此保证在给定时间内腾出接入名额。

测试链路的 MTU 和 QUIC 的 UDP 载荷长度含义不同。IPv4 无选项时，1280 字节的链路能容纳 1252 字节的 UDP 载荷。World 默认以 1200 字节发起直连。若对端首个回包的 UDP 载荷固定为 1280 字节，这条链路无法承载该报文。用下方两组测试区分对端默认值和允许调整首包长度的情形。测试参数只改变本地 sing-box 对端。

`tests/world_runtime_bench.py` 使用 Linux 网络命名空间、本地自动生成的证书和独立的 sing-box 对端。需要 Python 3.11 或以上、OpenSSL、iproute2、util-linux 和足够的文件描述符。透明 UDP 还需要 nftables 和内核 TPROXY 支持。测试只能在新建的空网络命名空间中运行。

```bash
bench() {
  unshare --net -- python3 -B tests/world_runtime_bench.py \
    --core "$CORE" --sing-box "$SING_BOX" "$@"
}
bench --mode load --cases ss hy2 --concurrency 512 2048 4096 --window 512 --repeat 2
bench --mode load --cases ss hy2 --concurrency 4096 --window 128 --payload-bytes 32768
bench --mode load --cases trojan anytls tuic --concurrency 256 1024 2048 --window 256
bench --mode load --cases ss hy2 trojan anytls tuic --mib 48 --repeat 4
bench --mode load --cases hy2 tuic --streams 1 4 8 16 --mib 96 --repeat 5
bench --mode load --cases ss --concurrency 4096 --window 128 --payload-bytes 32768 --repeat 4
bench --mode load --cases ss --concurrency 2048 --window 256 --payload-bytes 32 --repeat 4
bench --mode load --cases ss --concurrency 2048 --window 128 --payload-bytes 32 --repeat 6
unshare --net -- python3 -B tests/world_ss_first_reply.py --core "$CORE" --sing-box "$SING_BOX"
bench --mode load --cases anytls --streams 1 4 8 16 --mib 96 --repeat 4
bench --mode load --cases anytls --streams 1 4 8 16 --mib 96 --repeat 4 --buffered-echo
bench --mode load --cases anytls --streams 1 4 8 16 --mib 96 --repeat 4 --splice-echo
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX"
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" --mixed
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" --mixed --during-wait
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" --connections 2048
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" \
  --mixed --backpressure --delay .55 --half-timeout 1
unshare --net -- python3 -B tests/world_anytls_partial_frame.py --core "$CORE"
unshare --net -- python3 -B tests/world_anytls_partial_frame.py --core "$CORE" --default-timeout
unshare --net -- python3 -B tests/world_anytls_partial_frame.py --core "$CORE" --default-timeout --multi-frame
unshare --net -- python3 -B tests/world_anytls_partial_frame.py --core "$CORE" --multi-frame --cross-eof --default-timeout --greetings 64
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" \
  --mixed --pressure-before-eof --half-timeout 1 --delay .5
unshare --net -- python3 -B tests/world_anytls_http_segments.py --core "$CORE" --sing-box "$SING_BOX"
unshare --net -- python3 -B tests/world_anytls_http_segments.py --core "$CORE" --sing-box "$SING_BOX" \
  --half-close --half-timeout 1 --delay .55
unshare --net -- python3 -B tests/world_anytls_http_segments.py --core "$CORE" --sing-box "$SING_BOX" \
  --half-close --delay 18
unshare --net -- python3 -B tests/world_anytls_half_close.py --core "$CORE" --sing-box "$SING_BOX" \
  --delay 32 --no-timer
bench --mode load --cases ss --streams 512 --mib 512 --repeat 3
bench --mode load --cases anytls --concurrency 2048 --window 256 --hold .55
bench --mode load --cases hy2 tuic --mtu 1280 --mib 32 --load-engine world
bench --mode load --cases hy2 tuic --mtu 1280 --mib 32 --load-engine world --peer-initial-size 1200
bench --mode load --cases hy2 --brutal 80 --mib 8 --repeat 3
bench --mode soak --cases hy2 --workers 2 --seconds 1800
bench --mode soak --cases anytls --workers 2 --seconds 1200
bench --mode recover --cases hy2 tuic ss trojan anytls --workers 2 --outage 4
bench --mode recover --cases hy2 tuic --workers 2 --faults restart silent --quiet-outage
bench --mode udp --nft "$NFT" --cases ss hy2 tuic trojan anytls --udp-engine world \
  --concurrency 256 1024 --window 48 --repeat 2
```

- `world_ss_first_reply.py` 让源站先发问候，随后每条连接双向校验 12 种长度的载荷和分段回复，覆盖 512 字节缓冲边界及多条加密记录。
- `world_anytls_partial_frame.py` 使用可控制 TLS 写入边界的本地 AnyTLS v2 测试端。需要支持 `os.setns` 的 Linux Python 3.12 或更高版本。32 条流各接收一个分四次送达的 DATA 帧，另有 16 条共享会话中的流不再收到数据。前者必须完整收齐，后者必须按期释放。默认测试 1 秒空闲时间，`--default-timeout` 使用节点默认值 30 秒，帧正文分别在第 12、24、36 和 48 秒送达。加上 `--multi-frame` 后，每条活动流按顺序接收 5 帧，每帧分 4 次发送，部分分段只有一个正文字节。其余 16 条只收到空 DATA 帧，仍应按时结束。测试共跨越 12 个超时周期，使用默认 30 秒上限时约需 6 分钟。 配合 `--cross-eof --bulk-prefix` 可先让每条活动流下载 590,128 字节，收到约 320 KiB 时反向上传 8,193 字节，再检查跨半关闭的分段回复。
- `world_anytls_half_close.py` 默认让 128 个客户端先校验一段短回复，再同步写半关闭。只有全部客户端执行写半关闭后，源站才开始等待，随后间隔 550 毫秒发送另外两段并关闭。逐条检查标识、内容和 EOF。`--connections` 可指定同时半关闭的连接数，建连窗口最多为 256。`--mixed` 在两个方向使用每条流各自的跨帧数据，打乱返回顺序并让部分客户端延后读取。加上 `--during-wait` 时，源站先等待同一代理完成 4 路和 8 路各 96 MiB 回显，再开始延迟回包。配合 `--path-delay 3` 可在短连接堆积后向测试链路两个方向各添加 3 毫秒延迟，改为 4、8、16 路各 48 MiB，并记录每批后的前置连接数。`--backpressure` 暂停部分客户端读取，源站分别发送 12 MiB 带序号的数据块，并检查实际写入阻塞和完整恢复。`--wait-drain` 保持代理运行，确认探测和后台回显连接都能释放。加上 `--no-timer` 后，World 关闭半关闭专用计时。可以用 `--delay 76 --no-timer --during-wait --wait-drain` 验证等待大回显时慢响应仍能收齐、已退出的客户端可被回收。默认要求所有响应完整。
- `world_anytls_http_segments.py` 在独立的 sing-box 对端后提供 HTTP/1.1 下载。默认 128 条连接，一半带 Content-Length，另一半使用分块编码和尾部字段。各客户端收到响应开头后，源站才分三次续发，最后一个字节单独发送。指定 `--half-close` 时客户端在首段后停止写入，仍须收到完整响应和 EOF。加上 `--first-delay 92` 则在首段到来前就结束写入，源站先等 92 秒。`--delay` 设置后续每次发送前的间隔，两个参数的上限均为 120 秒。长停顿可用 `--half-timeout 0` 或选择足够长的专用超时。默认检查所有分段和尾部字段。
- `--cross-eof` 让测试对端在客户端写半关闭前发送第一帧的帧头和一个正文字节，等所有客户端写半关闭后再分段续发。检查半帧不会被提前交付，最终内容和顺序必须完整。`--greetings 64` 先逐次建连 64 次，复用独占会话时连续下发旧流数据、新流确认和三段问候，客户端须在上传前收到正确问候，并在写半关闭后完整收到延迟回复。
- `--pressure-before-eof` 先占满独占会话，再让部分共享流暂停读取。源站在客户端写半关闭前向每条慢流写入 24 MiB 带序号的数据，至少一条须发生实际阻塞。恢复读取时检查全部数据及两段延迟回复。
- `--buffered-echo` 为单进程 Python 回显增加可选的缓冲区复用模式。客户端每条流仍需逐块核对返回内容后才能发送下一块，源站遇到积压时暂停读取。该选项改变压测程序的分配和调度成本。比较内核时应使用相同的模式，单独报告默认模式和缓冲区复用模式。
- `--splice-echo` 只用于 Linux 下的 `load` 模式，要求 `--mib` 为正。发起端使用同样的缓冲区和逐块核对逻辑，合成回显端在非阻塞管道与 TCP 之间调用 `splice`。遇到短写时先送完剩余数据，再读下一段。每个监听器至多缓存 8 个空管道。这个选项对比单进程测试程序的成本，日常转发不依赖 Python。
- `load` 默认只运行指定的 World 核心。每轮更换前置和源站端口，避免多轮测试耗尽同一目的地址的本地端口。容量测试的 `dial` 记录从发起本地连接到 SOCKS 成功回复的时间，`echo` 记录之后生成并收齐第一份载荷的时间。外层 P50、P95 和 P99 按每次完整请求计时，单位为毫秒。各内核回复 SOCKS 成功的时点可能不同，比较时应优先看完整请求。TCP 先逐条校验随机载荷，再保持全部连接并二次收发。默认每次发送 32 字节，另用 32 KiB 测量缓冲区实际写入后的内存。吞吐按单向有效载荷计算，每轮同时传输等量回包。先用四条流预热，再测 100 次短连接。每个吞吐点分别建立连接并校验小包后开始计时。`--mib` 是该点全部流的总量，`--streams` 的每个值必须整除总块数，每块 128 KiB。RSS 和 VmHWM 的单位是 KiB。记录的 CPU 时间仅包含被测进程。
- `soak` 使用 32 个持久流和 4 个循环建连任务，核对 4096 字节回显、来源、打开次数与结束时的上游连接数。
- `recover` 在隔离的虚拟链路上分别制造全丢包、网卡下线、对端重启和双向屏蔽中的重启。默认在故障期间发一次请求并验证失败，`--quiet-outage` 则不发。恢复后每 250 毫秒发起新请求，单次限时 1.5 秒，`first` 和 `three` 分别是首次与第三次成功回显耗时，单位为毫秒。`old` 单独标明已有流能否继续使用。
- `udp` 从第三个命名空间发包，逐流核验两次返回的来源和载荷，不做重传。丢包按实记录，错误载荷会导致测试失败。

### 离线核对本地订阅

`tests/world_snapshot_compat.py` 需要 PyYAML 和可用的 `/dev/shm`。它独立统计原始 YAML、比较 World 渲染前后的节点、分别用两端的加载器检查原始节点列表和每一个节点，并验证无效类型会被拒绝。它只接受不含外部文件、插件或链式拨号等选项的内联样本。测试不读取在线订阅，不连接公网节点，也不代表整份配置的外部资源都已准备好。输出只包含汇总信息。

```bash
unshare --net -- python3 -B tests/world_snapshot_compat.py \
  --core "$CORE" --mihomo "$MIHOMO" "$LOCAL_SNAPSHOT"
```
