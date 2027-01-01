<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/elysium-world-on-dark.svg">
    <img src="assets/elysium-world-on-light.svg" width="158" alt="">
  </picture>
</p>

<h1 align="center">Elysium World</h1>

<p align="center">
  <strong>把多个订阅分组管理，为不同应用选择网络出口。</strong>
</p>

<p align="center">
  <code>规则分流</code> &nbsp; <code>链式代理</code> &nbsp; <a href="LICENSE"><code>GPL-3.0-or-later</code></a>
</p>

<p align="center">
  <a href="https://github.com/Echoe-Starely/Elysium-World/releases/latest">下载最新版</a> &nbsp;·&nbsp;
  <a href="#第一次配置">第一次配置</a> &nbsp;·&nbsp;
  <a href="#安装与更新">安装与更新</a> &nbsp;·&nbsp;
  <a href="https://github.com/Echoe-Starely/Elysium-OS">Elysium OS</a>
</p>

## World 能做什么

Elysium World 是运行在 [Elysium OS](https://github.com/Echoe-Starely/Elysium-OS) 上的网络应用。打开「订阅」里的 **Elysium.yaml**，就能用表单添加订阅和落地节点。World 根据填写的内容自动生成并校验 YAML，再刷新节点列表。

例如，添加「日常」和「备用」两个订阅后，控制面板会出现「日常节点」和「备用节点」两组。平时在 `Proxies` 里选「日常节点」，线路不稳定时切换到「备用节点」，无需重新填写订阅链接。

| 功能 | 使用方式 |
| --- | --- |
| 多订阅管理 | 同一份预设支持 1 到 16 个订阅。给每个链接取名，分别在控制面板中选择节点。 |
| 规则分流 | AI、YouTube 和 pixiv 默认跟随「全部」，也可以在各自的策略组里单独选择线路。 |
| 链式代理 | 通过前置节点连接 HTTP 或 SOCKS5 落地节点。支持多个出口、落地预连接和 SOCKS5 的 UDP 转发。 |
| 自定义配置 | 可以导入自己的 YAML，保留原有配置并在配置列表里切换。 |
| 运行诊断 | 在路由器上处理 DNS、TCP 和 UDP 流量，通过控制面板、访问查询和日志查看线路选择。 |

World 1.1.22 支持 Hysteria2（HY2）、Shadowsocks、WireGuard、VMess、TUIC、AnyTLS 等节点。使用自定义 YAML 时，可以用 `dialer-proxy` 指定前置节点或策略组。各协议的配置字段、插件和 UDP 支持见[原生节点兼容性](Documentation/NODE_COMPATIBILITY.md)。

## 第一次配置

1. 在「生态」中打开 **Elysium World**，进入「订阅」，选择左侧固定的 **Elysium.yaml**。
2. 在「节点订阅」里填写名称和订阅链接。需要第二组节点时，点击「添加订阅」。
3. 点击「保存并更新节点」。看到「可以关闭页面」后就能离开，World 会在路由器上继续保存预设和刷新订阅。如果这份配置还未启用，首次使用时再点击「启用配置」。
4. 打开「控制面板」，为各订阅选择节点，在「Proxies」选择要使用的组。之后可回到「订阅」点击「更新节点列表」。

修改预设时，World 会保留仍然有效的手动选线。只改落地名称时，选中的落地会跟随新名称。

如果预设已保存，但某个订阅刷新失败，可以直接点击「更新节点列表」重试，无需重新填写预设。

如果新列表移除了当前手选节点，导致校验未通过，World 会保留上次可用的列表和选线。若新旧列表有共同节点，可在控制面板先选中其中一个，再更新列表。

### 需要固定出口时

在「链式代理」里点击「添加落地 IP」，选择 HTTP 或 SOCKS5，填写地址、端口及所需的账号和密码。保存后，按下面的顺序选择线路。

| 策略组 | 选择 |
| --- | --- |
| `Proxies` | 负责连接落地节点的前置线路 |
| `落地ip` | 最终对外访问的出口 |
| `全部` 或某个应用 | 选择 `落地ip`，让对应流量使用这条链路 |

<details>
<summary>预设和导入的配置有什么区别？</summary>

`Elysium.yaml` 是固定预设，始终显示订阅和落地表单。修改备用 DNS、增补分流规则或丢失首行注释后，预设入口依然保留。编辑订阅和落地时，World 会保留原有的 DNS 和规则。

如果无法安全读取订阅或落地，World 会暂停编辑并保留原配置。点击「重新读取」可重试。要直接编辑 YAML，请用其他名称导入配置。已有的 `Elysium-01` 与固定预设相互独立。详见[预设识别与兼容说明](console/README.md)。

</details>

## 安装与更新

在「生态 → Elysium World」中点击「检查更新」，即可单独更新 World。若需本地安装，从 [Releases](https://github.com/Echoe-Starely/Elysium-World/releases/latest) 下载 `elysium-world.elyapp`，在「生态 → 安装应用」中选择它，核对来源和版本后确认。

**World 1.1.22 需要 Elysium OS r1294 或更高版本。** 本版将「订阅」里的 Elysium.yaml 固定为预设表单，沿用 1.1.21 的管理服务和转发核心。安装时会重新加载应用，已有连接可能短暂中断。建议避开通话、游戏或重要下载时段安装。升级前保存正在编辑的配置，安装完成后刷新管理页面。

透明 UDP/443 连接恢复域名时，如果 DNS 返回的公网地址与客户端选择的地址不同，World 会在现有时间预算内按配置重新核对。只有有效应答包含原始 IP，且地址归属和分流规则都允许，才会继续转发。详见[UDP 地址复核](Documentation/DNS_HEALTH.md#透明-udp-的地址复核)。

TCP 连接重置时，诊断事件会尽可能标明报错的一侧和操作。转发阶段还会记录已转发的时长。详见[TCP 重置诊断](Documentation/UDP_REJECTIONS.md#同时出现-tcp-重置时怎么查)。

当客户端与 World 解析到不同的公网地址时，World 可通过同一代理向 Google 加密 DNS 复核原始 IP。默认只针对 `i.pximg.net` 的透明 TCP 443 连接，导入配置同样适用。直连和 UDP 不使用这项 Google DNS 复核。如需关闭，可在现有 `dns` 配置中设置 `tcp-google-doh-domains: []`。详见[适用条件和复核计数](Documentation/DNS_HEALTH.md#透明-https-的地址复核)。

「订阅」右侧的「访问查询」默认关闭。点击「开始查看」后，页面每 2 秒读取经过 World 的活动连接，按域名区分代理与直连。短连接和只有 IP 的目标可能看不到。查询涵盖各设备，请留意旁人和屏幕共享。最近 200 组记录仅保存在页面内存中，停止、离开页面、切到后台或满 5 分钟会自动清空。原来的规则列表和搜索在「控制面板 → 规则」。

World 通过实际连接判断代理节点的 HTTP/3 回程是否可用。连续超时后，World 会短暂提示支持回落的应用尽快改用 TCP。直连 UDP 不受这项回落策略影响。冷却 30 秒后，新连接会重新尝试 HTTP/3。检测条件和计数见[代理节点的 HTTP/3 回落](Documentation/UDP_INGRESS.md#代理节点的-http3-回落)。

排查 DNS 问题时，可结合 [DNS 上游健康状态](Documentation/DNS_HEALTH.md)与[拒绝来源诊断](Documentation/UDP_REJECTIONS.md)查看具体原因。

打开 World 或按 F5 后，主页收到运行状态就会显示开关。控制面板和其中的规则列表会核对运行配置，暂时读不到数据时会重试，不再把读取失败显示为 0 条规则。切回订阅页会保留当前表单和草稿。主动刷新配置列表或重新选择配置时，页面会核对源文件。未保存的草稿只在当前页面中保留，请在按 F5 或安装更新前保存。

主页暂时读不到状态时，开关保留上次确认的位置并暂停操作。连续 3 次查询失败后，页面会提示当前显示的是上次确认的状态。连接恢复后，提示会自动消失。只有确认 World 已关闭，开关才会变灰。

World 的星环标志随应用包提供，显示在窗口左上角和运行状态旁。r1291 及以上系统也会在「生态」和应用切换栏显示同一标志。更新会保留订阅、预设和节点配置。

`elysium-world.elyrel` 是供设备检查更新的签名清单。设备会校验系统版本和签名，单纯提交源码不会触发升级。

**反馈问题时，请隐去订阅链接、节点地址和登录信息。**

## 源码与测试

| 目录 | 用途 |
| --- | --- |
| [world-core](crates/world-core) | 路由决策、代理协议、连接调度和运行时诊断 |
| [elysium-world](crates/elysium-world) | 订阅解析、配置转换、规则资源和运行时配置 |
| [api](api) | 应用管理服务、配置读写和任务调度 |
| [console](console) | 控制台预设表单、YAML 生成和 World 页面构建接线 |
| [fixtures](crates/elysium-world/fixtures) | 使用示例域名的订阅样本 |
| [tests](tests) | HTTP/3 示例和隔离网络回归 |

两个 Rust 模块各有独立的 `Cargo.lock`。路由核心测试在编译时读取[测试用网段规则](Documentation/Development/World/20261127-ip-routing/telegram-rules.yaml)。

独立界面模块使用本仓库的[图标资源](assets)。构建命令和预设测试见[控制台预设说明](console/README.md)。

### 构建应用服务

在 Linux 上准备 Rust、x86-64 musl 工具链和包含 r1294 历史的 Elysium OS 仓库。从应用仓库根目录运行下列命令。脚本在临时目录中使用固定版本的系统接口和公共库，使用 [api](api) 中的管理服务、与内核相同的配置解析器和[锁定的依赖](tooling/world-api.Cargo.lock)。读取配置列表、面板和订阅时无需逐个启动内核程序。

~~~sh
bash tooling/build-world-api.sh ../Elysium-OS test
bash tooling/build-world-api.sh ../Elysium-OS
export WORLD_API="$PWD/.tmp/world-api-target/x86_64-unknown-linux-musl/release/world-api"
~~~

构建只生成应用二进制文件，不会安装或发布。打包时将 `world-api`、界面模块和 `world-core` 一起签名。

### 本地测试

排查 UDP 丢包时，可对照[透明 UDP 接收与丢包诊断](Documentation/UDP_INGRESS.md)核对监听容量、分流队列和隔离测试结果。

排查域名校验失败时，可查看 [DNS 上游健康与故障恢复](Documentation/DNS_HEALTH.md)，区分主备解析路径、查询超时、上游冷却和地址校验结果。

在仓库根目录执行。使用支持 Rust 2024 的 Linux 工具链，准备 C 编译器和 Cargo。首次构建需要获取锁定的 crates 和 Git 依赖，缓存完整后可加 `--offline`。

```sh
cargo test --locked --manifest-path crates/elysium-world/Cargo.toml --lib
cargo test --locked --manifest-path crates/elysium-world/Cargo.toml --test landing_rename
cargo test --locked --manifest-path crates/world-core/Cargo.toml --bin world-core
cargo test --locked --manifest-path crates/world-core/Cargo.toml --test native_prepare
```

### 构建 x86-64 核心

完整节点版需要 `x86_64-unknown-linux-musl` 目标、Linux 版 Zig 0.14.1、Go 1.27.5、GNU binutils、CMake、Make、Perl、C/C++ 编译器和 libclang。首次运行需要获取锁定的 Go 模块。下方脚本启用 `native-clients`，将客户端库静态链接到 World。普通 Cargo 构建默认只包含 Rust 侧的节点实现。

```sh
bash tooling/build-world-core-musl.sh
export CORE="$PWD/crates/world-core/target/x86_64-unknown-linux-musl/release/world-core"
"$CORE" supports native-prepare-v1
"$CORE" supports profile-v1
```

完整安装包受系统 64 MiB 大小限制。发布时使用 GNU `strip` 和 [UPX 4.2.2](https://github.com/upx/upx/releases/tag/v4.2.2) 压缩核心，校验解压结果与去除符号后的文件一致，再和应用服务、界面一起打包签名。设备无需安装 UPX。与未压缩版本相比，启动时需要解压，耗时取决于 CPU。

```sh
set -eu
out=$(mktemp -d)
strip -s -o "$out/world-core.stripped" "$CORE"
upx-ucl -3 -o "$out/world-core" "$out/world-core.stripped"
upx-ucl -t "$out/world-core"
upx-ucl -d -o "$out/world-core.unpacked" "$out/world-core"
cmp "$out/world-core.stripped" "$out/world-core.unpacked"
export CORE="$out/world-core"
"$CORE" supports native-prepare-v1
"$CORE" supports profile-v1
```

以下测试涉及网络命名空间和透明代理。请使用可丢弃的 Linux 测试环境，以管理员身份运行，准备 Python 3.12、iproute2、util-linux、OpenSSL、nftables 和内核 TPROXY 支持。不要在正在提供服务的路由器上执行。

```sh
python3 tests/world_domain_recovery_fixture.py "$CORE"
python3 tests/world_domain_recovery_wss.py "$CORE"
python3 tests/world_global_modes_fixture.py "$CORE" --ingress transparent --check-global-guard
unshare -n -- python3 tests/world_core_tcp_policy_dns.py --core "$CORE"
```

## 许可证

Elysium World 的自有代码采用 [GPL-3.0-or-later](LICENSE)。你可以选择按照自由软件基金会发布的《GNU 通用公共许可证》第 3 版或任何后续版本使用、修改和再分发这些代码。

第三方组件遵循各自的许可证。

## 第三方组件

[协议依赖声明](THIRD_PARTY_NOTICES.txt)保留内置核心随附的来源和许可文本，包括固定版本的 xray-rust。完整节点版还在进程内使用静态链接的 [Go 客户端库](crates/world-core/native/THIRD_PARTY_NOTICES.txt)。Rust 依赖版本请查阅 [核心锁文件](crates/world-core/Cargo.lock) 和 [配置库锁文件](crates/elysium-world/Cargo.lock)。
