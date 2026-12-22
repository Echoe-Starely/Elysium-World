# Elysium World

Elysium World 是 Elysium OS 的网络应用。它解析订阅和规则，为连接选择出口，并在路由器上处理 DNS、TCP 和 UDP 流量。

This repository contains the Rust routing core, configuration library and offline tests for Elysium OS. The management console and gateway ship with the OS.

## 源码导航

| 目录 | 用途 |
| --- | --- |
| [world-core](crates/world-core) | 路由决策、代理协议、连接调度和运行时诊断 |
| [elysium-world](crates/elysium-world) | 订阅解析、配置转换、规则资源和运行时配置 |
| [fixtures](crates/elysium-world/fixtures) | 使用示例域名的订阅样本 |
| [tests](tests) | HTTP/3 示例和隔离网络回归 |

首批源码对应 Elysium OS **r1276** 内置的 World 核心。两个 crate 各有自己的 `Cargo.lock`。请保留[测试用网段规则](Documentation/Development/World/20261127-ip-routing/telegram-rules.yaml)，核心测试会在编译时读取此文件。

## 本地测试

在仓库根目录执行。使用支持 Rust 2024 的 Linux 工具链，准备 C 编译器和 Cargo。首次构建需要获取锁定的 crates 和 Git 依赖，缓存完整后可加 `--offline`。

```sh
cargo test --locked --manifest-path crates/elysium-world/Cargo.toml --lib
cargo test --locked --manifest-path crates/world-core/Cargo.toml --bin world-core
```

## 构建 x86-64 核心

准备好 `x86_64-unknown-linux-musl` 目标和兼容的链接工具链后运行以下命令。

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl \
  --manifest-path crates/world-core/Cargo.toml --bin world-core
export CORE="$PWD/crates/world-core/target/x86_64-unknown-linux-musl/release/world-core"
```

以下测试涉及网络命名空间和透明代理。请使用可丢弃的 Linux 测试环境，以管理员身份运行，准备 Python 3.12、iproute2、util-linux、OpenSSL、nftables 和内核 TPROXY 支持。不要在正在提供服务的路由器上执行。

```sh
python3 tests/world_domain_recovery_fixture.py "$CORE"
python3 tests/world_domain_recovery_wss.py "$CORE"
python3 tests/world_global_modes_fixture.py "$CORE" --ingress transparent --check-global-guard
unshare -n -- python3 tests/world_core_tcp_policy_dns.py --core "$CORE"
```

## 设备更新

在支持应用更新的系统中，打开「生态 → Elysium World → 检查更新」。设备从 [GitHub Releases](https://github.com/Echoe-Starely/Elysium-World/releases) 读取 `elysium-world.elyrel` 和 `elysium-world.elyapp`。只有系统版本匹配且签名校验通过的正式发布才可安装。提交源码不会触发设备升级。

## 第三方组件

[协议依赖声明](THIRD_PARTY_NOTICES.txt)保留内置核心随附的来源和许可文本，包括固定版本的 xray-rust。完整的依赖版本请查阅 [核心锁文件](crates/world-core/Cargo.lock) 和 [配置库锁文件](crates/elysium-world/Cargo.lock)。
