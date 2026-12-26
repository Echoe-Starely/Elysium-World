# World 控制台预设

本目录维护 World 的 `Elysium.yaml` 预设界面及其生成逻辑。预设使用独立配置名 `Elysium`，不会覆盖用户已有的 `Elysium-01` 配置。

## 功能

- 可输入 1 到 16 个订阅地址，每个订阅在控制面板中生成独立的节点组。
- 可添加多个 HTTP 或 SOCKS5 落地节点，填写名称、地址、端口、账号、密码、UDP 转发和落地预连接。
- 保存时先生成并校验 YAML，再调用现有 World 配置接口保存并刷新远程节点列表。
- 保留原 `Elysium-01.yaml` 的 23 条路由规则、8 个规则提供者和主要 DNS 策略；移除 World 核心不接受的 OpenTUN、端口和配置文件专属字段。
- 兼容部分系统在启动 World 时写入的 4 条 Telegram 网段规则。打开这类预设仍可编辑订阅、落地、UDP 和预连接，保存后按原顺序保留 27 条规则。新预设仍生成 23 条规则。规则目标、顺序或其他内容与已知模板不符时，仍使用 YAML 编辑器。
- 订阅链接和落地密码只随配置提交到 World，不写入浏览器本地存储。

## 文件

| 文件 | 作用 |
| --- | --- |
| `worldPreset.ts` | 表单校验、YAML 生成、版本化回读和命名冲突保护 |
| `WorldPresetEditor.vue` | 控制台表单与交互 |
| `worldPreset.test.ts` | 预设生成、脱敏错误和边界用例 |
| `worldLayout.ts` | 控制面板双栏按卡片实际高度自动放入较矮一栏 |
| `worldLayout.test.ts` | 单订阅大节点组和动态高度变化的排版回归 |
| `worldSelection.ts` | 保存预设后恢复仍然有效的策略组与节点选择 |
| `worldSelection.test.ts` | 节点删除、策略组删除及有效选择恢复的回归 |
| `world-page.patch` | 针对当前 r1284 World 页面与样式的最小接线差异 |
| `build.mjs` | 在验证过的主机副本上套用接线并构建单个 World 前端模块 |
| `browser-test.mjs` | 使用模拟 World 接口的桌面、窄屏、浅深色和交互回归 |

## 构建与测试

World 1.1.7 使用 [Elysium OS r1291](https://github.com/Echoe-Starely/Elysium-OS/tree/r1291) 的界面源码和本仓库的 [assets](../assets)。将两个仓库放在同一目录下，在 Elysium OS 根目录安装依赖并执行以下命令。

```sh
npm ci
node apps/console/build-apps.mjs world ../Elysium-World/assets
```

输出文件为 `apps/console/dist/assets/elysium-world.js`。两种主题的 PNG 都包含在模块中，签名打包时使用这个文件。

### 复现 r1284 宿主上的预设界面

预设界面复用 Elysium OS 控制台提供的 Vue、Elysium UI System 和会话接口。主机必须与当前 r1284 基线一致。`build.mjs` 会先校验四个主机输入的摘要，并在正常构建中确认未修改的基线 World 模块仍等于 `f640ff1c…`，避免把废弃版本的控制台代码带入 World 更新。

在 World 仓库根目录执行（按本机维护工作区位置调整主机路径）：

```powershell
node console/build.mjs ../../Elysium-OS/Maintenance/console
```

输出为 `.tmp/elysium-world.js`，这是供独立应用打包器使用的前端模块输入；此命令不会签名、发布或上传。

浏览器回归需要主机控制台可解析的 Playwright 和 Chromium：

```powershell
$env:NODE_PATH = "C:/path/to/playwright/node_modules"
$env:CHROME_PATH = "C:/Program Files/Google/Chrome/Application/chrome.exe"
node console/browser-test.mjs ../../Elysium-OS/Maintenance/console
```

测试使用示例域名、文档保留地址和模拟 World 响应，不连接真实订阅、家庭路由器或 GitHub。正式打包时使用生成的模块、当前 `world-api` 和发布版 `world-core`，在受控发布环境完成签名与验收。
