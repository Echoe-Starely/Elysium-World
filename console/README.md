# World 控制台预设

本目录维护 World 的 `Elysium.yaml` 预设界面及其生成逻辑。配置名 `Elysium` 永久保留给预设表单。列表固定将它放在首位，启用时仍显示「预设」。其他配置（包括 `Elysium-01`）按各自的类型编辑。

## 功能

- 可输入 1 到 16 个订阅地址，每个订阅在控制面板中生成独立的节点组。
- 可添加多个 HTTP 或 SOCKS5 落地节点，填写名称、地址、端口、账号、密码、UDP 转发和落地预连接。
- 从 1.1.10 起，表单生成并检查 YAML，向 `/api/v1/world/import?source=Elysium&revision=<当前修订号>&refresh=1` 提交一次请求。新建时省略 `revision`。World 受理后校验、保存并刷新订阅，核心负责保留有效选线。页面只读取任务结果，关闭页面不会取消已受理的任务。
- 未修改预设时，「更新节点列表」只提交 `refreshResources`。普通 YAML 导入不带 `refresh=1`。刷新出错时先查看回执中的修订号和 `refresh` 字段，已保存的预设可以直接重试刷新。
- 保留原 `Elysium-01.yaml` 的 23 条路由规则、8 个规则提供者和主要 DNS 策略；移除 World 核心不接受的 OpenTUN、端口和配置文件专属字段。
- 读取已有预设时，只核对表单负责的 `proxy-providers`、`proxies`、`proxy-groups` 和 `elysium-socks5-preconnect`。首行注释、DNS、规则数量和顺序不决定编辑方式。新预设仍生成 23 条规则。
- 保存时仅更新发生变化的表单配置段，重新解析后核对整份文档。原有 DNS、系统增补的 Telegram 网段、自定义分流和其他顶层设置随原文件保留。无法安全读取或保存时保留原配置，固定入口不会切换到普通 YAML 或远程订阅编辑器。重新读取会检查当前来源，放弃草稿需要用户明确操作。
- 订阅链接和落地密码只随配置提交到 World，不写入浏览器本地存储。

## 临时访问查询

在「访问查询」中手动选择「开始查看」后，页面每 2 秒通过当前登录会话读取一次 `GET /api/v1/world/runtime/connections`，需要 `network.read` 权限。查询涵盖各设备经过 World 的活动连接，可能遗漏短连接和只有 IP 的目标。线路按策略链判断。已加载当前配置的控制面板时，还会参考其中的节点类型识别自定义直连别名。最近看到的时间为采样时间，不能据此判断网页是否打开成功。规则列表和搜索移至「控制面板」中的「规则」。

页面只在内存里保留最近 200 组域名、线路及时间，相同域名和线路合并。接口原始响应包含地址、端口和策略链，页面在读取时过滤这些字段，不写入浏览器存储，不导出，也不转发给第三方。停止、切换页面、转到后台、关闭、失去权限、读取出错或满 5 分钟都会结束查看并清空内容。返回后需手动重新开始。

## 文件

| 文件 | 作用 |
| --- | --- |
| `worldPreset.ts` | 表单校验、新预设生成、已有配置的局部更新与回读检查 |
| `WorldPresetEditor.vue` | 控制台表单与交互 |
| `worldPreset.test.ts` | 预设生成、脱敏错误和边界用例 |
| `worldLayout.ts` | 控制面板双栏按卡片实际高度自动放入较矮一栏 |
| `worldLayout.test.ts` | 单订阅大节点组和动态高度变化的排版回归 |
| `src/services/worldGateway.ts` | 提交预设和手动刷新请求，读取任务结果 |
| `src/components/WorldAccess.vue`、`src/services/worldAccess.ts`、`worldAccess.test.ts` | 临时访问查询、域名筛选、去重及隐私边界测试 |
| `worldSelection.ts`、`worldSelection.test.ts` | 仅供旧版 r1284 界面复现和测试使用 |
| `world-page.patch` | 针对当前 r1284 World 页面与样式的最小接线差异 |
| `build.mjs` | 在验证过的主机副本上套用接线并构建单个 World 前端模块 |
| `browser-test.mjs` | 使用模拟 World 接口的桌面、窄屏、浅深色和交互回归 |

## 构建与测试

在相邻目录检出 [Elysium OS r1294](https://github.com/Echoe-Starely/Elysium-OS/tree/r1294) 作为构建工具和公共组件来源。在应用仓库根目录执行以下命令。

~~~sh
(cd ../Elysium-OS && npm ci)
node console/build-app.mjs ../Elysium-OS
~~~

脚本在临时目录中加载本仓库的界面源码和图标，生成 `.tmp/elysium-world.js`，不会修改系统源码。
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

浏览器测试覆盖桌面和窄屏的浅深色主题、连续刷新、慢请求、面板读取失败、旧版本响应、预设草稿和规则搜索。测试使用示例域名、文档保留地址和模拟 World 响应，不连接真实订阅、家庭路由器或 GitHub。正式打包时使用生成的模块、当前 `world-api` 和发布版 `world-core`，在受控发布环境完成签名与验收。
