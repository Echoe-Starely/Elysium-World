import { GatewayHttpError } from "./authGateway";

export function providerFailureMessage(code?: string): string {
  if (/^http_[1-5][0-9]{2}$/.test(code ?? "")) return `HTTP ${code!.slice(5)}`;
  const reasons: Record<string, string> = {
    timeout: "下载超时", download: "下载失败", invalid_content: "返回内容无法读取为节点列表",
    size_limit: "超过大小限制", redirect: "重定向未通过检查",
  };
  return code && Object.hasOwn(reasons, code) ? reasons[code] : "";
}

export function providerRefreshErrorMessage(code: string): string {
  const reasons: Record<string, string> = {
    profile_validation: "刷新后的配置未通过校验",
    snapshot_unavailable: "暂缺可用的完整节点列表",
    core_unavailable: "内核未能完成刷新",
    preparation: "未能准备更新后的节点列表",
  };
  return (Object.hasOwn(reasons, code) ? reasons[code] : "节点列表更新未完成") + "，请重试更新节点列表";
}

export function worldGlobalModeIssueMessage(error: unknown): string {
  const code = error instanceof GatewayHttpError ? error.code : error;
  switch (code) {
    case "world_global_outbound_required":
      return "当前配置未选定全局出口。请在控制面板选择可用的代理节点。";
    case "world_global_outbound_ambiguous":
      return "当前配置有多条落地线路。请在配置中用「全部」策略组选定一条代理线路。";
    case "world_global_outbound_unusable":
      return "选定的全局出口无法代理。请在控制面板选择其他代理节点。";
    default:
      return "";
  }
}

export function worldErrorMessage(error: unknown): string {
  const code = error instanceof GatewayHttpError ? error.code : typeof error === "string" ? error : null;
  const modeIssue = worldGlobalModeIssueMessage(code);
  if (modeIssue) return "无法切换到全局模式。" + modeIssue;
  const download = /^world_(download|provider|rule)_(http_unauthorized|http_forbidden|http_not_found|http_rate_limited|http_server_failed|http_rejected|tls_failed|timeout|connect_failed|tool_unavailable|too_large|empty)$/.exec(code ?? "");
  if (download) {
    const stage = download[1] === "provider" ? "配置中的节点来源下载" : download[1] === "rule" ? "配置中的规则资源下载" : "订阅下载";
    const reason: Record<string, string> = {
      http_unauthorized: "服务器要求认证（HTTP 401），请核对下载凭据。",
      http_forbidden: "服务器拒绝此请求（HTTP 403），请核对提供商的下载客户端或访问限制。",
      http_not_found: "资源不存在（HTTP 404），请核对对应资源地址。",
      http_rate_limited: "请求过于频繁（HTTP 429），请稍后重试。",
      http_server_failed: "服务器出现故障（HTTP 5xx），请稍后重试。",
      http_rejected: "请求被服务器拒绝，请查看 World 日志中的 HTTP 状态。",
      tls_failed: "HTTPS 校验失败，请检查设备时间和证书。",
      timeout: "超时，请检查软路由本身的 DNS 和外网连接。",
      connect_failed: "无法连接服务器，请检查软路由本身的 DNS 和外网连接。",
      tool_unavailable: "系统下载组件不可用，请更新系统后重试。",
      too_large: "资源超过下载容量限制。",
      empty: "服务器返回了空内容。",
    };
    return `${stage}失败：${reason[download[2]]}`;
  }
  const messages: Record<string, string> = {
    world_invalid_yaml: "配置文件存在 YAML 或编码错误，请核对缩进和语法。",
    world_subscription_not_config: "订阅服务器返回的内容无法导入。请核对订阅地址。如果入口有时限，请重新激活后立即重试。",
    world_empty_nodes: "配置中没有可用节点，请检查 proxies 或 proxy-providers。",
    world_provider_unavailable: "订阅或外部 provider 下载失败，请检查设备的 DNS、时间及 HTTPS 连接。",
    world_download_tls_failed: "订阅 HTTPS 校验失败，请检查设备时间和证书。",
    world_download_timeout: "订阅或外部资源下载超时，请检查设备的 DNS 和外网连接。",
    world_download_http_rejected: "下载请求被服务器拒绝；可能来自订阅、配置内的节点来源或规则资源，请查看日志中的下载阶段和 HTTP 状态。",
    world_download_connect_failed: "设备无法连接订阅服务器，请检查 DNS 和外网连接。",
    world_download_tool_unavailable: "系统下载组件不可用，请更新系统后重试。",
    world_download_too_large: "订阅或外部资源超过当前下载容量限制。",
    world_download_empty: "订阅服务器返回了空内容。",
    world_provider_unsupported: "订阅包含当前尚不支持的 provider 配置。",
    world_route_unconfigured: "请先导入订阅，选择出口节点并应用线路。",
    world_route_not_started: "代理服务未能启动，请查看 World 日志。",
    world_config_preflight_failed: "新配置未通过代理内核校验，请检查配置后重试。",
    world_preflight_dns_range: "配置中的 Fake-IP 地址范围与内核接管范围不兼容。",
    world_preflight_dns_mode: "配置中的 DNS 模式或传输设置不受支持。",
    world_preflight_dns_servers: "配置缺少可用的 DNS 上游，或上游地址格式不受支持。",
    world_preflight_dns_bootstrap: "加密 DNS 需要可独立访问的引导解析器，请检查 DNS 配置。",
    world_preflight_dns_loop: "DNS 配置存在循环引用，请检查上游和域名别名。",
    world_preflight_rules: "配置中包含内核尚不能执行的分流规则或规则选项。",
    world_profile_restored: "新配置启用失败，已恢复原来使用的配置。",
    world_restore_failed: "World 自动恢复失败，请在主页检查运行状态，重新启用可用配置。",
    world_runtime_changed: "运行配置已改变，请刷新后再选择。",
    world_runtime_unavailable: "代理内核当前不可用，请先确认线路已启用。",
    world_runtime_busy: "设备正在处理其他检测，请稍后重试。",
    world_latency_busy: "同时进行的检测较多，请稍后重试。",
    world_route_rejected: "代理内核拒绝了当前规则、策略组或节点配置，原线路已保留。",
    world_rule_resources_pending: "规则资源尚未下载完成，原线路已保留。可先使用全局模式，在订阅中下载规则资源后再应用配置。",
    world_source_changed: "配置已被其他操作更新，请重新读取后再修改。",
    authorization_expired: "登录状态已失效，请重新登录。",
    authentication_required: "请先登录设备。",
    world_operation_refused: "World 未能完成操作，请查看日志中的失败记录。",
    world_profile_missing: "配置档案不存在，请重新导入完整 YAML。",
    world_profile_changed: "配置档案已变化，请刷新后重新启用。",
    world_flow_offload_incompatible: "请先关闭防火墙的流量卸载，再启用或切换 World 配置。",
    world_core_unavailable: "World 内核暂时无法响应，请检查运行状态。",
    world_tls_client_fingerprint: "此配置的所有可选节点都要求当前内核尚未支持的 TLS 客户端指纹。原配置继续生效。",
    world_no_supported_nodes: "此配置中没有当前内核可用的代理节点。原配置继续生效。",
    world_action_unsupported: "当前镜像不支持此 World 操作，请更新镜像后重试。",
  };
  const known = messages[code ?? ""];
  if (known) return known;
  if (error instanceof GatewayHttpError) {
    if (error.status === 401) return "登录状态已失效，请重新登录。";
    if (error.status === 403) return "当前账户没有执行此项 World 操作的权限。";
    if (error.status === 429) return "设备正在处理其他检测，请稍后重试。";
    if (error.status === 503) return "代理内核当前不可用，请先确认线路已启用。";
    if (error.status === 409) return "运行配置已改变，请刷新节点后重试。";
  }
  return code ? `World 操作失败（${code}）。` : "World 操作结果暂未确认，请检查连接。";
}
