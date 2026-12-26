<script setup lang="ts">
import { ref } from "vue";
import type { WorldDiagnostics } from "@elysium/os-contracts";
import type { WorldPathRow } from "../services/worldPathEvents";

defineProps<{ diagnostics: WorldDiagnostics; events?: WorldPathRow[] }>();
const expanded = ref(false);
function onToggle(event: Event) {
  expanded.value = (event.currentTarget as HTMLDetailsElement).open;
}
const entryNames: Record<string, string> = {
  socks: "本地代理", transparentTcp: "透明 TCP", transparentUdp: "透明 UDP",
};
const stageNames: Record<string, string> = {
  dial: "建连", "client-reply": "应答客户端", relay: "转发",
  other: "其他阶段", ingress: "接收入站请求", "fake-ip": "还原目标地址", "hy2-overlap": "Hysteria2 并行握手",
  route: "选择线路", policy: "策略拒绝或选路失败", "policy-dns": "分流地址解析", "direct-dns": "直连 DNS", direct: "直连目标",
  "front-dns": "前置 DNS", "front-open": "连接前置", "front-stream": "打开前置数据流",
  "front-tcp": "前置 TCP", "front-tls": "前置 TLS", "front-certificate": "前置证书校验", "front-reality": "前置 REALITY",
  "front-websocket": "前置 WebSocket", "hy2-quic": "Hysteria2 握手",
  "hy2-auth": "Hysteria2 认证", "hy2-session": "Hysteria2 会话",
  "anytls-login": "AnyTLS 认证", "anytls-stream": "AnyTLS 数据流",
  "trojan-command": "Trojan 请求", "vless-command": "VLESS 请求",
  "landing-tls": "落地 TLS", "http-connect": "HTTP 落地建连", "socks-method": "SOCKS5 方法协商",
  "socks-auth": "SOCKS5 认证", "socks-connect": "SOCKS5 连接目标",
  "socks-associate": "SOCKS5 建立 UDP 转发", "stale-standby-redial": "备用连接失效后重拨",
  "udp-route": "UDP 选路", "udp-relay": "UDP 转发", "udp-first-send": "发送首个 UDP 包",
  "udp-first-reply": "等待首个 UDP 应答", "udp-transfer": "UDP 收发",
  "udp-cache-hit": "UDP 拒绝缓存", "udp-cache-record": "记录 UDP 拒绝",
};
const reasons = new Map([
  ["connection-reset","观察到 TCP 连接重置"], ["landing-udp-disabled","落地节点未启用 UDP"],
  ["front-udp-disabled","前置节点未启用 UDP"], ["chain-udp-disabled","所选线路未启用 UDP"],
  ["landing-protocol-unsupported","落地协议不支持 UDP"], ["associate-rejected","SOCKS5 UDP 转发请求被拒绝"],
  ["timeout","超时"], ["permission-denied","操作未获允许"], ["unsupported","不支持此操作"], ["io-error","收发出错"],
]);
const rejectReasons = new Map([
  ["rule", "规则明确拒绝"], ["missing-domain", "缺少域名，可能命中的规则出口不同"],
  ["address-unavailable", "缺少可用地址，无法确定分流"], ["process-rule-conflict", "无法确认进程归属，规则出口冲突"],
  ["no-matching-rule", "没有适用的规则"], ["mode-override", "当前模式的策略拒绝"],
]);
</script>

<template>
  <section class="world-diagnostics" aria-label="建连统计">
    <h2>建连统计</h2>
    <p>本次内核运行期间累计 · 落地预连接{{ diagnostics.preconnect.enabled ? "已开启" : "已关闭" }}</p>
    <p v-if="diagnostics.preconnect.enabled">当前备用连接{{ diagnostics.preconnect.available ? "已就绪" : "未就绪" }}</p>
    <dl>
      <div><dt>命中</dt><dd>{{ diagnostics.preconnect.hit }}</dd></div>
      <div><dt>未命中</dt><dd>{{ diagnostics.preconnect.miss }}</dd></div>
      <div><dt>就绪后过期</dt><dd>{{ diagnostics.preconnect.expired }}</dd></div>
      <div><dt>取用后失效</dt><dd>{{ diagnostics.preconnect.stale }}</dd></div>
      <div v-if="diagnostics.preconnect.replaced !== undefined"><dt>让给其他连接</dt><dd>{{ diagnostics.preconnect.replaced }}</dd></div>
      <div><dt>准备超时</dt><dd>{{ diagnostics.preconnect.prepareTimeout }}</dd></div>
      <div><dt>准备出错</dt><dd>{{ diagnostics.preconnect.prepareError }}</dd></div>
    </dl>
    <template v-if="diagnostics.policyRejects">
      <h3>策略拒绝</h3>
      <dl><div v-for="row in diagnostics.policyRejects" :key="row.ingress">
        <dt>{{ entryNames[row.ingress] }}</dt><dd>{{ row.count }}</dd>
      </div></dl>
      <details v-if="diagnostics.policyRejectDetails?.length" class="world-policy-reasons">
        <summary>按拒绝原因查看</summary>
        <ul>
          <li v-for="row in diagnostics.policyRejectDetails" :key="row.ingress + '/' + row.reason">
            {{ entryNames[row.ingress] }} · {{ rejectReasons.get(row.reason) ?? "原因未细分" }} · {{ row.count }} 次
          </li>
        </ul>
      </details>
    </template>
    <h3 v-if="diagnostics.policyRejects">连接故障</h3>
    <table v-if="diagnostics.failures.length" aria-label="建连失败阶段">
      <thead><tr><th>入口</th><th>失败阶段</th><th>出错</th><th>超时</th></tr></thead>
      <tbody><tr v-for="row in diagnostics.failures" :key="row.ingress + '/' + row.stage">
        <td>{{ entryNames[row.ingress] ?? row.ingress }}</td><td>{{ row.stage === "policy" && diagnostics.policyRejects ? "策略处理失败" : stageNames[row.stage] ?? row.stage }}</td>
        <td>{{ row.errors }}</td><td>{{ row.timeouts }}</td>
      </tr></tbody>
    </table>
    <p v-else>尚无建连失败记录。</p>
    <details v-if="diagnostics.recentPathEvents" class="world-path-events" @toggle="onToggle">
      <summary>近期 TCP 重置与 UDP 故障</summary>
      <template v-if="expanded"><p v-if="!events?.length">尚无此类记录。</p>
      <div v-else class="world-event-scroll"><table aria-label="近期线路事件">
        <thead><tr><th>距今</th><th>入口</th><th>连接编号</th><th>当时线路</th><th>阶段</th><th>观测结果</th></tr></thead>
        <tbody><tr v-for="row in events" :key="row.id">
          <td>{{ Math.floor(row.ageMs / 1000) }} 秒</td><td>{{ entryNames[row.ingress] }}</td>
          <td>{{ row.connectionId ?? "—" }}</td><td>{{ row.route }}</td>
          <td>{{ Object.hasOwn(stageNames,row.phase) ? stageNames[row.phase] : "其他阶段" }}</td>
          <td>{{ reasons.get(row.reason) ?? "原因未细分" }}</td>
        </tr></tbody>
      </table></div></template>
    </details>
  </section>
</template>

<style scoped>
.world-path-events { margin-block: 14px; min-width: 0; }
.world-event-scroll { max-height: 25rem; overflow: auto; }
.world-event-scroll table { width: max-content; min-width: 100%; }
</style>
