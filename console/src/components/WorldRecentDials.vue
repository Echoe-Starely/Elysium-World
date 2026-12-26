<script setup lang="ts">
import { ref } from "vue";
import type { WorldRecentDial } from "@elysium/os-contracts";

defineProps<{ dials: WorldRecentDial[]; resetPaths?: ReadonlyMap<string,string> }>();
const expanded = ref(false);
const protocols = { trojan: "Trojan", hy2: "Hysteria2", vless: "VLESS", anytls: "AnyTLS" };
const standby = { off: "未使用", hit: "命中", miss: "未命中", claimed: "已取用，建连未完成" };
const reasons = new Map([
  ["empty", "无备用连接"], ["other-owner", "属于其他客户端或线路"], ["preparing", "正在准备"],
  ["renewing", "正在续建"], ["renewed", "续建连接"], ["expired", "已过期"], ["stale", "已失效"],
  ["prepare-error", "准备失败"], ["prepare-timeout", "准备超时"],
]);
const results = { ok: "成功", timeout: "超时", error: "失败" };
const reset = { dial: "建连时重置", "client-reply": "返回客户端应答时重置", relay: "转发时重置" };
function age(ms: number) {
  if (ms < 1000) return "刚刚";
  if (ms < 60000) return Math.floor(ms / 1000) + " 秒前";
  if (ms < 3600000) return Math.floor(ms / 60000) + " 分钟前";
  return Math.floor(ms / 3600000) + " 小时前";
}
function onToggle(event: Event) {
  expanded.value = (event.currentTarget as HTMLDetailsElement).open;
}
</script>

<template>
  <details class="world-recent-dials" @toggle="onToggle">
    <summary>近期代理 TCP 连接</summary>
    <template v-if="expanded">
      <p v-if="!dials.length">尚无代理 TCP 建连记录。</p>
      <div v-else class="world-recent-scroll">
        <table aria-label="近期代理 TCP 连接">
          <thead><tr><th>最近事件</th><th>连接编号</th><th>线路</th><th>落地预连接</th><th>建连耗时</th><th>建连结果</th><th>观察到的重置</th></tr></thead>
          <tbody><tr v-for="dial in dials" :key="dial.connectionId">
            <td>{{ age(dial.resetAgeMs ?? dial.ageMs) }}</td><td>{{ dial.connectionId }}</td>
            <td>{{ protocols[dial.route] }} · {{ dial.landing ? "经落地" : "单前置" }}<small
              v-if="dial.resetPhase && resetPaths?.has(dial.connectionId)">{{ resetPaths.get(dial.connectionId) }}</small></td>
            <td>{{ dial.landing ? standby[dial.standby] : "—" }}<small v-if="dial.standbyReason && reasons.has(dial.standbyReason)">{{ reasons.get(dial.standbyReason) }}</small></td>
            <td>{{ Math.round(dial.totalUs / 1000) }} ms</td><td>{{ results[dial.result] }}</td>
            <td>{{ dial.resetPhase ? reset[dial.resetPhase] : "—" }}</td>
          </tr></tbody>
        </table>
      </div>
    </template>
  </details>
</template>

<style scoped>
.world-recent-dials { min-width: 0; margin-block: 16px; }
summary { cursor: pointer; }
.world-recent-scroll { overflow: auto; max-height: 25rem; margin-block-start: 8px; }
table { border-collapse: collapse; font-variant-numeric: tabular-nums; }
th, td { white-space: nowrap; text-align: start; padding: 5px 14px 5px 0; border-bottom: 1px solid var(--os-edge); }
small { display: block; color: var(--os-muted); }
</style>
