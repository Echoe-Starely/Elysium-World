<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, useId, watch } from "vue";
import { animateElement } from "@elysium/ui";
import type { WorldDelayResult, WorldNativeGroup, WorldNativeTarget } from "@elysium/os-contracts";
import ActionButton from "./ActionButton.vue";
import OsGlass from "./OsGlass.vue";
import { timing } from "../integrations/elysium-ui/appearance";
import { worldGateway } from "../services/worldGateway";
import { worldErrorMessage } from "../services/worldErrors";
import { worldProbeBatchSize, type ScheduleWorldProbe } from "../services/worldProbeBatches";

const props = defineProps<{
  group: WorldNativeGroup;
  expanded: boolean;
  probeContext: string;
  scheduleProbe: ScheduleWorldProbe;
  writable: boolean;
  probesPaused: boolean;
  pendingSelection?: string;
  token?: string;
  select: (group: string, member: string) => Promise<void>;
}>();
const emit = defineEmits<{ "update:expanded": [expanded: boolean] }>();
const open = computed(() => props.expanded);
const selectedPath = computed(() => {
  const hops = props.group.selectedHops;
  if (!hops || hops.length < 2) return "";
  return "前置 " + hops.slice(0, -1).join(" → ") + " → 落地 " + hops.at(-1);
});
const membersId = useId();
const memberPanel = ref<HTMLElement>();
const memberList = ref<HTMLElement>();
const toggleButton = ref<InstanceType<typeof ActionButton>>();
const renderMembers = ref(open.value);
const animating = ref(false);
const results = ref(new Map<string, { sample: WorldDelayResult; context: string }>());
const measuring = ref(new Set<string>());
const activeTargets = ref(new Set<string>());
const completed = ref(0);
const total = ref(0);
const message = ref("");
const probeHelp = "重新测量到 gstatic 的首次请求及同一连接上的第二次请求。";
let probe: AbortController | undefined;
let disposed = false;
let motion: ReturnType<typeof animateElement> | undefined;
let motionSequence = 0;
onBeforeUnmount(() => {
  disposed = true;
  probe?.abort();
  motion?.dispose();
});

watch([() => props.probeContext, () => props.probesPaused], () => {
  probe?.abort();
  measuring.value.clear();
  activeTargets.value.clear();
  message.value = "";
});

watch(open, async expanded => {
  const panel = memberPanel.value;
  const sequence = ++motionSequence;
  if (!expanded && panel?.ownerDocument && panel.contains(panel.ownerDocument.activeElement)) {
    toggleButton.value?.$el.focus({ preventScroll: true });
  }
  const reduce = panel?.ownerDocument?.defaultView?.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!panel || typeof panel.animate !== "function" || reduce) {
    motion?.dispose();
    motion = undefined;
    animating.value = false;
    renderMembers.value = expanded;
    return;
  }

  const from = panel.getBoundingClientRect().height;
  animating.value = true;
  if (expanded) renderMembers.value = true;
  await nextTick();
  if (sequence !== motionSequence || disposed) return;
  const to = expanded ? memberList.value?.offsetHeight ?? 0 : 0;
  const next = animateElement(panel, {
    keyframes: [{ height: `${from}px` }, { height: `${to}px` }],
    timing: timing(expanded ? 280 : 230),
    reducedMotion: "system",
  });
  motion?.dispose();
  motion = next;
  await next.finished;
  if (sequence !== motionSequence || disposed) return;
  renderMembers.value = expanded;
  await nextTick();
  if (sequence !== motionSequence || disposed) return;
  next.dispose();
  motion = undefined;
  animating.value = false;
});

const unavailable = computed(() => new Set(
  props.group.all.filter(member => member.status === "unavailable").map(member => member.name),
));
watch(unavailable, blocked => {
  for (const name of blocked) results.value.delete(name);
});

const capabilityReasons: Record<string, string> = {
  tls_skip_verify: "订阅要求跳过证书校验",
  tls_certificate_fingerprint: "证书 SHA-256 指纹格式无效",
  tls_client_fingerprint: "不支持指定的 TLS 指纹",
  tls_alpn: "不支持指定的 ALPN",
  unsupported_protocol: "不支持此代理协议",
  unsupported_transport: "不支持此传输方式",
  unsupported_transport_options: "不支持此传输参数",
  unsupported_vless_options: "VLESS 参数不兼容",
  vless_reality_options: "REALITY 参数不兼容",
  vless_flow_options: "VLESS 流控参数不兼容",
  unsupported_anytls_options: "AnyTLS 会话参数不兼容",
  unsupported_landing_tls: "落地 TLS 设置不兼容",
  front_requires_tls: "此类前置必须启用 TLS",
  unsupported_obfuscation: "混淆参数不兼容",
  tcp_fast_open: "不支持 TCP 快速打开",
  multipath_tcp: "不支持多路径 TCP",
  node_ip_version: "不支持指定的 IP 版本",
  node_unresolved: "未能确定节点来源",
  required_front_unavailable: "依赖的前置不可用",
  unsupported_node_options: "节点参数不兼容",
};
function capabilityReason(member: WorldNativeTarget) {
  if (member.unsupportedReason && Object.hasOwn(capabilityReasons, member.unsupportedReason)) {
    return capabilityReasons[member.unsupportedReason];
  }
  return member.supported === false ? capabilityReasons.unsupported_node_options : "";
}
function latency(member: WorldNativeTarget) {
  if (member.status === "unavailable") return "不可测";
  if (measuring.value.has(member.name)) return activeTargets.value.has(member.name) ? "测量中" : "排队中";
  const last = results.value.get(member.name);
  if (last) {
    const { sample, context } = last;
    const label = sample.status === "ok" ? "首次 " + sample.delay + " ms"
      : { timeout: "超时", failed: "失败", unavailable: "不可测" }[sample.status];
    return context === props.probeContext ? label : "历史 " + label;
  }
  if (member.delay != null && member.delay > 0) return "历史 " + member.delay + " ms";
  if (member.status === "failed") return "历史失败";
  return "";
}
function reuseLabel(member: WorldNativeTarget) {
  const sample = results.value.get(member.name)?.sample;
  if (sample?.status !== "ok" || measuring.value.has(member.name)) return "";
  return sample.reusedDelay ? "复用 " + sample.reusedDelay + " ms" : "复用未测得";
}
function measuredRoute(member: WorldNativeTarget) {
  const sample = results.value.get(member.name)?.sample;
  if (!sample || measuring.value.has(member.name)) return "";
  if (!sample.hops?.length) return "测量线路未记录";
  if (sample.hops.length === 2) return "前置 " + sample.hops[0] + " → 落地 " + sample.hops[1];
  return sample.hops[0] === "DIRECT" ? "直连" : "单前置 " + sample.hops[0];
}
function showRoute(member: WorldNativeTarget) {
  const hops = results.value.get(member.name)?.sample.hops;
  return hops?.length && (hops.length > 1 || hops[0] !== member.name) && !measuring.value.has(member.name);
}
const eligible = computed(() => props.group.all.filter(member => member.status !== "unavailable"));
async function measure(members: WorldNativeTarget[]) {
  if (!props.writable || props.probesPaused || !props.token || measuring.value.size || !members.length) return;
  const controller = new AbortController();
  const context = props.probeContext;
  probe = controller;
  const names = [...new Set(members.map(member => member.name))];
  measuring.value = new Set(names);
  total.value = names.length;
  completed.value = 0;
  message.value = "";
  try {
    for (let index = 0; index < names.length; index += worldProbeBatchSize) {
      const targets = names.slice(index, index + worldProbeBatchSize);
      const batch = await props.scheduleProbe(() => {
        if (!props.writable || props.probesPaused || !props.token) {
          controller.abort();
          return Promise.reject(controller.signal.reason);
        }
        activeTargets.value = new Set(targets);
        return worldGateway.measure(props.group.name, targets, props.token, controller.signal);
      }, controller.signal);
      if (controller.signal.aborted || context !== props.probeContext) return;
      for (const result of batch) {
        if (!unavailable.value.has(result.name)) results.value.set(result.name, { sample: result, context });
        measuring.value.delete(result.name);
      }
      activeTargets.value.clear();
      completed.value += batch.length;
    }
    if (names.length > 1) {
      const successes = names.filter(name => results.value.get(name)?.sample.status === "ok").length;
      message.value = `已测 ${names.length} 个，${successes} 个可达`;
    }
  } catch (cause) {
    if (!controller.signal.aborted) message.value = worldErrorMessage(cause);
  } finally {
    if (probe === controller) {
      probe = undefined;
      measuring.value.clear();
      activeTargets.value.clear();
    }
  }
}
</script>

<template>
  <OsGlass class="card world-native-group" tabindex="-1" :suspend-refraction="animating" wallpaper disabled>
    <div class="world-group-heading">
      <div class="world-group-caption">
        <h2>{{ group.name }}</h2>
        <small>{{ group.type }} · {{ group.all.length }} 个成员</small>
      </div>
      <ActionButton plain class="world-probe-icon" :aria-label="'测试整组延迟 ' + group.name" title="分批测试整组到 gstatic 的 HTTPS 小请求延迟"
        :disabled="!writable || probesPaused || !!measuring.size || !eligible.length" :action="() => measure(eligible)">
        <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M1 11h4l3-8 4 15 3-8h4"/></svg>
      </ActionButton>
      <span v-if="group.now" class="world-chip world-current-node" data-accent="true" :title="group.now">{{ group.now }}</span>
      <ActionButton ref="toggleButton" plain class="world-expand-group" :aria-expanded="open" :aria-controls="membersId" :aria-label="(open ? '收起 ' : '展开 ') + group.name"
        :title="open ? '收起节点' : '展开节点'" :action="() => emit('update:expanded', !open)">
        <svg viewBox="0 0 20 20" aria-hidden="true"><path d="m5 8 5 5 5-5"/></svg>
      </ActionButton>
    </div>
    <p v-if="selectedPath" class="world-selected-path" title="本组新建连接时的节点顺序">{{ selectedPath }}</p>
    <small v-if="measuring.size || message" class="world-measure-status" role="status">{{ measuring.size ? (activeTargets.size ? '正在测量 ' : '等待测量 ') + completed + '/' + total : message }}</small>
    <div :id="membersId" ref="memberPanel" class="world-group-members-panel" :data-animating="animating || undefined" :inert="!open || undefined">
      <div v-if="renderMembers" ref="memberList" class="world-group-members-list">
        <div class="world-native-members" role="group" :aria-label="group.name + '成员'">
          <div v-for="member in group.all" :key="member.name" class="world-native-member" :data-selected="member.name === group.now"
            :data-has-delay="!!latency(member) || undefined"
            :data-pending="pendingSelection === member.name || undefined" :title="[member.name, member.type, capabilityReason(member)].filter(Boolean).join(' · ')">
            <ActionButton plain class="world-member-select" :aria-pressed="member.name === group.now" :aria-busy="pendingSelection === member.name"
              :disabled="!writable || !!pendingSelection || group.type !== 'Selector' || member.supported === false" :action="() => select(group.name, member.name)">
              <strong>{{ member.name }}</strong>
              <small v-if="pendingSelection === member.name" class="world-member-note" role="status">正在切换…</small>
              <small v-else-if="capabilityReason(member)" class="world-member-note">{{ capabilityReason(member) }}</small>
              <small v-else>{{ member.type || '节点' }}{{ member.udp ? ' / UDP' : '' }}</small>
            </ActionButton>
            <ActionButton v-if="!capabilityReason(member) && pendingSelection !== member.name" plain class="world-node-delay" :aria-label="'测试延迟 ' + member.name" :aria-description="[latency(member), reuseLabel(member), measuredRoute(member), probeHelp].filter(Boolean).join('。')" :title="[measuredRoute(member), probeHelp].filter(Boolean).join('。')"
              :disabled="!writable || probesPaused || !!measuring.size || member.status === 'unavailable'" :action="() => measure([member])">
              <template v-if="latency(member)"><span>{{ latency(member) }}</span><span v-if="reuseLabel(member)">{{ reuseLabel(member) }}</span></template>
              <svg v-else viewBox="0 0 20 20" aria-hidden="true"><path d="M1 11h4l3-8 4 15 3-8h4"/></svg>
            </ActionButton>
            <small v-if="showRoute(member)" class="world-measured-route">{{ measuredRoute(member) }}</small>
          </div>
        </div>
      </div>
    </div>
  </OsGlass>
</template>
