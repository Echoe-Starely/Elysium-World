<script setup lang="ts">
import { onBeforeUnmount, onDeactivated, onMounted, ref, shallowRef, watch } from "vue";
import ActionButton from "./ActionButton.vue";
import OsGlass from "./OsGlass.vue";
import PageHeading from "./PageHeading.vue";
import { GatewayHttpError } from "../services/authGateway";
import { interfaceLocale, interfaceTimeZone } from "../services/interfacePreferences";
import { accessLimit, accessMinutes, mergeAccessRows, type AccessRow, type AccessTarget } from "../services/worldAccess";
import { createWorldRead } from "../services/worldRead";

const props = defineProps<{
  unavailable: string;
  expiresAt?: number | null;
  readAccess: (signal: AbortSignal) => Promise<AccessTarget[]>;
}>();
const emit = defineEmits<{ sessionExpired: [] }>();
const filters = { all: "全部", direct: "直连", proxy: "代理" };
const clock = new Intl.DateTimeFormat(interfaceLocale, {
  timeZone: interfaceTimeZone, hourCycle: "h23", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
const viewing = ref(false);
const loading = ref(false);
const sampled = ref(false);
const notice = ref("");
const search = ref("");
const filter = ref<keyof typeof filters>("all");
const rows = shallowRef<AccessRow[]>([]);
let poll: number | undefined;
let expiry: number | undefined;
let deadline = 0;

function matches(row: AccessRow) {
  return (filter.value === "all" || filter.value === row.route)
    && row.domain.includes(search.value.trim().toLowerCase());
}

function stop() {
  viewing.value = false;
  read.invalidate();
  window.clearTimeout(poll);
  window.clearTimeout(expiry);
  deadline = 0;
  loading.value = false;
  sampled.value = false;
  rows.value = [];
  search.value = "";
  filter.value = "all";
  notice.value = "";
}
defineExpose({ stop });

function expire() {
  stop();
  notice.value = props.expiresAt != null && Date.now() >= props.expiresAt * 1000
    ? "登录已过期，请重新登录。" : "本次查看已结束，内容已清空。";
}

function canSample() {
  if (!viewing.value || document.hidden || props.unavailable) {
    stop();
    return false;
  }
  if (Date.now() < deadline) return true;
  expire();
  return false;
}

const read = createWorldRead(props.readAccess, targets => {
  if (!canSample()) return;
  rows.value = mergeAccessRows(rows.value, targets, Date.now());
  sampled.value = true;
  loading.value = false;
  poll = window.setTimeout(refresh, 2000);
}, cause => {
  stop();
  if (cause instanceof GatewayHttpError && [401, 403].includes(cause.status)) {
    notice.value = "没有权限查看连接，内容已清空。请检查登录状态和网络读取权限。";
    if (cause.status === 401) emit("sessionExpired");
  } else {
    notice.value = "无法读取连接，内容已清空。请稍后重新开始查看。";
  }
});

function refresh() {
  if (!canSample() || loading.value) return;
  window.clearTimeout(poll);
  loading.value = true;
  void read.refresh();
}

function toggle() {
  if (viewing.value) return stop();
  if (props.unavailable || document.hidden) return;
  notice.value = "";
  const now = Date.now();
  deadline = Math.min(now + accessMinutes * 60_000, props.expiresAt == null ? Infinity : props.expiresAt * 1000);
  if (deadline <= now) return expire();
  expiry = window.setTimeout(expire, deadline - now);
  viewing.value = true;
  refresh();
}

// A hidden or restored document never resumes sampling automatically.
function visibilityChanged() { if (document.hidden) stop(); }
function restored(event: PageTransitionEvent) { if (event.persisted) stop(); }
watch(() => props.expiresAt, stop, { flush: "sync" });
onDeactivated(stop);
onMounted(() => {
  document.addEventListener("visibilitychange", visibilityChanged);
  document.addEventListener("freeze", stop);
  window.addEventListener("pagehide", stop);
  window.addEventListener("pageshow", restored);
});
onBeforeUnmount(() => {
  stop();
  document.removeEventListener("visibilitychange", visibilityChanged);
  document.removeEventListener("freeze", stop);
  window.removeEventListener("pagehide", stop);
  window.removeEventListener("pageshow", restored);
});
</script>

<template>
  <PageHeading class="world-access-heading"><h1>访问查询</h1></PageHeading>
  <OsGlass class="card world-access">
    <div class="world-card-title">
      <div>
        <h2>{{ viewing ? "正在查看" : "临时查看" }}</h2>
        <p>仅在本页显示各设备经过 World 的域名、线路和时间。停止、离开、切到后台或满 {{ accessMinutes }} 分钟后自动清空。</p>
        <p>按策略链判断线路。每 2 秒更新，最多 {{ accessLimit }} 条，可能遗漏短连接。</p>
      </div>
      <ActionButton :class="{ 'world-primary': !viewing }" :action="toggle" :disabled="!viewing && !!unavailable">
        {{ viewing ? "停止并清空" : "开始查看" }}
      </ActionButton>
    </div>
    <p v-if="unavailable || notice" class="world-access-notice" role="status">{{ unavailable || notice }}</p>
    <template v-if="viewing">
      <div class="world-access-controls">
        <div class="world-log-kinds" role="group" aria-label="线路">
          <ActionButton v-for="(label, value) in filters" :key="value" :aria-pressed="filter === value"
            :action="() => { filter = value }">{{ label }}</ActionButton>
        </div>
        <input v-model="search" type="search" placeholder="搜索域名" aria-label="搜索域名"
          autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253">
        <ActionButton glass :disabled="loading" :action="refresh">刷新</ActionButton>
      </div>
      <p v-if="!rows.length" class="world-empty" role="status">
        {{ !sampled ? "正在读取连接…" : "暂未看到可识别的域名。请保持本页可见，在另一窗口或设备打开要检查的网站。" }}
      </p>
      <p v-else-if="!rows.some(matches)" class="world-empty" role="status">没有匹配的域名，请调整搜索词或线路。</p>
      <div v-else class="world-access-list" tabindex="0" role="region" aria-label="最近看到的连接">
        <table aria-label="按域名和线路合并的连接">
          <thead><tr><th scope="col">域名</th><th scope="col">线路</th><th scope="col">最近看到</th></tr></thead>
          <tbody>
            <tr v-for="row in rows.filter(matches)" :key="row.route + ':' + row.domain">
              <td>{{ row.domain }}</td>
              <td :class="{ 'world-accent': row.route === 'proxy' }">{{ filters[row.route] }}</td>
              <td><span class="world-access-time-label" aria-hidden="true">最近看到</span>{{ clock.format(row.seenAt) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </OsGlass>
</template>
