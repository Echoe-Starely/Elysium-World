<script setup lang="ts">
import { nativeLogo } from "../services/nativeLogo";
import { computed, onBeforeMount, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue";
import type {
  AuthSession, WorldAction, WorldConfigSource, WorldDashboard, WorldLogs, WorldProfile,
  WorldProxyMode, WorldStatus, WorldTask, WorldYamlDiagnostic, WorldYamlValidation,
} from "@elysium/os-contracts";
import { isWorldSubscriptionRefresh } from "@elysium/os-contracts";
import ApplicationFrame from "../components/ApplicationFrame.vue";
import OsGlass from "../components/OsGlass.vue";
import PageHeading from "../components/PageHeading.vue";
import ActionButton from "../components/ActionButton.vue";
import OsSelect from "../components/OsSelect.vue";
import WorldPresetEditor from "../components/WorldPresetEditor.vue";
import { buildPreset, newPreset, presetId, presetProblem, readPreset } from "../services/worldPreset";
import WorldGroupCard from "../components/WorldGroupCard.vue";
import WorldAccess from "../components/WorldAccess.vue";
import WorldConnectionDiagnostics from "../components/WorldConnectionDiagnostics.vue";
import WorldRecentDials from "../components/WorldRecentDials.vue";
import { pathEventRows } from "../services/worldPathEvents";
import { worldGateway as gateway } from "../services/worldGateway";
import { createWorldRead } from "../services/worldRead";
import { GatewayHttpError } from "../services/authGateway";
import { providerFailureMessage, providerRefreshErrorMessage, worldErrorMessage, worldGlobalModeIssueMessage } from "../services/worldErrors";
import { worldPreconnectDraft } from "../services/worldPreconnectDraft";
import { packWorldGroups } from "../services/worldLayout";
import { interfaceLocale, interfaceTimeZone } from "../services/interfacePreferences";
import { formatBytes } from "../services/storageFormat";
import { createVisiblePoller } from "../services/visiblePoller";
import { createWorldProbeScheduler } from "../services/worldProbeBatches";
import { readApplicationTab, readCollapsedWorldGroups, writeApplicationTab, writeCollapsedWorldGroups } from "../services/workspacePreferences";
const worldLogo = nativeLogo("world");

const props = defineProps<{ theme: "light" | "dark"; session?: AuthSession; preview: boolean; visible?: boolean }>();
const emit = defineEmits<{ theme: [value: "light" | "dark"]; close: []; sessionExpired: [] }>();
const tabs = [
  { value: "home", label: "主页" },
  { value: "dashboard", label: "控制面板" },
  { value: "subscriptions", label: "订阅" },
  { value: "access", label: "访问查询" },
  { value: "logs", label: "日志" },
];
const modes: { value: WorldProxyMode; label: string }[] = [
  { value: "rule", label: "规则" },
  { value: "global", label: "全局" },
  { value: "direct", label: "直连" },
];
const preconnectOptions = [{ value: "off", label: "关闭" }, { value: "on", label: "开启" }];
const restoredTab = readApplicationTab("world");
const rulesShown = ref(restoredTab === "rules");
const active = ref(rulesShown.value ? "dashboard" : restoredTab);
const access = ref<InstanceType<typeof WorldAccess>>();
const status = ref<WorldStatus>();
const profiles = ref<WorldProfile[]>([]);
const dashboard = ref<WorldDashboard>();
const localSelectionRevision = ref(0);
const selecting = reactive(new Map<string, string>());
const panelShown = computed(() => active.value === "dashboard");
const profilesReady = ref(false);
const scheduleProbe = createWorldProbeScheduler();
// A member may dial through any other selector. The public catalog does not
// expose every dialer dependency, so bind manual samples to all observed choices.
const probeContext = computed(() => JSON.stringify([
  localSelectionRevision.value, status.value?.profile, status.value?.revision,
  dashboard.value?.profile, dashboard.value?.revision, dashboard.value?.mode,
  dashboard.value?.groups.map(group => [group.name, group.now, group.selectedHops]),
]));
const groupGrid = ref<HTMLElement>();
const foldProfile = computed(() => props.preview ? "" : dashboard.value?.profile ?? status.value?.profile ?? "");
const manualFolds = reactive(new Map<string, Set<string>>());
const collapsedGroups = computed(() => manualFolds.get(foldProfile.value)
  ?? (foldProfile.value ? readCollapsedWorldGroups(foldProfile.value) : new Set<string>()));
function setGroupExpanded(group: string, expanded: boolean) {
  const profile = foldProfile.value;
  const groups = new Set(collapsedGroups.value);
  if (expanded) groups.delete(group);
  else groups.add(group);
  manualFolds.set(profile, groups);
  if (profile) writeCollapsedWorldGroups(profile, groups);
}
const logs = ref<WorldLogs>();
const logError = ref("");
const loadingLogs = ref(false);
const selectedProfile = ref("");
const loading = ref(false);
const busy = ref(false);
const error = ref("");
const pendingMode = ref<WorldProxyMode>();
const modeError = ref("");
const modeFeedback = computed(() => {
  if (modeError.value) return "无法切换到全局模式。" + modeError.value;
  const issue = status.value?.mode === "rule" && worldGlobalModeIssueMessage(status.value.globalModeIssue);
  return issue ? "全局模式未能恢复，当前使用规则模式。" + issue : "";
});
const profilesError = ref("");
const panelError = ref("");
// A background list failure says nothing about the running service or its
// rules. Surface it only where a profile is needed, including activation.
const refreshError = computed(() => {
  if (panelShown.value && panelError.value) return panelError.value;
  if (active.value === "subscriptions" || (panelShown.value && !rulesShown.value)
      || (active.value === "home" && status.value && !status.value.enabled)) return profilesError.value;
  return "";
});
const statusFailures = ref(0);
const statusAuthError = ref("");
const failureLimit = 3;
const statusWarning = computed(() => {
  if (statusAuthError.value) return statusAuthError.value;
  if (statusFailures.value < failureLimit) return "";
  return status.value
    ? "连续 3 次未能获取 World 状态。当前显示上次确认的状态，正在自动重试。"
    : "暂时无法获取 World 状态。请检查连接，页面会自动重试。";
});
const notice = ref("");
const feedback = computed(() => statusWarning.value || error.value || refreshError.value || notice.value);
const ruleFilter = ref("");
const logFilter = ref("");
const logSources = [
  { value: "world", label: "World 服务" },
  { value: "core", label: "代理内核" },
] as const;
const logKind = ref<"all" | typeof logSources[number]["value"]>("all");
const filePicker = ref<HTMLInputElement>();
const pathEvents = computed(() => pathEventRows(status.value));
const resetPaths = computed(() => new Map(pathEvents.value
  .filter(row => row.kind === "tcp-reset" && row.connectionId != null)
  .map(row => [row.connectionId!, row.route])));
const importName = ref("");
const subscriptionUrl = ref("");
const editedName = ref("");
const otherProfiles = computed(() => profiles.value.filter(item => item.name !== presetId));
const presetProfile = computed(() => profiles.value.find(item => item.name === presetId));
const preset = ref(newPreset());
// Track edits to form fields only. The stored YAML stays in memory for a safe merge.
function formSnapshot({ subscriptions, landings, preconnect }: ReturnType<typeof newPreset>) {
  return JSON.stringify({ subscriptions, landings, preconnect });
}
const originalPreset = ref(formSnapshot(preset.value));
const presetDirty = computed(() => originalPreset.value !== formSnapshot(preset.value));
const presetRevision = ref<string>();
const presetUnavailable = computed(() => !!presetProfile.value && !presetRevision.value && !presetDirty.value);
function setPreset(draft: ReturnType<typeof newPreset>, revision?: string) {
  preset.value = draft;
  originalPreset.value = formSnapshot(draft);
  presetRevision.value = revision;
}
watch(() => props.session?.csrfToken, () => {
  invalidateReads();
  cancelEditorRead();
  validation?.abort();
  logPoller.invalidate();
  logs.value = undefined;
  logError.value = "";
  editors.clear();
  setPreset(newPreset());
  importName.value = subscriptionUrl.value = "";
  editedName.value = selectedProfile.value = "";
  profiles.value = [];
  profilesReady.value = false;
  profilesError.value = panelError.value = editorError.value = "";
  error.value = notice.value = modeError.value = "";
  ruleFilter.value = logFilter.value = "";
  selecting.clear();
  status.value = undefined;
  dashboard.value = undefined;
  statusFailures.value = 0;
  statusAuthError.value = "";
  resumePolling();
  if (active.value === "logs") void logPoller.refresh();
});
const editors = reactive(new Map<string, { source: WorldConfigSource; draft: string }>());
const editorLoading = ref(false);
const editorError = ref("");
type YamlFeedback = { status: "idle" | "checking" | "valid" | "unavailable" }
  | { status: "invalid"; message: string };
const yamlFeedback = ref<YamlFeedback>({ status: "idle" });
let sourceRead: AbortController | undefined;
let validation: AbortController | undefined;
let poll: number | undefined;
let mounted = true;

const canWrite = computed(() => !props.preview
  && !!props.session?.csrfToken && props.session.capabilities.includes("network.write")
  && !!status.value && !status.value.safeMode && !statusAuthError.value && !statusFailures.value);
const canSelect = computed(() => canWrite.value && !busy.value);
const writable = computed(() => canSelect.value && !selecting.size);
const canToggle = computed(() => writable.value && (status.value?.enabled || (profilesReady.value && !profilesError.value)));
const currentProfile = computed(() => profiles.value.find(item => item.name === selectedProfile.value));
const profileOptions = computed(() => profiles.value.map(({ name }) => ({ value: name, label: name })));
const running = computed(() => status.value?.active === true);
const accessUnavailable = computed(() => {
  if (props.preview) return "预览模式下无法查看实际连接。";
  if (!props.session?.authenticated || !props.session.capabilities.includes("network.read") || statusAuthError.value) {
    return "需要网络读取权限才能查看连接。";
  }
  if (statusFailures.value) return "暂时无法确认 World 状态，正在重试。";
  if (!status.value) return "正在检查 World 状态…";
  if (status.value.safeMode) return "恢复模式下无法查看连接。";
  if (!running.value) return "请先在主页启用 World。";
  return "";
});
// An app can stay mounted while another workspace or tab is visible.
watch([active, () => props.visible, () => props.session?.username, () => props.session?.csrfToken,
  accessUnavailable, () => status.value?.diagnostics?.instance, () => status.value?.profile, () => status.value?.revision],
  () => access.value?.stop(), { flush: "sync" });

function closeWorld() {
  access.value?.stop();
  emit("close");
}
function readAccess(signal: AbortSignal) {
  return gateway.connections(signal, dashboard.value?.nodes);
}
const editedProfile = computed(() => profiles.value.find(item => item.name === editedName.value));
const editor = computed(() => editors.get(editedName.value));
const subscriptionUsage = computed(() => {
  const source = editor.value?.source;
  const info = source?.kind === "subscription" ? source.subscriptionInfo : undefined;
  if (!info) return "";
  const parts: string[] = [];
  if (info.upload !== undefined && info.download !== undefined) parts.push(`已用 ${formatBytes(info.upload + info.download)}`);
  else if (info.download !== undefined) parts.push(`下载 ${formatBytes(info.download)}`);
  else if (info.upload !== undefined) parts.push(`上传 ${formatBytes(info.upload)}`);
  if (info.total !== undefined && info.total > 0) parts.push(`总额 ${formatBytes(info.total)}`);
  if (info.expire && info.expire <= 8.64e12) {
    const date = new Date(info.expire * 1000);
    parts.push(`到期 ${date.toLocaleDateString(interfaceLocale, { timeZone: interfaceTimeZone })}（北京时间）`);
  }
  return parts.join(" · ");
});
const subscriptionsShown = computed(() => active.value === "subscriptions" && props.visible !== false);
const editorDirty = computed(() => !!editor.value && editor.value.draft !== sourceText(editor.value.source));
const editorWritable = computed(() => writable.value && profilesReady.value && !editorLoading.value && !editorError.value);
const preconnectDraft = computed(() => {
  const current = editor.value;
  return current && current.source.kind !== "subscription" ? worldPreconnectDraft(current.draft) : undefined;
});
const maxConfigBytes = 8 * 1024 * 1024;

function packGroups(grid: HTMLElement) {
  const style = getComputedStyle(grid);
  if (style.getPropertyValue("--world-group-columns").trim() !== "2" || !grid.offsetWidth) return;
  const gap = Number.parseFloat(style.getPropertyValue("--world-group-gap"));
  const cards = Array.from(grid.children) as HTMLElement[];
  const heights = cards.map(card => card.getBoundingClientRect().height);
  const layout = packWorldGroups(heights, gap);
  for (const [index, card] of cards.entries()) {
    const placement = layout.placements[index]!;
    card.style.setProperty("--world-group-top", `${placement.top}px`);
    card.dataset.column = String(placement.column);
  }
  grid.style.setProperty("--world-groups-height", `${layout.height}px`);
  grid.dataset.packed = "true";
}

watch([groupGrid, () => JSON.stringify(dashboard.value?.groups.map(group => group.name))], ([grid], _, onCleanup) => {
  if (!grid || typeof ResizeObserver === "undefined") return;
  // Measure all cards before repositioning. Source order stays stable while
  // each next card fills the currently shorter column.
  const observer = new ResizeObserver(() => packGroups(grid));
  delete grid.dataset.packed;
  for (const card of grid.children) observer.observe(card);
  onCleanup(() => observer.disconnect());
}, { flush: "post" });

const filteredRules = computed(() => {
  const query = ruleFilter.value.trim().toLowerCase();
  const rules = dashboard.value?.rules ?? [];
  return query ? rules.filter(rule => [rule.type, rule.payload, rule.proxy].join(" ").toLowerCase().includes(query)) : rules;
});
const filteredLogs = computed(() => {
  const query = logFilter.value.trim().toLowerCase();
  const timeouts = new Map(logs.value?.coreTimeouts?.map(group => [group.index, group]));
  return logSources
    .filter(source => logKind.value === "all" || logKind.value === source.value)
    .map(source => ({
      ...source,
      lines: (logs.value?.[source.value] ?? []).map((text, index) => {
        const group = source.value === "core" ? timeouts.get(index) : undefined;
        return { text, group, key: group ? `timeout/${group.protocol}/${group.source}/${group.port}` : index };
      }).filter(({ text, group }) => !query || text.toLowerCase().includes(query)
        || group?.targets.some(target => target.host.toLowerCase().includes(query))),
    }))
    .filter(source => source.lines.length);
});

function sessionError(cause: unknown) {
  if (!(cause instanceof GatewayHttpError) || ![401, 403].includes(cause.status)) return false;
  access.value?.stop();
  if (cause.status === 401 && props.visible !== false) emit("sessionExpired");
  return true;
}

function chooseCurrentProfile() {
  const current = status.value?.profile;
  if (running.value && current) selectedProfile.value = current;
  else if (!currentProfile.value) {
    selectedProfile.value = current ?? profiles.value.find(item => item.active)?.name ?? profiles.value[0]?.name ?? "";
  }
}

function matchesStatus(view: WorldDashboard, state: WorldStatus) {
  return state.active && view.active !== false
    && (view.profile === undefined || view.profile === state.profile)
    && (view.revision === undefined || state.revision === undefined || view.revision === state.revision)
    && (view.mode === undefined || view.mode === state.mode);
}

let panelUpdated = 0;
const panelRead = createWorldRead(async signal => {
  // On a restored dashboard or rules tab, start both HTTP requests together.
  // Only commit the panel once we know which profile the router is running.
  const [view] = await Promise.all([gateway.dashboard(signal), !status.value ? stateRead.refresh() : undefined]);
  return view;
}, view => {
  const state = status.value;
  if (!state?.active || selecting.size) return;
  // A switch between the two reads must not apply another profile's groups.
  if (!matchesStatus(view, state) || (!view.rules && (dashboard.value?.rules || rulesShown.value))) {
    throw new Error("World 面板状态未确认");
  }
  dashboard.value = view;
  panelUpdated = performance.now();
  panelError.value = "";
}, cause => {
  sessionError(cause);
  panelError.value = dashboard.value
    ? "面板更新失败，当前显示上次读取的内容。正在重试。"
    : "暂时无法读取面板，正在重试。";
  schedulePoll();
});

const stateRead = createWorldRead(gateway.status, state => {
  const previous = status.value;
  if (!state.active || (previous && (previous.profile !== state.profile || previous.revision !== state.revision
      || previous.mode !== state.mode))) {
    panelRead.invalidate();
    dashboard.value = undefined;
    panelError.value = "";
  }
  status.value = state;
  statusFailures.value = 0;
  statusAuthError.value = "";
  chooseCurrentProfile();
  if (panelShown.value) void refreshDashboard();
}, cause => {
  if (sessionError(cause)) statusAuthError.value = worldErrorMessage(cause);
  else statusFailures.value++;
});

const profilesRead = createWorldRead(gateway.profiles, result => {
  profiles.value = result.profiles;
  profilesReady.value = true;
  profilesError.value = "";
  if (editedName.value !== presetId && !editedProfile.value) {
    editedName.value = profiles.value.find(item => item.active)?.name ?? presetId;
  }
  chooseCurrentProfile();
}, cause => {
  profilesError.value = sessionError(cause) ? worldErrorMessage(cause)
    : profilesReady.value ? "配置列表更新失败，当前显示上次读取的列表。正在重试。"
      : "暂时无法读取配置列表，正在重试。";
  schedulePoll();
});

function refreshDashboard() {
  if (!mounted || props.preview || !running.value || selecting.size || statusAuthError.value) return;
  return panelRead.refresh();
}

// Status owns the polling clock. Profile parsing and the panel have independent
// single-flight reads so slow or failed requests never hold up the home switch.
function schedulePoll() {
  window.clearTimeout(poll);
  if (!mounted || props.preview || props.visible === false || document.hidden) return;
  const retry = statusFailures.value > 0 && statusFailures.value < failureLimit;
  const missing = !statusFailures.value && !statusAuthError.value
    && ((!profilesReady.value && profilesError.value) || (panelShown.value && panelError.value));
  poll = window.setTimeout(resumePolling, retry || missing ? 2000 : 8000);
}

function resumePolling() {
  window.clearTimeout(poll);
  if (props.visible === false || document.hidden) return;
  if (busy.value) schedulePoll();
  else void refresh();
}

let refreshVersion = 0;
function invalidateReads() {
  refreshVersion++;
  stateRead.invalidate();
  panelRead.invalidate();
  profilesRead.invalidate();
  loading.value = false;
}

async function refresh() {
  if (!mounted || props.preview) return;
  window.clearTimeout(poll);
  const version = refreshVersion;
  loading.value = true;
  const state = stateRead.refresh().finally(() => {
    if (version === refreshVersion) schedulePoll();
  });
  if (!status.value && panelShown.value) void panelRead.refresh();
  const sources = profilesRead.refresh().finally(() => {
    if (version === refreshVersion) loading.value = false;
  });
  await Promise.all([state, sources]);
}

async function waitTask(initial: WorldTask | null, onFailure?: (task: WorldTask) => void) {
  if (!initial) return { ok: true };
  let next: WorldTask | null = initial;
  while (mounted && next?.id === initial.id) {
    if (next.state === "succeeded") return { ok: true, receipt: next.receipt };
    if (next.state === "failed") {
      if (!showModeIssue(next.error)) error.value = worldErrorMessage(next.error);
      onFailure?.(next);
      return { ok: false };
    }
    await new Promise(resolve => setTimeout(resolve, 500));
    if (!mounted) break;
    next = (await gateway.task()).task;
  }
  if (mounted) error.value = "操作记录已更新，请刷新页面或查看 World 日志确认结果。";
  return { ok: false };
}

async function action(command: WorldAction, success = "") {
  if (!writable.value) return false;
  busy.value = true;
  error.value = "";
  notice.value = "正在处理…";
  try {
    const response = await gateway.action(command, props.session?.csrfToken ?? "");
    const { ok } = await waitTask(response.task);
    notice.value = ok ? success : "";
    invalidateReads();
    await refresh();
    return ok;
  } catch (cause) {
    notice.value = "";
    if (!showModeIssue(cause)) error.value = worldErrorMessage(cause);
    return false;
  } finally {
    busy.value = false;
  }
}

async function toggle() {
  if (!canToggle.value) return;
  // The live heading and switch both come from the next confirmed read.
  // A task receipt alone must not announce a change while that read is pending.
  if (status.value?.enabled) await action({ action: "disable" });
  else if (currentProfile.value) await action({ action: "activate", profile: selectedProfile.value, revision: currentProfile.value.revision });
  else error.value = "请先导入一个 YAML 配置。";
}

async function selectProfile(name: string) {
  if (running.value && name !== status.value?.profile) {
    const profile = profiles.value.find(item => item.name === name);
    if (profile) await action({ action: "activate", profile: name, revision: profile.revision }, "已切换配置");
  } else {
    selectedProfile.value = name;
    if (active.value === "dashboard") await refresh();
  }
}

function showModeIssue(error: unknown): boolean {
  if (pendingMode.value !== "global") return false;
  modeError.value = worldGlobalModeIssueMessage(error);
  return !!modeError.value;
}
async function changeMode(mode: WorldProxyMode) {
  if (!writable.value || mode === status.value?.mode) return;
  modeError.value = "";
  pendingMode.value = mode;
  try { await action({ action: "mode", mode }, "已切换代理模式"); }
  finally { pendingMode.value = undefined; }
}

async function selectNode(group: string, target: string) {
  const current = dashboard.value?.groups.find(item => item.name === group);
  if (!current || current.now === target || !canSelect.value || selecting.has(group)) return;
  selecting.set(group, target);
  panelRead.invalidate();
  error.value = "";
  notice.value = "";
  try {
    const view = dashboard.value;
    const { receipt } = await gateway.select(group, target, props.session?.csrfToken ?? "");
    if (mounted && view && view === dashboard.value && view.profile === receipt.active) {
      localSelectionRevision.value++;
      for (const item of view.groups) {
        if (item.name === group) item.now = item.selected = receipt.member;
        // Any selector can be an upstream dependency. Refill paths from the core.
        delete item.selectedHops;
      }
      notice.value = "已切换策略组节点";
    }
  } catch (cause) {
    if (mounted) {
      error.value = worldErrorMessage(cause);
      if (cause instanceof GatewayHttpError && cause.status === 401) emit("sessionExpired");
    }
  } finally {
    selecting.delete(group);
    if (mounted && !selecting.size) void refreshDashboard();
  }
}

function pickFile() {
  filePicker.value?.click();
}

async function writeSource(
  submit: (token: string) => Promise<{ task: WorldTask | null } | undefined>,
  progress: string, success: string | ((receipt?: WorldTask["receipt"]) => string), onFailure?: (task: WorldTask) => void,
) {
  if (!writable.value) return false;
  busy.value = true;
  error.value = "";
  notice.value = progress;
  try {
    const response = await submit(props.session?.csrfToken ?? "");
    if (!response) { notice.value = ""; return false; }
    const result = await waitTask(response.task, onFailure);
    notice.value = result.ok ? (typeof success === "string" ? success : success(result.receipt)) : "";
    if (result.ok) {
      invalidateReads();
      await refresh();
    }
    return result.ok;
  } catch (cause) {
    notice.value = "";
    error.value = worldErrorMessage(cause);
    return false;
  } finally {
    busy.value = false;
  }
}

function newProfileName(fallback: string) {
  notice.value = "";
  const name = importName.value.trim() || fallback;
  if (!/^[a-z0-9_-][a-z0-9._-]{0,63}$/i.test(name)) {
    error.value = "配置名称支持 1 到 64 个英文字母、数字、点、下划线和短横线。";
  } else if (name === presetId || profiles.value.some(profile => profile.name === name)) {
    error.value = "同名配置已存在，请从配置列表打开编辑，或使用其他名称。";
  } else return name;
}

function imported(name: string) {
  if (!running.value) selectedProfile.value = name;
  editedName.value = name;
  importName.value = "";
}

async function importFile(file: File) {
  if (!writable.value) return;
  if (!file.size || file.size > maxConfigBytes || !/\.(yaml|yml|json)$/i.test(file.name)) {
    notice.value = "";
    error.value = "请选择 8 MB 以内的 YAML 或 JSON 文件。";
    return;
  }
  const fallback = file.name.replace(/\.[^.]+$/, "").replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 64) || "profile";
  const name = newProfileName(fallback);
  if (name && await writeSource(token => gateway.importFile(name, file, token), "正在导入配置…", "配置已导入")) imported(name);
}

function subscriptionAddress(text: string) {
  const address = text.trim();
  try {
    const url = new URL(address);
    if (/^https?:\/\//i.test(address) && ["https:", "http:"].includes(url.protocol)) return address;
  } catch { /* An incomplete URL is reported alongside the form. */ }
  notice.value = "";
  error.value = "请输入完整的 HTTP 或 HTTPS 订阅地址。";
}

async function importSubscription() {
  if (!writable.value) return;
  const name = newProfileName("subscription");
  const address = name && subscriptionAddress(subscriptionUrl.value);
  if (name && address && await writeSource(token => gateway.saveSubscription(name, address, token),
    "正在添加订阅…", receipt => receipt?.refresh ? `订阅已添加。${refreshSummary(receipt, true)}` : "订阅已添加")) {
    imported(name);
    subscriptionUrl.value = "";
  }
}

function fileChanged(event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (file) void importFile(file);
}

function sourceText(source: WorldConfigSource) {
  return source.kind === "subscription" ? source.url ?? "" : source.content;
}

function cancelEditorRead() {
  sourceRead?.abort();
  sourceRead = undefined;
  editorLoading.value = false;
}

async function refreshSubscriptions() {
  const before = editedProfile.value;
  await refresh();
  if (before && !profilesError.value && before.name === editedName.value
      && before.revision === editedProfile.value?.revision) await loadEditor("check");
}

async function loadEditor(mode: "ensure" | "check" | "rebase" | "reset" = "ensure") {
  const resetDraft = mode === "reset";
  const useLatestRevision = mode === "rebase" || resetDraft;
  const name = editedName.value;
  const token = props.session?.csrfToken;
  if (!name || !token || props.preview || !subscriptionsShown.value || !profilesReady.value) return;
  const expected = editedProfile.value?.revision;
  const current = editors.get(name);
  const isPreset = name === presetId;
  if (!useLatestRevision) {
    if (sourceRead) return;
    const revision = isPreset ? presetRevision.value : current?.source.revision;
    if (mode === "ensure" && revision && expected === revision && !editorError.value) return;
    if (isPreset && presetDirty.value && revision !== expected) {
      editorError.value = "预设已在其他页面更改。草稿已保留，请重新读取后再编辑。";
      return;
    }
  }
  cancelEditorRead();
  editorError.value = "";
  if (name === presetId && !presetProfile.value) {
    if (resetDraft || !presetDirty.value) setPreset(newPreset());
    editors.delete(name);
    return;
  }
  if (!expected) return;
  const controller = new AbortController();
  sourceRead = controller;
  editorLoading.value = true;
  try {
    const source = await gateway.source(name, token, controller.signal);
    if (controller.signal.aborted || name !== editedName.value || token !== props.session?.csrfToken) return;
    if (source.source !== name || (!useLatestRevision && source.revision !== expected)) {
      editorError.value = "配置版本已变化，请刷新配置列表。";
      return;
    }
    // The reserved profile never enters the general YAML/subscription editor.
    if (name === presetId) {
      const parsed = source.kind === "subscription" ? undefined : readPreset(source.content);
      if (presetDirty.value && !resetDraft) {
        if (!parsed || presetRevision.value !== source.revision || preset.value.source !== parsed.source) {
          editorError.value = "预设已在其他页面更改。草稿已保留，请重新读取后再编辑。";
        }
        return;
      }
      if (parsed) setPreset(parsed, source.revision);
      else {
        setPreset(newPreset());
        editorError.value = "暂时无法读取预设中的订阅和落地。原配置已保留，编辑已暂停。";
      }
      return;
    }
    if (!resetDraft && current && current.draft !== sourceText(current.source)) {
      if ((source.kind === "subscription") !== (current.source.kind === "subscription")) {
        editorError.value = "来源类型已变化，草稿已保留。请先复制草稿，再还原到最新配置。";
        return;
      }
      if (!useLatestRevision && (current.source.revision !== source.revision || sourceText(current.source) !== sourceText(source))) {
        editorError.value = "配置已被其他操作更新。重新读取最新版本后可保留草稿继续编辑。";
        return;
      }
      editors.set(name, { source, draft: current.draft });
    } else {
      editors.set(name, { source, draft: sourceText(source) });
    }
  } catch (cause) {
    if (!controller.signal.aborted) {
      sessionError(cause);
      editorError.value = worldErrorMessage(cause);
    }
  } finally {
    if (sourceRead === controller) {
      sourceRead = undefined;
      editorLoading.value = false;
    }
  }
}

// Leaving a menu does not invalidate its editor or an in-flight read. A change
// of source, revision or session does. Keep drafts in this component only.
watch([editedName, () => editedProfile.value?.revision, subscriptionsShown, profilesReady, busy],
  ([name, revision, shown, ready], [previous, oldRevision]) => {
    if (name !== previous || revision !== oldRevision) {
      cancelEditorRead();
      editorError.value = "";
    }
    if (name !== previous) {
      const last = editors.get(previous);
      if (last && last.draft === sourceText(last.source)) editors.delete(previous);
    }
    // A deliberate profile selection rechecks the source: older OS migrations
    // can add routing rules without bumping the stored revision.
    if (shown && ready && !busy.value) void loadEditor(name !== previous ? "check" : "ensure");
  });

function syntaxHint(result: WorldYamlDiagnostic) {
  const position = result.line ? `第 ${result.line} 行${result.column ? `，第 ${result.column} 列` : ""}` : "";
  return `YAML 语法有误${position ? `（${position}）` : ""}。请检查缩进和标点。`;
}

function yamlBlob(text: string) {
  return new Blob([text], { type: "application/yaml" });
}

function yamlProblem(text: string, blob: Blob) {
  if (!text.trim()) return "请输入 YAML 配置。";
  if (blob.size > maxConfigBytes) return "配置不能超过 8 MB。";
  return "";
}

function changePreconnect(value: string, setting: ReturnType<typeof worldPreconnectDraft>) {
  const current = editor.value;
  if (!editorWritable.value || !current || !setting || !preconnectOptions.some(option => option.value === value)) return;
  const enabled = value === "on";
  if (enabled !== setting.enabled) current.draft = setting.change(enabled);
}

function showValidation(result: WorldYamlValidation) {
  yamlFeedback.value = result.valid ? { status: "valid" } : { status: "invalid", message: syntaxHint(result) };
}

watch([editedName, subscriptionsShown, canWrite, () => editor.value?.draft], (_value, _old, onCleanup) => {
  yamlFeedback.value = { status: "idle" };
  const current = editor.value;
  const token = props.session?.csrfToken;
  if (!current || current.source.kind === "subscription" || !subscriptionsShown.value || !canWrite.value || !token || !editorDirty.value) return;
  const text = current.draft;
  const controller = new AbortController();
  validation = controller;
  yamlFeedback.value = { status: "checking" };
  const timer = window.setTimeout(async () => {
    if (controller.signal.aborted) return;
    const blob = yamlBlob(text);
    const problem = yamlProblem(text, blob);
    if (problem) { yamlFeedback.value = { status: "invalid", message: problem }; return; }
    try {
      const result = await gateway.validateYaml(blob, token, controller.signal);
      if (!controller.signal.aborted) showValidation(result);
    } catch {
      if (!controller.signal.aborted) yamlFeedback.value = { status: "unavailable" };
    }
  }, 350);
  onCleanup(() => { window.clearTimeout(timer); controller.abort(); });
});

async function saveEditor() {
  const current = editor.value;
  if (!editorWritable.value || !current || !editedProfile.value) return;
  const { source, draft } = current;
  const name = editedName.value;
  if (source.kind === "subscription") {
    const address = subscriptionAddress(draft);
    if (!address || !await writeSource(
      token => editorDirty.value ? gateway.saveSubscription(name, address, token, source.revision)
        : gateway.refreshSource(name, source.revision, "subscription", token),
      "正在检查订阅和远程节点列表…", receipt => refreshSummary(receipt, true),
    )) return;
  } else {
    if (!editorDirty.value) return;
    validation?.abort();
    const blob = yamlBlob(draft);
    const problem = yamlProblem(draft, blob);
    if (problem) { yamlFeedback.value = { status: "invalid", message: problem }; return; }
    const ok = await writeSource(async token => {
      const result = await gateway.validateYaml(blob, token);
      if (name === editedName.value) showValidation(result);
      if (result.valid) return gateway.importFile(name, blob, token, source.revision);
    }, "正在检查并保存配置…", "配置已保存", task => {
      if (name === editedName.value && (task.error === "world_invalid_yaml" || task.diagnostic)) {
        yamlFeedback.value = { status: "invalid", message: syntaxHint(task.diagnostic ?? {}) };
      }
    });
    if (!ok) return;
  }
  if (name === editedName.value && subscriptionsShown.value) await loadEditor('reset');
  else editors.delete(name);
}

function refreshSummary(receipt: WorldTask["receipt"], subscription: boolean) {
  const result = receipt?.refresh;
  if (!isWorldSubscriptionRefresh(result)) return subscription ? "订阅更新操作已完成" : "节点列表检查已完成";
  const { sourceChanged, sourceError, providersChecked, providersFailed } = result;
  const parts: string[] = [];
  if (subscription) parts.push(sourceError ? worldErrorMessage(sourceError)
    : sourceChanged ? "主订阅已更新" : "主订阅无变化");
  if (result.subscriptionInfoChanged) parts.push("流量或到期信息已更新");
  if (providersChecked > 0) {
    parts.push(`已检查 ${providersChecked} 个远程节点列表`);
  }
  if (providersFailed.length) {
    const names = providersFailed.map(name => {
      const reason = providerFailureMessage(result.providerErrors?.[name]);
      return reason ? `${name}（${reason}）` : name;
    });
    parts.push(`更新失败的列表：${names.join("、")}`);
  }
  if (result.refreshError) parts.push(providerRefreshErrorMessage(result.refreshError));
  else if (result.providersChanged) parts.push("已应用有变化的节点列表");
  else if (providersChecked && !providersFailed.length && result.providersChanged === false) parts.push("节点列表无变化");
  if (!parts.length) parts.push("此配置没有远程节点列表");
  if (result.checkedAt && result.checkedAt <= 8.64e12) {
    const time = new Date(result.checkedAt * 1000).toLocaleTimeString(interfaceLocale, { timeZone: interfaceTimeZone, hour12: false });
    parts.push(`检查时间 ${time}（北京时间）`);
  }
  return parts.join("。");
}

async function savePreset() {
  if (editedName.value !== presetId || !editorWritable.value || presetUnavailable.value || presetProblem(preset.value)) return;
  const revision = presetRevision.value;
  if (revision !== presetProfile.value?.revision) {
    editorError.value = "预设已更改，请重新读取后再编辑。";
    return;
  }
  const sessionToken = props.session?.csrfToken;
  const summary = (receipt?: WorldTask["receipt"]) => {
    const info = receipt?.refresh;
    if (!isWorldSubscriptionRefresh(info)) return "未收到节点更新结果，请检查节点列表。";
    const message = refreshSummary(receipt, false);
    if (info.providersFailed.length || info.refreshError) return message;
    return presetProfile.value?.active ? message : message + "。启用配置后可在控制面板选择节点。";
  };
  if (!presetDirty.value && revision) {
    await writeSource(async token => {
      const response = await gateway.refreshSource(presetId, revision, "yaml", token);
      if (mounted && response.task) notice.value = "World 正在后台更新节点，可以关闭页面。";
      return response;
    }, "正在提交更新请求…", summary);
    return;
  }

  let text: string;
  try { text = buildPreset(preset.value); }
  catch { error.value = "无法完整保留原配置，未保存本次修改。"; return; }
  const normalized = readPreset(text);
  if (!normalized) { error.value = "无法完整回读预设，请检查订阅和落地信息。"; return; }
  const blob = yamlBlob(text);
  const problem = yamlProblem(text, blob);
  if (problem) { error.value = problem; return; }
  // Submit the complete operation before polling. No follow-up write depends
  // on the page, its dashboard snapshot or the lifetime of this component.
  let savedRevision: string | undefined;
  const saved = await writeSource(async token => {
    const response = await gateway.savePreset(presetId, blob, token, revision);
    if (mounted && response.task) notice.value = "World 正在后台保存预设并更新节点，可以关闭页面。";
    return response;
  }, "正在提交预设…", receipt => {
    if (receipt?.source === presetId && typeof receipt.revision === "string") savedRevision = receipt.revision;
    return "预设已保存。" + summary(receipt);
  });
  if (!saved || !mounted || sessionToken !== props.session?.csrfToken) return;
  if (!savedRevision) {
    editorError.value = "预设已保存，未收到版本号。请重新读取后再编辑。";
    return;
  }
  setPreset(normalized, savedRevision);
  if (editedName.value === presetId) editorError.value = "";
  if (!running.value) selectedProfile.value = presetId;
}

async function refreshNodeLists() {
  const source = editor.value?.source;
  if (!editorWritable.value || !source || source.kind === "subscription") return;
  await writeSource(token => gateway.refreshSource(source.source, source.revision, "yaml", token),
    "正在检查远程节点列表…", receipt => refreshSummary(receipt, false));
}

function chooseEditor(name: string) {
  if (name !== editedName.value) {
    error.value = "";
    notice.value = "";
    editedName.value = name;
  }
}

function activateEditedProfile() {
  const profile = editedProfile.value;
  if (profile && !profile.active) return action({ action: "activate", profile: profile.name, revision: profile.revision }, "已切换配置");
}

const logPoller = createVisiblePoller({
  intervalMs: 8000,
  enabled: () => active.value === "logs" && !props.preview && props.visible !== false && !document.hidden,
  async read() {
    loadingLogs.value = true;
    try {
      return await gateway.logs();
    } finally {
      loadingLogs.value = false;
    }
  },
  accept(value) {
    logs.value = value;
    logError.value = "";
  },
  failed(cause) {
    if (cause instanceof GatewayHttpError && [401, 403].includes(cause.status)) {
      access.value?.stop();
      logError.value = worldErrorMessage(cause);
      if (cause.status === 401) emit("sessionExpired");
    } else {
      logError.value = "暂时无法读取日志，请重试。";
    }
  },
});

async function refreshLogsAndCounters() {
  await Promise.all([logPoller.refresh(), refresh()]);
}

function toggleRules() {
  rulesShown.value = !rulesShown.value;
  writeApplicationTab("world", rulesShown.value ? "rules" : "dashboard");
  if (rulesShown.value && !dashboard.value?.rules) void refreshDashboard();
}

watch(active, value => {
  rulesShown.value = false;
  if (value !== "access") writeApplicationTab("world", value);
  if (panelShown.value && (!dashboard.value || panelError.value || performance.now() - panelUpdated > 8000)) void refreshDashboard();
  if (value === "logs") void logPoller.refresh();
});
watch(() => props.visible, value => {
  resumePolling();
  if (value && active.value === "logs") void logPoller.refresh();
});
onBeforeMount(resumePolling);
onMounted(() => {
  document.addEventListener("visibilitychange", resumePolling);
  logPoller.start();
  if (active.value === "logs") void logPoller.refresh();
});
onBeforeUnmount(() => {
  mounted = false;
  invalidateReads();
  cancelEditorRead();
  validation?.abort();
  logPoller.stop();
  document.removeEventListener("visibilitychange", resumePolling);
  window.clearTimeout(poll);
});
</script>

<template>
  <div class="world-view world-view--native">
    <ApplicationFrame name="Elysium World" :logo="worldLogo" :theme="theme" v-model="active"
      :tabs="tabs" @theme="emit('theme', $event)" @close="closeWorld">
      <template #home>
        <PageHeading><h1>World</h1></PageHeading>
        <p v-if="feedback" class="world-feedback" role="status">{{ feedback }}</p>
        <div class="world-layout world-layout--standard">
          <OsGlass class="card world-home-card">
            <div class="world-run-state" :aria-busy="!status || statusFailures > 0 || busy || undefined">
              <img class="world-power-logo" :src="worldLogo[theme]" alt="" draggable="false">
              <div><strong aria-live="polite">{{ !status ? (statusWarning ? "状态未知" : "正在检查") : status.safeMode ? "恢复模式" : running ? "运行中" : status.enabled ? "已启用，内核未运行" : "已关闭" }}</strong>
                <small>{{ status?.profile || (status ? "没有已启用的配置" : "—") }}</small></div>
              <ActionButton v-if="status" plain class="world-switch" role="switch" aria-label="启用 World"
                :aria-checked="status.enabled"
                :disabled="!canToggle" :action="toggle"><span></span></ActionButton>
            </div>
            <div class="world-outlet"><dl><dt>当前配置</dt><dd>{{ status?.profile || "—" }}</dd></dl>
              <span v-if="status" class="world-chip" :data-status="running ? 'ready' : 'diagnostic'">{{ running ? "内核就绪" : "未启动" }}</span></div>
          </OsGlass>
          <OsGlass class="card world-home-card">
            <h2>代理模式</h2>
            <p id="world-mode-feedback" class="world-mode-feedback" role="status">{{ modeFeedback }}</p>
            <div class="world-modes" role="group" aria-label="代理模式" :aria-busy="!status || statusFailures > 0 || undefined">
              <button v-for="mode in modes" :key="mode.value" class="world-tile world-choice" type="button"
                :aria-pressed="running && status?.mode === mode.value" :aria-describedby="mode.value === 'global' && modeFeedback ? 'world-mode-feedback' : undefined"
                :aria-busy="pendingMode === mode.value || undefined" :aria-disabled="!writable || undefined"
                :disabled="!canWrite || !running" @click="changeMode(mode.value)">
                <strong>{{ mode.label }}</strong><span class="world-choice-dot" aria-hidden="true"></span>
              </button>
            </div>
          </OsGlass>
        </div>
      </template>

      <template #dashboard>
        <PageHeading class="world-dashboard-heading"><h1>{{ rulesShown ? "规则" : "控制面板" }}</h1>
          <ActionButton glass :action="toggleRules">{{ rulesShown ? "返回控制面板" : "规则" }}</ActionButton>
          <OsSelect v-if="!rulesShown && profilesReady" label="当前配置" :model-value="selectedProfile" :options="profileOptions"
            :disabled="busy || !profiles.length || !!profilesError || (running && !writable)" @update:model-value="selectProfile" />
          <small v-if="!rulesShown && running && dashboard">测速向 gstatic 发送两次 HTTPS 小请求。首次包含建连，复用在同一条连接上测量。“历史”保留之前线路的结果。</small>
        </PageHeading>
        <div v-show="!rulesShown">
          <p v-if="feedback" class="world-feedback" role="status">{{ feedback }}</p>
          <OsGlass v-if="status && !running" class="card world-empty-state">
            <h2>代理内核未启动</h2>
            <p>{{ status.enabled ? "请查看 World 日志。需要恢复普通上网时，可在 World 主页关闭总开关。" : "先在订阅页导入配置，再启用。" }}</p>
          </OsGlass>
          <p v-else-if="!dashboard && !feedback" class="world-feedback" role="status">正在读取策略组…</p>
          <p v-else-if="dashboard && !dashboard.groups.length" class="world-feedback" role="status">当前配置没有策略组。</p>
          <div v-else-if="dashboard" ref="groupGrid" class="world-native-dashboard">
            <div v-for="group in dashboard.groups" :key="group.name" class="world-group-slot">
              <WorldGroupCard :key="JSON.stringify([dashboard.profile, dashboard.revision])" :group="group" :probe-context="probeContext" :schedule-probe="scheduleProbe" :writable="canSelect" :probes-paused="!writable" :pending-selection="selecting.get(group.name)"
                :expanded="!collapsedGroups.has(group.name)" @update:expanded="setGroupExpanded(group.name, $event)"
                :token="session?.csrfToken ?? undefined" :select="selectNode" />
            </div>
          </div>
          <WorldRecentDials v-if="running && status?.diagnostics?.recentDials"
            :key="status.diagnostics.instance" :dials="status.diagnostics.recentDials" :reset-paths="resetPaths" />
        </div>
        <template v-if="rulesShown">
          <p v-if="statusWarning || error || refreshError" class="world-feedback" role="status">{{ statusWarning || error || refreshError }}</p>
          <OsGlass class="card world-rule-panel" :aria-busy="!dashboard?.rules && (!status || running) && !refreshError && !statusWarning || undefined">
            <div class="world-card-title"><div><h2>当前配置规则</h2>
              <small v-if="dashboard?.rules">{{ dashboard.rules.length }} 条来自 World 原生内核</small>
              <small v-else-if="status && !running">代理内核未启动</small>
              <small v-else-if="!statusWarning && !refreshError" role="status">正在读取规则…</small></div>
              <input v-model="ruleFilter" class="world-rule-search" placeholder="搜索规则" aria-label="搜索规则"></div>
            <div v-if="dashboard?.rules" class="world-rule-table">
              <div v-for="(rule, index) in filteredRules" :key="index" class="world-rule-row">
                <span class="world-chip">{{ rule.type }}</span><code>{{ rule.payload }}</code><strong>{{ rule.proxy }}</strong>
              </div>
              <p v-if="!filteredRules.length" class="world-empty">{{ dashboard.rules.length ? "没有匹配的规则。" : "当前没有可显示的规则。" }}</p>
            </div>
            <div v-if="dashboard?.ruleProviders?.length" class="world-provider-section"><h3>规则集</h3>
              <div class="world-provider-list"><span v-for="item in dashboard?.ruleProviders" :key="item.name" class="world-chip"
                :data-status="item.status === 'ready' ? 'ready' : 'pending'">{{ item.name }} · {{ item.ruleCount ? item.ruleCount + " 条规则" : "尚未载入规则" }}</span></div></div>
          </OsGlass>
        </template>
      </template>

      <template #access>
        <WorldAccess v-if="active === 'access' && visible !== false" ref="access" :read-access="readAccess"
          :unavailable="accessUnavailable" :expires-at="session?.expiresAt" @session-expired="emit('sessionExpired')" />
      </template>

      <template #subscriptions>
        <PageHeading><h1>订阅</h1></PageHeading>
        <p v-if="feedback" class="world-feedback" role="status">{{ feedback }}</p>
        <div class="world-layout world-layout--subscriptions">
          <OsGlass class="card world-subscription-list">
            <div class="world-card-title"><div><h2>配置列表</h2><small v-if="profilesReady">{{ otherProfiles.length + 1 }} 个配置</small></div>
              <ActionButton glass :disabled="loading || busy" :action="refreshSubscriptions">刷新</ActionButton></div>
            <div v-if="profilesReady" class="world-source-items">
              <ActionButton plain class="world-tile world-source-item" :aria-pressed="editedName === presetId"
                :disabled="busy" :action="() => chooseEditor(presetId)">
                <strong>Elysium.yaml</strong>
                <span class="world-chip" :data-status="presetProfile?.active ? 'ready' : undefined">{{ presetProfile?.active ? "预设 · 当前使用" : "预设" }}</span>
              </ActionButton>
              <ActionButton v-for="item in otherProfiles" :key="item.name" plain class="world-tile world-source-item"
                :aria-pressed="item.name === editedName" :aria-label="'编辑 ' + item.name" :disabled="busy"
                :action="() => chooseEditor(item.name)">
                <strong>{{ item.name }}</strong>
                <span v-if="item.active" class="world-chip" data-status="ready">当前使用</span>
                <span v-else-if="item.status === 'pending' || item.status === 'error'" class="world-chip" :data-status="item.status">
                  {{ item.status === 'pending' ? '待更新' : '更新失败' }}
                </span>
              </ActionButton>
            </div>
          </OsGlass>

          <OsGlass class="card world-source-detail" :aria-busy="(!profilesReady && !profilesError) || editorLoading">
            <p v-if="!profilesReady" class="world-editor-status" role="status">{{ profilesError ? "请刷新配置列表。" : "正在读取配置列表…" }}</p>
            <template v-else-if="editedName === presetId">
              <p v-if="editorLoading && presetUnavailable" class="world-editor-status" role="status">正在读取预设…</p>
              <template v-if="editorError">
                <p class="world-editor-status world-editor-error" role="alert">{{ editorError }}</p>
                <ActionButton :action="() => loadEditor('reset')" :disabled="busy || editorLoading">{{ presetDirty ? "重新读取并放弃草稿" : "重新读取" }}</ActionButton>
              </template>
              <WorldPresetEditor :draft="preset" :unavailable="presetUnavailable" :disabled="!editorWritable || presetUnavailable" :dirty="presetDirty"
                :saved="!!presetRevision" :active="!!presetProfile?.active" :save="savePreset"
                :activate="activateEditedProfile" :reset="() => loadEditor('reset')" />
            </template>
            <template v-else-if="editedProfile">
              <div class="world-card-title world-source-heading">
                <div><h2>{{ editedProfile.name }}</h2>
                  <small>{{ editedProfile.kind === 'subscription' ? '订阅链接' : 'YAML' }} · {{ editedProfile.nodes }} 个内置节点 · {{ editedProfile.groups }} 个策略组</small></div>
                <ActionButton glass :disabled="!writable || editedProfile.active"
                  :action="activateEditedProfile">
                  {{ editedProfile.active ? "当前使用" : "启用配置" }}
                </ActionButton>
              </div>
              <p v-if="editorLoading && !editor" class="world-editor-status" role="status">正在读取配置…</p>
              <p v-if="editorError" class="world-editor-status world-editor-error" role="alert">{{ editorError }}</p>
              <template v-if="editor">
                <p v-if="subscriptionUsage" class="world-editor-status">{{ subscriptionUsage }}</p>
                <label v-if="editor.source.kind === 'subscription'" class="world-subscription-label">订阅地址
                  <input v-model="editor.draft" type="url" autocomplete="off" spellcheck="false" :readonly="!writable || editorLoading" placeholder="https://">
                </label>
                <template v-else>
                  <div class="world-subscription-label">
                    <OsSelect v-if="preconnectDraft" label="落地预连接"
                      :model-value="preconnectDraft.enabled ? 'on' : 'off'" :options="preconnectOptions"
                      :disabled="!editorWritable" @update:model-value="value => changePreconnect(value, preconnectDraft)" />
                    <p v-if="preconnectDraft" class="world-editor-status">开启并保存后，World 会通过 Trojan、Hysteria2 或 AnyTLS 前置提前连接 HTTP 或 SOCKS5 落地节点。</p>
                    <p v-else class="world-editor-status">可在配置顶层手动设置 <code>elysium-socks5-preconnect</code>。</p>
                  </div>
                  <label class="world-subscription-label">YAML 配置
                    <textarea v-model="editor.draft" class="world-yaml-editor" spellcheck="false" aria-describedby="world-yaml-status"
                      :readonly="!writable || editorLoading" :aria-invalid="yamlFeedback.status === 'invalid'"></textarea>
                  </label>
                  <p id="world-yaml-status" class="world-editor-status" :class="{ 'world-editor-error': yamlFeedback.status === 'invalid' }" role="status">
                    {{ yamlFeedback.status === 'checking' ? '正在检查 YAML 语法…' : yamlFeedback.status === 'valid' ? 'YAML 语法检查通过'
                      : yamlFeedback.status === 'invalid' ? yamlFeedback.message : yamlFeedback.status === 'unavailable' ? '暂时无法检查语法，保存时可重试。'
                      : '保存时会检查 YAML 语法。' }}
                  </p>
                  <p v-if="editorDirty" class="world-editor-status">更新节点列表使用已保存的配置。要使用草稿中的节点来源，请先保存配置。</p>
                </template>
              </template>
              <div class="world-editor-actions">
                <ActionButton v-if="editor" class="world-primary" :action="saveEditor"
                  :disabled="!editorWritable || (editor.source.kind === 'subscription' ? !editor.draft.trim() : !editorDirty || !editor.draft.trim())">
                  {{ editor.source.kind === 'subscription' ? editorDirty ? '保存并更新' : '更新订阅' : '保存配置' }}
                </ActionButton>
                <ActionButton v-if="editor && editor.source.kind !== 'subscription'"
                  :action="refreshNodeLists" :disabled="!editorWritable">更新节点列表</ActionButton>
                <ActionButton v-if="editorError || editor" :action="() => loadEditor('rebase')" :disabled="busy || editorLoading || !session?.csrfToken">重新读取</ActionButton>
                <ActionButton v-if="editorDirty" :action="() => loadEditor('reset')" :disabled="busy || editorLoading || !session?.csrfToken">还原草稿</ActionButton>
              </div>
            </template>
            <template v-else>
              <h2>配置详情</h2>
              <p class="world-empty">导入配置后可在这里查看和编辑。</p>
            </template>
          </OsGlass>

          <OsGlass class="card world-add-source">
            <h2>导入配置</h2>
            <label class="world-subscription-label">配置名称<input v-model="importName" :readonly="busy" placeholder="例如 home"></label>
            <label class="world-subscription-label">节点订阅地址
              <input v-model="subscriptionUrl" type="url" autocomplete="off" spellcheck="false" :readonly="busy" placeholder="https://">
            </label>
            <input ref="filePicker" type="file" accept=".yaml,.yml,.json" hidden @change="fileChanged">
            <div class="world-editor-actions">
              <ActionButton class="world-primary" :disabled="!writable || !profilesReady || !subscriptionUrl.trim()" :action="importSubscription">添加节点订阅</ActionButton>
              <ActionButton glass :disabled="!writable || !profilesReady" :action="pickFile">选择 YAML 文件</ActionButton>
            </div>
          </OsGlass>
        </div>
      </template>

      <template #logs>
        <PageHeading><h1>日志</h1></PageHeading>
        <OsGlass class="card world-logs">
          <div class="world-log-controls">
            <div class="world-log-kinds" role="group" aria-label="日志来源">
              <ActionButton :aria-pressed="logKind === 'all'" :action="() => { logKind = 'all' }">全部</ActionButton>
              <ActionButton v-for="source in logSources" :key="source.value" :aria-pressed="logKind === source.value"
                :action="() => { logKind = source.value }">{{ source.label }}</ActionButton>
            </div>
            <input v-model="logFilter" type="search" placeholder="筛选日志" aria-label="筛选日志">
            <ActionButton glass :disabled="loadingLogs || preview" :action="refreshLogsAndCounters">刷新日志</ActionButton>
          </div>
          <WorldConnectionDiagnostics v-if="logKind !== 'world' && status?.diagnostics" :diagnostics="status.diagnostics"
            :events="pathEvents" />
          <p v-else-if="logKind !== 'world' && status?.active" class="world-empty">当前内核未提供建连统计。</p>
          <details v-if="logKind !== 'world' && logs?.policyRejects?.length" class="world-log-policy">
            <summary>日志中的策略拒绝</summary>
            <ul><li v-for="row in logs.policyRejects" :key="row.ingress">
              {{ { socks:'本地代理', transparentTcp:'透明 TCP', transparentUdp:'透明 UDP' }[row.ingress] }} · {{ row.count }} 次
              <small>{{ row.firstSeen }} – {{ row.lastSeen }}</small>
            </li></ul>
          </details>
          <p v-if="logError" class="world-feedback" role="status">{{ logError }}</p>
          <div v-if="filteredLogs.length" class="world-log-lines" tabindex="0" aria-label="日志记录">
            <section v-for="source in filteredLogs" :key="source.value">
              <h2 v-if="logKind === 'all'">{{ source.label }}</h2>
              <ol>
                <li v-for="line in source.lines" :key="line.key">
                  <details v-if="line.group" class="world-log-timeout">
                    <summary><code>{{ line.text }}</code></summary>
                    <ul aria-label="超时目标">
                      <li v-for="target in line.group.targets" :key="target.host">
                        <code>{{ target.host }}</code><span>{{ target.count }} 次</span>
                      </li>
                    </ul>
                  </details>
                  <code v-else>{{ line.text }}</code>
                </li>
              </ol>
            </section>
          </div>
          <p v-else-if="!logError && (logFilter.trim() || logKind === 'world' || !logs?.policyRejects?.length)" class="world-empty" role="status">{{ preview ? "日志由实际设备提供。"
            : !logs ? "正在读取日志…" : logFilter.trim() ? "没有匹配的日志。" : "暂无日志记录。" }}</p>
        </OsGlass>
      </template>
    </ApplicationFrame>
  </div>
</template>

<style src="../styles/world.css"></style>
