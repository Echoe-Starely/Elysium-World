<script setup lang="ts">
import { computed, nextTick, ref } from "vue";
import ActionButton from "../components/ActionButton.vue";
import OsSelect from "../components/OsSelect.vue";
import { maxSubscriptions, newLanding, presetProblem, type Preset } from "../services/worldPreset";

const props = defineProps<{
  draft: Preset;
  unavailable: boolean;
  disabled: boolean;
  dirty: boolean;
  saved: boolean;
  active: boolean;
  save: () => Promise<void>;
  activate: () => unknown;
  reset: () => unknown;
}>();
const protocols = [{ value: "socks5", label: "SOCKS5" }, { value: "http", label: "HTTP" }];
const switches = [{ value: "off", label: "关闭" }, { value: "on", label: "开启" }];
const problem = computed(() => presetProblem(props.draft));
const subscriptions = ref<HTMLElement>();
const landings = ref<HTMLElement>();
const attempted = ref(false);
const keys = new WeakMap<object, number>();
let sequence = 0;
function rowKey(row: object) {
  if (!keys.has(row)) keys.set(row, ++sequence);
  return keys.get(row)!;
}
async function addSubscription() {
  const list = props.draft.subscriptions;
  if (list.length >= maxSubscriptions) return;
  list.push({ name: "", url: "" });
  await nextTick();
  subscriptions.value?.querySelector<HTMLInputElement>(".preset-row:last-child input[type=url]")?.focus();
}
async function addLanding() {
  props.draft.landings.push(newLanding());
  await nextTick();
  landings.value?.querySelector<HTMLInputElement>(".preset-node:last-child input")?.focus();
}
async function submit() {
  attempted.value = true;
  if (problem.value || props.disabled) return;
  await props.save();
  attempted.value = false;
}
</script>

<template>
  <div class="world-preset">
    <div class="world-card-title world-source-heading">
      <div><h2>Elysium.yaml</h2>
        <small v-if="unavailable">预设尚未载入</small>
        <small v-else>{{ draft.subscriptions.length }} 个订阅 · {{ draft.landings.length }} 个落地 · 规则分流</small>
      </div>
      <ActionButton v-if="saved" glass :action="activate" :disabled="disabled || active || dirty">
        {{ active ? "当前使用" : "启用配置" }}
      </ActionButton>
    </div>

    <section>
      <div class="preset-heading">
        <h3>节点订阅</h3>
        <ActionButton :disabled="disabled || draft.subscriptions.length >= maxSubscriptions" :action="addSubscription">添加订阅</ActionButton>
      </div>
      <p>每个链接在控制面板中单独成组。AI、YouTube 和 pixiv 默认跟随「全部」。</p>
      <div ref="subscriptions">
        <div v-for="(sub, i) in draft.subscriptions" :key="rowKey(sub)" class="preset-row">
          <label>名称<input v-model="sub.name" :placeholder="'订阅 ' + (i + 1)" :disabled="disabled" :aria-label="'订阅名称 ' + (i + 1)" autocomplete="off"></label>
          <label>订阅链接<input v-model="sub.url" type="url" placeholder="https://" :disabled="disabled" :aria-label="'订阅链接 ' + (i + 1)" autocomplete="off" spellcheck="false" autocapitalize="off"></label>
          <ActionButton v-if="draft.subscriptions.length > 1" :disabled="disabled" :aria-label="'移除订阅 ' + (i + 1)"
            :action="() => draft.subscriptions.splice(i, 1)">移除</ActionButton>
        </div>
      </div>
    </section>

    <section>
      <div class="preset-heading">
        <h3>链式代理</h3>
        <ActionButton :disabled="disabled" :action="addLanding">添加落地 IP</ActionButton>
      </div>
      <p v-if="!draft.landings.length">可选。需要固定出口时，添加 HTTP 或 SOCKS5 落地节点。</p>
      <template v-else>
        <p>在「Proxies」选择前置，在「落地ip」选择出口，再把「全部」或指定应用切到「落地ip」。</p>
        <div ref="landings">
          <div v-for="(node, i) in draft.landings" :key="rowKey(node)" class="preset-node" role="group" :aria-label="'落地 ' + (i + 1)">
            <div class="preset-heading">
              <strong>落地 {{ i + 1 }}</strong>
              <ActionButton :action="() => draft.landings.splice(i, 1)" :disabled="disabled" :aria-label="'移除落地 ' + (i + 1)">移除</ActionButton>
            </div>
            <div class="preset-fields">
              <label>名称<input v-model="node.name" :placeholder="'落地 ' + (i + 1)" :disabled="disabled" autocomplete="off"></label>
              <OsSelect label="类型" :options="protocols" :model-value="node.type" :disabled="disabled"
                @update:model-value="v => { node.type = v === 'http' ? 'http' : 'socks5'; if (v === 'http') node.udp = false }" />
              <label>IP 或域名<input v-model="node.server" placeholder="203.0.113.8" :disabled="disabled" autocomplete="off" spellcheck="false"></label>
              <label>端口<input v-model="node.port" inputmode="numeric" maxlength="5" placeholder="1–65535" :disabled="disabled" autocomplete="off"></label>
              <label>账号<input v-model="node.username" :disabled="disabled" autocomplete="off" spellcheck="false" placeholder="免认证时留空"></label>
              <label>密码<input v-model="node.password" type="password" :disabled="disabled" autocomplete="new-password" placeholder="免认证时留空"></label>
              <OsSelect v-if="node.type === 'socks5'" label="UDP 转发" :options="switches" :disabled="disabled"
                :model-value="node.udp ? 'on' : 'off'" @update:model-value="v => node.udp = v === 'on'" />
              <p v-if="!node.udp">仅通过 TCP 转发。语音、游戏和 QUIC 可能不可用。</p>
            </div>
          </div>
        </div>
        <OsSelect class="preset-warmup" label="落地预连接" :options="switches" :disabled="disabled"
          :model-value="draft.preconnect ? 'on' : 'off'" @update:model-value="v => draft.preconnect = v === 'on'" />
      </template>
    </section>

    <p v-if="attempted && problem" role="alert" class="world-editor-status world-editor-error">{{ problem }}</p>
    <div v-if="!unavailable" class="world-editor-actions">
      <ActionButton class="world-primary" :disabled="disabled" :action="submit">
        {{ saved && !dirty ? "更新节点列表" : "保存并更新节点" }}
      </ActionButton>
      <ActionButton v-if="dirty && saved" :disabled="disabled" :action="reset">还原草稿</ActionButton>
    </div>
  </div>
</template>

<style scoped>
.world-preset { container-type: inline-size; }
section { margin-top: 24px; padding-top: 20px; border-top: 1px solid var(--os-divider); }
.preset-heading { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }
h3 { font-size: 16px; }
p { color: var(--os-muted); font-size: 13px; line-height: 1.6; margin: 8px 0 0; }
.preset-fields, .preset-row { display: grid; align-items: end; gap: 14px; margin-top: 14px; }
.preset-row { grid-template-columns: minmax(110px, 1fr) minmax(0, 3fr) auto; }
.preset-fields { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.preset-fields p { align-self: center; }
label { display: grid; gap: 7px; font-size: 13px; min-width: 0; }
.preset-node, .preset-warmup { margin-top: 18px; }
.preset-node + .preset-node { border-top: 1px solid var(--os-divider); padding-top: 16px; }
.preset-warmup { max-width: 320px; }
@container (max-width: 520px) {
  .preset-row, .preset-fields { grid-template-columns: minmax(0, 1fr); gap: 10px; }
  .preset-row > .pill { justify-self: end; }
  .preset-row + .preset-row { border-top: 1px solid var(--os-divider); padding-top: 16px; }
}
</style>
