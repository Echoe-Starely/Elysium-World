import {
  isWorldConfigSource, isWorldDashboard, isWorldLogs, isWorldProfiles, isWorldStatus, isWorldTask,
  isWorldYamlValidation,
  type WorldAction, type WorldDashboard, type WorldDelayResult,
} from "@elysium/os-contracts";
import { GatewayHttpError } from "./authGateway";
import { accessTargets, isWorldConnections } from "./worldAccess";

async function request<T>(
  path: string, validate: (payload: unknown) => payload is T, init?: RequestInit,
): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  const timeout = AbortSignal.timeout(init?.method === "POST" && !path.startsWith("config?") ? 120_000 : 15_000);
  const response = await fetch(`/api/v1/world/${path}`, {
    credentials: "same-origin",
    cache: "no-store",
    ...init,
    headers,
    signal: init?.signal ? AbortSignal.any([init.signal, timeout]) : timeout,
  });
  if (!response.ok) {
    const payload: unknown = await response.json().catch(() => null);
    const code = payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
      ? payload.error : null;
    throw new GatewayHttpError("World 操作暂时无法完成", response.status, code);
  }
  const payload: unknown = await response.json();
  if (!validate(payload)) throw new Error("World 返回的数据格式不兼容");
  return payload;
}

function write(token: string): HeadersInit {
  return { "Content-Type": "application/json", "X-Elysium-CSRF": token };
}

function upload(token: string): HeadersInit {
  return { "Content-Type": "application/octet-stream", "X-Elysium-CSRF": token };
}

export const worldGateway = {
  async status(signal?: AbortSignal) {
    const state = await request("status", isWorldStatus, { signal });
    // Do not render an inconsistent or failed snapshot as a confirmed shutdown.
    if (state.error || (!state.enabled && (state.active || state.profile || state.source))) {
      throw new Error("World 状态未确认");
    }
    return state;
  },
  profiles: (signal?: AbortSignal) => request("sources", isWorldProfiles, { signal }),
  source: (profile: string, token: string, signal?: AbortSignal) => request(
    "config?" + new URLSearchParams({ source: profile }),
    isWorldConfigSource,
    { method: "POST", headers: { "X-Elysium-CSRF": token }, signal },
  ),
  dashboard: async (signal?: AbortSignal) => {
    const data = await request("dashboard", isWorldDashboard, { signal });
    return {
      ...data,
      ruleProviders: data.ruleProviders ?? [],
      proxyProviders: data.proxyProviders ?? [],
      nodes: data.nodes ?? [],
      groups: data.groups.map(group => ({
        ...group,
        name: group.name,
        now: group.now ?? group.selected ?? null,
        all: group.all ?? group.members ?? [],
      })),
    };
  },
  connections: async (signal: AbortSignal, nodes?: WorldDashboard["nodes"]) => accessTargets(
    await request("runtime/connections", isWorldConnections, { signal, redirect: "error" }), nodes,
  ),
  logs: () => request("logs", isWorldLogs),
  select: (group: string, target: string, token: string) => request("action", (value): value is {
    receipt: { active: string; group: string; member: string; generation: number }
  } => {
    if (!isWorldTask(value) || value.task !== null || !("receipt" in value)) return false;
    const receipt = value.receipt;
    return !!receipt && typeof receipt === "object" && "active" in receipt && typeof receipt.active === "string"
      && "generation" in receipt && typeof receipt.generation === "number" && Number.isSafeInteger(receipt.generation)
      && "group" in receipt && receipt.group === group && "member" in receipt && receipt.member === target;
  }, { method: "POST", headers: write(token), body: JSON.stringify({ action: "select", group, target }) }),
  action: async (action: WorldAction, token: string) => {
    if (action.action === "activate" && action.revision) {
      return request("task", isWorldTask, {
        method: "POST", headers: write(token),
        body: JSON.stringify({ action: "apply", source: action.profile, revision: action.revision, failure: "block" }),
      });
    }
    return request("action", isWorldTask, {
      method: "POST", headers: write(token), body: JSON.stringify(action),
    });
  },
  measure: async (group: string, targets: string[], token: string, signal?: AbortSignal): Promise<WorldDelayResult[]> => {
    const action: WorldAction = targets.length === 1
      ? { action: "delay", group, target: targets[0]! }
      : { action: "delayGroup", group, targets };
    const reply = await request("action", (value): value is { receipt: { results: WorldDelayResult[] } } => {
      if (!isWorldTask(value) || value.task !== null || !("receipt" in value)) return false;
      const results = (value.receipt as { results?: unknown } | null)?.results;
      return Array.isArray(results) && results.length === targets.length
        && new Set(results.map(item => item?.name)).size === targets.length
        && results.every(item => item && targets.includes(item.name)
          && (item.reusedDelay == null || Number.isSafeInteger(item.reusedDelay) && item.reusedDelay > 0 && item.status === "ok")
          && (item.hops == null || Array.isArray(item.hops) && item.hops.length > 0 && item.hops.length <= 2
            && item.hops.every((hop: unknown) => typeof hop === "string" && hop.length > 0 && [...hop].length <= 512 && !/[\u0000-\u001f\u007f]/.test(hop)))
          && (item.status === "ok" ? Number.isSafeInteger(item.delay) && item.delay > 0
            : ["timeout", "failed", "unavailable"].includes(item.status) && item.delay === null));
    }, { method: "POST", headers: write(token), body: JSON.stringify(action), signal });
    return reply.receipt.results;
  },
  saveSubscription: (profile: string, url: string, token: string, revision?: string) => request(
    "task",
    isWorldTask,
    { method: "POST", headers: write(token), body: JSON.stringify({ action: "saveSubscription", source: profile, url, revision }) },
  ),
  refreshSource: (source: string, revision: string, kind: "subscription" | "yaml", token: string) => request(
    "task", isWorldTask, {
      method: "POST", headers: write(token),
      body: JSON.stringify({ action: kind === "subscription" ? "refresh" : "refreshResources", source, revision }),
    },
  ),
  importFile: (profile: string, file: Blob, token: string, revision?: string) => {
    const query = new URLSearchParams({ source: profile });
    if (revision !== undefined) query.set("revision", revision);
    return request("import?" + query, isWorldTask, { method: "POST", headers: upload(token), body: file });
  },
  savePreset: (source: string, file: Blob, token: string, revision?: string) => {
    const query = new URLSearchParams({ source });
    if (revision !== undefined) query.set("revision", revision);
    query.set("refresh", "1");
    // Let a small submission finish even if the tab closes during upload.
    // Larger files must use the normal upload path (keepalive has a byte quota).
    return request("import?" + query, isWorldTask, {
      method: "POST", headers: upload(token), body: file, keepalive: file.size <= 60 * 1024,
    });
  },
  validateYaml: (file: Blob, token: string, signal?: AbortSignal) => request(
    "validate",
    isWorldYamlValidation,
    { method: "POST", headers: upload(token), body: file, signal },
  ),
  task: () => request("task", isWorldTask),
};
