import type { WorldPathEvent, WorldStatus } from "@elysium/os-contracts";

function pathLabel(path: WorldPathEvent["path"], labels?: Record<string,string> | null) {
  const label = (id?: string) => id && (labels?.[id] || id);
  switch (path.kind) {
    case "chain": return `前置 ${label(path.front) ?? "未记录"} → 落地 ${label(path.landing) ?? "未记录"}`;
    case "single": return `单前置 ${label(path.front) ?? "未记录"}`;
    case "direct": return "直连";
    case "desktop-direct": return "桌面代理节点直连";
    case "reject": return "策略拒绝";
    case "unselected": return "尚未选路";
  }
}

export function pathEventRows(status?: WorldStatus | null) {
  return (status?.diagnostics?.recentPathEvents ?? []).map(event => ({
    id:event.id, connectionId:event.connectionId, kind:event.kind, ingress:event.ingress,
    phase:event.phase, reason:event.reason, ageMs:event.ageMs, route:pathLabel(event.path,status?.diagnosticNodeLabels),
  }));
}
export type WorldPathRow = ReturnType<typeof pathEventRows>[number];
