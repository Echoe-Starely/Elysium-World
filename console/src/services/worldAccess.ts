export type AccessRoute = "direct" | "proxy";
export type AccessTarget = { domain: string; route: AccessRoute };
export type AccessRow = AccessTarget & { seenAt: number };
export const accessLimit = 200;
export const accessMinutes = 5;

// Only the gateway sees the runtime's original rows. Never put a raw connection,
// policy, source address, node name or unvalidated destination into reactive state.
export function isWorldConnections(value: unknown): value is { connections: unknown[] } {
  return !!value && typeof value === "object" && "connections" in value && Array.isArray(value.connections);
}

function domainOf(destination: string) {
  const pair = /^([a-zA-Z0-9.-]{1,254}):([1-9][0-9]{0,4})$/.exec(destination);
  if (!pair || Number(pair[2]) > 65535) return;
  const domain = pair[1]!.toLowerCase().replace(/\.$/, "");
  const labels = domain.split(".");
  // Numeric and hexadecimal IPv4 spellings, IPv6 literals, single labels,
  // userinfo, URLs and path/query components must never be shown as domains.
  if (domain.length > 253 || labels.length < 2
    || !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    || !/^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$/.test(labels.at(-1)!)
    || /\.(?:localhost|local|home\.arpa)$/.test(domain)) return;
  return domain;
}

export function accessTargets(
  { connections }: { connections: unknown[] }, nodes: readonly { name: string; type: string }[] = [],
): AccessTarget[] {
  const targets = new Map<string, AccessTarget>();
  // Reuse the panel's current profile when available. The connections endpoint
  // exposes a policy chain, not the route type of a user-named local outbound.
  const local = new Map<string, string>();
  for (const { name, type } of nodes) {
    const kind = type.toLowerCase();
    if (["direct", "dns", "reject", "rematch"].includes(kind)) local.set(name, kind);
  }
  // The core returns active connections in ascending registration order.
  for (let i = connections.length - 1; i >= 0 && targets.size < accessLimit; i--) {
    const row = connections[i];
    if (!row || typeof row !== "object" || !("destination" in row) || typeof row.destination !== "string"
      || !("network" in row) || (row.network !== "tcp" && row.network !== "udp")
      || !("chain" in row) || !Array.isArray(row.chain) || row.chain.length > 32
      || !row.chain.every(hop => typeof hop === "string" && hop.trim())) continue;
    const domain = domainOf(row.destination);
    if (!domain) continue;
    const end = row.chain.at(-1);
    if (!end && !("policy" in row && row.policy === "DIRECT")) continue;
    if (end && ["REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].includes(end)) continue;
    const kind = local.get(end);
    if (kind && kind !== "direct") continue;
    const route = !end || end === "DIRECT" || kind === "direct" ? "direct" : "proxy";
    targets.set(route + ":" + domain, { domain, route });
  }
  return [...targets.values()];
}

// "Last seen" is a sample time. Multiple sockets to one domain do not imply
// multiple visits, and the same domain can use both paths during a session.
export function mergeAccessRows(previous: AccessRow[], targets: AccessTarget[], now: number): AccessRow[] {
  const rows = new Map<string, AccessRow>();
  for (const { domain, route } of targets) rows.set(route + ":" + domain, { domain, route, seenAt: now });
  for (const row of previous) {
    const key = row.route + ":" + row.domain;
    if (rows.size >= accessLimit) break;
    if (!rows.has(key) && now - row.seenAt < accessMinutes * 60_000) rows.set(key, row);
  }
  return [...rows.values()];
}
