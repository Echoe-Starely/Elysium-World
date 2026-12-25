import { parse, stringify } from "yaml";

// Use a dedicated profile. A user's imported Elysium-01.yaml remains editable.
export const presetId = "Elysium";
export const maxSubscriptions = 16;
const marker = "# Elysium World preset v1\n";
const bytes = (text: string) => new TextEncoder().encode(text).length;

export interface Subscription { name: string; url: string }
export interface Landing {
  name: string;
  type: "socks5" | "http";
  server: string;
  port: string;
  username: string;
  password: string;
  udp: boolean;
}
export interface Preset {
  subscriptions: Subscription[];
  landings: Landing[];
  preconnect: boolean;
}

export function newPreset(): Preset {
  return { subscriptions: [{ name: "", url: "" }], landings: [], preconnect: true };
}

export function newLanding(): Landing {
  return { name: "", type: "socks5", server: "", port: "", username: "", password: "", udp: false };
}

const apps = ["AI", "YouTube", "pixiv"];
const reserved = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL", "COMPATIBLE", "Proxies", "落地ip", "全部", ...apps];
const safeText = (s: string) => !/[\u0000-\u001f\u007f]/u.test(s);
const subName = (sub: Subscription, i: number) => sub.name.trim() || "订阅 " + (i + 1);
const landingName = (node: Landing, i: number) => node.name.trim() || "落地 " + (i + 1);

function validServer(host: string) {
  if (host.includes(":")) {
    try {
      return /^[\da-f:.]+$/i.test(host) && new URL("http://[" + host + "]").hostname.startsWith("[");
    } catch { return false; }
  }
  if (/^[\d.]+$/.test(host)) {
    return host.split(".").length === 4 && host.split(".").every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  }
  return host.length <= 253 && host.split(".").every(part => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(part));
}

// Validate the exact rows being submitted. Never silently drop an unfinished row.
export function presetProblem(draft: Preset): string {
  const names = new Set(reserved);
  const urls = new Set<string>();
  if (!draft.subscriptions.length || draft.subscriptions.length > maxSubscriptions) return "请填写 1 到 16 个订阅。";
  for (const [i, sub] of draft.subscriptions.entries()) {
    const name = subName(sub, i) + "节点";
    if (!safeText(name) || bytes(name) > 128 || names.has(name)) return "请检查第 " + (i + 1) + " 个订阅的名称，名称不能重复或过长。";
    names.add(name);
    const url = sub.url.trim();
    if (!url) return "请填写第 " + (i + 1) + " 个订阅链接。";
    try {
      const parsed = new URL(url);
      if (!/^https?:\/\//.test(url) || !parsed.hostname || /[\s#\\]/.test(url) || parsed.username || parsed.password || bytes(url) > 8192) throw Error();
      if (urls.has(parsed.href)) return "第 " + (i + 1) + " 个订阅链接已添加。";
      urls.add(parsed.href);
    } catch { return "请检查第 " + (i + 1) + " 个订阅链接，需使用完整的 HTTP 或 HTTPS 地址。"; }
  }
  for (const [i, node] of draft.landings.entries()) {
    const label = "落地 " + (i + 1);
    const name = landingName(node, i);
    if (names.has(name) || !safeText(name) || bytes(name) > 128) return label + " 的名称重复、过长或与策略组冲突。";
    names.add(name);
    if (!["socks5", "http"].includes(node.type)) return label + " 请选择 SOCKS5 或 HTTP。";
    if (!validServer(node.server.trim())) return label + " 请输入有效的 IP 或域名。";
    if (!/^\d{1,5}$/.test(node.port) || +node.port < 1 || +node.port > 65535) return label + " 的端口应在 1 到 65535 之间。";
    if (!!node.username !== !!node.password) return label + " 的账号和密码请一起填写，免认证时都留空。";
    if ([node.username, node.password].some(s => !safeText(s) || bytes(s) > 255) || (node.type === "http" && node.username.includes(":"))) {
      return label + " 的认证信息格式不正确或过长。";
    }
  }
  return "";
}

const geoRoot = "https://gh-proxy.com/github.com/metacubex/meta-rules-dat/raw/refs/heads/meta/geo/";
function geo(file: string, ip = false) {
  return { type: "http", interval: 86400, behavior: ip ? "ipcidr" : "domain", format: "mrs",
    url: geoRoot + (ip ? "geoip/" : "geosite/") + file + ".mrs" };
}
const resources = {
  "AI / Domain": geo("category-ai-!cn"),
  "Apple-CN / Domain": geo("apple-cn"),
  "YouTube / Domain": geo("youtube"),
  "pixiv / Domain": geo("pixiv"),
  "Direct / Domain": { type: "http", interval: 86400, behavior: "classical", format: "text",
    url: "https://gh-proxy.com/raw.githubusercontent.com/liandu2024/clash/refs/heads/main/list/Direct.list" },
  "Private / Domain": geo("private"),
  "China / Domain": geo("cn"),
  "China / IP": geo("cn", true),
};
const rules = [
  "DOMAIN-SUFFIX,lan,DIRECT", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,home.arpa,DIRECT",
  "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
  "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
  "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve",
  "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
  "RULE-SET,Private / Domain,DIRECT", "GEOSITE,private,DIRECT", "RULE-SET,Apple-CN / Domain,DIRECT",
  "RULE-SET,Direct / Domain,DIRECT", "RULE-SET,AI / Domain,AI", "RULE-SET,YouTube / Domain,YouTube",
  "RULE-SET,pixiv / Domain,pixiv", "RULE-SET,China / Domain,DIRECT", "GEOSITE,cn,DIRECT",
  "RULE-SET,China / IP,DIRECT,no-resolve", "GEOIP,CN,DIRECT,no-resolve", "MATCH,全部",
];

export function buildPreset(draft: Preset): string {
  const issue = presetProblem(draft);
  if (issue) throw new Error(issue);
  const names = draft.subscriptions.map(subName);
  const providers = Object.fromEntries(draft.subscriptions.map((sub, i) => [names[i], {
    type: "http", url: sub.url.trim(), interval: 86400, proxy: "DIRECT",
    "health-check": {
      enable: true, url: "https://www.gstatic.com/generate_204", interval: 300, timeout: 5000, lazy: true,
    },
    path: "./proxy_provider/sub-" + (i + 1) + ".yaml",
    // The core requires unique names even when providers offer identically named nodes.
    ...(names.length > 1 ? { override: { "additional-prefix": "[" + names[i] + "] " } } : {}),
  }]));
  const proxies = draft.landings.map((node, i) => ({
    name: landingName(node, i), type: node.type, server: node.server.trim(), port: +node.port,
    ...(node.username ? { username: node.username, password: node.password } : {}),
    udp: node.type === "socks5" && node.udp, "dialer-proxy": "Proxies",
  }));
  const groups = names.map(name => ({ name: name + "节点", type: "select", use: [name] }));
  const select = (name: string, members: string[]) => ({ name, type: "select", proxies: members });
  const exits = proxies.length ? ["Proxies", "落地ip"] : ["Proxies"];
  const doh = ["https://doh.pub/dns-query", "https://dns.alidns.com/dns-query"];
  const config = {
    mode: "rule", ipv6: true,
    "elysium-socks5-preconnect": !!proxies.length && draft.preconnect,
    "proxy-providers": providers, proxies,
    "proxy-groups": [
      ...groups, select("Proxies", groups.map(group => group.name)),
      ...(proxies.length ? [select("落地ip", proxies.map(node => node.name))] : []),
      select("全部", [...exits, "DIRECT"]), ...apps.map(name => select(name, ["全部", ...exits])),
    ],
    dns: {
      enable: true, "cache-algorithm": "arc", "prefer-h3": false, "use-hosts": true, "use-system-hosts": true,
      ipv6: true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
      "default-nameserver": ["223.5.5.5", "119.29.29.29"], nameserver: doh,
      "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"], "direct-nameserver": [...doh],
      "direct-nameserver-follow-policy": true, "nameserver-policy": { "geosite:cn,private": [...doh] },
      fallback: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
      "fallback-filter": { geoip: true, "geoip-code": "CN", geosite: ["gfw"], ipcidr: ["240.0.0.0/4"] },
      "fake-ip-filter": ["*.lan", "*.local", "*.arpa", "time.*.com", "ntp.*.com", "+.market.xiaomi.com",
        "localhost.ptlogin2.qq.com", "*.msftncsi.com", "www.msftconnecttest.com"],
    },
    "rule-providers": resources, rules,
  };
  return marker + stringify(config, { lineWidth: 0 });
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === "object" && !Array.isArray(value);
const sameList = (value: unknown, expected: string[]) =>
  Array.isArray(value) && value.length === expected.length && value.every((item, i) => item === expected[i]);

// Only edit documents we can round-trip. Never replace a manually authored namesake.
export function readPreset(source: string): Preset | undefined {
  const normalized = source.replace(/^\uFEFF/, "").replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  if (normalized.length > 512 * 1024) return;
  try {
    const doc = parse(normalized, { maxAliasCount: 0 });
    if (!isRecord(doc) || doc.mode !== "rule" || !Array.isArray(doc["proxy-groups"])
      || !Array.isArray(doc.proxies) || !isRecord(doc["proxy-providers"])
      || !Array.isArray(doc.rules) || !isRecord(doc["rule-providers"]) || !isRecord(doc.dns)) return;
    const groups = doc["proxy-groups"] as Record<string, unknown>[];
    if (!groups.every(isRecord)) return;
    const providers = doc["proxy-providers"];
    const proxies = doc.proxies;
    const subscriptionGroups = groups.filter(group => group.use !== undefined);
    if (!subscriptionGroups.length || subscriptionGroups.length > maxSubscriptions) return;
    const subscriptions = subscriptionGroups.map(group => {
      if (!Array.isArray(group.use) || group.use.length !== 1 || typeof group.use[0] !== "string") throw Error();
      const name = group.use[0];
      const provider = providers[name];
      if (!isRecord(provider) || typeof provider.url !== "string" || group.name !== name + "节点") throw Error();
      return { name, url: provider.url };
    });
    if (!sameList(Object.keys(providers).sort(), subscriptions.map(sub => sub.name).sort())) return;
    const landings = proxies.map(proxy => {
      if (!isRecord(proxy) || typeof proxy.name !== "string" || typeof proxy.type !== "string"
        || typeof proxy.server !== "string" || typeof proxy.port !== "number" && typeof proxy.port !== "string"
        || proxy.udp !== undefined && typeof proxy.udp !== "boolean") throw Error();
      return {
        name: proxy.name, server: proxy.server, type: proxy.type as Landing["type"], port: String(proxy.port),
        username: typeof proxy.username === "string" ? proxy.username : "",
        password: typeof proxy.password === "string" ? proxy.password : "",
        udp: proxy.udp === true,
      };
    });
    const names = subscriptions.map((sub, i) => subName(sub, i));
    const groupNames = [...names.map(name => name + "节点"), "Proxies",
      ...(landings.length ? ["落地ip"] : []), "全部", ...apps];
    if (!sameList(groups.map(group => group.name), groupNames)) return;
    const expectedMembers = new Map<string, string[]>([
      ...names.map((name, i) => [name + "节点", [name]] as [string, string[]]),
      ["Proxies", names.map(name => name + "节点")],
      ...(landings.length ? [["落地ip", landings.map((node, i) => landingName(node, i))]] as [string, string[]][] : []),
      ["全部", [...(landings.length ? ["Proxies", "落地ip"] : ["Proxies"]), "DIRECT"]],
      ...apps.map(name => [name, ["全部", ...(landings.length ? ["Proxies", "落地ip"] : ["Proxies"])]] as [string, string[]]),
    ]);
    for (const group of groups) {
      if (group.type !== "select") return;
      const members = expectedMembers.get(group.name as string)!;
      if (group.use !== undefined) {
        if (!sameList(group.use, members)) return;
      } else if (!sameList(group.proxies, members)) return;
    }
    if (doc.rules.length !== 23 || doc.rules.at(-1) !== "MATCH,全部"
      || Object.keys(doc["rule-providers"]).length !== 8) return;
    const draft: Preset = {
      subscriptions,
      landings,
      preconnect: !landings.length || doc["elysium-socks5-preconnect"] !== false,
    };
    return presetProblem(draft) ? undefined : draft;
  } catch { /* Only return validated, lossless form data. */ }
}
