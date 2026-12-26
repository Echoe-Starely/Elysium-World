import { describe, expect, it } from "vitest";
import { parse, stringify } from "yaml";
import { buildPreset, newLanding, newPreset, presetProblem, readPreset } from "./worldPreset";

function example(count = 1) {
  const draft = newPreset();
  draft.subscriptions = Array.from({ length: count }, (_, i) => ({
    name: "源" + (i + 1), url: "https://sub.example/" + i + "?id=1&lang=zh",
  }));
  return draft;
}

describe("Elysium preset", () => {
  it.each([1, 2, 3, 16])("isolates %i provider groups without landing references", count => {
    const draft = example(count);
    const source = buildPreset(draft);
    const config = parse(source);
    const groups = config["proxy-groups"];
    expect(readPreset(source)).toEqual(draft);
    expect(Object.keys(config["proxy-providers"])).toHaveLength(count);
    expect(groups).toHaveLength(count + 5);
    expect(groups[count].proxies).toEqual(draft.subscriptions.map(s => s.name + "节点"));
    for (const [i, sub] of draft.subscriptions.entries()) {
      expect(groups[i].use).toEqual([sub.name]);
      expect(config["proxy-providers"][sub.name].url).toBe(sub.url);
    }
    expect(source).not.toContain("落地ip");
    expect(config.rules).toHaveLength(23);
    expect(config.rules.at(-1)).toBe("MATCH,全部");
    expect(Object.keys(config["rule-providers"])).toHaveLength(8);
    expect(config.dns["cache-algorithm"]).toBe("arc");
    expect(config.dns["use-hosts"]).toBe(true);
    expect(config["proxy-providers"][draft.subscriptions[0].name]["health-check"]).toMatchObject({
      enable: true, interval: 300, timeout: 5000, lazy: true,
    });
    for (const rule of config.rules.filter((s: string) => s.startsWith("RULE-SET,"))) {
      expect(config["rule-providers"][rule.split(",")[1]]).toBeDefined();
    }
  });
  it("keeps authenticated and anonymous landings separate, including UDP and significant spaces", () => {
    const draft = example(2);
    draft.landings = [
      { ...newLanding(), name: "东京", server: "203.0.113.7", port: "1080", username: "007", password: "  1: # !  ", udp: true },
      { ...newLanding(), name: "大阪", server: "2001:db8::1", port: "3128", type: "http" },
    ];
    const source = buildPreset(draft);
    expect(readPreset(source)).toEqual(draft);
    const config = parse(source);
    expect(config["proxy-groups"].map((g: {name:string}) => g.name)).toEqual(["源1节点","源2节点","Proxies","落地ip","全部","AI","YouTube","pixiv"]);
    expect(config["proxy-groups"][3].proxies).toEqual(["东京","大阪"]);
    expect(config["proxy-groups"][5].proxies).toEqual(["全部","Proxies","落地ip"]);
    expect(config.proxies.map((p: Record<string, unknown>) => [p["dialer-proxy"], p.udp])).toEqual([["Proxies",true],["Proxies",false]]);
    expect(config.proxies[1]).not.toHaveProperty("password");
    expect(config["elysium-socks5-preconnect"]).toBe(true);
  });
  it("rejects invalid and duplicate providers without including the URL in errors", () => {
    expect(presetProblem(newPreset())).toBeTruthy();
    expect(presetProblem(example(17))).toBeTruthy();
    const draft = example(2);
    draft.subscriptions[1].name = draft.subscriptions[0].name;
    expect(presetProblem(draft)).toBeTruthy();
    draft.subscriptions[1].name = "B";
    for (const url of ["", "file:///secret", "https://u:secret@a.test/", "https://a.test/#secret", draft.subscriptions[0].url]) {
      draft.subscriptions[1].url = url;
      expect(presetProblem(draft)).toBeTruthy();
      expect(presetProblem(draft)).not.toContain("secret");
    }
  });
  it("protects an existing custom profile and rejects partial or invalid landings", () => {
    expect(readPreset("rules: []")).toBeUndefined();
    const draft = example();
    const canonical = buildPreset(draft);
    for (const stored of [
      canonical.trimEnd(),
      canonical.replaceAll("\n", "\r\n"),
      canonical.replace("mode: rule\n", "mode: rule\n\n"),
    ]) expect(readPreset(stored)).toEqual(draft);
    expect(readPreset(buildPreset(draft) + "custom: true\n")).toBeUndefined();
    for (const bad of [{port:"1e3"}, {port:"65536"}, {port:"0"}, {server:"999.2.1.3"}, {server:"http://a"}, {username:"a"}, {name:"全部"}]) {
      draft.landings = [{ ...newLanding(), server:"192.0.2.1", port:"80", ...bad }];
      expect(() => buildPreset(draft)).toThrow();
    }
  });
  it.each([false, true])("retains the OS startup rules across form edits with UDP %s", udp => {
    const draft = example();
    draft.landings = [{ ...newLanding(), name: "东京", server: "203.0.113.7", port: "1080", username: "test", password: " 123 ", udp }];
    const plain = buildPreset(draft);
    const stored = plain.replace("  - MATCH,全部", [
      "  - IP-CIDR,91.105.192.0/23,全部,no-resolve",
      "  - IP-CIDR,91.108.56.0/22,全部,no-resolve",
      "  - IP-CIDR,185.76.151.0/24,全部,no-resolve",
      "  - IP-CIDR6,2a0a:f280::/32,全部,no-resolve",
      "  - MATCH,全部",
    ].join("\n")) + "\n";
    const opened = readPreset(stored)!;
    expect(opened).toEqual({ ...draft, hasTelegramRules: true });
    expect(readPreset(stored.replaceAll("\n", "\r\n"))).toEqual(opened);
    expect(parse(buildPreset(opened))).toEqual(parse(stored));
    opened.landings[0].udp = !udp;
    const saved = buildPreset(opened);
    const expected = parse(stored);
    expected.proxies[0].udp = !udp;
    expect(parse(saved)).toEqual(expected);
    expect(buildPreset(readPreset(saved)!)).toBe(saved);
    expect(parse(buildPreset(draft)).rules).toHaveLength(23);
    for (const custom of [
      stored.replace("91.105.192.0/23,全部", "91.105.192.0/23,DIRECT"),
      stored.replace("91.108.56.0/22", "192.0.2.0/24"),
      stored.replace("MATCH,全部", "MATCH,DIRECT"),
      stored.replace("  - MATCH,全部", "  - DOMAIN,extra.example,DIRECT\n  - MATCH,全部"),
      stored.replace("  - IP-CIDR,185.76.151.0/24,全部,no-resolve\n", ""),
      stored.replace("cache-algorithm: arc", "cache-algorithm: lru"),
      stored.replace(/^#.*\n/, ""),
      stored + "custom: true\n",
    ]) expect(readPreset(custom)).toBeUndefined();
  });
  it("keeps reading presets created before provider health checks and DNS defaults were added", () => {
    const draft = example();
    draft.landings = [{ ...newLanding(), name: "东京", server: "203.0.113.7", port: "1080" }];
    const current = buildPreset(draft);
    const oldConfig = parse(current);
    for (const provider of Object.values(oldConfig["proxy-providers"]) as Record<string, unknown>[]) {
      delete provider["health-check"];
    }
    for (const key of ["cache-algorithm", "prefer-h3", "use-hosts", "use-system-hosts"]) delete oldConfig.dns[key];
    const old = current.slice(0, current.indexOf("\n") + 1) + stringify(oldConfig, { lineWidth: 0 });
    expect(old).not.toBe(current);
    expect(readPreset(old)).toEqual(draft);
    expect(readPreset(old.replaceAll("\n", "\r\n"))).toEqual(draft);
    expect(readPreset(old.replace("mode: rule\n", "mode: rule\ncustom: true\n"))).toBeUndefined();
  });
});
