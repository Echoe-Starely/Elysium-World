import { describe, expect, it, vi } from "vitest";
import {
  accessLimit, accessMinutes, accessTargets, isWorldConnections, mergeAccessRows, type AccessTarget,
} from "./src/services/worldAccess";
import { createWorldRead } from "./src/services/worldRead";

function connection(destination: string, chain: string[] = ["Example group", "Example node"]) {
  return { id: "97", network: "tcp", source: "192.0.2.10:60901", destination, policy: "Example policy", chain };
}

describe("World temporary access view", () => {
  it("projects only domain and route, collapsing ports, transports and duplicate sockets", () => {
    const payload = { connections: [
      connection("EXAMPLE.org.:443"),
      { ...connection("example.org:80"), network: "udp" },
      connection("example.org:443", ["Local group", "DIRECT"]),
      { ...connection("other.test:8443", []), policy: "DIRECT" },
    ] };
    expect(isWorldConnections(payload)).toBe(true);
    expect(accessTargets(payload)).toEqual([
      { domain: "other.test", route: "direct" },
      { domain: "example.org", route: "direct" },
      { domain: "example.org", route: "proxy" },
    ]);
  });

  it("never turns addresses, userinfo, URLs or malformed connections into domains", () => {
    for (const value of [null, [], {}, { connections: {} }]) expect(isWorldConnections(value)).toBe(false);
    const invalid = [
      "192.0.2.4:443", "0xc0.0x00.0x02.0x01:80", "127.1:80", "2130706433:80", "[2001:db8::1]:443",
      "https://example.org:443", "a:b@example.org:443", "example.org/path:443", "example.org?key=x:443",
      "example.org#token:443", "example.org:443/path", "host.local:80", "host.home.arpa:80", "localhost:80",
      "a..test:1", "a-.example:2", ".test:3", "-x.example:4", "bad.example:65536", "x.test:0",
      "a".repeat(64) + ".example:443", "bad.example:443\n", "user@example.org:80",
    ];
    expect(accessTargets({ connections: [
      ...invalid.map(value => connection(value)), null, {}, { destination: [] },
      { ...connection("example.org:80"), network: "unknown" },
      { ...connection("example.org:80"), chain: [false] },
      ...[[], ["REJECT"], ["REJECT-DROP"], [""]].map(chain => connection("example.org:80", chain)),
    ] })).toEqual([]);
  });

  it("recognizes custom direct aliases and excludes internal routes from an existing profile", () => {
    const connections = [
      connection("direct.example:443", ["group", "Local alias"]),
      connection("dns.example:53", ["DNS alias"]),
      connection("skip.example:443", ["Reject alias"]),
    ];
    const nodes = [{ name: "Local alias", type: "direct" }, { name: "DNS alias", type: "dns" },
      { name: "Reject alias", type: "reject" }];
    expect(accessTargets({ connections }, nodes)).toEqual([{ domain: "direct.example", route: "direct" }]);
  });

  it("retains a bounded, newest-first set and updates last seen without counting visits", () => {
    const sample = accessTargets({ connections: Array.from({ length: accessLimit + 2 },
      (_, index) => connection("n" + index + ".example:443")) });
    expect(sample).toHaveLength(accessLimit);
    expect(sample.at(-1)?.domain).toBe("n2.example");
    const first = mergeAccessRows([], sample, 100);
    const later = mergeAccessRows(first, [sample.at(-1)!, { domain: "new.example", route: "direct" }], 200);
    expect(later).toHaveLength(accessLimit);
    expect(later[0]).toEqual({ domain: "n2.example", route: "proxy", seenAt: 200 });
    expect(later[1]).toEqual({ domain: "new.example", route: "direct", seenAt: 200 });
    expect(mergeAccessRows(later, [], 100 + accessMinutes * 60_000)).toEqual(later.slice(0, 2));
  });

  it("ignores both late successes and failures across stop and restart", async () => {
    const calls: { signal: AbortSignal; resolve: (value: AccessTarget[]) => void; reject: () => void }[] = [];
    const accepted = vi.fn();
    const failed = vi.fn();
    const reader = createWorldRead<AccessTarget[]>(signal => new Promise((resolve, reject) => {
      calls.push({ signal, resolve, reject });
    }), accepted, failed);
    const old = reader.refresh();
    expect(reader.refresh()).toBe(old);
    reader.invalidate();
    const stale = reader.refresh();
    reader.invalidate();
    const latest = reader.refresh();
    expect(calls.map(call => call.signal.aborted)).toEqual([true, true, false]);
    calls[0]!.resolve([{ domain: "old.example", route: "direct" }]);
    calls[1]!.reject();
    await Promise.all([old, stale]);
    expect(accepted).not.toHaveBeenCalled();
    expect(failed).not.toHaveBeenCalled();
    expect(reader.refresh()).toBe(latest);
    calls[2]!.resolve([{ domain: "new.example", route: "proxy" }]);
    await latest;
    expect(accepted).toHaveBeenCalledExactlyOnceWith([{ domain: "new.example", route: "proxy" }]);
  });
});
