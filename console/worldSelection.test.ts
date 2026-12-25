import { describe, expect, it } from "vitest";
import { selectionsToRestore } from "./worldSelection";

const group = (name: string, now: string | null, members: string[]) => ({
  name, now, all: members.map(member => ({ name: member })),
});

describe("World selection restoration", () => {
  it("restores existing members after an update resets group selections", () => {
    const before = [
      group("wd节点", "JP Japan | 01", ["HK Hong Kong | 01", "JP Japan | 01"]),
      group("全部", "落地ip", ["Proxies", "落地ip", "DIRECT"]),
      group("AI", "Proxies", ["全部", "Proxies", "落地ip"]),
    ];
    const after = [
      group("wd节点", "HK Hong Kong | 01", ["HK Hong Kong | 01", "JP Japan | 01"]),
      group("全部", "Proxies", ["Proxies", "落地ip", "DIRECT"]),
      group("AI", "全部", ["全部", "Proxies", "落地ip"]),
    ];
    expect(selectionsToRestore(before, after)).toEqual([
      { group: "wd节点", member: "JP Japan | 01" },
      { group: "全部", member: "落地ip" },
      { group: "AI", member: "Proxies" },
    ]);
  });

  it("does not overwrite groups that already kept their selection", () => {
    const groups = [group("Proxies", "wd节点", ["wd节点", "其他"])];
    expect(selectionsToRestore(groups, groups)).toEqual([]);
  });

  it("drops selections whose group or member no longer exists", () => {
    const before = [
      group("落地ip", "日本东京", ["日本东京", "新加坡"]),
      group("旧组", "旧节点", ["旧节点"]),
      group("AI", "落地ip", ["全部", "落地ip"]),
    ];
    const after = [
      group("落地ip", "日本东京", ["日本东京", "新加坡"]),
      group("AI", "全部", ["全部", "Proxies"]),
    ];
    expect(selectionsToRestore(before, after)).toEqual([]);
  });
});
