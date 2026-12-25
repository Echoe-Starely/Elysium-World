import { describe, expect, it } from "vitest";
import { packWorldGroups } from "./worldLayout";

describe("World dashboard masonry", () => {
  it("fills the shorter column after a tall subscription group", () => {
    const layout = packWorldGroups([500, 100, 100, 100, 100], 12);
    expect(layout.placements.map(item => item.column)).toEqual([0, 1, 1, 1, 1]);
    expect(layout.placements.map(item => item.top)).toEqual([0, 0, 112, 224, 336]);
    expect(layout.height).toBe(500);
  });

  it("moves back to the left column once the right column is taller", () => {
    const layout = packWorldGroups([350, 80, 80, 80, 80, 80], 12);
    expect(layout.placements.map(item => item.column)).toEqual([0, 1, 1, 1, 1, 0]);
    expect(layout.placements.at(-1)).toEqual({ column: 0, top: 362 });
    expect(layout.height).toBe(442);
  });

  it("keeps equal-height cards balanced in their original order", () => {
    const layout = packWorldGroups([100, 100, 100, 100], 12);
    expect(layout.placements).toEqual([
      { column: 0, top: 0 },
      { column: 1, top: 0 },
      { column: 0, top: 112 },
      { column: 1, top: 112 },
    ]);
    expect(layout.height).toBe(212);
  });

  it("handles empty and invalid measurements without a negative height", () => {
    expect(packWorldGroups([], 12)).toEqual({ placements: [], height: 0 });
    expect(packWorldGroups([Number.NaN, -5], -1).height).toBe(0);
  });
});
