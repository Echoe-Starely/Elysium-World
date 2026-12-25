export type WorldGroupPlacement = {
  column: 0 | 1;
  top: number;
};

export type WorldGroupLayout = {
  placements: WorldGroupPlacement[];
  height: number;
};

/**
 * Place each card in the currently shorter column, preserving DOM order.
 * Heights are measured in pixels before cards are positioned absolutely.
 */
export function packWorldGroups(heights: readonly number[], gap: number): WorldGroupLayout {
  const spacing = Number.isFinite(gap) && gap > 0 ? gap : 0;
  const nextTop: [number, number] = [0, 0];
  const placements: WorldGroupPlacement[] = [];
  for (const measured of heights) {
    const height = Number.isFinite(measured) && measured > 0 ? measured : 0;
    const column: 0 | 1 = nextTop[0] <= nextTop[1] ? 0 : 1;
    placements.push({ column, top: nextTop[column] });
    nextTop[column] += height + spacing;
  }
  const height = placements.length ? Math.max(0, Math.max(...nextTop) - spacing) : 0;
  return { placements, height };
}
