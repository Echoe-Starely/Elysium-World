export type SelectionGroup = {
  name: string;
  now?: string | null;
  all: { name: string }[];
};

export type SelectionRestore = {
  group: string;
  member: string;
};

/**
 * Find manual selections that are still valid in the updated profile but
 * were reset by the runtime update. Removed groups and removed members are
 * intentionally left to the new profile's default selection.
 */
export function selectionsToRestore(previous: readonly SelectionGroup[], current: readonly SelectionGroup[]): SelectionRestore[] {
  const restore: SelectionRestore[] = [];
  for (const old of previous) {
    const member = old.now;
    if (!member || !member.trim()) continue;
    const next = current.find(group => group.name === old.name);
    if (!next || next.now === member || !next.all.some(target => target.name === member)) continue;
    restore.push({ group: old.name, member });
  }
  return restore;
}
