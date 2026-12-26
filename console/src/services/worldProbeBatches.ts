import type { WorldDelayResult } from "@elysium/os-contracts";

export const worldProbeBatchSize = 4;
const activeBatchLimit = 2;

export type ScheduleWorldProbe = (
  probe: () => Promise<WorldDelayResult[]>, signal: AbortSignal,
) => Promise<WorldDelayResult[]>;

export function createWorldProbeScheduler(): ScheduleWorldProbe {
  let active = 0;
  const pending: (() => void)[] = [];

  function pump() {
    while (active < activeBatchLimit && pending.length) pending.shift()!();
  }

  return (probe, signal) => new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason);
      return;
    }
    function cancel() {
      pending.splice(pending.indexOf(start), 1);
      reject(signal.reason);
    }
    async function start() {
      signal.removeEventListener("abort", cancel);
      active++;
      try {
        resolve(await probe());
      } catch (error) {
        reject(error);
      } finally {
        active--;
        pump();
      }
    }
    signal.addEventListener("abort", cancel, { once: true });
    pending.push(start);
    pump();
  });
}
