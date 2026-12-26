import type { WorldLatency } from "@elysium/os-contracts";

export type LatencyResult = { state: "idle" | "queued" | "testing" | "measured" | "unreachable" | "failed"; delay?: number };

/** One queue per panel. Hidden panels and obsolete generations never keep creating probes. */
export function createWorldLatencyQueue(options: {
  read: (generation: string, target: string, signal: AbortSignal) => Promise<WorldLatency>;
  accept: (target: string, result: LatencyResult) => void;
  failed: (error: unknown) => void;
  progress: (done: number, total: number) => void;
}) {
  let generation = "", epoch = 0, done = 0, total = 0;
  let active = 0;
  const pending: string[] = [], queued = new Set<string>(), controllers = new Set<AbortController>();
  function pump() {
    while (active < 2 && pending.length) {
      const target = pending.shift()!, current = epoch, expected = generation;
      const controller = new AbortController();
      controllers.add(controller); active++;
      options.accept(target, { state: "testing" });
      void options.read(expected, target, controller.signal).then(result => {
        if (current !== epoch) return;
        if (result.generation !== expected || result.target !== target) throw new Error("world_runtime_changed");
        options.accept(target, result.delay === null ? { state: "unreachable" } : { state: "measured", delay: result.delay });
      }).catch(error => {
        if (current !== epoch) return;
        options.accept(target, { state: "failed" });
        options.failed(error);
      }).finally(() => {
        controllers.delete(controller);
        if (current !== epoch) return;
        active--; queued.delete(target); done++;
        options.progress(done, total); pump();
      });
    }
  }
  return {
    setGeneration(value: string) {
      if (generation === value) return;
      this.cancel(); generation = value;
    },
    enqueue(targets: string[]) {
      if (!generation) return;
      if (!active && !pending.length) done = total = 0;
      for (const target of targets) {
        if ((!/^[NG][a-f0-9]{64}$/.test(target) && target !== "DIRECT") || queued.has(target)) continue;
        pending.push(target); queued.add(target); total++;
        options.accept(target, { state: "queued" });
      }
      options.progress(done, total); pump();
    },
    cancel() {
      epoch++;
      for (const controller of controllers) controller.abort();
      controllers.clear();
      for (const target of queued) options.accept(target, { state: "idle" });
      pending.length = 0; queued.clear(); active = done = total = 0;
      options.progress(0, 0);
    },
  };
}

export function latencyLabel(result?: LatencyResult): string {
  if (!result || result.state === "idle") return "测延迟";
  return result.state === "measured" ? `${result.delay} ms` : result.state === "queued" ? "排队中"
    : result.state === "testing" ? "检测中…" : result.state === "unreachable" ? "超时" : "重试";
}
