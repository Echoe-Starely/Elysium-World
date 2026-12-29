// Coalesce overlapping reads per resource. Invalidate on a write or session
// change, even if the transport has already resolved and ignores cancellation.
export function createWorldRead<T>(
  read: (signal: AbortSignal) => Promise<T>,
  accept: (value: T) => void,
  failed: (cause: unknown) => void,
) {
  let pending: { controller: AbortController; done: Promise<void> } | undefined;
  return {
    refresh() {
      if (pending) return pending.done;
      const controller = new AbortController();
      const { signal } = controller;
      const done = read(signal).then(value => {
        if (!signal.aborted) accept(value);
      }).catch(cause => {
        if (!signal.aborted) failed(cause);
      }).finally(() => {
        if (pending?.controller === controller) pending = undefined;
      });
      pending = { controller, done };
      return done;
    },
    invalidate() {
      pending?.controller.abort();
      pending = undefined;
    },
  };
}
