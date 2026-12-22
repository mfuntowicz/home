/** Keyed reconciliation that replaces only changed values. */

export interface ReconcileReport {
  changed: string[];
  removed: string[];
  unchanged: number;
}

/**
 * Reconciles `target` in place against `source`. Entries whose value is equal
 * by `equals` keep their existing object identity and are not written back to
 * the map, which keeps Svelte's keyed reactive map updates minimal.
 */
export function reconcileKeyed<T>(
  target: Map<string, T>,
  source: Iterable<readonly [string, T]>,
  equals: (previous: T, next: T) => boolean,
): ReconcileReport {
  const changed: string[] = [];
  const removed: string[] = [];
  const seen = new Set<string>();
  let unchanged = 0;
  for (const [key, value] of source) {
    seen.add(key);
    if (!target.has(key)) {
      target.set(key, value);
      changed.push(key);
      continue;
    }
    const previous = target.get(key) as T;
    if (equals(previous, value)) {
      unchanged += 1;
    } else {
      target.set(key, value);
      changed.push(key);
    }
  }
  for (const key of Array.from(target.keys())) {
    if (!seen.has(key)) {
      target.delete(key);
      removed.push(key);
    }
  }
  return { changed, removed, unchanged };
}
