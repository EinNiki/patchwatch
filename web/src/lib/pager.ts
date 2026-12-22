/** A page of a long list: which entries it shows and where "previous" and "next" lead (`null`: nowhere). */
export interface Page {
  offset: number;
  from: number;
  to: number;
  previous: number | null;
  next: number | null;
}

/** The page at `offset`. An offset behind the end (the list became shorter) means the last page. */
export function pageOf(offset: number, size: number, total: number): Page {
  const last = Math.max(0, Math.ceil(total / size) - 1) * size;
  const at = Math.max(0, offset < total ? offset : last);
  return {
    offset: at,
    from: at + 1,
    to: Math.min(at + size, total),
    previous: at > 0 ? Math.max(0, at - size) : null,
    next: at + size < total ? at + size : null,
  };
}
