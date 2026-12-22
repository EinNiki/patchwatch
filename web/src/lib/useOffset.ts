"use client";

import { useState } from "react";

/**
 * Where the current page of a list starts. The offset belongs to the filters it was chosen for: any other search, filter
 * or order starts at the first page again, whoever changed it.
 */
export function useOffset(filters: string): readonly [number, (offset: number) => void] {
  const [at, setAt] = useState({ filters, offset: 0 });
  if (at.filters !== filters) setAt({ filters, offset: 0 });
  return [at.filters === filters ? at.offset : 0, (offset) => setAt({ filters, offset })];
}
