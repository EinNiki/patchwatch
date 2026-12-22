import NextLink from "next/link";
import type { ComponentProps } from "react";

/**
 * Link without the automatic prefetch of Next.js. Every page depends on the language cookie and is rendered per request, so a
 * prefetch would only bring the route tree: two requests for every link that scrolls into view (87 on the CVE list), and the
 * click is not faster for it. Where preloading pays off, the data of the target is fetched on hover (`prefetchApi`).
 */
export function Link(props: ComponentProps<typeof NextLink>) {
  return <NextLink prefetch={false} {...props} />;
}
