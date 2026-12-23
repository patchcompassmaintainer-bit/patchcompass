import NextLink from "next/link";
import type { ComponentProps } from "react";

/**
 * next/link without prefetching. Every page here is rendered per request for the signed-in member, so a prefetch cannot be
 * reused: it only costs a request to this server and to the API for each link on screen (about 40 per page view on a list).
 */
export default function Link(props: ComponentProps<typeof NextLink>) {
  return <NextLink prefetch={false} {...props} />;
}
