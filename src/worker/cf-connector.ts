import { connect } from "cloudflare:sockets";
import type { SocketLike, TlsConnector } from "./tls/client";

/**
 * Opens a plain TCP connection in Cloudflare Workers so the minimal TLS probe
 * can negotiate TLS 1.2 / TLS 1.3 and inspect the server's Certificate message.
 */
export const connectCloudflareSocket: TlsConnector = (hostname, port): SocketLike => {
  return connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: false });
};
