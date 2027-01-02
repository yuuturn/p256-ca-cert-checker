import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { CLIENT_JS } from "./client";
import { FAVICON_SVG } from "./favicon";
import { OGP_IMAGE_BYTES } from "./og-image";
import { HOME_PAGE } from "./page";
import { checkHostnameWithConnector } from "./check-core";
import type { CheckErrorCode, CheckFailure } from "../shared/types";
import type { TlsConnector } from "./tls/client";

const MAX_REQUEST_BODY_BYTES = 4096;

function failure(code: CheckErrorCode, error: string): CheckFailure {
  return { ok: false, code, error };
}

function statusForCode(code: CheckErrorCode): 400 | 404 | 405 | 413 | 415 | 500 | 502 | 504 {
  switch (code) {
    case "INVALID_HOSTNAME":
    case "BAD_REQUEST":
      return 400;
    case "NOT_FOUND":
      return 404;
    case "METHOD_NOT_ALLOWED":
      return 405;
    case "PAYLOAD_TOO_LARGE":
      return 413;
    case "UNSUPPORTED_MEDIA_TYPE":
      return 415;
    case "TLS_TIMEOUT":
      return 504;
    case "TLS_CONNECTION_FAILED":
    case "TLS_UNSUPPORTED":
    case "TLS_HANDSHAKE_FAILED":
    case "CERTIFICATE_PARSE_FAILED":
      return 502;
    case "INTERNAL_ERROR":
      return 500;
  }
}

export function createApp(connector: TlsConnector) {
  const app = new Hono();

  app.use("*", async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("Referrer-Policy", "no-referrer");
    c.header("X-Frame-Options", "DENY");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    c.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    );
  });

  app.get("/", (c) => c.html(HOME_PAGE));
  app.get("/favicon.svg", (c) =>
    c.body(FAVICON_SVG, 200, {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": "public, max-age=86400",
    }),
  );
  // X caches card images by URL for days without a public purge tool. Bump the path
  // referenced in meta tags on artwork changes, and keep serving older paths too.
  for (const path of ["/ogp-v2.png", "/ogp.png"] as const) {
    app.get(path, (c) =>
      c.body(OGP_IMAGE_BYTES, 200, {
        "Content-Type": "image/png",
        "Cache-Control": "public, max-age=86400",
      }),
    );
  }
  app.get("/app.js", (c) =>
    c.body(CLIENT_JS, 200, {
      "Content-Type": "text/javascript; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    }),
  );

  app.get("/api/health", (c) => c.json({ ok: true, service: "p256-ca-cert-checker" }));
  app.all(
    "/api/check",
    bodyLimit({
      maxSize: MAX_REQUEST_BODY_BYTES,
      onError: (c) => c.json(failure("PAYLOAD_TOO_LARGE", "リクエストが大きすぎます。"), 413),
    }),
    async (c) => {
      if (c.req.method !== "POST") {
        c.header("Allow", "POST");
        return c.json(failure("METHOD_NOT_ALLOWED", "POSTメソッドのみ対応しています。"), 405);
      }

      const contentType = c.req.header("content-type")?.toLowerCase() ?? "";
      if (!contentType.startsWith("application/json")) {
        return c.json(
          failure("UNSUPPORTED_MEDIA_TYPE", "Content-Type: application/json を指定してください。"),
          415,
        );
      }

      let payload: unknown;
      try {
        const text = await c.req.text();
        if (new TextEncoder().encode(text).byteLength > MAX_REQUEST_BODY_BYTES) {
          return c.json(failure("PAYLOAD_TOO_LARGE", "リクエストが大きすぎます。"), 413);
        }
        payload = JSON.parse(text);
      } catch {
        return c.json(failure("BAD_REQUEST", "リクエストのJSONが不正です。"), 400);
      }

      if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
        return c.json(failure("BAD_REQUEST", "hostnameを指定してください。"), 400);
      }
      const hostname = (payload as { hostname?: unknown }).hostname;
      if (typeof hostname !== "string") {
        return c.json(failure("BAD_REQUEST", "hostnameを指定してください。"), 400);
      }

      const result = await checkHostnameWithConnector(hostname, connector);
      return c.json(result, result.ok ? 200 : statusForCode(result.code));
    },
  );

  app.notFound((c) => {
    if (c.req.path.startsWith("/api/")) {
      return c.json(failure("NOT_FOUND", "APIが見つかりません。"), 404);
    }
    return c.text("Not Found", 404);
  });

  app.onError((_error, c) =>
    c.json(failure("INTERNAL_ERROR", "予期しないエラーが発生しました。"), 500),
  );

  return app;
}
