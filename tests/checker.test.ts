import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:tls";
import { connect, type AddressInfo } from "node:net";
import { X509Certificate } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { matchKnownPublicP256Root } from "../src/shared/known-p256-roots";
import { normalizeHostname } from "../src/shared/hostname";
import { analyzeCertificateChain } from "../src/worker/certificate-analysis";
import { createApp } from "../src/worker/app";
import {
  probeCertificateChain,
  type SocketLike,
  type TlsConnector,
} from "../src/worker/tls/client";

function fixture(name: string): Buffer {
  return readFileSync(new URL("./fixtures/" + name, import.meta.url));
}

const p256CaPem = fixture("ca-p256.pem").toString("utf8");
const p384CaPem = fixture("ca-p384.pem").toString("utf8");
const p256LeafPem = fixture("leaf-p256.pem").toString("utf8");
const p384CaLeafPem = fixture("leaf-p384-ca.pem").toString("utf8");
const p256LeafKey = fixture("leaf-p256.key");
const p256CaDer = new X509Certificate(p256CaPem).raw;
const p384CaDer = new X509Certificate(p384CaPem).raw;
const p256LeafDer = new X509Certificate(p256LeafPem).raw;
const p384CaLeafDer = new X509Certificate(p384CaLeafPem).raw;

function connectNodeSocket(port: number): SocketLike {
  const socket = connect({ host: "127.0.0.1", port });
  return {
    readable: new ReadableStream<Uint8Array>({
      start(controller) {
        socket.on("data", (chunk: Buffer) => {
          try {
            controller.enqueue(new Uint8Array(chunk));
          } catch {
            socket.destroy();
          }
        });
        socket.on("end", () => {
          try {
            controller.close();
          } catch {
            // The stream may already be closed after the certificate arrives.
          }
        });
        socket.on("error", (error) => {
          try {
            controller.error(error);
          } catch {
            // The stream may already be closed after a socket error.
          }
        });
        socket.on("close", () => {
          try {
            controller.close();
          } catch {
            // Ignore duplicate stream closure during teardown.
          }
        });
      },
      cancel() {
        socket.destroy();
      },
    }),
    writable: new WritableStream<Uint8Array>({
      write(chunk) {
        return new Promise<void>((resolve, reject) => {
          socket.write(chunk, (error) => (error ? reject(error) : resolve()));
        });
      },
      abort() {
        socket.destroy();
      },
    }),
    async close() {
      socket.destroy();
    },
  };
}

function localConnector(port: number): TlsConnector {
  return () => connectNodeSocket(port);
}

async function startTlsServer(
  version: "TLSv1.2" | "TLSv1.3",
): Promise<{ server: Server; port: number }> {
  const server = createServer({
    key: p256LeafKey,
    cert: p256LeafPem + "\n" + p256CaPem,
    minVersion: version,
    maxVersion: version,
  });
  server.on("tlsClientError", () => {
    // The probe intentionally closes after reading the Certificate message.
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  return { server, port: (server.address() as AddressInfo).port };
}

async function stopServer(server: Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

describe("hostname validation", () => {
  it("normalizes public FQDNs and HTTPS URLs", () => {
    expect(normalizeHostname(" www.example.com ")).toEqual({
      ok: true,
      hostname: "www.example.com",
      port: 443,
    });
    expect(normalizeHostname("https://www.example.com/")).toEqual({
      ok: true,
      hostname: "www.example.com",
      port: 443,
    });
  });

  it.each([
    "localhost",
    "127.0.0.1",
    "https://2130706433",
    "www.example.com:8443",
    "www.example.com/path",
    "host.internal",
  ])("rejects unsafe or unsupported input %s", (hostname) => {
    expect(normalizeHostname(hostname).ok).toBe(false);
  });
});

describe("CA public-key analysis", () => {
  it("detects the CA key curve, not just the leaf key or TLS key_share", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [p256LeafDer, p256CaDer], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      new Date("2026-12-23T00:00:00Z"),
    );
    expect(result.verdict).toBe("p256-ca-detected");
    expect(result.affectedCas[0]?.keyLabel).toBe("ECDSA P-256 (secp256r1)");
    expect(result.chain[0]?.publicKey.isEcdsaP256).toBe(true);
    expect(result.chain[1]?.publicKey.curveOid).toBe("1.2.840.10045.3.1.7");
    expect(result.rootIncluded).toBe(true);
  });

  it("does not confuse a P-256 leaf with a P-256 CA key", () => {
    const result = analyzeCertificateChain("www.example.com", 443, {
      chain: [p384CaLeafDer, p384CaDer],
      protocol: "TLS 1.2",
      cipherSuite: 0xc02b,
    });
    expect(result.verdict).toBe("no-p256-ca-detected");
    expect(result.affectedCas).toHaveLength(0);
    expect(result.chain[0]?.publicKey.isEcdsaP256).toBe(true);
    expect(result.chain[1]?.publicKey.curve).toBe("secp384r1");
  });

  it("recognizes a known P-256 root by the top certificate issuer name only", () => {
    const root = matchKnownPublicP256Root("CN=Amazon Root CA 3\nO=Amazon\nC=US");
    expect(root?.name).toBe("Amazon Root CA 3");
  });

  it("treats a CA:TRUE certificate at the first position as a CA certificate", () => {
    const result = analyzeCertificateChain("www.example.com", 443, {
      chain: [p256CaDer],
      protocol: "TLS 1.3",
      cipherSuite: 0x1301,
    });
    expect(result.chain[0]?.isCa).toBe(true);
    expect(result.chain[0]?.role).toBe("root");
    expect(result.verdict).toBe("p256-ca-detected");
    expect(result.affectedCas[0]?.role).toBe("root");
  });
});

describe.each(["TLSv1.2", "TLSv1.3"] as const)("certificate probe (%s)", (version) => {
  let server: Server;
  let port: number;
  beforeAll(async () => {
    ({ server, port } = await startTlsServer(version));
  });
  afterAll(async () => {
    await stopServer(server);
  });
  it("reads the server chain and detects its P-256 CA key", async () => {
    const probe = await probeCertificateChain("www.example.com", localConnector(port), {
      timeoutMs: 5000,
    });
    expect(probe.protocol).toBe(version === "TLSv1.2" ? "TLS 1.2" : "TLS 1.3");
    expect(probe.chain).toHaveLength(2);
    const result = analyzeCertificateChain("www.example.com", 443, probe);
    expect(result.verdict).toBe("p256-ca-detected");
    expect(result.affectedCas[0]?.name).toBe("Test P-256 Root CA");
  });
});

describe("Hono API", () => {
  it("returns the page and health response", async () => {
    const app = createApp(() => {
      throw new Error("connector must not be used");
    });
    const page = await app.request("/");
    const health = await app.request("/api/health");
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toContain("script-src 'self'");
    const pageText = await page.text();
    expect(pageText).toContain("www.example.com");
    expect(pageText).toContain("https://github.com/yuuturn/p256-ca-cert-checker");
    expect(pageText).toContain("https://qiita.com/belgianbeer/items/ba670ef591090475b33b");
    const healthPayload = (await health.json()) as { ok: boolean };
    expect(healthPayload.ok).toBe(true);
  });

  it("rejects a local hostname before opening a socket", async () => {
    let connectorCalled = false;
    const app = createApp(() => {
      connectorCalled = true;
      throw new Error("must not connect");
    });
    const response = await app.request("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname: "localhost" }),
    });
    expect(response.status).toBe(400);
    expect(connectorCalled).toBe(false);
  });
});
