import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:tls";
import { connect, type AddressInfo } from "node:net";
import { X509Certificate } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import { findRootCaCandidates } from "../src/shared/root-ca-lookup";
import { normalizeDistinguishedName } from "../src/shared/dn";
import { normalizeHostname } from "../src/shared/hostname";
import { analyzeCertificateChain } from "../src/worker/certificate-analysis";
import { checkHostnameWithConnector } from "../src/worker/check-core";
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
const unknownIntermediatePem = fixture("unknown-intermediate-p384.pem").toString("utf8");
const mismatchedRootPem = fixture("mismatched-root-p384.pem").toString("utf8");
const crossSignedP384Pem = fixture("cross-signed-p384.pem").toString("utf8");
const crossSignedRootP384Pem = fixture("cross-signed-root-p384.pem").toString("utf8");
const p256LeafKey = fixture("leaf-p256.key");
const p256CaDer = new X509Certificate(p256CaPem).raw;
const p384CaDer = new X509Certificate(p384CaPem).raw;
const p256LeafDer = new X509Certificate(p256LeafPem).raw;
const p384CaLeafDer = new X509Certificate(p384CaLeafPem).raw;
const unknownIntermediateDer = new X509Certificate(unknownIntermediatePem).raw;
const crossSignedP384Der = new X509Certificate(crossSignedP384Pem).raw;

function rootEntry(pem: string): { subject: string; pem: string } {
  return { subject: new X509Certificate(pem).subject, pem };
}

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
    expect(normalizeHostname("https://github.com/")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 443,
    });
    expect(normalizeHostname("https://github.com")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 443,
    });
    expect(normalizeHostname("github.com:8080")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 8080,
    });
    expect(normalizeHostname("https://github.com:8888")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 8888,
    });
    expect(normalizeHostname("HTTPS://GitHub.COM:8443/")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 8443,
    });
    expect(normalizeHostname("github.com.:443")).toEqual({
      ok: true,
      hostname: "github.com",
      port: 443,
    });
  });

  it.each([
    "localhost",
    "localhost:8443",
    "127.0.0.1",
    "127.0.0.1:8443",
    "https://2130706433",
    "ftp://www.example.com",
    "www.example.com/path",
    "www.example.com:8443/path",
    "https://www.example.com:8443/path",
    "host.internal",
    "www.example.com:0",
    "www.example.com:65536",
    "www.example.com:-1",
    "www.example.com:",
    "www.example.com:https",
    "www.example.com:8080:443",
    "https://user@www.example.com:8443",
    "[::1]:443",
    "https://[::1]:8443",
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
      { now: new Date("2026-12-23T00:00:00Z") },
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

  it("finds P-256 and P-384 roots by their full issuer DN in the embedded root store", () => {
    const amazon = findRootCaCandidates("C=US\nO=Amazon\nCN=Amazon Root CA 3");
    expect(amazon).toHaveLength(1);
    expect(new X509Certificate(amazon[0]!.pem).publicKey.asymmetricKeyDetails?.namedCurve).toBe(
      "prime256v1",
    );

    const isrg = findRootCaCandidates("C=US\nO=Internet Security Research Group\nCN=ISRG Root X2");
    expect(isrg).toHaveLength(1);
    expect(new X509Certificate(isrg[0]!.pem).publicKey.asymmetricKeyDetails?.namedCurve).toBe(
      "secp384r1",
    );
  });

  it("treats DN attribute OIDs and their names as equivalent", () => {
    expect(
      normalizeDistinguishedName(
        "C=HU\nL=Budapest\nO=Microsec Ltd.\n2.5.4.97=VATHU-23584497\nCN=e-Szigno TLS Root CA 2023",
      ),
    ).toBe(
      normalizeDistinguishedName(
        "C=HU\nL=Budapest\nO=Microsec Ltd.\norganizationIdentifier=VATHU-23584497\nCN=e-Szigno TLS Root CA 2023",
      ),
    );
  });

  it("confirms an omitted P-256 root by issuer DN and signature", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [p256LeafDer], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      { rootStore: [rootEntry(p256CaPem)] },
    );
    expect(result.verdict).toBe("p256-root-detected");
    expect(result.verdictLabel).toBe("P-256ルートCAを検出");
    expect(result.rootIncluded).toBe(false);
    expect(result.inferredP256Root?.name).toBe("Test P-256 Root CA");
    expect(result.affectedCas[0]).toMatchObject({
      name: "Test P-256 Root CA",
      source: "inferred-public-root",
    });
  });

  it("confirms an omitted P-384 root without flagging the P-256 leaf", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [p384CaLeafDer], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      { rootStore: [rootEntry(p384CaPem)] },
    );
    expect(result.verdict).toBe("no-p256-ca-detected");
    expect(result.leafUsesP256).toBe(true);
    expect(result.affectedCas).toHaveLength(0);
    expect(result.notes.join("\n")).toContain("署名を確認しました");
  });

  it("confirms a cross-signed root by matching its subject and public key", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [crossSignedP384Der], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      { rootStore: [rootEntry(crossSignedRootP384Pem)] },
    );
    expect(result.verdict).toBe("no-p256-ca-detected");
    expect(result.affectedCas).toHaveLength(0);
    expect(result.notes.join("\n")).toContain("クロス署名版");
  });

  it("asks for confirmation when the omitted root is not in the store", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [unknownIntermediateDer], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      { rootStore: [] },
    );
    expect(result.verdict).toBe("root-check-needed");
    expect(result.verdictLabel).toBe("ルートCAを確認できません");
    expect(result.notes.join("\n")).toContain("同梱の公開ルートCAストアに含まれていません");
  });

  it("asks for confirmation when a matching root name has an unrelated key", () => {
    const result = analyzeCertificateChain(
      "www.example.com",
      443,
      { chain: [unknownIntermediateDer], protocol: "TLS 1.3", cipherSuite: 0x1301 },
      { rootStore: [rootEntry(mismatchedRootPem)] },
    );
    expect(result.verdict).toBe("root-check-needed");
    expect(result.notes.join("\n")).toContain("署名を検証できませんでした");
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
  it("returns the page, favicon, OGP image, and health response", async () => {
    const app = createApp(() => {
      throw new Error("connector must not be used");
    });
    const page = await app.request("/");
    const health = await app.request("/api/health");
    const ogpImage = await app.request("/ogp-v2.png");
    const legacyOgpImage = await app.request("/ogp.png");
    expect(page.status).toBe(200);
    expect(page.headers.get("content-security-policy")).toContain("script-src 'self'");
    const pageText = await page.text();
    expect(pageText).toContain('placeholder="apple.com"');
    expect(pageText).toContain('id="example-button">apple.com</button>');
    expect(pageText).not.toContain("www.example.com");
    expect(pageText).not.toContain("topbar-note");
    expect(pageText).not.toContain("TLS 1.2 / TLS 1.3 · Cloudflare Workers");
    expect(pageText).toContain('<link rel="icon" type="image/svg+xml" href="/favicon.svg">');
    expect(pageText).toContain("<title>CA証明書のP-256鍵をチェック｜P-256 CAチェッカー</title>");
    expect(pageText).toContain(
      '<link rel="canonical" href="https://p256-ca-cert-checker.yfujii.net/">',
    );
    expect(pageText).toContain(
      '<meta property="og:image" content="https://p256-ca-cert-checker.yfujii.net/ogp-v2.png">',
    );
    expect(pageText).toContain(
      '<meta property="og:image:secure_url" content="https://p256-ca-cert-checker.yfujii.net/ogp-v2.png">',
    );
    expect(pageText).toContain(
      '<meta name="twitter:image" content="https://p256-ca-cert-checker.yfujii.net/ogp-v2.png">',
    );
    expect(pageText).not.toContain('content="https://p256-ca-cert-checker.yfujii.net/ogp.png"');
    expect(pageText).toContain('<meta name="twitter:card" content="summary_large_image">');
    expect(pageText).toContain("https://github.com/yuuturn/p256-ca-cert-checker");
    expect(pageText).toContain("https://qiita.com/belgianbeer/items/ba670ef591090475b33b");
    expect(pageText).toContain("https://github.com/belgianbeer/check-p256-ca");
    expect(pageText).toContain(
      "https://blog.google/security/keeping-https-connections-safe-in-chrome/",
    );
    expect(pageText).toContain(
      "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/",
    );
    expect(pageText).toContain("https://github.com/apple/apple-root-program/blob/main/policy.md");
    expect(pageText).toContain(
      "https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c?pli=1",
    );
    expect(pageText).toContain("政府・標準化機関の案内");
    expect(pageText).toContain(
      "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/",
    );
    expect(pageText).toContain(
      "https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition",
    );
    expect(pageText).toContain(
      "https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography",
    );
    expect(pageText).toContain("2027年3月15日");
    expect(pageText).toContain("2027年1月15日");
    expect(pageText).toContain("WebView2");
    const appJs = await app.request("/app.js");
    expect(appJs.status).toBe(200);
    expect(await appJs.text()).toContain('input.value = "apple.com"');
    const favicon = await app.request("/favicon.svg");
    expect(favicon.status).toBe(200);
    expect(favicon.headers.get("content-type")).toContain("image/svg+xml");
    expect(favicon.headers.get("cache-control")).toContain("max-age=86400");
    const faviconText = await favicon.text();
    expect(faviconText).toContain("<svg");
    expect(faviconText).toContain('viewBox="0 0 64 64"');
    expect(faviconText).toContain("#1769aa");
    expect(faviconText).not.toContain("rx=");
    expect(ogpImage.status).toBe(200);
    expect(ogpImage.headers.get("content-type")).toContain("image/png");
    expect(ogpImage.headers.get("cache-control")).toContain("max-age=86400");
    const ogpImageBytes = new Uint8Array(await ogpImage.arrayBuffer());
    expect([...ogpImageBytes.subarray(0, 8)]).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
    expect([...ogpImageBytes.subarray(16, 24)]).toEqual([0, 0, 4, 176, 0, 0, 2, 118]);
    expect(legacyOgpImage.status).toBe(200);
    expect(legacyOgpImage.headers.get("content-type")).toContain("image/png");
    expect(new Uint8Array(await legacyOgpImage.arrayBuffer())).toEqual(ogpImageBytes);
    const healthPayload = (await health.json()) as { ok: boolean };
    expect(healthPayload.ok).toBe(true);
  });

  it("uses a full-width grid layout for the hostname form on mobile", async () => {
    const app = createApp(() => {
      throw new Error("connector must not be used");
    });
    const page = await app.request("/");
    const pageText = await page.text();
    expect(pageText).toContain("input { width: 100%;");
    expect(pageText).toContain(".form-row { display: grid; grid-template-columns: 1fr; }");
  });

  it("uses square corners for all UI enclosures", async () => {
    const app = createApp(() => {
      throw new Error("connector must not be used");
    });
    const page = await app.request("/");
    const pageText = await page.text();
    const radii = [...pageText.matchAll(/border-radius:\s*([^;]+);/g)].map((match) =>
      match[1]!.trim(),
    );
    expect(radii.length).toBeGreaterThan(0);
    expect(radii.every((value) => value === "0")).toBe(true);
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

  it("rejects an invalid port before opening a socket", async () => {
    let connectorCalled = false;
    const app = createApp(() => {
      connectorCalled = true;
      throw new Error("must not connect");
    });
    const response = await app.request("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hostname: "https://example.com:70000" }),
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ ok: false, code: "INVALID_HOSTNAME" });
    expect(connectorCalled).toBe(false);
  });

  it("checks TLS on the specified port with SNI set to the bare hostname", async () => {
    const { server, port } = await startTlsServer("TLSv1.3");
    try {
      const calls: { hostname: string; port: number }[] = [];
      const app = createApp((hostname, connectPort) => {
        calls.push({ hostname, port: connectPort });
        return connectNodeSocket(port);
      });
      const response = await app.request("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hostname: `https://example.com:${port}/` }),
      });
      expect(response.status).toBe(200);
      const payload = (await response.json()) as {
        ok: boolean;
        hostname: string;
        port: number;
        verdict: string;
      };
      expect(payload.ok).toBe(true);
      expect(payload.hostname).toBe("example.com");
      expect(payload.port).toBe(port);
      expect(payload.verdict).toBe("p256-ca-detected");
      expect(calls).toEqual([{ hostname: "example.com", port }]);

      const defaultPortResult = await checkHostnameWithConnector(
        "https://example.com/",
        (hostname, connectPort) => {
          expect(connectPort).toBe(443);
          expect(hostname).toBe("example.com");
          return connectNodeSocket(port);
        },
      );
      expect(defaultPortResult.ok).toBe(true);
      if (defaultPortResult.ok) {
        expect(defaultPortResult.port).toBe(443);
      }
    } finally {
      await stopServer(server);
    }
  });
});
