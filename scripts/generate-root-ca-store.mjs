import { readFileSync, writeFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_SOURCE = "https://curl.se/ca/cacert.pem";
const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outputPath = resolve(projectRoot, "src/shared/root-ca-store.json");
const source = process.argv[2] ?? DEFAULT_SOURCE;

async function loadSource() {
  if (/^https?:\/\//i.test(source)) {
    const response = await fetch(source);
    if (!response.ok) {
      throw new Error(`Failed to fetch ${source}: ${response.status} ${response.statusText}`);
    }
    return response.text();
  }
  return readFileSync(resolve(projectRoot, source), "utf8");
}

function parseSnapshot(bundle) {
  const match = bundle.match(/^## Certificate data from Mozilla as of:\s*(.+?)\s*$/m);
  if (!match) {
    return new Date().toISOString();
  }
  const parsed = new Date(match[1]);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Unable to parse Mozilla bundle date: ${match[1]}`);
  }
  return parsed.toISOString();
}

const bundle = await loadSource();
const pemBlocks =
  bundle.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
if (pemBlocks.length === 0) {
  throw new Error("No certificates found in the CA bundle");
}

const rootsByFingerprint = new Map();
for (const pemBlock of pemBlocks) {
  const pem = pemBlock.trim() + "\n";
  const certificate = new X509Certificate(pem);
  if (!certificate.ca) {
    continue;
  }
  rootsByFingerprint.set(certificate.fingerprint256, {
    subject: certificate.subject,
    pem,
  });
}

const roots = [...rootsByFingerprint.values()].sort((a, b) => {
  if (a.subject < b.subject) return -1;
  if (a.subject > b.subject) return 1;
  return 0;
});

const store = {
  source,
  snapshot: parseSnapshot(bundle),
  roots,
};

writeFileSync(outputPath, JSON.stringify(store, null, 2) + "\n");
console.log(
  `Wrote ${roots.length} root CA certificates from ${source} (${store.snapshot}) to ${outputPath}`,
);
