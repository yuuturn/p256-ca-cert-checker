import rootCaStoreData from "./root-ca-store.json";
import { normalizeDistinguishedName } from "./dn";

export interface RootCaStoreEntry {
  subject: string;
  pem: string;
}

interface RootCaStoreData {
  source: string;
  snapshot: string;
  roots: readonly RootCaStoreEntry[];
}

const storeData = rootCaStoreData as RootCaStoreData;

export const ROOT_CA_STORE_SOURCE = storeData.source;
export const ROOT_CA_STORE_SNAPSHOT = storeData.snapshot;
export const ROOT_CA_STORE = storeData.roots;

function buildIndex(roots: readonly RootCaStoreEntry[]): Map<string, RootCaStoreEntry[]> {
  const index = new Map<string, RootCaStoreEntry[]>();
  for (const root of roots) {
    const key = normalizeDistinguishedName(root.subject);
    const existing = index.get(key);
    if (existing) {
      existing.push(root);
    } else {
      index.set(key, [root]);
    }
  }
  return index;
}

const defaultIndex = buildIndex(ROOT_CA_STORE);

/**
 * Returns root certificates whose subject matches the issuer DN. The default
 * store is the Mozilla CA bundle snapshot committed to this repository. Tests
 * can inject a smaller store.
 */
export function findRootCaCandidates(
  issuerDn: string,
  roots: readonly RootCaStoreEntry[] = ROOT_CA_STORE,
): readonly RootCaStoreEntry[] {
  const index = roots === ROOT_CA_STORE ? defaultIndex : buildIndex(roots);
  return index.get(normalizeDistinguishedName(issuerDn)) ?? [];
}
