import { getCommonName, getOrganization, getOrganizationalUnit, normalizeName } from "./dn";
import type { InferredRootCa } from "./types";

interface KnownP256RootDefinition {
  name: string;
  organization: string;
  fingerprintSha256: string;
  publicKeyLabel: string;
  match: {
    cn: string;
    o?: string;
    ou?: string;
  };
}

/**
 * Names of known public Root CAs with ECDSA P-256 keys. This list is only used
 * to display a possible root candidate when a server omits its root certificate;
 * it does not build or validate a certificate path or assert trust-store membership.
 */
export const KNOWN_PUBLIC_P256_ROOTS: readonly KnownP256RootDefinition[] = [
  {
    name: "Amazon Root CA 3",
    organization: "Amazon",
    fingerprintSha256:
      "18:CE:6C:FE:7B:F1:4E:60:B2:E3:47:B8:DF:E8:68:CB:31:D0:2E:BB:3A:DA:27:15:69:F5:03:43:B4:6D:B3:A4",
    publicKeyLabel: "ECDSA P-256 (secp256r1)",
    match: {
      cn: "Amazon Root CA 3",
      o: "Amazon",
    },
  },
  {
    name: "GlobalSign ECC Root CA - R4",
    organization: "GlobalSign",
    fingerprintSha256:
      "B0:85:D7:0B:96:4F:19:1A:73:E4:AF:0D:54:AE:7A:0E:07:AA:FD:AF:9B:71:DD:08:62:13:8A:B7:32:5A:24:A2",
    publicKeyLabel: "ECDSA P-256 (secp256r1)",
    match: {
      cn: "GlobalSign",
      o: "GlobalSign",
      ou: "GlobalSign ECC Root CA - R4",
    },
  },
  {
    name: "e-Szigno Root CA 2017",
    organization: "Microsec Ltd.",
    fingerprintSha256:
      "BE:B0:0B:30:83:9B:9B:C3:2C:32:E4:44:79:05:95:06:41:F2:64:21:B1:5E:D0:89:19:8B:51:8A:E2:EA:1B:99",
    publicKeyLabel: "ECDSA P-256 (secp256r1)",
    match: {
      cn: "e-Szigno Root CA 2017",
      o: "Microsec Ltd.",
    },
  },
  {
    name: "Trustwave Global ECC P256 Certification Authority",
    organization: "Trustwave Holdings, Inc.",
    fingerprintSha256:
      "94:5B:BC:82:5E:A5:54:F4:89:D1:FD:51:A7:3D:DF:2D:62:4A:C9:0B:DD:0D:66:33:5D:37:56:C3:B2:7C:C1:8E",
    publicKeyLabel: "ECDSA P-256 (secp256r1)",
    match: {
      cn: "Trustwave Global ECC P256 Certification Authority",
      o: "Trustwave Holdings, Inc.",
    },
  },
];

export function matchKnownPublicP256Root(issuerDn: string): InferredRootCa | null {
  const cn = getCommonName(issuerDn);
  const o = getOrganization(issuerDn);
  const ou = getOrganizationalUnit(issuerDn);
  if (!cn) {
    return null;
  }

  const normalizedCn = normalizeName(cn);
  const normalizedO = o ? normalizeName(o) : null;
  const normalizedOu = ou ? normalizeName(ou) : null;

  for (const root of KNOWN_PUBLIC_P256_ROOTS) {
    if (normalizeName(root.match.cn) !== normalizedCn) {
      continue;
    }
    if (root.match.o && normalizedO !== normalizeName(root.match.o)) {
      continue;
    }
    if (root.match.ou && normalizedOu !== normalizeName(root.match.ou)) {
      continue;
    }
    return {
      name: root.name,
      organization: root.organization,
      fingerprintSha256: root.fingerprintSha256,
      publicKeyLabel: root.publicKeyLabel,
    };
  }

  return null;
}
