export type PublicKeyAlgorithm = "ECDSA" | "RSA" | "Ed25519" | "Ed448" | "Unknown";

export interface PublicKeyInfo {
  algorithm: PublicKeyAlgorithm;
  curve: string | null;
  curveOid: string | null;
  keyBits: number | null;
  label: string;
  isEcdsaP256: boolean;
}

export type CertificateRole = "leaf" | "leaf-ca" | "intermediate" | "root" | "extra";

export interface CertificateInfo {
  index: number;
  role: CertificateRole;
  subject: string;
  subjectCn: string | null;
  subjectO: string | null;
  subjectOu: string | null;
  issuer: string;
  issuerCn: string | null;
  issuerO: string | null;
  notBefore: string;
  notAfter: string;
  expired: boolean;
  serialNumber: string;
  fingerprintSha256: string;
  isCa: boolean;
  isSelfSigned: boolean;
  publicKey: PublicKeyInfo;
}

export interface InferredRootCa {
  name: string;
  organization: string;
  fingerprintSha256: string;
  publicKeyLabel: string;
}

export interface AffectedCaSummary {
  name: string;
  role: "leaf-ca" | "intermediate" | "root" | "inferred-root";
  keyLabel: string;
  source: "presented" | "inferred-public-root";
}

export type CheckVerdict =
  | "p256-ca-detected"
  | "p256-root-detected"
  | "root-check-needed"
  | "no-p256-ca-detected"
  | "incomplete-chain";

export type CheckReason =
  | "presented-ca-p256"
  | "inferred-root-p256"
  | "root-unconfirmed"
  | "no-p256-ca-found"
  | "intermediate-missing";

export interface CheckSuccess {
  ok: true;
  hostname: string;
  port: number;
  tlsProtocol: "TLS 1.2" | "TLS 1.3";
  verdict: CheckVerdict;
  verdictLabel: string;
  reason: CheckReason;
  summary: string;
  affectedCas: AffectedCaSummary[];
  leafUsesP256: boolean;
  rootIncluded: boolean;
  topIssuer: string;
  inferredP256Root: InferredRootCa | null;
  notes: string[];
  chain: CertificateInfo[];
  checkedAt: string;
}

export type CheckErrorCode =
  | "INVALID_HOSTNAME"
  | "BAD_REQUEST"
  | "NOT_FOUND"
  | "METHOD_NOT_ALLOWED"
  | "PAYLOAD_TOO_LARGE"
  | "UNSUPPORTED_MEDIA_TYPE"
  | "TLS_TIMEOUT"
  | "TLS_CONNECTION_FAILED"
  | "TLS_UNSUPPORTED"
  | "TLS_HANDSHAKE_FAILED"
  | "CERTIFICATE_PARSE_FAILED"
  | "INTERNAL_ERROR";

export interface CheckFailure {
  ok: false;
  code: CheckErrorCode;
  error: string;
}

export type CheckResponse = CheckSuccess | CheckFailure;
