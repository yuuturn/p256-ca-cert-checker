import { X509Certificate, type KeyObject } from "node:crypto";
import {
  getCommonName,
  getOrganization,
  getOrganizationalUnit,
  normalizeDistinguishedName,
} from "../shared/dn";
import {
  findRootCaCandidates,
  ROOT_CA_STORE,
  ROOT_CA_STORE_SNAPSHOT,
  type RootCaStoreEntry,
} from "../shared/root-ca-lookup";
import type {
  AffectedCaSummary,
  CertificateInfo,
  CheckReason,
  CheckSuccess,
  CheckVerdict,
  InferredRootCa,
  PublicKeyAlgorithm,
  PublicKeyInfo,
} from "../shared/types";
import type { TlsProbeResult } from "./tls/client";

export class CertificateParseError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "CertificateParseError";
  }
}

function keyAlgorithm(type: string | undefined): PublicKeyAlgorithm {
  switch (type) {
    case "ec":
      return "ECDSA";
    case "rsa":
    case "rsa-pss":
      return "RSA";
    case "ed25519":
      return "Ed25519";
    case "ed448":
      return "Ed448";
    default:
      return "Unknown";
  }
}

function curveOid(curve: string | null): string | null {
  switch (curve?.toLowerCase()) {
    case "prime256v1":
    case "secp256r1":
    case "p-256":
      return "1.2.840.10045.3.1.7";
    case "secp384r1":
    case "p-384":
      return "1.3.132.0.34";
    case "secp521r1":
    case "p-521":
      return "1.3.132.0.35";
    default:
      return null;
  }
}

function isP256Curve(curve: string | null): boolean {
  return curve !== null && ["prime256v1", "secp256r1", "p-256"].includes(curve.toLowerCase());
}

function publicKeyInfo(key: KeyObject): PublicKeyInfo {
  const algorithm = keyAlgorithm(key.asymmetricKeyType);
  const curve = key.asymmetricKeyDetails?.namedCurve ?? null;
  const keyBits =
    key.asymmetricKeyDetails?.modulusLength ??
    (algorithm === "ECDSA" && isP256Curve(curve) ? 256 : null);
  const isEcdsaP256 = algorithm === "ECDSA" && isP256Curve(curve);

  let label: string = algorithm;
  if (algorithm === "ECDSA") {
    label = curve ? "ECDSA " + curve : "ECDSA (曲線不明)";
    if (isEcdsaP256) {
      label = "ECDSA P-256 (secp256r1)";
    }
  } else if (algorithm === "RSA" && keyBits) {
    label = "RSA " + keyBits + " bit";
  }

  return {
    algorithm,
    curve,
    curveOid: curveOid(curve),
    keyBits,
    label,
    isEcdsaP256,
  };
}

function isSelfSigned(certificate: X509Certificate): boolean {
  if (
    normalizeDistinguishedName(certificate.subject) !==
    normalizeDistinguishedName(certificate.issuer)
  ) {
    return false;
  }
  try {
    return certificate.verify(certificate.publicKey);
  } catch {
    return false;
  }
}

interface ParsedCertificate {
  info: CertificateInfo;
  certificate: X509Certificate;
}

function parseCertificate(der: Uint8Array, index: number, now: Date): ParsedCertificate {
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(der);
  } catch (error) {
    throw new CertificateParseError("取得した証明書を解析できませんでした。", { cause: error });
  }

  const notBefore = new Date(certificate.validFrom);
  const notAfter = new Date(certificate.validTo);
  if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime())) {
    throw new CertificateParseError("証明書の有効期間を解釈できませんでした。");
  }

  const isCa = certificate.ca;
  const selfSigned = isSelfSigned(certificate);
  const role = isCa
    ? selfSigned
      ? "root"
      : index === 0
        ? "leaf-ca"
        : "intermediate"
    : index === 0
      ? "leaf"
      : "extra";

  const info: CertificateInfo = {
    index,
    role,
    subject: certificate.subject,
    subjectCn: getCommonName(certificate.subject),
    subjectO: getOrganization(certificate.subject),
    subjectOu: getOrganizationalUnit(certificate.subject),
    issuer: certificate.issuer,
    issuerCn: getCommonName(certificate.issuer),
    issuerO: getOrganization(certificate.issuer),
    notBefore: notBefore.toISOString(),
    notAfter: notAfter.toISOString(),
    expired: notAfter.getTime() < now.getTime(),
    serialNumber: certificate.serialNumber,
    fingerprintSha256: certificate.fingerprint256,
    isCa,
    isSelfSigned: selfSigned,
    publicKey: publicKeyInfo(certificate.publicKey),
  };

  return { info, certificate };
}

type RootCheckStatus = "included" | "verified" | "not-found" | "signature-mismatch";
type RootResolutionMethod = "issuer-signature" | "cross-signed-root";

interface RootCheckResult {
  status: RootCheckStatus;
  isP256: boolean;
  root: InferredRootCa | null;
  method: RootResolutionMethod | null;
}

function topPresentedCertificate(parsed: readonly ParsedCertificate[]): ParsedCertificate {
  const highestPresentedCa = [...parsed].reverse().find((item) => item.info.isCa);
  return highestPresentedCa ?? parsed[parsed.length - 1]!;
}

function resolveRootCa(
  top: ParsedCertificate,
  rootStore: readonly RootCaStoreEntry[],
): RootCheckResult {
  const candidates = findRootCaCandidates(top.info.issuer, rootStore);
  for (const candidate of candidates) {
    let rootCertificate: X509Certificate;
    try {
      rootCertificate = new X509Certificate(candidate.pem);
    } catch {
      continue;
    }

    let verified = false;
    try {
      verified = top.certificate.verify(rootCertificate.publicKey);
    } catch {
      verified = false;
    }
    if (!verified) {
      continue;
    }

    return verifiedRoot(rootCertificate, "issuer-signature");
  }

  if (top.info.isCa) {
    const subjectCandidates = findRootCaCandidates(top.info.subject, rootStore);
    for (const candidate of subjectCandidates) {
      let rootCertificate: X509Certificate;
      try {
        rootCertificate = new X509Certificate(candidate.pem);
      } catch {
        continue;
      }

      let sameKey = false;
      try {
        sameKey = top.certificate.publicKey.equals(rootCertificate.publicKey);
      } catch {
        sameKey = false;
      }
      if (sameKey) {
        return verifiedRoot(rootCertificate, "cross-signed-root");
      }
    }
  }

  return {
    status: candidates.length > 0 ? "signature-mismatch" : "not-found",
    isP256: false,
    root: null,
    method: null,
  };
}

function verifiedRoot(
  rootCertificate: X509Certificate,
  method: RootResolutionMethod,
): RootCheckResult {
  const rootKey = publicKeyInfo(rootCertificate.publicKey);
  const subject = rootCertificate.subject;
  return {
    status: "verified",
    isP256: rootKey.isEcdsaP256,
    root: {
      name: getCommonName(subject) ?? subject,
      organization: getOrganization(subject) ?? "",
      fingerprintSha256: rootCertificate.fingerprint256,
      publicKeyLabel: rootKey.label,
    },
    method,
  };
}

function resultFor(
  hostname: string,
  port: number,
  probe: TlsProbeResult,
  now: Date,
  rootStore: readonly RootCaStoreEntry[],
): CheckSuccess {
  if (probe.chain.length === 0) {
    throw new CertificateParseError("サーバーから証明書が返されませんでした。");
  }

  const parsed = probe.chain.map((der, index) => parseCertificate(der, index, now));
  const chain = parsed.map((item) => item.info);
  const caCertificates = chain.filter((certificate) => certificate.isCa);
  const p256Cas = caCertificates.filter((certificate) => certificate.publicKey.isEcdsaP256);
  const top = topPresentedCertificate(parsed);
  const rootIncluded = chain.some((certificate) => certificate.isCa && certificate.isSelfSigned);
  const rootCheck: RootCheckResult = rootIncluded
    ? { status: "included", isP256: false, root: null, method: null }
    : resolveRootCa(top, rootStore);
  const inferredP256Root =
    rootCheck.status === "verified" && rootCheck.isP256 ? rootCheck.root : null;
  const rootUnconfirmed = !rootIncluded && rootCheck.status !== "verified";
  const leafUsesP256 = chain[0]?.publicKey.isEcdsaP256 ?? false;

  let verdict: CheckVerdict;
  let reason: CheckReason;
  let verdictLabel: string;
  let summary: string;
  const affectedCas: AffectedCaSummary[] = p256Cas.map((certificate) => ({
    name: certificate.subjectCn ?? certificate.subject,
    role:
      certificate.role === "root"
        ? "root"
        : certificate.role === "leaf-ca"
          ? "leaf-ca"
          : "intermediate",
    keyLabel: certificate.publicKey.label,
    source: "presented",
  }));

  if (p256Cas.length > 0) {
    verdict = "p256-ca-detected";
    reason = "presented-ca-p256";
    verdictLabel = "ECDSA P-256 のCA鍵を検出";
    summary = "サーバーが提示したCA証明書にECDSA P-256公開鍵が含まれています。";
  } else if (inferredP256Root) {
    verdict = "p256-root-detected";
    reason = "inferred-root-p256";
    verdictLabel = "P-256ルートCAを検出";
    summary =
      rootCheck.method === "cross-signed-root"
        ? "提示された最上位CA証明書は、同梱の公開ルートCAストアにあるECDSA P-256ルートCAとsubject・公開鍵が一致するクロス署名版です。"
        : "サーバーはルートCAを提示していませんが、最上位CA証明書の発行者と署名から、ECDSA P-256公開鍵を持つルートCAを確認しました。";
    affectedCas.push({
      name: inferredP256Root.name,
      role: "inferred-root",
      keyLabel: inferredP256Root.publicKeyLabel,
      source: "inferred-public-root",
    });
  } else if (caCertificates.length === 0) {
    if (rootCheck.status === "verified") {
      verdict = "no-p256-ca-detected";
      reason = "no-p256-ca-found";
      verdictLabel = "P-256 CA鍵は未検出";
      summary =
        "サーバーはCA:TRUEの証明書を提示していませんが、確認できたルートCAはECDSA P-256ではありませんでした。";
    } else {
      verdict = "incomplete-chain";
      reason = "intermediate-missing";
      verdictLabel = "CA証明書を確認できません";
      summary = "サーバー提示チェーンに解析可能なCA証明書がなく、ルートCAも確認できませんでした。";
    }
  } else if (rootUnconfirmed) {
    verdict = "root-check-needed";
    reason = "root-unconfirmed";
    verdictLabel = "ルートCAを確認できません";
    summary =
      rootCheck.status === "signature-mismatch"
        ? "最上位CA証明書の発行者名は公開ルートCAストアと一致しましたが、署名を検証できませんでした。P-256ルートCAかどうか判定できません。"
        : "最上位CA証明書の発行者に対応するルートCAを、同梱の公開ルートCAストアで確認できませんでした。P-256ルートCAかどうか判定できません。";
  } else {
    verdict = "no-p256-ca-detected";
    reason = "no-p256-ca-found";
    verdictLabel = "P-256 CA鍵は未検出";
    summary = "提示されたCA証明書と確認できたルートCAに、ECDSA P-256公開鍵は見つかりませんでした。";
  }

  const notes = [
    "通常のサーバー証明書（leaf、CA:FALSE）自身のP-256鍵は、このCA判定に含めません。CA:TRUEの証明書はチェーン中の位置に関わらずCA鍵として扱います。",
    "TLS 1.3の接続に使う一時ECDH P-256 key_shareはCA公開鍵ではなく、判定対象に含めていません。",
    "提示チェーン全体の署名検証や完全な信頼パス構築は行いません。ルートCAが省略されている場合は同梱の公開ルートCAストアとの発行者名照合と最上位CA証明書の署名検証で、クロス署名されている場合はsubjectと公開鍵の一致で、それぞれルートCAを確認します。",
    "CDNやリバースプロキシがTLSを終端する場合、オリジンではなく、その公開エンドポイントが提示する証明書を検査します。",
  ];
  if (chain[0]?.isCa) {
    notes.push(
      "サーバーが先頭に提示した証明書はCA:TRUEです。サーバー証明書の位置にあってもCA証明書として判定しています。",
    );
  }
  if (rootIncluded) {
    notes.push(
      "サーバーがルートCAを提示しています。提示されたルートCAの公開鍵を直接確認しました。",
    );
  } else if (rootCheck.status === "verified") {
    if (rootCheck.method === "cross-signed-root") {
      notes.push(
        "提示された最上位CA証明書は、同梱の公開ルートCAストア（Mozilla CA bundle、" +
          ROOT_CA_STORE_SNAPSHOT.slice(0, 10) +
          "時点）にあるルートCAとsubject・公開鍵が一致するクロス署名版です。",
      );
    } else {
      notes.push(
        "ルートCAはサーバーから提示されていません。同梱の公開ルートCAストア（Mozilla CA bundle、" +
          ROOT_CA_STORE_SNAPSHOT.slice(0, 10) +
          "時点）と発行者名を照合し、最上位CA証明書の署名を確認しました。",
      );
    }
  } else if (rootCheck.status === "not-found") {
    notes.push(
      "最上位CA証明書の発行者は、同梱の公開ルートCAストアに含まれていません。ルートCAを確認できませんでした。",
    );
  } else if (rootCheck.status === "signature-mismatch") {
    notes.push(
      "発行者名が一致するルートCAはありましたが、最上位CA証明書の署名を検証できませんでした。",
    );
  }
  if (inferredP256Root) {
    notes.push(
      "確認したルートCA: " +
        inferredP256Root.name +
        (rootCheck.method === "cross-signed-root"
          ? "（提示されたクロス署名版のsubject・公開鍵がストアのルートCAと一致。完全なパス検証やブラウザでの信頼を保証しません。）"
          : "（発行者名と最上位CA証明書の署名を確認。完全なパス検証やブラウザでの信頼を保証しません。）"),
    );
  }
  if (verdict === "root-check-needed") {
    notes.push("P-256ルートCAの可能性を完全には排除できません。");
  }
  if (verdict === "incomplete-chain") {
    notes.push("CA:TRUEの証明書が提示されず、ルートCAも確認できませんでした。");
  }
  if (verdict === "no-p256-ca-detected") {
    notes.push(
      "未検出は「安全」や「全ブラウザで信頼される」ことを保証しません。確認できなかったCA鍵や信頼パスが残る可能性があります。",
    );
  }

  const topIssuer = top.info.isSelfSigned ? top.info.subject : top.info.issuer;
  return {
    ok: true,
    hostname,
    port,
    tlsProtocol: probe.protocol,
    verdict,
    verdictLabel,
    reason,
    summary,
    affectedCas,
    leafUsesP256,
    rootIncluded,
    topIssuer,
    inferredP256Root,
    notes,
    chain,
    checkedAt: now.toISOString(),
  };
}

export interface AnalyzeCertificateChainOptions {
  now?: Date;
  rootStore?: readonly RootCaStoreEntry[];
}

export function analyzeCertificateChain(
  hostname: string,
  port: number,
  probe: TlsProbeResult,
  options: AnalyzeCertificateChainOptions = {},
): CheckSuccess {
  const now = options.now ?? new Date();
  try {
    return resultFor(hostname, port, probe, now, options.rootStore ?? ROOT_CA_STORE);
  } catch (error) {
    if (error instanceof CertificateParseError) {
      throw error;
    }
    throw new CertificateParseError("取得した証明書を解析できませんでした。", { cause: error });
  }
}
