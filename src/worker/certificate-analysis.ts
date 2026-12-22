import { X509Certificate, type KeyObject } from "node:crypto";
import {
  getCommonName,
  getOrganization,
  getOrganizationalUnit,
  normalizeDistinguishedName,
} from "../shared/dn";
import { matchKnownPublicP256Root } from "../shared/known-p256-roots";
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

function parseCertificate(der: Uint8Array, index: number, now: Date): CertificateInfo {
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

  return {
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
}

function rootIssuerCandidate(chain: CertificateInfo[]): InferredRootCa | null {
  const highestPresentedCa = [...chain].reverse().find((certificate) => certificate.isCa);
  const lastPresented = highestPresentedCa ?? chain[chain.length - 1];
  if (!lastPresented || lastPresented.isSelfSigned) {
    return null;
  }
  return matchKnownPublicP256Root(lastPresented.issuer);
}

function resultFor(hostname: string, port: number, probe: TlsProbeResult, now: Date): CheckSuccess {
  if (probe.chain.length === 0) {
    throw new CertificateParseError("サーバーから証明書が返されませんでした。");
  }

  const chain = probe.chain.map((der, index) => parseCertificate(der, index, now));
  const caCertificates = chain.filter((certificate) => certificate.isCa);
  const p256Cas = caCertificates.filter((certificate) => certificate.publicKey.isEcdsaP256);
  const rootIncluded = chain.some((certificate) => certificate.isCa && certificate.isSelfSigned);
  const inferredP256Root = rootIncluded ? null : rootIssuerCandidate(chain);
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
    verdict = "possible-p256-root";
    reason = "inferred-root-p256";
    verdictLabel = "P-256ルートCAの可能性";
    summary = "提示された最上位CA証明書の発行者名が、既知のP-256ルートCAと一致しました。";
    affectedCas.push({
      name: inferredP256Root.name,
      role: "inferred-root",
      keyLabel: inferredP256Root.publicKeyLabel,
      source: "inferred-public-root",
    });
  } else if (caCertificates.length === 0) {
    verdict = "incomplete-chain";
    reason = "intermediate-missing";
    verdictLabel = "CA証明書を確認できません";
    summary = "サーバー提示チェーンに解析可能なCA証明書がなく、判定できませんでした。";
  } else {
    verdict = "no-p256-ca-detected";
    reason = "no-p256-ca-found";
    verdictLabel = "提示されたCA証明書では未検出";
    summary = "提示されたCA証明書ではECDSA P-256公開鍵を検出しませんでした。";
  }

  const lastCertificate = chain[chain.length - 1]!;
  const notes = [
    "通常のサーバー証明書（leaf、CA:FALSE）自身のP-256鍵は、このCA判定に含めません。CA:TRUEの証明書はチェーン中の位置に関わらずCA鍵として扱います。",
    "TLS 1.3の接続に使う一時ECDH P-256 key_shareはCA公開鍵ではなく、判定対象に含めていません。",
    "この検査はTLS署名検証、証明書の信頼経路構築、ブラウザ別ルートストア照合を行いません。提示された全証明書をCA:TRUEかどうかで分類しており、実際にサーバーへ連鎖するパスに含まれることは確認していません。",
    "CDNやリバースプロキシがTLSを終端する場合、オリジンではなく、その公開エンドポイントが提示する証明書を検査します。",
  ];
  if (chain[0]?.isCa) {
    notes.push(
      "サーバーが先頭に提示した証明書はCA:TRUEです。サーバー証明書の位置にあってもCA証明書として判定しています。",
    );
  }
  if (!rootIncluded) {
    notes.push(
      "サーバーは通常ルート証明書を送信しません。ルートの候補照合は発行者名のみで、信頼経路や署名を検証していません。",
    );
  }
  if (inferredP256Root) {
    notes.push(
      "候補ルートCA: " +
        inferredP256Root.name +
        "（発行者名の一致のみ。実際のパスやブラウザの信頼状態を保証しません。）",
    );
  }
  if (verdict === "no-p256-ca-detected") {
    notes.push(
      "未検出は「安全」や「全ブラウザで信頼される」ことを保証しません。ルートCAが提示されず、判定対象外の場合があります。",
    );
  }

  const topIssuer = lastCertificate.isSelfSigned ? lastCertificate.subject : lastCertificate.issuer;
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

export function analyzeCertificateChain(
  hostname: string,
  port: number,
  probe: TlsProbeResult,
  now = new Date(),
): CheckSuccess {
  try {
    return resultFor(hostname, port, probe, now);
  } catch (error) {
    if (error instanceof CertificateParseError) {
      throw error;
    }
    throw new CertificateParseError("取得した証明書を解析できませんでした。", { cause: error });
  }
}
