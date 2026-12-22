import { normalizeHostname } from "../shared/hostname";
import type { CheckErrorCode, CheckFailure, CheckResponse } from "../shared/types";
import { CertificateParseError, analyzeCertificateChain } from "./certificate-analysis";
import { probeCertificateChain, TlsProbeError, type TlsConnector } from "./tls/client";

export interface CheckHostnameOptions {
  timeoutMs?: number;
  now?: () => Date;
}

function failure(code: CheckErrorCode, error: string): CheckFailure {
  return { ok: false, code, error };
}

function mapTlsFailure(error: TlsProbeError): CheckFailure {
  switch (error.code) {
    case "timeout":
      return failure(
        "TLS_TIMEOUT",
        "対象サーバーの応答がタイムアウトしました。時間をおいて再度お試しください。",
      );
    case "connection":
    case "connection-closed":
      return failure(
        "TLS_CONNECTION_FAILED",
        "対象サーバーに接続できませんでした。公開FQDNとDNS設定を確認してください。Cloudflareでプロキシされたサイトは検査できない場合があります。",
      );
    case "unsupported":
      return failure(
        "TLS_UNSUPPORTED",
        "対象サイトのTLS設定に対応できませんでした。TLS 1.2/1.3とP-256 (secp256r1) の鍵交換グループが必要です。TLS 1.3では一時key_shareもP-256のみ対応します。",
      );
    case "handshake":
    case "protocol":
      return failure(
        "TLS_HANDSHAKE_FAILED",
        "TLSハンドシェイクに失敗しました。対象サイトの状態を確認してください。",
      );
  }
}

export async function checkHostnameWithConnector(
  rawHostname: string,
  connector: TlsConnector,
  options: CheckHostnameOptions = {},
): Promise<CheckResponse> {
  const normalized = normalizeHostname(rawHostname);
  if (!normalized.ok) {
    return failure("INVALID_HOSTNAME", normalized.message);
  }

  const now = options.now?.() ?? new Date();
  try {
    const probe = await probeCertificateChain(normalized.hostname, connector, {
      timeoutMs: options.timeoutMs ?? 8000,
      port: normalized.port,
    });
    return analyzeCertificateChain(normalized.hostname, normalized.port, probe, { now });
  } catch (error) {
    if (error instanceof TlsProbeError) {
      return mapTlsFailure(error);
    }
    if (error instanceof CertificateParseError) {
      return failure("CERTIFICATE_PARSE_FAILED", error.message);
    }
    return failure(
      "INTERNAL_ERROR",
      "証明書の確認中に予期しないエラーが発生しました。時間をおいて再度お試しください。",
    );
  }
}
