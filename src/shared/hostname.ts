export type HostnameResult =
  { ok: true; hostname: string; port: number } | { ok: false; message: string };

const MAX_HOSTNAME_LENGTH = 253;
const MAX_INPUT_LENGTH = 2048;
export const DEFAULT_TLS_PORT = 443;

function failure(message: string): HostnameResult {
  return { ok: false, message };
}

/**
 * Normalize a public DNS hostname (optionally with an http(s):// scheme and/or
 * a port) for SNI and outbound TLS probing. The port defaults to 443.
 */
export function normalizeHostname(rawInput: string): HostnameResult {
  const input = rawInput.trim();
  if (!input) {
    return failure("ホスト名（FQDN）またはURLを入力してください。例: github.com");
  }
  if (input.length > MAX_INPUT_LENGTH) {
    return failure("入力が長すぎます。FQDNのみを入力してください。");
  }

  let value = input;
  const schemeSeparator = value.indexOf("://");
  if (schemeSeparator !== -1) {
    const scheme = value.slice(0, schemeSeparator).toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return failure("http:// または https:// のURL、もしくはFQDNを入力してください。");
    }
    value = value.slice(schemeSeparator + 3);
  }

  while (value.endsWith("/")) {
    value = value.slice(0, -1);
  }
  if (
    value.includes("/") ||
    value.includes("?") ||
    value.includes("#") ||
    value.includes(String.fromCharCode(92)) ||
    value.includes(" ") ||
    value.includes("\t") ||
    value.includes("\n") ||
    value.includes("\r")
  ) {
    return failure("FQDNのみを入力してください（パスやクエリは指定できません）。");
  }
  if (value.includes("@")) {
    return failure("ユーザー情報を含むURLには対応していません。FQDNを入力してください。");
  }

  let port = DEFAULT_TLS_PORT;
  const colonIndex = value.indexOf(":");
  if (colonIndex !== -1) {
    const portText = value.slice(colonIndex + 1);
    if (!/^[0-9]{1,5}$/.test(portText)) {
      return failure(
        "ポート番号は1〜65535の整数で指定してください（IPv6アドレスは指定できません）。",
      );
    }
    port = Number(portText);
    if (port < 1 || port > 65535) {
      return failure("ポート番号は1〜65535の範囲で指定してください。");
    }
    value = value.slice(0, colonIndex);
  }

  if (value.endsWith(".")) {
    value = value.slice(0, -1);
  }
  if (!value || value.includes("..")) {
    return failure("FQDNの形式が正しくありません。");
  }

  let hostname: string;
  try {
    hostname = new URL("https://" + value).hostname.toLowerCase();
  } catch {
    return failure("FQDNの形式が正しくありません。");
  }

  if (hostname.endsWith(".")) {
    hostname = hostname.slice(0, -1);
  }
  if (!hostname || hostname.length > MAX_HOSTNAME_LENGTH) {
    return failure("FQDNの長さが正しくありません。");
  }

  const labels = hostname.split(".");
  if (labels.length < 2) {
    return failure("公開FQDN（例: github.com）を入力してください。");
  }
  if (
    labels.some(
      (label) =>
        label.length === 0 || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    )
  ) {
    return failure("FQDNの形式が正しくありません。");
  }
  if (labels[labels.length - 1]!.split("").every((char) => char >= "0" && char <= "9")) {
    return failure("IPアドレスではなく公開FQDNを入力してください。");
  }
  if (
    ["localhost", "local", "internal", "home.arpa", "lan", "localdomain", "test", "invalid"].some(
      (suffix) => hostname === suffix || hostname.endsWith("." + suffix),
    )
  ) {
    return failure("公開されているFQDNを入力してください。");
  }

  return { ok: true, hostname, port };
}

export function formatHostAndPort(hostname: string, port: number): string {
  return port === DEFAULT_TLS_PORT ? hostname : hostname + ":" + port;
}
