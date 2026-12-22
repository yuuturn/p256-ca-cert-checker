export interface DistinguishedNameAttribute {
  type: string;
  value: string;
}

/**
 * Parses an X.509 distinguished name string (both LF-delimited Node format and
 * comma-delimited RFC 4514 style).
 */
export function parseDistinguishedName(dn: string): DistinguishedNameAttribute[] {
  const attributes: DistinguishedNameAttribute[] = [];
  let current = "";

  const flush = () => {
    const part = current.trim();
    current = "";
    if (!part) {
      return;
    }

    const separator = part.indexOf("=");
    if (separator <= 0) {
      return;
    }

    const type = part.slice(0, separator).trim();
    const rawValue = part.slice(separator + 1).trim();
    if (!type) {
      return;
    }

    attributes.push({ type, value: decodeDnValue(rawValue) });
  };

  for (let index = 0; index < dn.length; index += 1) {
    const character = dn[index]!;
    if (character === "\\" && index + 1 < dn.length) {
      current += character + dn[index + 1]!;
      index += 1;
      continue;
    }

    if (
      character === "\n" ||
      character === "\r" ||
      character === "," ||
      character === ";" ||
      character === "+"
    ) {
      flush();
      continue;
    }

    current += character;
  }
  flush();

  return attributes;
}

export function decodeDnValue(value: string): string {
  const bytes: number[] = [];
  let output = "";

  const flushBytes = () => {
    if (bytes.length === 0) {
      return;
    }
    output += new TextDecoder().decode(new Uint8Array(bytes));
    bytes.length = 0;
  };

  for (let index = 0; index < value.length; index += 1) {
    const character = value[index]!;
    if (character !== "\\") {
      flushBytes();
      output += character;
      continue;
    }

    const next = value[index + 1];
    if (next === undefined) {
      output += "\\";
      continue;
    }

    const hex = value.slice(index + 1, index + 3);
    if (/^[0-9a-fA-F]{2}$/.test(hex)) {
      bytes.push(Number.parseInt(hex, 16));
      index += 2;
      continue;
    }

    flushBytes();
    output += next;
    index += 1;
  }

  flushBytes();
  return output;
}

export function getDnAttribute(dn: string, attributeType: string): string | null {
  const target = attributeType.toLowerCase();
  const match = parseDistinguishedName(dn).find((item) => item.type.toLowerCase() === target);
  return match?.value ?? null;
}

export function getCommonName(dn: string): string | null {
  return getDnAttribute(dn, "cn");
}

export function getOrganization(dn: string): string | null {
  return getDnAttribute(dn, "o");
}

export function getOrganizationalUnit(dn: string): string | null {
  return getDnAttribute(dn, "ou");
}

export function normalizeName(value: string): string {
  return value.normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
}

/**
 * Canonicalizes a Distinguished Name into sorted key=value tokens for resilient
 * equality checks across attribute ordering differences.
 */
export function normalizeDistinguishedName(dn: string): string {
  return parseDistinguishedName(dn)
    .map((attr) => `${attr.type.toLowerCase()}=${normalizeName(attr.value)}`)
    .sort()
    .join("|");
}
