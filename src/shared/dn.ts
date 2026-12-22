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
 * Node's X509Certificate and workerd format some DN attributes differently
 * (e.g. "organizationIdentifier" vs "2.5.4.97"). Map the common X.500 OIDs to
 * canonical names so equivalent DNs compare equal across runtimes.
 */
const DN_ATTRIBUTE_TYPE_ALIASES: Readonly<Record<string, string>> = {
  "2.5.4.3": "cn",
  "2.5.4.4": "sn",
  "2.5.4.5": "serialnumber",
  "2.5.4.6": "c",
  "2.5.4.7": "l",
  "2.5.4.8": "st",
  "2.5.4.9": "street",
  "2.5.4.10": "o",
  "2.5.4.11": "ou",
  "2.5.4.12": "title",
  "2.5.4.13": "description",
  "2.5.4.15": "businesscategory",
  "2.5.4.16": "postaladdress",
  "2.5.4.17": "postalcode",
  "2.5.4.41": "name",
  "2.5.4.42": "givenname",
  "2.5.4.43": "initials",
  "2.5.4.44": "generationqualifier",
  "2.5.4.46": "dnqualifier",
  "2.5.4.65": "pseudonym",
  "2.5.4.72": "role",
  "2.5.4.97": "organizationidentifier",
  "1.2.840.113549.1.9.1": "emailaddress",
  "0.9.2342.19200300.100.1.1": "uid",
  "0.9.2342.19200300.100.1.25": "dc",
};

function normalizeDnAttributeType(type: string): string {
  const lower = type.toLowerCase();
  return DN_ATTRIBUTE_TYPE_ALIASES[lower] ?? lower;
}

/**
 * Canonicalizes a Distinguished Name into sorted key=value tokens for resilient
 * equality checks across attribute ordering differences.
 */
export function normalizeDistinguishedName(dn: string): string {
  return parseDistinguishedName(dn)
    .map((attr) => `${normalizeDnAttributeType(attr.type)}=${normalizeName(attr.value)}`)
    .sort()
    .join("|");
}
