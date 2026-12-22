/**
 * Minimal TLS 1.2 / TLS 1.3 client probe to retrieve the server's presented
 * X.509 certificate chain over a raw TCP socket (`cloudflare:sockets` with
 * `secureTransport: 'off'` in production, or `node:net` in tests).
 *
 * - TLS 1.2: reads the plaintext Certificate handshake message.
 * - TLS 1.3: performs an ephemeral P-256 ECDH key_share, derives the server
 *   handshake traffic key via HKDF, and decrypts the Certificate message.
 *
 * Note: The ephemeral P-256 key_share used here is only for TLS 1.3 key
 * agreement; CA key inspection examines each certificate's own SPKI.
 * The probe closes the socket right after receiving the Certificate message
 * and does not perform full trust-store validation or CertificateVerify.
 */

export interface SocketLike {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}

export type TlsConnector = (hostname: string, port: number) => SocketLike;

export type TlsProbeErrorCode =
  | "timeout"
  | "connection"
  | "connection-closed"
  | "handshake"
  | "unsupported"
  | "protocol";

export class TlsProbeError extends Error {
  readonly code: TlsProbeErrorCode;

  constructor(code: TlsProbeErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TlsProbeError";
    this.code = code;
  }
}

export interface TlsProbeResult {
  chain: ByteArray[];
  protocol: "TLS 1.2" | "TLS 1.3";
  cipherSuite: number;
}

export interface TlsProbeOptions {
  timeoutMs?: number;
  port?: number;
}

const MAX_RECORD_PAYLOAD = 16384 + 2048;
const MAX_TOTAL_BYTES = 256 * 1024;
const MAX_HANDSHAKE_MESSAGE = 1024 * 1024;
const MAX_CHAIN_LENGTH = 10;
const MAX_CERTIFICATE_BYTES = 32 * 1024;
const DEFAULT_TIMEOUT_MS = 8000;

const CONTENT_TYPE_CHANGE_CIPHER_SPEC = 20;
const CONTENT_TYPE_ALERT = 21;
const CONTENT_TYPE_HANDSHAKE = 22;
const CONTENT_TYPE_APPLICATION_DATA = 23;

const TLS_VERSION_1_2 = 0x0303;
const TLS_VERSION_1_3 = 0x0304;

const CIPHER_AES_128_GCM_SHA256 = 0x1301;
const CIPHER_AES_256_GCM_SHA384 = 0x1302;
const GROUP_SECP256R1 = 0x0017;

const HELLO_RETRY_REQUEST_RANDOM = new Uint8Array([
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
  0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

type ByteArray = Uint8Array<ArrayBuffer>;

function concatBytes(...chunks: ArrayLike<number>[]): ByteArray {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.length;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) {
      return false;
    }
  }
  return true;
}

function protocolError(message: string): TlsProbeError {
  return new TlsProbeError("protocol", message);
}

class ByteWriter {
  private readonly parts: Uint8Array[] = [];
  private total = 0;

  get length(): number {
    return this.total;
  }

  u8(value: number): this {
    this.parts.push(new Uint8Array([value & 0xff]));
    this.total += 1;
    return this;
  }

  u16(value: number): this {
    this.parts.push(new Uint8Array([(value >>> 8) & 0xff, value & 0xff]));
    this.total += 2;
    return this;
  }

  u24(value: number): this {
    this.parts.push(new Uint8Array([(value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]));
    this.total += 3;
    return this;
  }

  bytes(value: Uint8Array): this {
    this.parts.push(value);
    this.total += value.length;
    return this;
  }

  toUint8Array(): ByteArray {
    return concatBytes(...this.parts);
  }
}

class ByteReader {
  private offset = 0;

  constructor(private readonly data: ByteArray) {}

  get remaining(): number {
    return this.data.length - this.offset;
  }

  u8(): number {
    if (this.remaining < 1) {
      throw protocolError("TLS message ended unexpectedly.");
    }
    const value = this.data[this.offset]!;
    this.offset += 1;
    return value;
  }

  u16(): number {
    if (this.remaining < 2) {
      throw protocolError("TLS message ended unexpectedly.");
    }
    const value = (this.data[this.offset]! << 8) | this.data[this.offset + 1]!;
    this.offset += 2;
    return value;
  }

  u24(): number {
    if (this.remaining < 3) {
      throw protocolError("TLS message ended unexpectedly.");
    }
    const value =
      (this.data[this.offset]! << 16) |
      (this.data[this.offset + 1]! << 8) |
      this.data[this.offset + 2]!;
    this.offset += 3;
    return value;
  }

  bytes(length: number): ByteArray {
    if (length < 0 || length > this.remaining) {
      throw protocolError("TLS message contains an invalid length.");
    }
    const value = this.data.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }
}

interface ClientHello {
  record: ByteArray;
  handshake: ByteArray;
  privateKey: CryptoKey;
}

async function buildClientHello(hostname: string): Promise<ClientHello> {
  const hostBytes = new TextEncoder().encode(hostname);
  if (hostBytes.length === 0 || hostBytes.length > 255) {
    throw new TlsProbeError("protocol", "SNI hostname is invalid.");
  }

  const keyPair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  if (publicKey.length !== 65 || publicKey[0] !== 0x04) {
    throw new TlsProbeError("handshake", "Could not generate an ephemeral P-256 key share.");
  }

  const body = new ByteWriter();
  body.u16(TLS_VERSION_1_2);
  body.bytes(crypto.getRandomValues(new Uint8Array(32)));
  const sessionId = crypto.getRandomValues(new Uint8Array(32));
  body.u8(sessionId.length).bytes(sessionId);

  const cipherSuites = [
    CIPHER_AES_128_GCM_SHA256,
    CIPHER_AES_256_GCM_SHA384,
    0xc02b, // ECDHE_ECDSA_AES_128_GCM_SHA256
    0xc02f, // ECDHE_RSA_AES_128_GCM_SHA256
    0xc02c, // ECDHE_ECDSA_AES_256_GCM_SHA384
    0xc030, // ECDHE_RSA_AES_256_GCM_SHA384
    0xcca8, // ECDHE_RSA_CHACHA20_POLY1305_SHA256
    0xcca9, // ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    0x009c, // RSA_AES_128_GCM_SHA256
    0x009d, // RSA_AES_256_GCM_SHA384
    0xc013, // ECDHE_RSA_AES_128_CBC_SHA
    0xc014, // ECDHE_RSA_AES_256_CBC_SHA
    0xc009, // ECDHE_ECDSA_AES_128_CBC_SHA
    0xc00a, // ECDHE_ECDSA_AES_256_CBC_SHA
    0x0035, // RSA_AES_256_CBC_SHA
    0x002f, // RSA_AES_128_CBC_SHA
  ];
  body.u16(cipherSuites.length * 2);
  for (const suite of cipherSuites) {
    body.u16(suite);
  }

  // Null compression only.
  body.u8(1).u8(0);

  const extensions = new ByteWriter();

  // server_name (SNI)
  const serverName = new ByteWriter();
  serverName
    .u16(hostBytes.length + 3)
    .u8(0)
    .u16(hostBytes.length)
    .bytes(hostBytes);
  extensions.u16(0x0000).u16(serverName.length).bytes(serverName.toUint8Array());

  // supported_groups: secp256r1 only, matching the offered key_share.
  extensions.u16(0x000a).u16(4).u16(2).u16(GROUP_SECP256R1);

  // ec_point_formats: uncompressed.
  extensions.u16(0x000b).u16(2).u8(1).u8(0);

  // signature_algorithms
  const signatureAlgorithms = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0807, // ed25519
    0x0808, // ed448
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
  ];
  extensions
    .u16(0x000d)
    .u16(2 + signatureAlgorithms.length * 2)
    .u16(signatureAlgorithms.length * 2);
  for (const algorithm of signatureAlgorithms) {
    extensions.u16(algorithm);
  }

  // supported_versions: TLS 1.3, TLS 1.2.
  extensions.u16(0x002b).u16(5).u8(4).u16(TLS_VERSION_1_3).u16(TLS_VERSION_1_2);

  // key_share: single secp256r1 share.
  const keyShare = new ByteWriter();
  keyShare
    .u16(4 + publicKey.length)
    .u16(GROUP_SECP256R1)
    .u16(publicKey.length)
    .bytes(publicKey);
  extensions.u16(0x0033).u16(keyShare.length).bytes(keyShare.toUint8Array());

  body.u16(extensions.length).bytes(extensions.toUint8Array());

  const handshake = new ByteWriter()
    .u8(0x01)
    .u24(body.length)
    .bytes(body.toUint8Array())
    .toUint8Array();
  const record = new ByteWriter()
    .u8(CONTENT_TYPE_HANDSHAKE)
    .u16(0x0301)
    .u16(handshake.length)
    .bytes(handshake)
    .toUint8Array();

  return { record, handshake, privateKey: keyPair.privateKey };
}

interface TlsRecord {
  type: number;
  version: number;
  header: ByteArray;
  data: ByteArray;
}

class RecordConnection {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private buffer: ByteArray = new Uint8Array(0);
  private totalBytes = 0;

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  private async fill(required: number): Promise<void> {
    while (this.buffer.length < required) {
      let result: ReadableStreamReadResult<Uint8Array>;
      try {
        result = await this.reader.read();
      } catch (error) {
        throw new TlsProbeError("connection", "TLS接続の読み取りに失敗しました。", {
          cause: error,
        });
      }
      if (result.done) {
        throw new TlsProbeError("connection-closed", "TLS接続が切断されました。");
      }
      if (result.value && result.value.length > 0) {
        this.totalBytes += result.value.length;
        if (this.totalBytes > MAX_TOTAL_BYTES) {
          throw protocolError("TLS record data exceeded the safety limit.");
        }
        this.buffer = concatBytes(this.buffer, result.value);
      }
    }
  }

  async readRecord(): Promise<TlsRecord> {
    await this.fill(5);
    const header = this.buffer.slice(0, 5);
    const type = header[0]!;
    const version = (header[1]! << 8) | header[2]!;
    const length = (header[3]! << 8) | header[4]!;
    if (length > MAX_RECORD_PAYLOAD) {
      throw protocolError("TLS record exceeded the maximum payload size.");
    }
    await this.fill(5 + length);
    const data = this.buffer.slice(5, 5 + length);
    this.buffer = this.buffer.slice(5 + length);
    return { type, version, header, data };
  }

  release(): void {
    try {
      this.reader.releaseLock();
    } catch {
      // Ignore lock release failures during socket teardown.
    }
  }
}

interface HandshakeMessage {
  type: number;
  body: ByteArray;
  raw: ByteArray;
  rest: ByteArray;
}

function takeHandshakeMessage(buffer: ByteArray): HandshakeMessage | null {
  if (buffer.length < 4) {
    return null;
  }
  const type = buffer[0]!;
  const length = (buffer[1]! << 16) | (buffer[2]! << 8) | buffer[3]!;
  if (length > MAX_HANDSHAKE_MESSAGE) {
    throw protocolError("TLS handshake message was too large.");
  }
  if (buffer.length < 4 + length) {
    return null;
  }
  const raw = buffer.slice(0, 4 + length);
  return {
    type,
    body: raw.slice(4),
    raw,
    rest: buffer.slice(4 + length),
  };
}

interface ServerHello {
  selectedVersion: number;
  cipherSuite: number;
  keyShare: { group: number; key: ByteArray } | null;
  isHelloRetryRequest: boolean;
}

function parseServerHello(body: ByteArray): ServerHello {
  const reader = new ByteReader(body);
  const legacyVersion = reader.u16();
  const random = reader.bytes(32);
  reader.bytes(reader.u8()); // legacy_session_id
  const cipherSuite = reader.u16();
  const compression = reader.u8();
  if (compression !== 0) {
    throw protocolError("Server selected an unsupported compression method.");
  }

  const extensions = new Map<number, ByteArray>();
  if (reader.remaining > 0) {
    const extensionBytes = reader.bytes(reader.u16());
    if (reader.remaining !== 0) {
      throw protocolError("ServerHello contains trailing bytes.");
    }
    const extensionReader = new ByteReader(extensionBytes);
    while (extensionReader.remaining > 0) {
      const type = extensionReader.u16();
      const data = extensionReader.bytes(extensionReader.u16());
      extensions.set(type, data);
    }
  }

  let selectedVersion = legacyVersion;
  const supportedVersions = extensions.get(0x002b);
  if (supportedVersions) {
    if (supportedVersions.length !== 2) {
      throw protocolError("ServerHello supported_versions extension is malformed.");
    }
    selectedVersion = (supportedVersions[0]! << 8) | supportedVersions[1]!;
  }

  const isHelloRetryRequest =
    selectedVersion === TLS_VERSION_1_3 && bytesEqual(random, HELLO_RETRY_REQUEST_RANDOM);

  let keyShare: { group: number; key: ByteArray } | null = null;
  if (selectedVersion === TLS_VERSION_1_3 && !isHelloRetryRequest) {
    const keyShareData = extensions.get(0x0033);
    if (!keyShareData) {
      throw protocolError("TLS 1.3 ServerHello is missing a key_share.");
    }
    const keyShareReader = new ByteReader(keyShareData);
    const group = keyShareReader.u16();
    const key = keyShareReader.bytes(keyShareReader.u16());
    if (keyShareReader.remaining !== 0) {
      throw protocolError("TLS 1.3 key_share extension is malformed.");
    }
    keyShare = { group, key };
  }

  return {
    selectedVersion,
    cipherSuite,
    keyShare,
    isHelloRetryRequest,
  };
}

type HashName = "SHA-256" | "SHA-384";

interface Tls13CipherParameters {
  hash: HashName;
  hashLength: number;
  keyLength: number;
}

function getTls13CipherParameters(cipherSuite: number): Tls13CipherParameters {
  if (cipherSuite === CIPHER_AES_128_GCM_SHA256) {
    return { hash: "SHA-256", hashLength: 32, keyLength: 16 };
  }
  if (cipherSuite === CIPHER_AES_256_GCM_SHA384) {
    return { hash: "SHA-384", hashLength: 48, keyLength: 32 };
  }
  throw new TlsProbeError("unsupported", "Server selected an unsupported TLS 1.3 cipher suite.");
}

async function digest(hash: HashName, data: ByteArray): Promise<ByteArray> {
  return new Uint8Array(await crypto.subtle.digest(hash, data));
}

async function hmac(hash: HashName, keyBytes: ByteArray, data: ByteArray): Promise<ByteArray> {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash }, false, [
    "sign",
  ]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
}

async function hkdfExtract(
  hash: HashName,
  salt: ByteArray,
  inputKeyMaterial: ByteArray,
): Promise<ByteArray> {
  return hmac(hash, salt, inputKeyMaterial);
}

async function hkdfExpand(
  hash: HashName,
  pseudoRandomKey: ByteArray,
  info: ByteArray,
  length: number,
): Promise<ByteArray> {
  const key = await crypto.subtle.importKey("raw", pseudoRandomKey, { name: "HMAC", hash }, false, [
    "sign",
  ]);
  const output = new Uint8Array(length);
  let previous = new Uint8Array(0);
  let offset = 0;
  let counter = 1;

  while (offset < length) {
    const input = concatBytes(previous, info, new Uint8Array([counter]));
    const block = new Uint8Array(await crypto.subtle.sign("HMAC", key, input));
    const copyLength = Math.min(block.length, length - offset);
    output.set(block.subarray(0, copyLength), offset);
    offset += copyLength;
    previous = block;
    counter += 1;
  }

  return output;
}

async function hkdfExpandLabel(
  hash: HashName,
  secret: ByteArray,
  label: string,
  context: ByteArray,
  length: number,
): Promise<ByteArray> {
  const labelBytes = new TextEncoder().encode(`tls13 ${label}`);
  const info = new ByteWriter()
    .u16(length)
    .u8(labelBytes.length)
    .bytes(labelBytes)
    .u8(context.length)
    .bytes(context)
    .toUint8Array();
  return hkdfExpand(hash, secret, info, length);
}

interface Tls13ServerState {
  cipherSuite: number;
  key: CryptoKey;
  iv: ByteArray;
  sequenceNumber: number;
}

async function deriveTls13ServerState(input: {
  cipherSuite: number;
  keyShare: ByteArray;
  clientHelloHandshake: ByteArray;
  serverHelloHandshake: ByteArray;
  privateKey: CryptoKey;
}): Promise<Tls13ServerState> {
  if (input.keyShare.length !== 65 || input.keyShare[0] !== 0x04) {
    throw new TlsProbeError("unsupported", "Server selected an unsupported key share.");
  }

  const parameters = getTls13CipherParameters(input.cipherSuite);
  const peerKey = await crypto.subtle.importKey(
    "raw",
    input.keyShare,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: peerKey }, input.privateKey, 256),
  );

  const zeros = new Uint8Array(parameters.hashLength);
  const emptyHash = await digest(parameters.hash, new Uint8Array(0));
  const earlySecret = await hkdfExtract(parameters.hash, zeros, zeros);
  const derivedSecret = await hkdfExpandLabel(
    parameters.hash,
    earlySecret,
    "derived",
    emptyHash,
    parameters.hashLength,
  );
  const handshakeSecret = await hkdfExtract(parameters.hash, derivedSecret, sharedSecret);

  const transcriptHash = await digest(
    parameters.hash,
    concatBytes(input.clientHelloHandshake, input.serverHelloHandshake),
  );
  const serverHandshakeTrafficSecret = await hkdfExpandLabel(
    parameters.hash,
    handshakeSecret,
    "s hs traffic",
    transcriptHash,
    parameters.hashLength,
  );

  const keyBytes = await hkdfExpandLabel(
    parameters.hash,
    serverHandshakeTrafficSecret,
    "key",
    new Uint8Array(0),
    parameters.keyLength,
  );
  const iv = await hkdfExpandLabel(
    parameters.hash,
    serverHandshakeTrafficSecret,
    "iv",
    new Uint8Array(0),
    12,
  );
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);

  return {
    cipherSuite: input.cipherSuite,
    key,
    iv,
    sequenceNumber: 0,
  };
}

async function decryptTls13Record(
  record: TlsRecord,
  state: Tls13ServerState,
): Promise<{ contentType: number; content: ByteArray }> {
  const nonce = state.iv.slice();
  let sequence = state.sequenceNumber;
  for (let index = 0; index < 8; index += 1) {
    nonce[nonce.length - 1 - index]! ^= sequence & 0xff;
    sequence = Math.floor(sequence / 256);
  }

  let plaintext: ByteArray;
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: record.header,
          tagLength: 128,
        },
        state.key,
        record.data,
      ),
    );
  } catch (error) {
    throw new TlsProbeError("handshake", "TLS 1.3 の暗号化レコードを復号できませんでした。", {
      cause: error,
    });
  }

  state.sequenceNumber += 1;

  let contentEnd = plaintext.length - 1;
  while (contentEnd >= 0 && plaintext[contentEnd] === 0) {
    contentEnd -= 1;
  }
  if (contentEnd < 0) {
    throw protocolError("TLS 1.3 inner plaintext was empty.");
  }

  const contentType = plaintext[contentEnd]!;
  return { contentType, content: plaintext.slice(0, contentEnd) };
}

function alertError(data: Uint8Array): TlsProbeError {
  const description = data.length >= 2 ? data[1]! : -1;
  if (description === 0) {
    return new TlsProbeError("connection-closed", "Server closed the TLS connection.");
  }
  if (description === 70) {
    return new TlsProbeError(
      "unsupported",
      `Server does not support TLS 1.2 or TLS 1.3 (alert ${description}).`,
    );
  }
  return new TlsProbeError(
    "handshake",
    `Server rejected the TLS handshake (alert ${description}).`,
  );
}

function parseCertificateBody(body: ByteArray, isTls13: boolean): ByteArray[] {
  const reader = new ByteReader(body);
  if (isTls13) {
    reader.bytes(reader.u8()); // certificate_request_context
  }

  const certificateList = new ByteReader(reader.bytes(reader.u24()));
  if (reader.remaining !== 0) {
    throw protocolError("Certificate message contains trailing bytes.");
  }

  const chain: ByteArray[] = [];
  while (certificateList.remaining > 0) {
    const certificateLength = certificateList.u24();
    if (certificateLength === 0 || certificateLength > MAX_CERTIFICATE_BYTES) {
      throw protocolError("Certificate length is invalid.");
    }
    const certificate = certificateList.bytes(certificateLength);
    if (isTls13) {
      certificateList.bytes(certificateList.u16()); // per-certificate extensions
    }
    chain.push(certificate);
    if (chain.length > MAX_CHAIN_LENGTH) {
      throw protocolError("Certificate chain is too long.");
    }
  }

  if (chain.length === 0) {
    throw protocolError("Server did not send a certificate.");
  }
  return chain;
}

async function runHandshake(socket: SocketLike, hello: ClientHello): Promise<TlsProbeResult> {
  const writer = socket.writable.getWriter();
  try {
    await writer.write(hello.record);
  } catch (error) {
    throw new TlsProbeError("connection", "ClientHelloを送信できませんでした。", { cause: error });
  } finally {
    writer.releaseLock();
  }

  const connection = new RecordConnection(socket.readable);
  let mode: "unknown" | "tls12" | "tls13" = "unknown";
  let handshakeBuffer: ByteArray = new Uint8Array(0);
  let tls13State: Tls13ServerState | null = null;
  let cipherSuite = 0;

  try {
    for (;;) {
      const record = await connection.readRecord();

      if (record.type === CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
        continue;
      }
      if (record.type === CONTENT_TYPE_ALERT) {
        throw alertError(record.data);
      }

      if (mode === "tls13") {
        if (record.type !== CONTENT_TYPE_APPLICATION_DATA || !tls13State) {
          throw protocolError("Unexpected TLS 1.3 record.");
        }
        const inner = await decryptTls13Record(record, tls13State);
        if (inner.contentType === CONTENT_TYPE_ALERT) {
          throw alertError(inner.content);
        }
        if (inner.contentType !== CONTENT_TYPE_HANDSHAKE) {
          continue;
        }
        handshakeBuffer = concatBytes(handshakeBuffer, inner.content);
        for (;;) {
          const message = takeHandshakeMessage(handshakeBuffer);
          if (!message) {
            break;
          }
          handshakeBuffer = message.rest;
          if (message.type === 0x0b) {
            return {
              chain: parseCertificateBody(message.body, true),
              protocol: "TLS 1.3",
              cipherSuite,
            };
          }
        }
        continue;
      }

      if (record.type !== CONTENT_TYPE_HANDSHAKE) {
        throw protocolError("Expected a TLS handshake record.");
      }

      handshakeBuffer = concatBytes(handshakeBuffer, record.data);
      for (;;) {
        const message = takeHandshakeMessage(handshakeBuffer);
        if (!message) {
          break;
        }
        handshakeBuffer = message.rest;

        if (mode === "unknown") {
          if (message.type !== 0x02) {
            throw protocolError("Expected a ServerHello message.");
          }
          const serverHello = parseServerHello(message.body);

          if (serverHello.selectedVersion === TLS_VERSION_1_3) {
            if (serverHello.isHelloRetryRequest) {
              throw new TlsProbeError(
                "unsupported",
                "Server requested a TLS 1.3 HelloRetryRequest for a different key share.",
              );
            }
            if (
              !serverHello.keyShare ||
              serverHello.keyShare.group !== GROUP_SECP256R1 ||
              serverHello.keyShare.key.length !== 65
            ) {
              throw new TlsProbeError("unsupported", "Server selected an unsupported key share.");
            }
            tls13State = await deriveTls13ServerState({
              cipherSuite: serverHello.cipherSuite,
              keyShare: serverHello.keyShare.key,
              clientHelloHandshake: hello.handshake,
              serverHelloHandshake: message.raw,
              privateKey: hello.privateKey,
            });
            cipherSuite = serverHello.cipherSuite;
            mode = "tls13";
            if (handshakeBuffer.length !== 0) {
              throw protocolError("Unexpected plaintext handshake data after ServerHello.");
            }
            break;
          }

          if (serverHello.selectedVersion === TLS_VERSION_1_2) {
            cipherSuite = serverHello.cipherSuite;
            mode = "tls12";
            continue;
          }

          throw new TlsProbeError(
            "unsupported",
            `Server selected an unsupported TLS version (0x${serverHello.selectedVersion.toString(16)}).`,
          );
        }

        if (mode === "tls12" && message.type === 0x0b) {
          return {
            chain: parseCertificateBody(message.body, false),
            protocol: "TLS 1.2",
            cipherSuite,
          };
        }
      }
    }
  } finally {
    connection.release();
  }
}

export async function probeCertificateChain(
  hostname: string,
  connector: TlsConnector,
  options: TlsProbeOptions = {},
): Promise<TlsProbeResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const port = options.port ?? 443;

  let hello: ClientHello;
  try {
    hello = await buildClientHello(hostname);
  } catch (error) {
    if (error instanceof TlsProbeError) {
      throw error;
    }
    throw new TlsProbeError("handshake", "TLS ClientHelloを作成できませんでした。", {
      cause: error,
    });
  }

  let socket: SocketLike;
  try {
    socket = connector(hostname, port);
  } catch (error) {
    throw new TlsProbeError("connection", "TLS接続を開始できませんでした。", { cause: error });
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  const handshakePromise = runHandshake(socket, hello);
  // Avoid unhandled rejections if timeout wins the race before socket teardown.
  handshakePromise.catch(() => {});

  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(new TlsProbeError("timeout", "TLSハンドシェイクがタイムアウトしました。"));
      }, timeoutMs);
    });
    return await Promise.race([handshakePromise, timeout]);
  } catch (error) {
    if (error instanceof TlsProbeError) {
      throw error;
    }
    throw new TlsProbeError("handshake", "TLSハンドシェイクに失敗しました。", { cause: error });
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    try {
      await socket.close();
    } catch {
      // Socket may already be closed after handshake or error.
    }
  }
}
