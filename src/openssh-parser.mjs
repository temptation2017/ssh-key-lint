import crypto from "node:crypto";

/**
 * Read a length-prefixed uint32 + byte slice from an OpenSSH wire buffer.
 */
function readString(buf, offset) {
  if (offset + 4 > buf.length) return null;
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) return null;
  return { value: buf.subarray(start, end), next: end };
}

/**
 * Compute bit length of an OpenSSH mpint (big-endian two's complement integer).
 */
function mpintBitLength(bytes) {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i >= bytes.length) return 0;
  const first = bytes[i];
  const leadingBits = 8 - Math.clz32(first) + 24; // Math.clz32 operates on 32-bit int
  return (bytes.length - i - 1) * 8 + leadingBits;
}

/**
 * Compute SHA-256 fingerprint in OpenSSH format (SHA256:<base64-no-padding>).
 */
export function computeFingerprint(rawBlob) {
  const hash = crypto.createHash("sha256").update(rawBlob).digest("base64").replace(/=+$/, "");
  return `SHA256:${hash}`;
}

/**
 * Parse a standard OpenSSH public key line: "<type> <base64> [comment]".
 */
export function parsePublicKeyLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;

  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) return null;

  const [keyType, b64, ...rest] = parts;
  const comment = rest.join(" ");
  if (!/^[A-Za-z0-9+/=]+$/.test(b64)) return null;

  let blob;
  try {
    blob = Buffer.from(b64, "base64");
  } catch {
    return null;
  }
  if (blob.length < 8) return null;

  const wireTypeField = readString(blob, 0);
  if (!wireTypeField) return null;
  const wireType = wireTypeField.value.toString("ascii");

  const info = {
    keyType,
    wireType,
    comment,
    bits: null,
    curve: null,
    isFidoSk: keyType.startsWith("sk-"),
    fingerprint: computeFingerprint(blob),
  };

  if (wireType === "ssh-rsa" || wireType === "rsa-sha2-256" || wireType === "rsa-sha2-512") {
    const eField = readString(blob, wireTypeField.next);
    const nField = eField ? readString(blob, eField.next) : null;
    if (nField) {
      info.bits = mpintBitLength(nField.value);
    }
  } else if (wireType === "ssh-dss") {
    const pField = readString(blob, wireTypeField.next);
    if (pField) {
      info.bits = mpintBitLength(pField.value);
    }
  } else if (wireType.startsWith("ecdsa-sha2-") || wireType.startsWith("sk-ecdsa-sha2-")) {
    const curveField = readString(blob, wireTypeField.next);
    if (curveField) {
      info.curve = curveField.value.toString("ascii");
      if (info.curve === "nistp256") info.bits = 256;
      else if (info.curve === "nistp384") info.bits = 384;
      else if (info.curve === "nistp521") info.bits = 521;
    }
  } else if (wireType === "ssh-ed25519" || wireType === "sk-ssh-ed25519@openssh.com") {
    info.bits = 256;
  }

  return info;
}

const KNOWN_KEY_TYPES = new Set([
  "ssh-rsa",
  "ssh-dss",
  "ssh-ed25519",
  "ecdsa-sha2-nistp256",
  "ecdsa-sha2-nistp384",
  "ecdsa-sha2-nistp521",
  "sk-ssh-ed25519@openssh.com",
  "sk-ecdsa-sha2-nistp256@openssh.com",
]);

/**
 * Split an authorized_keys line into { options, keyLine } while respecting quoted option values.
 */
export function parseAuthorizedKeyLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;

  const firstToken = trimmed.split(/\s+/, 1)[0];
  if (KNOWN_KEY_TYPES.has(firstToken)) {
    const key = parsePublicKeyLine(trimmed);
    return key ? { options: [], rawOptions: "", key } : null;
  }

  // Parse leading options string (comma-separated, may contain quoted spaces)
  let inQuotes = false;
  let escape = false;
  let splitIdx = -1;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (escape) {
      escape = false;
      continue;
    }
    if (ch === "\\") {
      escape = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes && /\s/.test(ch)) {
      splitIdx = i;
      break;
    }
  }
  if (splitIdx === -1) return null;

  const rawOptions = trimmed.slice(0, splitIdx);
  const keyPart = trimmed.slice(splitIdx).trim();
  const key = parsePublicKeyLine(keyPart);
  if (!key) return null;

  const options = splitOptions(rawOptions);
  return { options, rawOptions, key };
}

function splitOptions(raw) {
  const out = [];
  let cur = "";
  let inQuotes = false;
  let escape = false;
  for (const ch of raw) {
    if (escape) {
      cur += ch;
      escape = false;
      continue;
    }
    if (ch === "\\") {
      cur += ch;
      escape = true;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
      continue;
    }
    if (ch === "," && !inQuotes) {
      if (cur) out.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur) out.push(cur.trim());
  return out;
}

/**
 * Parse a Git/OpenSSH allowed_signers line:
 * "<principals> [options] <keytype> <base64> [comment]"
 */
export function parseAllowedSignerLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;

  const firstSpace = trimmed.search(/\s/);
  if (firstSpace === -1) return null;

  const principals = trimmed.slice(0, firstSpace);
  const rest = trimmed.slice(firstSpace).trim();
  const parsed = parseAuthorizedKeyLine(rest);
  if (!parsed) return null;

  const optionMap = {};
  for (const opt of parsed.options) {
    const eq = opt.indexOf("=");
    if (eq === -1) {
      optionMap[opt.toLowerCase()] = true;
    } else {
      const k = opt.slice(0, eq).toLowerCase();
      const v = opt.slice(eq + 1).replace(/^"|"$/g, "");
      optionMap[k] = v;
    }
  }

  return {
    principals,
    options: parsed.options,
    optionMap,
    key: parsed.key,
  };
}

/**
 * Inspect only the header metadata of a private key file (never returns secret key material).
 * Supports OpenSSH new format ("openssh-key-v1") and legacy PEM ("BEGIN RSA/DSA/EC PRIVATE KEY").
 */
export function inspectPrivateKeyHeader(text) {
  if (!text || typeof text !== "string") return null;

  const opensshMatch = text.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)(?:-----END OPENSSH PRIVATE KEY-----|$)/);
  if (opensshMatch) {
    const b64 = opensshMatch[1].replace(/\s+/g, "");
    // Only decode the first 256 base64 chars (~192 bytes) — enough for magic + ciphername + kdfname
    const prefixB64 = b64.slice(0, 256);
    const paddedLen = Math.floor(prefixB64.length / 4) * 4;
    if (paddedLen < 32) return null;

    const buf = Buffer.from(prefixB64.slice(0, paddedLen), "base64");
    const magic = "openssh-key-v1\0";
    if (buf.subarray(0, magic.length).toString("ascii") !== magic) {
      return { format: "openssh", encrypted: null, cipher: "unknown", kdf: "unknown" };
    }

    const cipherField = readString(buf, magic.length);
    const kdfField = cipherField ? readString(buf, cipherField.next) : null;
    const cipher = cipherField ? cipherField.value.toString("ascii") : "unknown";
    const kdf = kdfField ? kdfField.value.toString("ascii") : "unknown";
    const encrypted = cipher !== "none" && kdf !== "none";
    return { format: "openssh", encrypted, cipher, kdf };
  }

  const pemMatch = text.match(/-----BEGIN (RSA|DSA|EC|ENCRYPTED) PRIVATE KEY-----/);
  if (pemMatch) {
    const kind = pemMatch[1];
    if (kind === "ENCRYPTED") {
      return { format: "pkcs8-encrypted", encrypted: true, cipher: "pkcs8", kdf: "pkcs8" };
    }
    const headerSlice = text.slice(0, 300);
    const encrypted = /Proc-Type:\s*4,ENCRYPTED/i.test(headerSlice) || /DEK-Info:/i.test(headerSlice);
    return { format: `pem-${kind.toLowerCase()}`, encrypted, cipher: encrypted ? "pem-legacy" : "none", kdf: "none" };
  }

  return null;
}
