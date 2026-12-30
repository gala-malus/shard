// Shard share format v1 — grouped-hex encoding with checksum.
// Spec (re-implementable): see technical-design §4.
//
// Binary layout:
//   magic(4)="SHRD" | version(1)=1 | mode(1: 1=text, 2=file-key)
//   | t(1) | n(1) | index(1) | payload(variable) | checksum(2)
// Checksum: CRC-16/CCITT-FALSE over everything before it.
// Text form: uppercase hex in groups of 4, separated by "-".

const MAGIC = [0x53, 0x48, 0x52, 0x44]; // "SHRD"

function crc16(bytes) {
  let crc = 0xffff;
  for (const b of bytes) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1;
    crc &= 0xffff;
  }
  return crc;
}

function encodeShare({ mode, t, n, index, data }) {
  if (![1, 2].includes(mode)) throw new Error("mode must be 1 (text) or 2 (file-key)");
  const body = new Uint8Array(4 + 5 + data.length);
  body.set(MAGIC, 0);
  body[4] = 1; body[5] = mode; body[6] = t; body[7] = n; body[8] = index;
  body.set(data, 9);
  const c = crc16(body);
  const full = new Uint8Array(body.length + 2);
  full.set(body); full[body.length] = c >> 8; full[body.length + 1] = c & 0xff;
  const hex = [...full].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return hex.match(/.{1,4}/g).join("-");
}

function decodeShare(text) {
  const hex = text.replace(/[-\s]/g, "");
  if (!/^[0-9A-Fa-f]+$/.test(hex) || hex.length % 2) throw new Error("not valid grouped hex");
  const bytes = new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16)));
  if (bytes.length < 11) throw new Error("share too short");
  const got = (bytes[bytes.length - 2] << 8) | bytes[bytes.length - 1];
  if (crc16(bytes.subarray(0, bytes.length - 2)) !== got) throw new Error("checksum mismatch — typing error or corrupted share");
  for (let i = 0; i < 4; i++) if (bytes[i] !== MAGIC[i]) throw new Error("not a Shard share");
  if (bytes[4] !== 1) throw new Error("unsupported share version");
  return { mode: bytes[5], t: bytes[6], n: bytes[7], index: bytes[8], data: bytes.subarray(9, bytes.length - 2) };
}

export { encodeShare, decodeShare, crc16 };
