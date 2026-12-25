/**
 * Deterministic 32-bit FNV-1a hash over UTF-8 bytes.
 * Kept byte-for-byte identical to ml/train.py::fnv1a_32 to guarantee zero train/serve skew.
 * Time complexity: O(n) where n is UTF-8 byte length.
 */
const textEncoder = new TextEncoder();

export function fnv1a32(input: string): number {
  const bytes = textEncoder.encode(input);
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] ?? 0;
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}
