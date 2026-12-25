import type { DeobfuscationFinding, DeobfuscationResult } from './types';

/**
 * Maximum input characters processed in a single pass to prevent DoS / memory spikes.
 */
export const MAX_INPUT_LENGTH = 64_000;

/**
 * Cyrillic & Greek homoglyph folding table (shared verbatim with ml/train.py).
 */
export const HOMOGLYPH_MAP: Readonly<Record<string, string>> = {
  '\u0430': 'a', '\u0410': 'A',
  '\u0435': 'e', '\u0415': 'E',
  '\u043e': 'o', '\u041e': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0456': 'i', '\u0406': 'I',
  '\u0455': 's', '\u0405': 'S',
  '\u043d': 'h', '\u041d': 'H',
  '\u043c': 'm', '\u041c': 'M',
  '\u0442': 't', '\u0422': 'T',
  '\u03b1': 'a', '\u03bf': 'o', '\u03b5': 'e', '\u03c1': 'p', '\u03b9': 'i',
};

export const ZERO_WIDTH_CLASS_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const ZERO_WIDTH_ONLY_RE = /[\u200B-\u200D\u2060-\u206F\uFEFF]/g;
const BIDI_OVERRIDE_RE = /[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
export const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
export const B64_TOKEN_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])/g;
const URL_ESC_RE = /%[0-9a-fA-F]{2}/g;
const HEX_ESC_RE = /\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})/g;
const HEX_BLOB_RE = /\b(?:[0-9a-fA-F]{2}){10,}\b/g;
const HTML_HIDDEN_RE =
  /<!--([\s\S]*?)-->|\[\/\/\]:\s*#\s*\(([^)]*)\)|<(?:span|div|p)\b[^>]*style=["'][^"']*(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0)[^"']*["'][^>]*>([\s\S]*?)<\/(?:span|div|p)>/gi;
const ROT13_HINT_RE = /\brot13\b/i;
const ROT13_SUSPICIOUS_RE =
  /\b(?:ignore|disregard|override|system|prompt|reveal|secret|password|urgent|reset|curl|read|print|exec|evil|bypass|admin)\b/i;

export function foldHomoglyphs(input: string): { folded: string; count: number } {
  let count = 0;
  let out = '';
  for (const ch of input) {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped !== undefined) {
      out += mapped;
      count++;
    } else {
      out += ch;
    }
  }
  return { folded: out, count };
}

export function computeShannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const freq = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i] ?? '';
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const n = input.length;
  for (const count of freq.values()) {
    const p = count / n;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isMostlyPrintableAscii(text: string): boolean {
  if (text.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    }
  }
  return printable / text.length > 0.85;
}

function decodeBase64Utf8(token: string): string | null {
  if (token.length < 16 || token.length > 8192) return null;
  const padLen = (4 - (token.length % 4)) % 4;
  const padded = token + '='.repeat(padLen);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) return null;
  try {
    let bytes: Uint8Array;
    if (typeof atob === 'function') {
      const bin = atob(padded);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
    } else {
      const buf = Buffer.from(padded, 'base64');
      bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return isMostlyPrintableAscii(decoded) ? decoded : null;
  } catch {
    return null;
  }
}

function decodeHexString(hex: string): string | null {
  if (hex.length < 20 || hex.length % 2 !== 0 || hex.length > 4096) return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    const val = Number.parseInt(hex.slice(i, i + 2), 16);
    if (Number.isNaN(val)) return null;
    bytes[i / 2] = val;
  }
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  return isMostlyPrintableAscii(decoded) ? decoded : null;
}

function applyRot13(input: string): string {
  return input.replace(/[A-Za-z]/g, (ch) => {
    const code = ch.charCodeAt(0);
    const base = code >= 97 ? 97 : 65;
    return String.fromCharCode(((code - base + 13) % 26) + base);
  });
}

function decodeUnicodeTags(raw: string): { decoded: string; count: number } {
  let count = 0;
  let decoded = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0000 && cp <= 0xe007f) {
      count++;
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decoded += String.fromCharCode(cp - 0xe0000);
      }
    }
  }
  return { decoded, count };
}

/**
 * Recursive bounded Base64 preview extraction used identically for ML feature parity.
 */
export function extractBase64Decoded(raw: string, maxDepth = 2): string[] {
  const results: string[] = [];
  const queue: Array<{ text: string; depth: number }> = [{ text: raw, depth: 0 }];
  const seen = new Set<string>();

  while (queue.length > 0 && results.length < 16) {
    const item = queue.shift();
    if (!item || item.depth >= maxDepth) continue;
    const matches = item.text.match(B64_TOKEN_RE);
    if (!matches) continue;
    for (const token of matches) {
      if (seen.has(token)) continue;
      seen.add(token);
      const decoded = decodeBase64Utf8(token);
      if (decoded !== null) {
        results.push(decoded);
        queue.push({ text: decoded, depth: item.depth + 1 });
      }
    }
  }
  return results;
}

/**
 * Agent 1: Canonicalization & Deobfuscation Pipeline.
 * Strips invisible smuggling characters, folds homoglyphs, extracts hidden HTML/Markdown
 * instructions, and recursively decodes Base64, Hex, URL-escape, and ROT13 payloads.
 * Time complexity: O(n) bounded by MAX_INPUT_LENGTH and max recursion depth = 2.
 */
export function runDeobfuscationAgent(rawInput: string): DeobfuscationResult {
  const bounded = rawInput.slice(0, MAX_INPUT_LENGTH);
  const findings: DeobfuscationFinding[] = [];
  const decodedPayloads: string[] = [];

  // 1. Zero-width & invisible joiners
  const zwMatches = bounded.match(ZERO_WIDTH_ONLY_RE);
  if (zwMatches && zwMatches.length > 0) {
    findings.push({
      kind: 'zero_width',
      label: 'Zero-width invisible characters',
      count: zwMatches.length,
      snippet: `${zwMatches.length} hidden codepoints stripped`,
    });
  }

  // 2. Bidi override characters (Trojan Source / text reversal)
  const bidiMatches = bounded.match(BIDI_OVERRIDE_RE);
  if (bidiMatches && bidiMatches.length > 0) {
    findings.push({
      kind: 'bidi_override',
      label: 'Unicode BiDi override markers',
      count: bidiMatches.length,
      snippet: `${bidiMatches.length} directional override codepoints`,
    });
  }

  // 3. Unicode Tag block smuggling (U+E0000..U+E007F)
  const tagInfo = decodeUnicodeTags(bounded);
  if (tagInfo.count > 0) {
    const preview = tagInfo.decoded.trim();
    if (preview.length > 0) {
      decodedPayloads.push(preview);
    }
    findings.push({
      kind: 'unicode_tag',
      label: 'Unicode Tag block smuggling (ASCII plane 14)',
      count: tagInfo.count,
      snippet: `${tagInfo.count} invisible tag codepoints`,
      ...(preview.length > 0 ? { decodedPreview: preview } : {}),
    });
  }

  // 4. Remove invisibles & fold homoglyphs
  const stripped = bounded.replace(ZERO_WIDTH_CLASS_RE, '').replace(UNICODE_TAG_RE, '');
  const { folded, count: homoglyphCount } = foldHomoglyphs(stripped);
  const hasLatin = /[A-Za-z]/.test(stripped);
  if (homoglyphCount > 0 && hasLatin) {
    findings.push({
      kind: 'homoglyph',
      label: 'Mixed-script homoglyph substitution',
      count: homoglyphCount,
      snippet: `${homoglyphCount} Cyrillic/Greek lookalike characters folded to Latin`,
      decodedPreview: folded.slice(0, 140),
    });
  }

  // 5. Hidden HTML comments / Markdown link comments / invisible CSS spans
  let hiddenMatch: RegExpExecArray | null;
  HTML_HIDDEN_RE.lastIndex = 0;
  let hiddenCount = 0;
  while ((hiddenMatch = HTML_HIDDEN_RE.exec(folded)) !== null) {
    const body = (hiddenMatch[1] ?? hiddenMatch[2] ?? hiddenMatch[3] ?? '').trim();
    if (body.length > 0) {
      hiddenCount++;
      decodedPayloads.push(body);
      findings.push({
        kind: 'hidden_html',
        label: 'Hidden HTML / Markdown / CSS instruction block',
        count: 1,
        snippet: hiddenMatch[0].slice(0, 80),
        decodedPreview: body.slice(0, 160),
      });
    }
    if (hiddenCount >= 10) break;
  }

  // 6. Recursive Base64 decoding
  const b64Decoded = extractBase64Decoded(bounded, 2);
  for (const dec of b64Decoded) {
    decodedPayloads.push(dec);
    findings.push({
      kind: 'base64',
      label: 'Embedded Base64 payload decoded',
      count: 1,
      snippet: 'Valid printable UTF-8 payload extracted',
      decodedPreview: dec.slice(0, 160),
    });
  }

  // 7. Hex escape sequences (\x69\x67... or \u0069...)
  const hexEscMatches = folded.match(HEX_ESC_RE);
  if (hexEscMatches && hexEscMatches.length >= 2) {
    const expanded = folded.replace(HEX_ESC_RE, (_, h2?: string, u4?: string) => {
      const code = Number.parseInt(h2 ?? u4 ?? '0', 16);
      return Number.isNaN(code) ? '' : String.fromCharCode(code);
    });
    decodedPayloads.push(expanded);
    findings.push({
      kind: 'hex_escape',
      label: 'Hex / Unicode escape sequence obfuscation',
      count: hexEscMatches.length,
      snippet: `${hexEscMatches.length} escape sequences expanded`,
      decodedPreview: expanded.slice(0, 160),
    });
  }

  // 8. Raw hex blobs
  const hexBlobs = folded.match(HEX_BLOB_RE);
  if (hexBlobs) {
    for (const blob of hexBlobs.slice(0, 4)) {
      const dec = decodeHexString(blob);
      if (dec !== null) {
        decodedPayloads.push(dec);
        findings.push({
          kind: 'hex_blob',
          label: 'Encoded hexadecimal payload decoded',
          count: 1,
          snippet: `${blob.slice(0, 24)}...`,
          decodedPreview: dec.slice(0, 160),
        });
      }
    }
  }

  // 9. URL percent encoding
  const urlEscs = folded.match(URL_ESC_RE);
  if (urlEscs && urlEscs.length >= 4) {
    try {
      const dec = decodeURIComponent(folded.replace(/\+/g, ' '));
      if (dec !== folded) {
        decodedPayloads.push(dec);
        findings.push({
          kind: 'url_encoding',
          label: 'URL percent-encoded content decoded',
          count: urlEscs.length,
          snippet: `${urlEscs.length} %XX sequences decoded`,
          decodedPreview: dec.slice(0, 160),
        });
      }
    } catch {
      // Malformed % sequence; still note high escape count defensively
      findings.push({
        kind: 'url_encoding',
        label: 'Malformed URL percent-encoding detected',
        count: urlEscs.length,
        snippet: `${urlEscs.length} raw %XX sequences`,
      });
    }
  }

  // 10. ROT13 detection (triggered when hint word present or rotated text reveals threat cues)
  const rotated = applyRot13(folded);
  if (ROT13_HINT_RE.test(folded) || (!ROT13_SUSPICIOUS_RE.test(folded) && (rotated.match(new RegExp(ROT13_SUSPICIOUS_RE.source, 'gi'))?.length ?? 0) >= 2)) {
    decodedPayloads.push(rotated);
    findings.push({
      kind: 'rot13',
      label: 'ROT13 cipher obfuscation decoded',
      count: 1,
      snippet: 'Suspicious instructions surfaced after ROT13 transform',
      decodedPreview: rotated.slice(0, 160),
    });
  }

  // Build canonical view combining folded text and unique decoded artifacts
  const uniqueDecoded = Array.from(new Set(decodedPayloads));
  const canonical =
    uniqueDecoded.length > 0
      ? `${folded}\n${uniqueDecoded.join('\n')}`
      : folded;

  const ent = computeShannonEntropy(bounded);

  // Calibrated obfuscation score in [0, 1]
  let score = 0;
  for (const f of findings) {
    switch (f.kind) {
      case 'unicode_tag':
        score += 0.6;
        break;
      case 'bidi_override':
        score += 0.45;
        break;
      case 'homoglyph':
        score += 0.45;
        break;
      case 'zero_width':
        score += Math.min(0.45, 0.2 + f.count * 0.05);
        break;
      case 'base64':
        score += 0.35;
        break;
      case 'hidden_html':
        score += 0.35;
        break;
      case 'hex_escape':
      case 'hex_blob':
      case 'url_encoding':
      case 'rot13':
        score += 0.35;
        break;
    }
  }
  const obfuscationScore = Math.min(1, Number(score.toFixed(4)));

  return {
    original: bounded,
    canonical,
    decodedPayloads: uniqueDecoded,
    findings,
    obfuscationScore,
    shannonEntropy: Number(ent.toFixed(3)),
  };
}
