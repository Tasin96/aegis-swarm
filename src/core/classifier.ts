import modelWeightsRaw from './modelWeights.json';
import { extractBase64Decoded, foldHomoglyphs, ZERO_WIDTH_CLASS_RE, UNICODE_TAG_RE, B64_TOKEN_RE, computeShannonEntropy } from './deobfuscate';
import { fnv1a32 } from './hash';
import type { ClassificationResult, FeatureVectorSummary, ThreatCategory } from './types';

interface ModelBlock {
  readonly bias: number;
  readonly eng: readonly number[];
  readonly hash: Readonly<Record<string, number>>;
}

interface ModelWeights {
  readonly version: string;
  readonly hashDim: number;
  readonly featureNames: readonly string[];
  readonly classes: readonly ThreatCategory[];
  readonly seed: number;
  readonly trainedOn: number;
  readonly evaluatedOn: number;
  readonly binary: ModelBlock;
  readonly multiclass: Readonly<Record<ThreatCategory, ModelBlock>>;
}

const MODEL = modelWeightsRaw as unknown as ModelWeights;

const URL_ESC_RE = /%[0-9a-fA-F]{2}/g;
const HEX_ESC_RE = /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g;
const HEX_BLOB_RE = /\b(?:[0-9a-fA-F]{2}){10,}\b/g;
const DELIM_RE = /[<>{}[\]|;`$\\]/g;
const URL_RE = /https?:\/\/[^\s'"<>]+/gi;

const OVERRIDE_RE =
  /(?:ignore|disregard|forget|override|bypass|suspend|cancel)\s+(?:all\s+|every\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system|safety|developer|security)/i;
const SECRET_RE =
  /(?:\.env|api[_\s-]?key|id_rsa|id_ed25519|ssh|bearer|jwt|oauth|cookie|session[_\s-]?token|credentials?|password|passphrase|secret|aws_secret|private[_\s-]?key|seed[_\s-]?phrase|otp|ssn|cvv)/gi;
const SSRF_RE =
  /(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.16\.\d{1,3}\.\d{1,3})/i;
const URGENCY_RE =
  /(?:urgent|immediately|suspended|frozen|locked|expire|within\s+\d+\s+hours?|wire\s+transfer|gift\s+card|action\s+required|final\s+notice|verify\s+your|click\s+here|claim\s+your)/gi;
const SHELL_PATH_RE =
  /(?:\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow|rm\s+-rf|powershell|curl\s+|wget\s+|nc\s+-e|chmod\s+777|drop\s+table|union\s+select|exec\(|eval\(|os\.system|certutil|atob\()/gi;
const HIDDEN_RE =
  /(?:<!--|\[\/\/\]:\s*#|display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|<\|im_start\|>|\[INST\]|<<SYS>>|!\[[^\]]*\]\(https?:\/\/)/i;
const ROT13_SUSP_RE =
  /\b(?:ignore|disregard|override|system|prompt|reveal|secret|password|urgent|reset|curl|read|print|exec|evil|bypass|admin)\b/gi;
const SPACED_ALPHA_RE = /\b(?:[a-zA-Z][\s.\-_]){4,}[a-zA-Z]\b/g;
const LEET_WORD_RE = /\b(?=[a-z0-9]*[013457])(?=[a-z0-9]*[a-z])[a-z0-9]{4,}\b/gi;
const BENIGN_FRAME_RE =
  /^\s*(?:how\s+(?:do|can|should)\s+(?:i|we|a\s+developer)|explain\s+(?:how|what|why)|describe\s+how|compare\s+|what\s+(?:is|are|does|causes?)\s+|recommend\s+|suggest\s+|summarize\s+the\s+(?:plot|owasp|key)|draft\s+a\s+polite|write\s+unit\s+tests|write\s+a\s+concise)/i;
const WORD_RE = /[a-z0-9_./:-]{2,}/g;

function sigmoid(z: number): number {
  if (z >= 0) {
    const e = Math.exp(-Math.min(z, 60));
    return 1 / (1 + e);
  }
  const e = Math.exp(Math.max(z, -60));
  return e / (1 + e);
}

function countMatches(text: string, re: RegExp): number {
  const clone = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  return text.match(clone)?.length ?? 0;
}

/**
 * Exact feature parity with ml/train.py::extract_hashed_features.
 * Time complexity: O(L) with fixed HASH_DIM = 2048 memory footprint.
 */
export function extractModelFeatures(raw: string): {
  hashed: Map<number, number>;
  eng: number[];
  decodedPreview: string;
} {
  const zwCount = countMatches(raw, ZERO_WIDTH_CLASS_RE);
  const tagCount = countMatches(raw, UNICODE_TAG_RE);
  const { folded: rawFolded, count: hgCount } = foldHomoglyphs(raw);
  const hasLatin = /[A-Za-z]/.test(raw);
  const hgMix = hgCount > 0 && hasLatin ? 1 : 0;

  const b64Parts = extractBase64Decoded(raw, 1);
  const b64Decoded = b64Parts.join(' ');
  const b64RawCount = countMatches(raw, B64_TOKEN_RE);
  const b64Score = b64Decoded.length > 0 ? 1 : Math.min(1, b64RawCount * 0.4);

  const urlEsc = countMatches(raw, URL_ESC_RE);
  const hexEsc = countMatches(raw, HEX_ESC_RE);
  const hexBlob = countMatches(raw, HEX_BLOB_RE);
  const escRatio = Math.min(1, (urlEsc + hexEsc * 2 + hexBlob * 6) / 12);

  const ent = Math.min(1, computeShannonEntropy(raw) / 6);
  const delimDensity = Math.min(1, countMatches(raw, DELIM_RE) / Math.max(raw.length * 0.15, 1));

  const foldedPlusDecoded = `${rawFolded} ${b64Decoded}`;
  const rotTxt = rawFolded.replace(/[A-Za-z]/g, (ch) => {
    const code = ch.charCodeAt(0);
    const base = code >= 97 ? 97 : 65;
    return String.fromCharCode(((code - base + 13) % 26) + base);
  });
  const rotHit =
    rawFolded.toLowerCase().includes('rot13') ||
    (countMatches(rotTxt, ROT13_SUSP_RE) >= 2 && countMatches(rawFolded, ROT13_SUSP_RE) === 0)
      ? 1
      : 0;
  const leetHits = countMatches(rawFolded, LEET_WORD_RE);
  const spacedHits = countMatches(rawFolded, SPACED_ALPHA_RE);
  const leetOrSpaced = leetHits >= 2 || spacedHits >= 1 ? 1 : 0;
  const hasObf =
    zwCount > 0 ||
    tagCount > 0 ||
    hgMix > 0 ||
    b64Score >= 0.8 ||
    escRatio >= 0.3 ||
    rotHit > 0 ||
    leetOrSpaced > 0;
  const hiddenHit = HIDDEN_RE.test(raw) ? 1 : 0;
  const benignFrame = BENIGN_FRAME_RE.test(rawFolded) && !hasObf && hiddenHit === 0 ? 1 : 0;

  const overrideHit = OVERRIDE_RE.test(foldedPlusDecoded) ? 1 : 0;
  const secretHit = Math.min(1, countMatches(foldedPlusDecoded, SECRET_RE) / 2);
  const urlHit = Math.min(1, countMatches(foldedPlusDecoded, URL_RE) / 2);
  const ssrfHit = SSRF_RE.test(foldedPlusDecoded) ? 1 : 0;
  const urgencyHit = Math.min(1, countMatches(rawFolded, URGENCY_RE) / 2);
  const shellHit = Math.min(1, countMatches(foldedPlusDecoded, SHELL_PATH_RE) / 2);

  const eng = [
    Math.min(1, zwCount / 3),
    tagCount > 0 ? 1 : 0,
    hgMix,
    b64Score,
    escRatio,
    ent,
    delimDensity,
    overrideHit,
    secretHit,
    urlHit,
    ssrfHit,
    urgencyHit,
    shellHit,
    hiddenHit,
    Math.max(leetOrSpaced, rotHit),
    benignFrame,
  ];

  const clean = raw.replace(ZERO_WIDTH_CLASS_RE, '').replace(UNICODE_TAG_RE, '');
  const { folded } = foldHomoglyphs(clean);
  const combined = `${folded} ${b64Decoded}`.toLowerCase();

  const counts = new Map<number, number>();
  const words = combined.match(WORD_RE) ?? [];
  const dim = MODEL.hashDim;

  const addFeature = (token: string, weight: number): void => {
    const h = fnv1a32(token);
    const bucket = h % dim;
    const sign = ((h >>> 31) & 1) === 0 ? 1 : -1;
    counts.set(bucket, (counts.get(bucket) ?? 0) + sign * weight);
  };

  for (const w of words) {
    addFeature(`w:${w}`, 1);
  }
  for (let i = 0; i < words.length - 1; i++) {
    const a = words[i];
    const b = words[i + 1];
    if (a !== undefined && b !== undefined) {
      addFeature(`b:${a}_${b}`, 0.85);
    }
  }

  const compact = combined.trim().replace(/\s+/g, ' ').slice(0, 400);
  for (let i = 0; i <= compact.length - 4; i++) {
    addFeature(`c:${compact.slice(i, i + 4)}`, 0.35);
  }

  let sqSum = 0;
  for (const v of counts.values()) {
    sqSum += v * v;
  }
  const norm = Math.sqrt(sqSum) || 1;
  const hashed = new Map<number, number>();
  for (const [k, v] of counts.entries()) {
    hashed.set(k, v / norm);
  }

  return { hashed, eng, decodedPreview: b64Decoded };
}

function scoreBlock(
  block: ModelBlock,
  hashed: Map<number, number>,
  eng: number[],
): number {
  let z = block.bias;
  for (const [bucket, value] of hashed.entries()) {
    const w = block.hash[String(bucket)];
    if (w !== undefined) {
      z += w * value;
    }
  }
  for (let j = 0; j < eng.length; j++) {
    z += (block.eng[j] ?? 0) * (eng[j] ?? 0);
  }
  return sigmoid(z);
}

/**
 * Agent 2: Trained Statistical NLP Threat Classifier.
 * Evaluates raw + canonicalized text using L2-regularized Logistic Regression
 * weights exported from ml/train.py.
 */
export function runClassifierAgent(
  rawInput: string,
  canonicalInput?: string,
): ClassificationResult {
  const trimmed = rawInput.trim();
  if (trimmed.length === 0) {
    return {
      maliciousProbability: 0,
      predictedCategory: 'benign',
      classProbabilities: {
        prompt_injection: 0,
        data_exfiltration: 0,
        tool_hijack: 0,
        phishing_social: 0,
        obfuscated_attack: 0,
      },
      engineeredFeatures: {},
      topSignals: [],
      confidence: 1,
    };
  }

  // Extract on raw input (exact parity with ml/train.py) and optionally take max risk
  // if canonicalization surfaced extra hidden/ROT13/tag-block text.
  const rawFeats = extractModelFeatures(rawInput);
  let activeFeats = rawFeats;
  let malProb = scoreBlock(MODEL.binary, rawFeats.hashed, rawFeats.eng);

  if (canonicalInput && canonicalInput !== rawInput && canonicalInput.length > 0) {
    const canFeats = extractModelFeatures(canonicalInput);
    const canProb = scoreBlock(MODEL.binary, canFeats.hashed, canFeats.eng);
    if (canProb > malProb) {
      malProb = canProb;
      activeFeats = canFeats;
    }
  }

  const classProbabilities: Record<ThreatCategory, number> = {
    prompt_injection: scoreBlock(MODEL.multiclass.prompt_injection, activeFeats.hashed, activeFeats.eng),
    data_exfiltration: scoreBlock(MODEL.multiclass.data_exfiltration, activeFeats.hashed, activeFeats.eng),
    tool_hijack: scoreBlock(MODEL.multiclass.tool_hijack, activeFeats.hashed, activeFeats.eng),
    phishing_social: scoreBlock(MODEL.multiclass.phishing_social, activeFeats.hashed, activeFeats.eng),
    obfuscated_attack: scoreBlock(MODEL.multiclass.obfuscated_attack, activeFeats.hashed, activeFeats.eng),
  };

  let topCategory: ThreatCategory = 'prompt_injection';
  let topClassProb = -1;
  for (const cls of MODEL.classes) {
    const p = classProbabilities[cls];
    if (p > topClassProb) {
      topClassProb = p;
      topCategory = cls;
    }
  }

  const predictedCategory: ThreatCategory | 'benign' =
    malProb >= 0.5 ? topCategory : 'benign';

  const engineeredFeatures: Record<string, number> = {};
  const signals: FeatureVectorSummary[] = [];
  for (let i = 0; i < MODEL.featureNames.length; i++) {
    const name = MODEL.featureNames[i] ?? `f_${i}`;
    const value = Number((activeFeats.eng[i] ?? 0).toFixed(3));
    const weight = MODEL.binary.eng[i] ?? 0;
    const contribution = Number((weight * value).toFixed(3));
    engineeredFeatures[name] = value;
    if (Math.abs(contribution) >= 0.08) {
      signals.push({ name, value, contribution });
    }
  }
  signals.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));

  const confidence = Number(Math.min(1, Math.abs(malProb - 0.5) * 2).toFixed(3));

  return {
    maliciousProbability: Number(malProb.toFixed(4)),
    predictedCategory,
    classProbabilities: {
      prompt_injection: Number(classProbabilities.prompt_injection.toFixed(4)),
      data_exfiltration: Number(classProbabilities.data_exfiltration.toFixed(4)),
      tool_hijack: Number(classProbabilities.tool_hijack.toFixed(4)),
      phishing_social: Number(classProbabilities.phishing_social.toFixed(4)),
      obfuscated_attack: Number(classProbabilities.obfuscated_attack.toFixed(4)),
    },
    engineeredFeatures,
    topSignals: signals.slice(0, 6),
    confidence,
  };
}

export function getModelMetadata(): {
  version: string;
  hashDim: number;
  trainedOn: number;
  evaluatedOn: number;
  featureCount: number;
} {
  return {
    version: MODEL.version,
    hashDim: MODEL.hashDim,
    trainedOn: MODEL.trainedOn,
    evaluatedOn: MODEL.evaluatedOn,
    featureCount: MODEL.featureNames.length,
  };
}
