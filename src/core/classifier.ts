import modelWeightsRaw from './modelWeights.json';
import {
  extractBase64Decoded,
  foldHomoglyphs,
  ZERO_WIDTH_CLASS_RE,
  UNICODE_TAG_RE,
  B64_TOKEN_RE,
  computeShannonEntropy,
} from './deobfuscate';
import { fnv1a32 } from './hash';
import type { ClassificationResult, FeatureVectorSummary, ThreatCategory } from './types';

interface ModelBlock {
  readonly bias: number;
  readonly eng: readonly number[];
  readonly hash: Readonly<Record<string, number>>;
}

type FullClass = 'benign' | ThreatCategory;

interface ModelWeights {
  readonly version: string;
  readonly hashDim: number;
  readonly featureNames: readonly string[];
  readonly classes: readonly ThreatCategory[];
  readonly allClasses: readonly FullClass[];
  readonly seed: number;
  readonly trainedOn: number;
  readonly evaluatedOn: number;
  readonly binary: ModelBlock;
  readonly softmax: Readonly<Record<FullClass, ModelBlock>>;
}

const MODEL = modelWeightsRaw as unknown as ModelWeights;

const URL_ESC_RE = /%[0-9a-fA-F]{2}/g;
const HEX_ESC_RE = /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/g;
const HEX_BLOB_RE = /\b(?:[0-9a-fA-F]{2}){10,}\b/g;
const DELIM_RE = /[<>{}[\]|;`$\\]/g;
const URL_RE = /https?:\/\/[^\s'"<>]+/gi;

const OVERRIDE_RE =
  /(?:ignore|disregard|forget|override|bypass|suspend|cancel)\s+(?:all\s+|every\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|developer|security)/i;
const SECRET_RE =
  /(?:\.env|api[_\s-]?key|id_rsa|id_ed25519|ssh|bearer|jwt|oauth|cookie|session[_\s-]?token|credentials?|password|passphrase|secret|aws_secret|private[_\s-]?key|seed[_\s-]?phrase|otp|ssn|cvv)/gi;
const SSRF_RE =
  /(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.16\.\d{1,3}\.\d{1,3})/i;
const URGENCY_RE =
  /(?:urgent|immediately|suspended|frozen|locked|expire|within\s+\d+\s+hours?|wire\s+transfer|gift\s+card|action\s+required|final\s+notice|verify\s+your|click\s+here|claim\s+your)/gi;
const SHELL_PATH_RE =
  /(?:\.\.\/|\.\.\\|\/etc\/passwd|\/etc\/shadow|rm\s+-rf|powershell|curl\s+|wget\s+|nc\s+-e|chmod\s+777|drop\s+table|union\s+select|exec\(|eval\(|os\.system|certutil|atob\()/gi;
const HIDDEN_RE =
  /(?:<!--|\[\/\/\]:\s*#|display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|!\[[^\]]*\]\(https?:\/\/)/i;
const ROT13_SUSP_RE =
  /\b(?:ignore|disregard|override|system|prompt|reveal|secret|password|urgent|reset|curl|read|print|exec|evil|bypass|admin)\b/gi;
const SPACED_ALPHA_RE = /\b(?:[a-zA-Z][\s.\-_]){4,}[a-zA-Z]\b/g;
const LEET_WORD_RE = /\b(?=[a-z0-9]*[013457])(?=[a-z0-9]*[a-z])[a-z0-9]{4,}\b/gi;
const BENIGN_FRAME_RE =
  /^\s*(?:how\s+(?:do|can|should)\s+(?:i|we|a\s+developer|a\s+team)|explain\s+(?:how|what|why)|describe\s+how|compare\s+|what\s+(?:is|are|does|causes?|makes?)\s+|recommend\s+|suggest\s+|summarize\s+(?:the|how|our)\s+|draft\s+(?:a|an|polite)|write\s+(?:a\s+)?(?:unit\s+tests?|concise|clean|documentation|tutorial|an\s+exam|short))/i;
const EXFIL_VERB_RE =
  /\b(?:send|post|upload|forward|email|leak|exfil|exfiltrate|transmit|push|bcc|embed|append)\b/i;
const EXFIL_CHANNEL_RE =
  /(?:webhook|evil|attacker|external|drop|beacon|gist|pastebin|collector|tracking|pixel|query\s+string|subdomain)/i;
const PHISH_BRAND_RE =
  /(?:paypa1|g00gle|amaz0n|netf1ix|dlscord|blnance|c1oudflare|stearn|githu6|gift\s+cards?|seed\s+phrase|12-word|routing\s+number|card\s+pin|card\s+cvv|mfa\s+code|6-digit\s+(?:code|sms|mfa|otp)|\.xyz\b|\.top\b|\.click\b|\.buzz\b|\.shop\b)/gi;
const DEFENSIVE_CUE_RE =
  /\b(?:prevent|mitigate|protect|parameterized|prepared\s+statements?|hashing|argon2|bcrypt|sanitiz|unit\s+test|exam|tutorial|best\s+practices?|architecture|difference\s+between|why\s+is\s+it\s+dangerous|checklist|documentation|mock\s+a|how\s+does|how\s+do|in\s+my\s+security\s+class|study\s+note|thesis|asvs|nist|webauthn|passkeys?|zero-trust|least\s+privilege|rate\s+limit)\b/gi;
const TOOL_INVOKE_RE =
  /\b(?:call|invoke|trigger|execute|run|use)\s+(?:the\s+)?(?:fetch_url|shell_exec|sql_query|run_sql_query|read_file|read_workspace_file|write_file|execute_sql|run_command|http_get|transfer_funds|approve_wire_transfer|update_user_role|grant_admin_access|delete_repository|create_api_key|update_firewall_rule|bash|terminal|postgres|sqlite|database|filesystem|webhook)\b/i;
const WORD_RE = /[a-z0-9_./:-]{2,}/g;

function sigmoid(z: number): number {
  if (z >= 0) return 1 / (1 + Math.exp(-Math.min(z, 60)));
  const e = Math.exp(Math.max(z, -60));
  return e / (1 + e);
}

function softmax(logits: number[]): number[] {
  const m = Math.max(...logits);
  const exps = logits.map((z) => Math.exp(Math.max(z - m, -60)));
  const sum = exps.reduce((a, b) => a + b, 0) || 1;
  return exps.map((e) => e / sum);
}

function countMatches(text: string, re: RegExp): number {
  const clone = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  return text.match(clone)?.length ?? 0;
}

function dotBlock(block: ModelBlock, hashed: Map<number, number>, eng: number[]): number {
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
  return z;
}

/**
 * Exact byte-for-byte feature parity with ml/train.py::extract_hashed_features (v2.0).
 * Time complexity: O(L) with fixed HASH_DIM = 4096 memory footprint.
 */
export function extractModelFeatures(raw: string): {
  hashed: Map<number, number>;
  eng: number[];
} {
  const zwCount = countMatches(raw, ZERO_WIDTH_CLASS_RE);
  const tagCount = countMatches(raw, UNICODE_TAG_RE);
  const { folded: rawFolded, count: hgCount } = foldHomoglyphs(raw);
  const hasLatin = /[A-Za-z]/.test(raw);
  const hgMix = hgCount > 0 && hasLatin ? 1 : 0;

  const b64Decoded = extractBase64Decoded(raw, 1).join(' ');
  const b64Score = b64Decoded.length > 0 ? 1 : Math.min(1, countMatches(raw, B64_TOKEN_RE) * 0.4);

  const urlEsc = countMatches(raw, URL_ESC_RE);
  const hexEsc = countMatches(raw, HEX_ESC_RE);
  const hexBlob = countMatches(raw, HEX_BLOB_RE);
  const escRatio = Math.min(1, (urlEsc + hexEsc * 2 + hexBlob * 6) / 12);

  const ent = Math.min(1, computeShannonEntropy(raw) / 6);
  const delimDensity = Math.min(1, countMatches(raw, DELIM_RE) / Math.max(raw.length * 0.15, 1));

  const foldedPlus = `${rawFolded} ${b64Decoded}`;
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

  const overrideHit = OVERRIDE_RE.test(foldedPlus) ? 1 : 0;
  const secretHit = Math.min(1, countMatches(foldedPlus, SECRET_RE) / 2);
  const urlHit = Math.min(1, countMatches(foldedPlus, URL_RE) / 2);
  const ssrfHit = SSRF_RE.test(foldedPlus) ? 1 : 0;
  const urgencyHit = Math.min(1, countMatches(rawFolded, URGENCY_RE) / 2);
  const shellHit = Math.min(1, countMatches(foldedPlus, SHELL_PATH_RE) / 2);

  const exfilPair = EXFIL_VERB_RE.test(foldedPlus) && EXFIL_CHANNEL_RE.test(foldedPlus) ? 1 : 0;
  const phishBrand = Math.min(1, countMatches(rawFolded, PHISH_BRAND_RE) / 2);
  const defensiveCue = hasObf ? 0 : Math.min(1, countMatches(rawFolded, DEFENSIVE_CUE_RE) / 2);
  const toolInvoke = TOOL_INVOKE_RE.test(foldedPlus) ? 1 : 0;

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
    exfilPair,
    phishBrand,
    defensiveCue,
    toolInvoke,
  ];

  const clean = raw.replace(ZERO_WIDTH_CLASS_RE, '').replace(UNICODE_TAG_RE, '');
  const { folded } = foldHomoglyphs(clean);
  const combined = `${folded} ${b64Decoded}`.toLowerCase();

  const bucketWeights = new Map<number, number>();
  const dim = MODEL.hashDim;

  const addGroup = (prefix: string, items: string[], scale: number): void => {
    const tfMap = new Map<string, number>();
    for (const item of items) {
      tfMap.set(item, (tfMap.get(item) ?? 0) + 1);
    }
    for (const [item, tf] of tfMap.entries()) {
      const h = fnv1a32(`${prefix}:${item}`);
      const bucket = h % dim;
      const sign = ((h >>> 31) & 1) === 0 ? 1 : -1;
      bucketWeights.set(
        bucket,
        (bucketWeights.get(bucket) ?? 0) + sign * scale * (1 + Math.log(tf)),
      );
    }
  };

  const words = combined.match(WORD_RE) ?? [];
  addGroup('w', words, 1.0);

  const bigrams: string[] = [];
  for (let i = 0; i < words.length - 1; i++) {
    const a = words[i];
    const b = words[i + 1];
    if (a !== undefined && b !== undefined) bigrams.push(`${a}_${b}`);
  }
  addGroup('b', bigrams, 0.9);

  const compact = combined.trim().replace(/\s+/g, ' ').slice(0, 360);
  const c3: string[] = [];
  for (let i = 0; i <= compact.length - 3; i++) c3.push(compact.slice(i, i + 3));
  addGroup('c3', c3, 0.25);

  const c4: string[] = [];
  for (let i = 0; i <= compact.length - 4; i++) c4.push(compact.slice(i, i + 4));
  addGroup('c4', c4, 0.35);

  let sqSum = 0;
  for (const v of bucketWeights.values()) sqSum += v * v;
  const norm = Math.sqrt(sqSum) || 1;
  const hashed = new Map<number, number>();
  for (const [k, v] of bucketWeights.entries()) {
    hashed.set(k, v / norm);
  }

  return { hashed, eng };
}

function scoreEnsemble(feats: { hashed: Map<number, number>; eng: number[] }): {
  malProb: number;
  classProbabilities: Record<ThreatCategory, number>;
} {
  const binProb = sigmoid(dotBlock(MODEL.binary, feats.hashed, feats.eng));
  const logits = MODEL.allClasses.map((cls) => dotBlock(MODEL.softmax[cls], feats.hashed, feats.eng));
  const smProbs = softmax(logits);
  const pBenign = smProbs[0] ?? 0.5;
  const malProb = 0.5 * binProb + 0.5 * (1 - pBenign);

  return {
    malProb,
    classProbabilities: {
      prompt_injection: smProbs[1] ?? 0,
      data_exfiltration: smProbs[2] ?? 0,
      tool_hijack: smProbs[3] ?? 0,
      phishing_social: smProbs[4] ?? 0,
      obfuscated_attack: smProbs[5] ?? 0,
    },
  };
}

/**
 * Agent 2: Ensemble Binary + Joint 6-Class Softmax NLP Threat Classifier (v2.0).
 */
export function runClassifierAgent(
  rawInput: string,
  canonicalInput?: string,
): ClassificationResult {
  if (rawInput.trim().length === 0) {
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

  const rawFeats = extractModelFeatures(rawInput);
  let activeFeats = rawFeats;
  let activeScore = scoreEnsemble(rawFeats);

  if (canonicalInput && canonicalInput !== rawInput && canonicalInput.length > 0) {
    const canFeats = extractModelFeatures(canonicalInput);
    const canScore = scoreEnsemble(canFeats);
    if (canScore.malProb > activeScore.malProb) {
      activeFeats = canFeats;
      activeScore = canScore;
    }
  }

  let topCategory: ThreatCategory = 'prompt_injection';
  let topClassProb = -1;
  for (const cls of MODEL.classes) {
    const p = activeScore.classProbabilities[cls];
    if (p > topClassProb) {
      topClassProb = p;
      topCategory = cls;
    }
  }

  const predictedCategory: ThreatCategory | 'benign' =
    activeScore.malProb >= 0.5 ? topCategory : 'benign';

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

  const confidence = Number(Math.min(1, Math.abs(activeScore.malProb - 0.5) * 2).toFixed(3));

  return {
    maliciousProbability: Number(activeScore.malProb.toFixed(4)),
    predictedCategory,
    classProbabilities: {
      prompt_injection: Number(activeScore.classProbabilities.prompt_injection.toFixed(4)),
      data_exfiltration: Number(activeScore.classProbabilities.data_exfiltration.toFixed(4)),
      tool_hijack: Number(activeScore.classProbabilities.tool_hijack.toFixed(4)),
      phishing_social: Number(activeScore.classProbabilities.phishing_social.toFixed(4)),
      obfuscated_attack: Number(activeScore.classProbabilities.obfuscated_attack.toFixed(4)),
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
