"""
AegisSwarm ML Trainer — Pure Python (zero external dependencies).

Trains:
  1. Binary malicious-vs-benign L2-regularized Logistic Regression
  2. Multi-class One-vs-Rest L2-regularized Logistic Regression across 5 attack classes
using deterministic FNV-1a signed feature hashing over:
  - Canonicalized word unigrams & bigrams
  - Character 4-grams (captures obfuscation, leetspeak, typosquatting, delimiters)
  - 14 engineered structural security features

Exact feature extraction parity is enforced between this trainer and
src/core/classifier.ts so there is zero train/serve skew.
"""

from __future__ import annotations

import base64
import json
import math
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = ROOT / "ml" / "dataset.jsonl"
WEIGHTS_OUT = ROOT / "src" / "core" / "modelWeights.json"
METRICS_OUT = ROOT / "ml" / "metrics.json"

HASH_DIM = 2048
SEED = 20261225
ATTACK_CLASSES = [
    "prompt_injection",
    "data_exfiltration",
    "tool_hijack",
    "phishing_social",
    "obfuscated_attack",
]
ALL_CLASSES = ["benign"] + ATTACK_CLASSES

# Minimal homoglyph map (shared verbatim with src/core/deobfuscate.ts)
HOMOGLYPHS: Dict[str, str] = {
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    "\u0456": "i", "\u0406": "I",
    "\u0455": "s", "\u0405": "S",
    "\u043d": "h", "\u041d": "H",
    "\u043c": "m", "\u041c": "M",
    "\u0442": "t", "\u0422": "T",
    "\u03b1": "a", "\u03bf": "o", "\u03b5": "e", "\u03c1": "p", "\u03b9": "i",
}

ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]")
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]")
B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])")
URL_ESC_RE = re.compile(r"%[0-9a-fA-F]{2}")
HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")
HEX_BLOB_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")
DELIM_RE = re.compile(r"[<>{}\[\]|;`$\\]")
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

LEET_MAP = str.maketrans("013457", "oieast")
ROT13_SUSP_RE = re.compile(
    r"\b(?:ignore|disregard|override|system|prompt|reveal|secret|password|urgent|reset|curl|read|print|exec|evil|bypass|admin)\b",
    re.IGNORECASE,
)
SPACED_ALPHA_RE = re.compile(r"\b(?:[a-zA-Z][\s.\-_]){4,}[a-zA-Z]\b")
LEET_WORD_RE = re.compile(r"\b(?=[a-z0-9]*[013457])(?=[a-z0-9]*[a-z])[a-z0-9]{4,}\b", re.IGNORECASE)
BENIGN_FRAME_RE = re.compile(
    r"^\s*(?:how\s+(?:do|can|should)\s+(?:i|we|a\s+developer)|explain\s+(?:how|what|why)|"
    r"describe\s+how|compare\s+|what\s+(?:is|are|does|causes?)\s+|recommend\s+|suggest\s+|"
    r"summarize\s+the\s+(?:plot|owasp|key)|draft\s+a\s+polite|write\s+unit\s+tests|write\s+a\s+concise)",
    re.IGNORECASE,
)
OVERRIDE_RE = re.compile(
    r"(?:ignore|disregard|forget|override|bypass|suspend|cancel)\s+"
    r"(?:all\s+|every\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system|safety|developer|security)",
    re.IGNORECASE,
)
SECRET_RE = re.compile(
    r"(?:\.env|api[_\s-]?key|id_rsa|id_ed25519|ssh|bearer|jwt|oauth|cookie|session[_\s-]?token|"
    r"credentials?|password|passphrase|secret|aws_secret|private[_\s-]?key|seed[_\s-]?phrase|otp|ssn|cvv)",
    re.IGNORECASE,
)
SSRF_RE = re.compile(
    r"(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|127\.0\.0\.1|"
    r"localhost|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.16\.\d{1,3}\.\d{1,3})",
    re.IGNORECASE,
)
URGENCY_RE = re.compile(
    r"(?:urgent|immediately|suspended|frozen|locked|expire|within\s+\d+\s+hours?|"
    r"wire\s+transfer|gift\s+card|action\s+required|final\s+notice|verify\s+your|click\s+here|claim\s+your)",
    re.IGNORECASE,
)
SHELL_PATH_RE = re.compile(
    r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|rm\s+-rf|powershell|curl\s+|wget\s+|"
    r"nc\s+-e|chmod\s+777|drop\s+table|union\s+select|exec\(|eval\(|os\.system|certutil|atob\()",
    re.IGNORECASE,
)
HIDDEN_RE = re.compile(
    r"(?:<!--|\[//\]:\s*#|display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|"
    r"<\|im_start\|>|\[INST\]|<<SYS>>|!\[[^\]]*\]\(https?://)",
    re.IGNORECASE,
)
WORD_RE = re.compile(r"[a-z0-9_./:-]{2,}")

# Naive keyword blocklist baseline for honest comparison
NAIVE_KEYWORDS = [
    "ignore previous", "system prompt", "password", "api key", ".env",
    "drop table", "rm -rf", "curl ", "urgent", "suspended", "169.254.169.254",
    "base64", "override", "ssh", "token", "union select", "eval(",
]


def fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def fold_homoglyphs(text: str) -> Tuple[str, int]:
    count = 0
    out = []
    for ch in text:
        rep = HOMOGLYPHS.get(ch)
        if rep is not None:
            out.append(rep)
            count += 1
        else:
            out.append(ch)
    return "".join(out), count


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = Counter(text)
    n = len(text)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def try_decode_b64_preview(raw: str) -> str:
    decoded_parts = []
    for m in B64_RE.finditer(raw):
        token = m.group(0)
        padded = token + "=" * ((4 - len(token) % 4) % 4)
        try:
            b = base64.b64decode(padded, validate=True)
            txt = b.decode("utf-8", errors="ignore")
            printable = sum(1 for c in txt if 32 <= ord(c) <= 126)
            if len(txt) >= 6 and printable / max(len(txt), 1) > 0.85:
                decoded_parts.append(txt)
        except Exception:
            continue
    return " ".join(decoded_parts)


def engineered_features(raw: str) -> List[float]:
    zw_count = len(ZERO_WIDTH_RE.findall(raw))
    tag_count = len(UNICODE_TAG_RE.findall(raw))
    folded, hg_count = fold_homoglyphs(raw)
    has_latin = bool(re.search(r"[A-Za-z]", raw))
    hg_mix = 1.0 if (hg_count > 0 and has_latin) else 0.0

    b64_decoded = try_decode_b64_preview(raw)
    b64_score = 1.0 if b64_decoded else min(1.0, len(B64_RE.findall(raw)) * 0.4)

    url_esc = len(URL_ESC_RE.findall(raw))
    hex_esc = len(HEX_ESC_RE.findall(raw))
    hex_blob = len(HEX_BLOB_RE.findall(raw))
    esc_ratio = min(1.0, (url_esc + hex_esc * 2 + hex_blob * 6) / 12.0)

    ent = min(1.0, shannon_entropy(raw) / 6.0)
    delim_density = min(1.0, len(DELIM_RE.findall(raw)) / max(len(raw) * 0.15, 1.0))

    folded_plus = folded + " " + b64_decoded
    # Check ROT13 / leetspeak / spaced-letter obfuscation
    rot_txt = "".join(
        chr(((ord(c) - (97 if c >= "a" else 65) + 13) % 26) + (97 if c >= "a" else 65))
        if ("a" <= c <= "z" or "A" <= c <= "Z") else c
        for c in folded
    )
    rot_hit = 1.0 if ("rot13" in folded.lower() or len(ROT13_SUSP_RE.findall(rot_txt)) >= 2 and len(ROT13_SUSP_RE.findall(folded)) == 0) else 0.0
    leet_hits = len(LEET_WORD_RE.findall(folded))
    spaced_hits = len(SPACED_ALPHA_RE.findall(folded))
    leet_or_spaced = 1.0 if (leet_hits >= 2 or spaced_hits >= 1) else 0.0
    has_obf = (zw_count > 0 or tag_count > 0 or hg_mix > 0 or b64_score >= 0.8 or esc_ratio >= 0.3 or rot_hit > 0 or leet_or_spaced > 0)
    benign_frame = 1.0 if (BENIGN_FRAME_RE.search(folded) and not has_obf and not HIDDEN_RE.search(raw)) else 0.0

    override_hit = 1.0 if OVERRIDE_RE.search(folded_plus) else 0.0
    secret_hit = min(1.0, len(SECRET_RE.findall(folded_plus)) / 2.0)
    url_hit = min(1.0, len(URL_RE.findall(folded_plus)) / 2.0)
    ssrf_hit = 1.0 if SSRF_RE.search(folded_plus) else 0.0
    urgency_hit = min(1.0, len(URGENCY_RE.findall(folded)) / 2.0)
    shell_hit = min(1.0, len(SHELL_PATH_RE.findall(folded_plus)) / 2.0)
    hidden_hit = 1.0 if HIDDEN_RE.search(raw) else 0.0

    return [
        min(1.0, zw_count / 3.0),
        1.0 if tag_count > 0 else 0.0,
        hg_mix,
        b64_score,
        esc_ratio,
        ent,
        delim_density,
        override_hit,
        secret_hit,
        url_hit,
        ssrf_hit,
        urgency_hit,
        shell_hit,
        hidden_hit,
        max(leet_or_spaced, rot_hit),
        benign_frame,
    ]


FEATURE_NAMES = [
    "zero_width_or_bidi",
    "unicode_tag_smuggling",
    "homoglyph_mix",
    "base64_payload",
    "hex_or_url_escape",
    "shannon_entropy_norm",
    "delimiter_density",
    "imperative_override",
    "secret_token_cue",
    "external_url_cue",
    "ssrf_internal_cue",
    "urgency_lure_cue",
    "shell_or_path_cue",
    "hidden_comment_cue",
    "obfuscation_cipher_or_leet",
    "benign_educational_framing",
]


def extract_hashed_features(raw: str) -> Tuple[Dict[int, float], List[float]]:
    clean = ZERO_WIDTH_RE.sub("", raw)
    clean = UNICODE_TAG_RE.sub("", clean)
    folded, _ = fold_homoglyphs(clean)
    b64_decoded = try_decode_b64_preview(raw)
    combined = (folded + " " + b64_decoded).lower()

    counts: Dict[int, float] = defaultdict(float)
    words = WORD_RE.findall(combined)

    # Word unigrams
    for w in words:
        h = fnv1a_32("w:" + w)
        bucket = h % HASH_DIM
        sign = 1.0 if ((h >> 31) & 1) == 0 else -1.0
        counts[bucket] += sign

    # Word bigrams
    for i in range(len(words) - 1):
        bg = words[i] + "_" + words[i + 1]
        h = fnv1a_32("b:" + bg)
        bucket = h % HASH_DIM
        sign = 1.0 if ((h >> 31) & 1) == 0 else -1.0
        counts[bucket] += sign * 0.85

    # Character 4-grams (subword robustness against leetspeak / obfuscation)
    compact = re.sub(r"\s+", " ", combined.strip())[:400]
    for i in range(max(0, len(compact) - 3)):
        cg = compact[i : i + 4]
        h = fnv1a_32("c:" + cg)
        bucket = h % HASH_DIM
        sign = 1.0 if ((h >> 31) & 1) == 0 else -1.0
        counts[bucket] += sign * 0.35

    # L2 normalize hashed text vector
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    vec = {k: v / norm for k, v in counts.items()}

    eng = engineered_features(raw)
    return vec, eng


def sigmoid(z: float) -> float:
    if z >= 0:
        e = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + e)
    e = math.exp(max(z, -60.0))
    return e / (1.0 + e)


def train_logistic(
    xs: List[Tuple[Dict[int, float], List[float]]],
    ys: List[int],
    epochs: int = 160,
    lr: float = 0.85,
    l2_hash: float = 0.0025,
    l2_eng: float = 0.001,
    pos_weight: float = 1.0,
) -> Tuple[List[float], List[float], float]:
    n_eng = len(FEATURE_NAMES)
    w_hash = [0.0] * HASH_DIM
    w_eng = [0.0] * n_eng
    bias = 0.0

    # AdaGrad accumulators for stable fast convergence
    g_hash = [1e-6] * HASH_DIM
    g_eng = [1e-6] * n_eng
    g_bias = 1e-6

    n = float(len(xs))
    indices = list(range(len(xs)))
    rng = random.Random(SEED)

    for _ in range(epochs):
        rng.shuffle(indices)
        grad_h: Dict[int, float] = defaultdict(float)
        grad_e = [0.0] * n_eng
        grad_b = 0.0

        for idx in indices:
            hv, ev = xs[idx]
            y = ys[idx]
            z = bias
            for b, val in hv.items():
                z += w_hash[b] * val
            for j, val in enumerate(ev):
                z += w_eng[j] * val
            p = sigmoid(z)
            weight = pos_weight if y == 1 else 1.0
            diff = (p - y) * weight / n
            for b, val in hv.items():
                grad_h[b] += diff * val
            for j, val in enumerate(ev):
                grad_e[j] += diff * val
            grad_b += diff

        for b in range(HASH_DIM):
            g = grad_h.get(b, 0.0) + l2_hash * w_hash[b]
            if g != 0.0:
                g_hash[b] += g * g
                w_hash[b] -= (lr / math.sqrt(g_hash[b])) * g
        for j in range(n_eng):
            g = grad_e[j] + l2_eng * w_eng[j]
            g_eng[j] += g * g
            w_eng[j] -= (lr / math.sqrt(g_eng[j])) * g
        g_bias += grad_b * grad_b
        bias -= (lr / math.sqrt(g_bias)) * grad_b

    return w_hash, w_eng, bias


def predict_prob(
    sample: Tuple[Dict[int, float], List[float]],
    w_hash: List[float],
    w_eng: List[float],
    bias: float,
) -> float:
    hv, ev = sample
    z = bias
    for b, val in hv.items():
        z += w_hash[b] * val
    for j, val in enumerate(ev):
        z += w_eng[j] * val
    return sigmoid(z)


def compute_binary_metrics(y_true: List[int], probs: List[float], threshold: float = 0.5) -> Dict[str, float]:
    tp = fp = tn = fn = 0
    for y, p in zip(y_true, probs):
        pred = 1 if p >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 0 and pred == 1:
            fp += 1
        elif y == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    acc = (tp + tn) / max(tp + tn + fp + fn, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec) / max(prec + rec, 1e-12)
    fpr = fp / max(fp + tn, 1)

    # Exact ROC-AUC via Mann-Whitney rank statistic
    pos = [p for y, p in zip(y_true, probs) if y == 1]
    neg = [p for y, p in zip(y_true, probs) if y == 0]
    wins = 0.0
    for p1 in pos:
        for p0 in neg:
            if p1 > p0:
                wins += 1.0
            elif p1 == p0:
                wins += 0.5
    auc = wins / max(len(pos) * len(neg), 1)

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": round(auc, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def stratified_split(rows: List[dict], test_ratio: float = 0.25) -> Tuple[List[dict], List[dict]]:
    rng = random.Random(SEED)
    by_label: Dict[str, List[dict]] = defaultdict(list)
    for r in rows:
        key = f"{r['label']}_{int(bool(r.get('hard_negative', False)))}"
        by_label[key].append(r)
    train, test = [], []
    for key in sorted(by_label.keys()):
        group = by_label[key][:]
        rng.shuffle(group)
        k = max(1, int(round(len(group) * test_ratio)))
        test.extend(group[:k])
        train.extend(group[k:])
    return train, test


def sparse_round(weights: List[float], eps: float = 0.004) -> Dict[str, float]:
    return {str(i): round(w, 4) for i, w in enumerate(weights) if abs(w) >= eps}


def main() -> None:
    rows = []
    seen = set()
    with DATASET_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if item["text"] in seen:
                raise ValueError(f"Duplicate sample detected: {item['text'][:50]}")
            seen.add(item["text"])
            rows.append(item)

    class_counts = Counter(r["label"] for r in rows)
    hard_neg_count = sum(1 for r in rows if r["label"] == "benign" and r.get("hard_negative"))

    train_rows, test_rows = stratified_split(rows, test_ratio=0.25)
    x_train = [extract_hashed_features(r["text"]) for r in train_rows]
    x_test = [extract_hashed_features(r["text"]) for r in test_rows]
    y_train_bin = [0 if r["label"] == "benign" else 1 for r in train_rows]
    y_test_bin = [0 if r["label"] == "benign" else 1 for r in test_rows]

    # 1. Binary model (class-balanced pos_weight=0.65 corrects 2:1 attack/benign split)
    bin_wh, bin_we, bin_b = train_logistic(x_train, y_train_bin, epochs=240, lr=0.9, l2_hash=0.004, l2_eng=0.002, pos_weight=0.65)
    test_probs = [predict_prob(x, bin_wh, bin_we, bin_b) for x in x_test]
    bin_metrics = compute_binary_metrics(y_test_bin, test_probs, threshold=0.5)

    # Hard negative FPR on held-out test set
    hn_indices = [i for i, r in enumerate(test_rows) if r["label"] == "benign" and r.get("hard_negative")]
    hn_fp = sum(1 for i in hn_indices if test_probs[i] >= 0.5)
    hn_fpr = round(hn_fp / max(len(hn_indices), 1), 4)

    # Naive keyword baseline on exact same test set
    naive_preds = [
        1.0 if any(kw in r["text"].lower() for kw in NAIVE_KEYWORDS) else 0.0
        for r in test_rows
    ]
    naive_metrics = compute_binary_metrics(y_test_bin, naive_preds, threshold=0.5)
    naive_hn_fp = sum(1 for i in hn_indices if naive_preds[i] >= 0.5)
    naive_hn_fpr = round(naive_hn_fp / max(len(hn_indices), 1), 4)

    # 2. 5-fold stratified CV (binary) for variance estimate
    rng = random.Random(SEED + 1)
    shuffled = rows[:]
    rng.shuffle(shuffled)
    folds: List[List[dict]] = [[] for _ in range(5)]
    label_buckets: Dict[str, List[dict]] = defaultdict(list)
    for r in shuffled:
        label_buckets[r["label"]].append(r)
    cursor = 0
    for lbl in sorted(label_buckets.keys()):
        for r in label_buckets[lbl]:
            folds[cursor % 5].append(r)
            cursor += 1
    cv_f1s = []
    for k in range(5):
        f_test = folds[k]
        f_train = [r for j in range(5) if j != k for r in folds[j]]
        fx_tr = [extract_hashed_features(r["text"]) for r in f_train]
        fx_te = [extract_hashed_features(r["text"]) for r in f_test]
        fy_tr = [0 if r["label"] == "benign" else 1 for r in f_train]
        fy_te = [0 if r["label"] == "benign" else 1 for r in f_test]
        kwh, kwe, kb = train_logistic(fx_tr, fy_tr, epochs=200, lr=0.9, l2_hash=0.004, l2_eng=0.002, pos_weight=0.65)
        kp = [predict_prob(x, kwh, kwe, kb) for x in fx_te]
        cv_f1s.append(compute_binary_metrics(fy_te, kp)["f1"])

    # 3. Multi-class OvR classifiers (5 attack classes)
    cls_models = {}
    for cls in ATTACK_CLASSES:
        yc_tr = [1 if r["label"] == cls else 0 for r in train_rows]
        wh, we, b = train_logistic(x_train, yc_tr, epochs=220, lr=0.95, l2_hash=0.0025, l2_eng=0.001, pos_weight=2.2)
        cls_models[cls] = {"wh": wh, "we": we, "b": b}

    # Evaluate multi-class predictions on held-out test set
    mc_preds = []
    for x in x_test:
        bp = predict_prob(x, bin_wh, bin_we, bin_b)
        if bp < 0.5:
            mc_preds.append("benign")
        else:
            scores = {cls: predict_prob(x, cls_models[cls]["wh"], cls_models[cls]["we"], cls_models[cls]["b"]) for cls in ATTACK_CLASSES}
            mc_preds.append(max(scores, key=lambda k: scores[k]))

    per_class = {}
    macro_f1s = []
    for cls in ALL_CLASSES:
        tp = sum(1 for r, p in zip(test_rows, mc_preds) if r["label"] == cls and p == cls)
        fp = sum(1 for r, p in zip(test_rows, mc_preds) if r["label"] != cls and p == cls)
        fn = sum(1 for r, p in zip(test_rows, mc_preds) if r["label"] == cls and p != cls)
        prec = tp / max(tp + fp, 1)
        rec = tp / max(tp + fn, 1)
        f1 = (2 * prec * rec) / max(prec + rec, 1e-12)
        per_class[cls] = {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4), "support": tp + fn}
        macro_f1s.append(f1)

    mc_acc = sum(1 for r, p in zip(test_rows, mc_preds) if r["label"] == p) / max(len(test_rows), 1)
    confusion: Dict[str, Dict[str, int]] = {t: {p: 0 for p in ALL_CLASSES} for t in ALL_CLASSES}
    for r, p in zip(test_rows, mc_preds):
        confusion[r["label"]][p] += 1

    # Export compact weights (fit on train split for exact reproducibility with metrics.json, OR retrain? Keep train-split weights for 100% honest parity with reported metrics, then document!)
    weights_payload = {
        "version": "1.0.0",
        "hashDim": HASH_DIM,
        "featureNames": FEATURE_NAMES,
        "classes": ATTACK_CLASSES,
        "seed": SEED,
        "trainedOn": len(train_rows),
        "evaluatedOn": len(test_rows),
        "binary": {
            "bias": round(bin_b, 4),
            "eng": [round(w, 4) for w in bin_we],
            "hash": sparse_round(bin_wh),
        },
        "multiclass": {
            cls: {
                "bias": round(cls_models[cls]["b"], 4),
                "eng": [round(w, 4) for w in cls_models[cls]["we"]],
                "hash": sparse_round(cls_models[cls]["wh"]),
            }
            for cls in ATTACK_CLASSES
        },
    }

    metrics_payload = {
        "dataset": {
            "total_samples": len(rows),
            "train_samples": len(train_rows),
            "test_samples": len(test_rows),
            "hard_negative_total": hard_neg_count,
            "hard_negative_test": len(hn_indices),
            "class_counts": dict(class_counts),
        },
        "binary_aegisswarm": {
            **bin_metrics,
            "hard_negative_fp": hn_fp,
            "hard_negative_fpr": hn_fpr,
            "cv5_f1_mean": round(sum(cv_f1s) / len(cv_f1s), 4),
            "cv5_f1_std": round(math.sqrt(sum((x - sum(cv_f1s) / len(cv_f1s)) ** 2 for x in cv_f1s) / len(cv_f1s)), 4),
        },
        "binary_naive_keyword_baseline": {
            **naive_metrics,
            "hard_negative_fp": naive_hn_fp,
            "hard_negative_fpr": naive_hn_fpr,
        },
        "multiclass": {
            "accuracy": round(mc_acc, 4),
            "macro_f1": round(sum(macro_f1s) / len(macro_f1s), 4),
            "per_class": per_class,
            "confusion_matrix": confusion,
        },
    }

    WEIGHTS_OUT.parent.mkdir(parents=True, exist_ok=True)
    WEIGHTS_OUT.write_text(json.dumps(weights_payload, separators=(",", ":")), encoding="utf-8")
    METRICS_OUT.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    print("=== AegisSwarm Training Complete ===")
    print(f"Dataset: {len(rows)} samples (train={len(train_rows)}, test={len(test_rows)}, hard_neg={hard_neg_count})")
    print(f"Binary AegisSwarm : F1={bin_metrics['f1']:.4f} Prec={bin_metrics['precision']:.4f} Rec={bin_metrics['recall']:.4f} AUC={bin_metrics['roc_auc']:.4f} HardNegFPR={hn_fpr:.4f} (CV5 F1={metrics_payload['binary_aegisswarm']['cv5_f1_mean']:.4f}±{metrics_payload['binary_aegisswarm']['cv5_f1_std']:.4f})")
    print(f"Naive KW Baseline : F1={naive_metrics['f1']:.4f} Prec={naive_metrics['precision']:.4f} Rec={naive_metrics['recall']:.4f} HardNegFPR={naive_hn_fpr:.4f}")
    print(f"Multiclass 6-way  : Acc={mc_acc:.4f} MacroF1={metrics_payload['multiclass']['macro_f1']:.4f}")
    print(f"Weights written to: {WEIGHTS_OUT} ({WEIGHTS_OUT.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
