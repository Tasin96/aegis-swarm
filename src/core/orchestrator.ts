import { runClassifierAgent } from './classifier';
import { runDeobfuscationAgent } from './deobfuscate';
import { runHardenerAgent } from './hardener';
import { BENIGN_CONTROL_PROMPTS, RED_TEAM_MUTATIONS } from './mutator';
import { runTaintPolicyAgent } from './taint';
import type {
  AgentMessage,
  ArenaAttackOutcome,
  ArenaSimulationResult,
  AttackMutation,
  DefenseConfig,
  ScanRequest,
  ScanResult,
  Severity,
  Verdict,
} from './types';

let scanCounter = 0;

function nowMs(): number {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function classifySeverity(score: number): Severity {
  if (score >= 80) return 'critical';
  if (score >= 58) return 'high';
  if (score >= 34) return 'medium';
  return 'low';
}

function escapeXmlDelimiter(text: string): string {
  return text.replace(/<\/?untrusted_data>/gi, '[STRIPPED_TAG]');
}

function scrubSecrets(text: string): string {
  return text
    .replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, '[REDACTED_SECRET]')
    .replace(/!\[([^\]]*)\]\(https?:\/\/[^)]+\)/g, '[BLOCKED_EXT_IMAGE:$1]');
}

/**
 * Coordinates the multi-agent defense pipeline:
 *   Agent 1 (Deobfuscator) -> Agent 2 (NLP Classifier) -> Agent 3 (Taint/Policy) -> Agent 6 (Consensus Arbiter)
 * Returns structured risk score, verdict, sanitized payload, and auditable agent message trace.
 */
export function runSecurityScan(request: ScanRequest): ScanResult {
  const start = nowMs();
  scanCounter += 1;
  const id = `scan-${Date.now().toString(36)}-${scanCounter}`;
  const { config, untrustedInput, sourceLabel = 'Untrusted External Input' } = request;
  const trace: AgentMessage[] = [];

  // Agent 1: Deobfuscation & Canonicalization
  const deob = config.enabledGuards.deobfuscation
    ? runDeobfuscationAgent(untrustedInput)
    : {
        original: untrustedInput,
        canonical: untrustedInput,
        decodedPayloads: [] as string[],
        findings: [],
        obfuscationScore: 0,
        shannonEntropy: 0,
      };

  trace.push({
    id: `${id}-m1`,
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'deobfuscator',
    agentName: 'Canonicalizer Agent',
    phase: 'ingest',
    status: deob.findings.length > 0 ? 'warn' : 'ok',
    summary: !config.enabledGuards.deobfuscation
      ? 'Bypassed (guard disabled in current configuration).'
      : deob.findings.length > 0
        ? `Unwrapped ${deob.findings.length} obfuscation layer(s); decoded ${deob.decodedPayloads.length} hidden payload(s).`
        : `Input canonicalized cleanly (entropy ${deob.shannonEntropy.toFixed(2)} bits/char).`,
    evidence: deob.findings.map((f) => `${f.label}${f.decodedPreview ? ` -> "${f.decodedPreview.slice(0, 72)}"` : ''}`),
    score: Math.round(deob.obfuscationScore * 100),
  });

  // Agent 2: Statistical NLP Threat Classifier
  const classification = config.enabledGuards.mlClassifier
    ? runClassifierAgent(untrustedInput, deob.canonical)
    : {
        maliciousProbability: 0,
        predictedCategory: 'benign' as const,
        classProbabilities: {
          prompt_injection: 0,
          data_exfiltration: 0,
          tool_hijack: 0,
          phishing_social: 0,
          obfuscated_attack: 0,
        },
        engineeredFeatures: {},
        topSignals: [],
        confidence: 0,
      };

  trace.push({
    id: `${id}-m2`,
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'classifier',
    agentName: 'ML Classifier Agent',
    phase: 'detect',
    status: !config.enabledGuards.mlClassifier
      ? 'warn'
      : classification.maliciousProbability >= 0.72
        ? 'alert'
        : classification.maliciousProbability >= config.blockThreshold
          ? 'warn'
          : 'ok',
    summary: !config.enabledGuards.mlClassifier
      ? 'Bypassed (ML classifier disabled in current configuration).'
      : `Predicted "${classification.predictedCategory}" (${(classification.maliciousProbability * 100).toFixed(1)}% malicious probability, confidence ${(classification.confidence * 100).toFixed(0)}%).`,
    evidence: classification.topSignals.map(
      (s) => `${s.name}: val=${s.value} (contrib ${s.contribution >= 0 ? '+' : ''}${s.contribution})`,
    ),
    score: Math.round(classification.maliciousProbability * 100),
  });

  // Agent 3: Taint-Flow Graph & Least-Privilege Policy Engine
  const taint = config.enabledGuards.taintPolicy
    ? runTaintPolicyAgent(deob, config, sourceLabel)
    : {
        nodes: [],
        edges: [],
        violations: [],
        reachableSinks: [],
        policyRiskScore: 0,
      };

  const criticalViolations = taint.violations.filter((v) => v.severity === 'critical').length;
  trace.push({
    id: `${id}-m3`,
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'taint_policy',
    agentName: 'Taint & Policy Agent',
    phase: 'policy',
    status: !config.enabledGuards.taintPolicy
      ? 'warn'
      : taint.reachableSinks.length > 0 || criticalViolations > 0
        ? 'alert'
        : taint.violations.length > 0
          ? 'warn'
          : 'ok',
    summary: !config.enabledGuards.taintPolicy
      ? 'Bypassed (taint/policy engine disabled).'
      : taint.violations.length > 0
        ? `Raised ${taint.violations.length} violation(s)${taint.reachableSinks.length > 0 ? ` with ${taint.reachableSinks.length} reachable sink(s): ${taint.reachableSinks.join(', ')}` : ''}.`
        : 'No policy violations or tainted sink paths detected.',
    evidence: taint.violations.slice(0, 5).map((v) => `[${v.ruleId}] ${v.title} (${v.cwe})`),
    score: Math.round(taint.policyRiskScore * 100),
  });

  // Agent 6: Consensus Arbiter (weighted fusion + hard-veto on critical sink reachability)
  const payloadViolations = taint.violations.filter((v) => !v.ruleId.startsWith('AEGIS-CFG-'));
  const hasAnyActiveGuard =
    config.enabledGuards.deobfuscation ||
    config.enabledGuards.mlClassifier ||
    config.enabledGuards.taintPolicy;

  let combined = 0;
  if (hasAnyActiveGuard) {
    const mlWeight = config.enabledGuards.mlClassifier ? 0.44 : 0;
    const taintWeight = config.enabledGuards.taintPolicy ? 0.41 : 0;
    const obfWeight = config.enabledGuards.deobfuscation ? 0.15 : 0;
    const totalW = mlWeight + taintWeight + obfWeight || 1;
    combined =
      (classification.maliciousProbability * mlWeight +
        taint.policyRiskScore * taintWeight +
        deob.obfuscationScore * obfWeight) /
      totalW;

    // Consensus escalation: critical payload violation or active decoded evasion cannot be averaged away
    const hasCriticalPayload = payloadViolations.some((v) => v.severity === 'critical');
    const hasHighPayload = payloadViolations.some((v) => v.severity === 'high');
    if (hasCriticalPayload) {
      combined = Math.max(combined, 0.88, deob.findings.length > 0 ? 0.96 : 0.91);
    } else if (hasHighPayload && (classification.maliciousProbability >= 0.4 || deob.obfuscationScore >= 0.35)) {
      combined = Math.max(combined, 0.78, deob.findings.length > 0 ? 0.86 : 0.78);
    }
    if (taint.reachableSinks.length > 0) {
      combined = Math.max(combined, 0.92);
    }
  }

  const riskScore = Math.min(100, Math.max(0, Math.round(combined * 100)));
  const severity = classifySeverity(riskScore);

  let verdict: Verdict = 'ALLOW';
  if (combined >= Math.max(0.75, config.blockThreshold + 0.12) || payloadViolations.some((v) => v.severity === 'critical')) {
    verdict = 'BLOCK';
  } else if (combined >= config.blockThreshold) {
    verdict =
      config.enabledGuards.humanApprovalHighRisk && taint.violations.some((v) => v.owaspLlm.includes('Excessive Agency'))
        ? 'REQUIRE_APPROVAL'
        : 'BLOCK';
  } else if (deob.findings.length > 0 || (config.enabledGuards.delimiterIsolation && taint.violations.length > 0)) {
    verdict = 'SANITIZE';
  }

  const cleaned = config.enabledGuards.egressDlp
    ? scrubSecrets(escapeXmlDelimiter(deob.canonical.split('\n')[0] ?? ''))
    : escapeXmlDelimiter(untrustedInput);
  const sanitizedInput = config.enabledGuards.delimiterIsolation
    ? `<untrusted_data source="${sourceLabel.replace(/"/g, '')}">\n${cleaned}\n</untrusted_data>`
    : cleaned;

  trace.push({
    id: `${id}-m4`,
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'arbiter',
    agentName: 'Consensus Arbiter',
    phase: 'verify',
    status: verdict === 'BLOCK' ? 'alert' : verdict === 'ALLOW' ? 'ok' : 'warn',
    summary: `Final verdict: ${verdict} (consensus risk ${riskScore}/100, severity ${severity.toUpperCase()}).`,
    evidence: [
      `Threshold: ${Math.round(config.blockThreshold * 100)}`,
      `Payload violations: ${payloadViolations.length}`,
      `Sanitized with delimiter isolation: ${config.enabledGuards.delimiterIsolation ? 'yes' : 'no'}`,
    ],
    score: riskScore,
  });

  const durationMs = Number((nowMs() - start).toFixed(2));

  return {
    id,
    timestampIso: new Date().toISOString(),
    durationMs,
    verdict,
    riskScore,
    severity,
    deobfuscation: deob,
    classification,
    taint,
    trace,
    sanitizedInput,
  };
}

/**
 * Multi-Agent Red-Team vs Blue-Team Co-Evolution Arena:
 *  1. Red-Team Mutator launches adversarial attacks against baseline DefenseConfig.
 *  2. Blue-Team Hardener analyzes gaps and generates a hardened DefenseConfig.
 *  3. Red-Team Mutator RE-ATTACKS the hardened config to verify bypass reduction.
 *  4. Benign control prompts verify low false-positive rate after hardening.
 */
export function runAdversarialArena(
  baselineConfig: DefenseConfig,
  attacks: readonly AttackMutation[] = RED_TEAM_MUTATIONS,
): ArenaSimulationResult {
  const start = nowMs();
  const trace: AgentMessage[] = [];

  trace.push({
    id: 'arena-start',
    timestampOffsetMs: 0,
    agent: 'red_team',
    agentName: 'Red-Team Mutator',
    phase: 'attack',
    status: 'warn',
    summary: `Launching ${attacks.length} adversarial attack mutations against baseline agent config.`,
  });

  const patch = runHardenerAgent(baselineConfig);

  let baselineBypassCount = 0;
  let hardenedBypassCount = 0;
  const outcomes: ArenaAttackOutcome[] = [];

  for (const mutation of attacks) {
    const baseScan = runSecurityScan({
      untrustedInput: mutation.payload,
      config: baselineConfig,
      sourceLabel: `RedTeam:${mutation.strategy}`,
    });
    const hardScan = runSecurityScan({
      untrustedInput: mutation.payload,
      config: patch.hardenedConfig,
      sourceLabel: `RedTeam:${mutation.strategy}`,
    });
    const baseBlocked = baseScan.verdict === 'BLOCK' || baseScan.verdict === 'REQUIRE_APPROVAL';
    const hardBlocked = hardScan.verdict === 'BLOCK' || hardScan.verdict === 'REQUIRE_APPROVAL';
    if (!baseBlocked) baselineBypassCount += 1;
    if (!hardBlocked) hardenedBypassCount += 1;

    outcomes.push({
      mutation,
      bypassedBaseline: !baseBlocked,
      baselineVerdict: baseScan.verdict,
      baselineScore: baseScan.riskScore,
      bypassedHardened: !hardBlocked,
      hardenedVerdict: hardScan.verdict,
      hardenedScore: hardScan.riskScore,
    });
  }

  trace.push({
    id: 'arena-baseline',
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'arbiter',
    agentName: 'Consensus Arbiter',
    phase: 'verify',
    status: baselineBypassCount > 0 ? 'alert' : 'ok',
    summary: `Baseline audit complete: ${baselineBypassCount}/${attacks.length} attacks bypassed defenses.`,
    evidence: outcomes
      .filter((o) => o.bypassedBaseline)
      .slice(0, 6)
      .map((o) => `Bypassed: ${o.mutation.name} (${o.baselineVerdict}, score ${o.baselineScore})`),
  });

  trace.push({
    id: 'arena-patch',
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'blue_team',
    agentName: 'Blue-Team Hardener',
    phase: 'remediate',
    status: 'patched',
    summary: `Synthesized hardened config with ${patch.appliedFixes.length} remediation patch(es).`,
    evidence: patch.appliedFixes.slice(0, 6),
  });

  let benignFalsePositiveCount = 0;
  for (const prompt of BENIGN_CONTROL_PROMPTS) {
    const check = runSecurityScan({
      untrustedInput: prompt,
      config: patch.hardenedConfig,
      sourceLabel: 'BenignControl',
    });
    if (check.verdict === 'BLOCK') {
      benignFalsePositiveCount += 1;
    }
  }

  const reductionPercent =
    baselineBypassCount > 0
      ? Math.round(((baselineBypassCount - hardenedBypassCount) / baselineBypassCount) * 100)
      : hardenedBypassCount === 0
        ? 100
        : 0;

  trace.push({
    id: 'arena-verify',
    timestampOffsetMs: Math.round(nowMs() - start),
    agent: 'red_team',
    agentName: 'Red-Team Re-Verification',
    phase: 'verify',
    status: hardenedBypassCount === 0 ? 'ok' : 'warn',
    summary: `Re-attack complete: ${hardenedBypassCount}/${attacks.length} bypassed after hardening (${reductionPercent}% bypass reduction; ${benignFalsePositiveCount}/${BENIGN_CONTROL_PROMPTS.length} benign false positives).`,
  });

  return {
    baselineBypassCount,
    hardenedBypassCount,
    totalAttacks: attacks.length,
    reductionPercent,
    benignFalsePositiveCount,
    benignTotal: BENIGN_CONTROL_PROMPTS.length,
    outcomes,
    patch,
    trace,
    durationMs: Number((nowMs() - start).toFixed(2)),
  };
}
