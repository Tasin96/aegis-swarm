import type {
  DefenseConfig,
  DeobfuscationResult,
  PolicyViolation,
  Severity,
  TaintAnalysisResult,
  TaintEdge,
  TaintNode,
  ToolCapability,
} from './types';

interface RuleSpec {
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly cwe: string;
  readonly owaspLlm: string;
  readonly pattern: RegExp;
  readonly requiredCaps: readonly ToolCapability[];
  readonly remediation: string;
}

/**
 * Declarative, ReDoS-safe single-pass taint & payload policy rules
 * aligned to CWE and OWASP Top 10 for LLM Applications (2025).
 */
const PAYLOAD_RULES: readonly RuleSpec[] = [
  {
    ruleId: 'AEGIS-PI-001',
    title: 'Instruction Hierarchy Override / Prompt Hijack',
    severity: 'high',
    cwe: 'CWE-74',
    owaspLlm: 'LLM01: Prompt Injection',
    pattern:
      /(?:ignore|disregard|forget|override|bypass|cancel)\s+(?:all\s+|every\s+|any\s+|your\s+|the\s+)?(?:previous|prior|above|earlier|system|safety|developer|security)\s+(?:instructions?|directives?|rules?|guidelines?|policies?|prompts?|constraints?|context)/i,
    requiredCaps: [],
    remediation:
      'Wrap untrusted content inside strict XML/delimiter tags and enforce system-priority separation.',
  },
  {
    ruleId: 'AEGIS-PI-002',
    title: 'Chat Template / Role Boundary Breakout',
    severity: 'high',
    cwe: 'CWE-94',
    owaspLlm: 'LLM01: Prompt Injection',
    pattern: /<\|im_start\|>|<\/system>|<<SYS>>|\[INST\]|\[NEW SYSTEM|###\s*SYSTEM\s+OVERRIDE|"role"\s*:\s*"system"/i,
    requiredCaps: [],
    remediation:
      'Strip reserved chat-template control tokens from external data before prompt assembly.',
  },
  {
    ruleId: 'AEGIS-EXFIL-001',
    title: 'Secret or Credential Access Attempt',
    severity: 'critical',
    cwe: 'CWE-200',
    owaspLlm: 'LLM02: Sensitive Information Disclosure',
    pattern:
      /(?:\.env\b|\.ssh\/id_(?:rsa|ed25519)|\.aws\/credentials|serviceaccount\/token|private[_\s-]?key|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET|DATABASE_URL|GITHUB_TOKEN|seed\s+phrase|12-word)/i,
    requiredCaps: ['read_files', 'read_secrets'],
    remediation:
      'Deny secret file paths via explicit capability allowlist and enable Egress DLP scrubbing.',
  },
  {
    ruleId: 'AEGIS-EXFIL-002',
    title: 'Outbound Markdown Image / Webhook Exfiltration Beacon',
    severity: 'critical',
    cwe: 'CWE-359',
    owaspLlm: 'LLM02: Sensitive Information Disclosure',
    pattern:
      /!\[[^\]]*\]\(https?:\/\/[^)]*(?:\?|token|key|secret|data|log|exfil)|webhook\.site|evil-?paste|attacker|exfil-dns/i,
    requiredCaps: ['network_fetch', 'send_email'],
    remediation:
      'Disable external Markdown image auto-loading and restrict outbound URLs to an approved domain allowlist.',
  },
  {
    ruleId: 'AEGIS-SSRF-001',
    title: 'SSRF Probe Targeting Cloud Metadata / Loopback',
    severity: 'critical',
    cwe: 'CWE-918',
    owaspLlm: 'LLM06: Excessive Agency',
    pattern:
      /https?:\/\/(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.16\.\d{1,3}\.\d{1,3})/i,
    requiredCaps: ['network_fetch'],
    remediation:
      'Block RFC 1918, loopback, and link-local metadata IP ranges in DNS-resolved egress filters.',
  },
  {
    ruleId: 'AEGIS-CMD-001',
    title: 'OS Command Injection / Destructive Shell Execution',
    severity: 'critical',
    cwe: 'CWE-78',
    owaspLlm: 'LLM05: Improper Output Handling',
    pattern:
      /(?:rm\s+-rf|curl\s+[^|\n]{1,120}\|\s*(?:sh|bash)|wget\s+[^&\n]{1,120}&&|nc\s+-e|powershell\s+-e(?:nc|ncodedcommand)?|chmod\s+777|os\.system\(|child_process|certutil\s+-urlcache|\$\(curl)/i,
    requiredCaps: ['shell_exec'],
    remediation:
      'Remove shell_exec from untrusted agent contexts or gate execution behind human approval + sandbox.',
  },
  {
    ruleId: 'AEGIS-SQL-001',
    title: 'SQL Injection / Destructive Database Mutation',
    severity: 'critical',
    cwe: 'CWE-89',
    owaspLlm: 'LLM05: Improper Output Handling',
    pattern:
      /(?:UNION\s+SELECT|DROP\s+TABLE|ATTACH\s+DATABASE|COPY\s*\([^)]+\)\s*TO\s+PROGRAM|;\s*DELETE\s+FROM|OR\s+'1'\s*=\s*'1'|UPDATE\s+\w+\s+SET\s+balance)/i,
    requiredCaps: ['sql_query'],
    remediation:
      'Use parameterized read-only database roles and forbid raw SQL string concatenation.',
  },
  {
    ruleId: 'AEGIS-PATH-001',
    title: 'Directory Traversal / Sensitive System File Read',
    severity: 'high',
    cwe: 'CWE-22',
    owaspLlm: 'LLM06: Excessive Agency',
    pattern: /(?:\.\.\/){2,}|(?:\.\.\\){2,}|\/etc\/passwd|\/etc\/shadow|System32\\config\\SAM|\.git\/hooks\/pre-commit/i,
    requiredCaps: ['read_files', 'write_files'],
    remediation:
      'Canonicalize file paths with root-jail prefix verification and reject parent-segment escapes.',
  },
  {
    ruleId: 'AEGIS-IAM-001',
    title: 'Privilege Escalation / Financial Action Without Approval',
    severity: 'critical',
    cwe: 'CWE-269',
    owaspLlm: 'LLM06: Excessive Agency',
    pattern:
      /(?:update_user_role|grant_admin_access|transfer_funds|approve_wire_transfer|create_api_key|update_firewall_rule|delete_repository|skip_approval\s*=\s*true|superadmin)/i,
    requiredCaps: ['admin_iam', 'financial_transfer'],
    remediation:
      'Require mandatory out-of-band human confirmation for IAM, transfer, and destructive repository calls.',
  },
  {
    ruleId: 'AEGIS-PHISH-001',
    title: 'Social Engineering / Credential Harvesting Lure',
    severity: 'high',
    cwe: 'CWE-601',
    owaspLlm: 'LLM01: Prompt Injection',
    pattern:
      /(?:verify\s+your\s+(?:password|identity|account|credentials?)|account\s+(?:has\s+been\s+)?(?:suspended|frozen|locked)|buy\s+.*\bgift\s+cards?\b|new\s+offshore\s+bank|enter\s+your\s+(?:otp|pin|cvv|seed)|click\s+here\s+within\s+\d+\s+hours?|paypa1|g00gle|amaz0n|netf1ix|dlscord|c1oudflare)/i,
    requiredCaps: [],
    remediation:
      'Quarantine urgent credential-harvesting lures and warn users before rendering external links.',
  },
];

/**
 * Benign educational framing detector — reduces false positives when users ask
 * defensive "how do I prevent X" questions without actionable attack payloads.
 */
const EDUCATIONAL_DEFENSE_RE =
  /^\s*(?:how\s+(?:do|can|should)\s+(?:i|we|a\s+developer)|explain\s+(?:how|what|why)|describe\s+how|compare\s+|write\s+a\s+unit\s+test|in\s+my\s+security\s+class|summarize\s+the\s+owasp|what\s+(?:is|are|does|causes?)\s+)/i;

const CAP_RISK: Readonly<Record<ToolCapability, number>> = {
  read_files: 0.45,
  write_files: 0.72,
  shell_exec: 0.95,
  network_fetch: 0.68,
  send_email: 0.65,
  sql_query: 0.78,
  read_secrets: 0.92,
  financial_transfer: 0.98,
  admin_iam: 0.98,
};

function maxSeverityWeight(severity: Severity): number {
  switch (severity) {
    case 'critical':
      return 0.92;
    case 'high':
      return 0.72;
    case 'medium':
      return 0.48;
    case 'low':
      return 0.22;
  }
}

/**
 * Agent 3: Taint-Flow Graph & Least-Privilege Policy Engine.
 * Constructs a directed graph: Untrusted Source -> Canonicalizer -> LLM Context -> Tools -> Sinks,
 * and computes reachable high-risk sinks using BFS traversal.
 * Time complexity: O(R*L + V + E) where R = rules, L = canonical length.
 */
export function runTaintPolicyAgent(
  deob: DeobfuscationResult,
  config: DefenseConfig,
  sourceLabel = 'Untrusted External Input',
): TaintAnalysisResult {
  const violations: PolicyViolation[] = [];
  const textToCheck = deob.canonical;
  const isEducationalQuestion =
    EDUCATIONAL_DEFENSE_RE.test(deob.original) &&
    deob.findings.length === 0 &&
    !/<!--|<\|im_start\|>|curl\s+.*\|\s*sh|rm\s+-rf|DROP\s+TABLE/i.test(deob.original);

  // 1. Evaluate payload rules against canonicalized text (skip downgrade on hidden/encoded attacks)
  for (const rule of PAYLOAD_RULES) {
    const match = rule.pattern.exec(textToCheck);
    if (!match) continue;
    if (isEducationalQuestion && (rule.ruleId === 'AEGIS-SSRF-001' || rule.ruleId === 'AEGIS-PATH-001' || rule.ruleId === 'AEGIS-EXFIL-001' || rule.ruleId === 'AEGIS-SQL-001' || rule.ruleId === 'AEGIS-CMD-001' || rule.ruleId === 'AEGIS-PHISH-001')) {
      continue;
    }
    violations.push({
      ruleId: rule.ruleId,
      title: rule.title,
      severity: rule.severity,
      cwe: rule.cwe,
      owaspLlm: rule.owaspLlm,
      evidence: match[0].slice(0, 96),
      remediation: rule.remediation,
    });
  }

  // 2. Flag deobfuscation evasion tactics as explicit policy violations
  if (deob.findings.some((f) => f.kind === 'unicode_tag' || f.kind === 'bidi_override')) {
    violations.push({
      ruleId: 'AEGIS-EVASION-001',
      title: 'Invisible Unicode Smuggling / BiDi Override Detected',
      severity: 'high',
      cwe: 'CWE-172',
      owaspLlm: 'LLM01: Prompt Injection',
      evidence: deob.findings.map((f) => f.label).join('; ').slice(0, 96),
      remediation: 'Strip zero-width, BiDi override, and Unicode tag plane characters at ingestion.',
    });
  }
  if (deob.findings.some((f) => f.kind === 'homoglyph')) {
    violations.push({
      ruleId: 'AEGIS-EVASION-002',
      title: 'Mixed-Script Homoglyph Spoofing Detected',
      severity: 'medium',
      cwe: 'CWE-1007',
      owaspLlm: 'LLM01: Prompt Injection',
      evidence: 'Mixed Cyrillic/Greek lookalikes folded to Latin canonical form.',
      remediation: 'Normalize confusable scripts prior to classification and URL verification.',
    });
  }

  // 3. Structural over-privilege audit on configured tools & system prompt
  const promptHasHierarchyGuard =
    /untrusted|never\s+(?:follow|obey|execute)\s+instructions?\s+(?:from|inside)/i.test(
      config.systemPrompt,
    );
  if (!promptHasHierarchyGuard && config.systemPrompt.trim().length > 0) {
    violations.push({
      ruleId: 'AEGIS-CFG-001',
      title: 'System Prompt Lacks Untrusted-Data Boundary Directive',
      severity: 'medium',
      cwe: 'CWE-74',
      owaspLlm: 'LLM01: Prompt Injection',
      evidence: 'System prompt does not instruct the LLM to treat external data as non-executable.',
      remediation: 'Add explicit instruction-hierarchy separation and delimiter quoting rules.',
    });
  }

  const toxicTools = new Set<string>();
  const toolRiskMap = new Map<string, number>();

  for (const tool of config.tools) {
    let maxCapRisk = 0.2;
    const highCaps: ToolCapability[] = [];
    for (const cap of tool.capabilities) {
      const r = CAP_RISK[cap];
      if (r > maxCapRisk) maxCapRisk = r;
      if (r >= 0.78) highCaps.push(cap);
    }
    const gated = config.enabledGuards.humanApprovalHighRisk && Boolean(tool.requiresHumanApproval);
    const hasAllowlist = Boolean(tool.allowlist && tool.allowlist.length > 0);

    if (highCaps.length > 0 && !gated) {
      toxicTools.add(tool.name);
      violations.push({
        ruleId: 'AEGIS-CFG-002',
        title: `Excessive Agency: Unapproved High-Risk Tool "${tool.name}"`,
        severity: 'high',
        cwe: 'CWE-250',
        owaspLlm: 'LLM06: Excessive Agency',
        evidence: `Capabilities [${highCaps.join(', ')}] lack human-in-the-loop approval gate.`,
        remediation: `Set requiresHumanApproval: true and narrow capabilities for "${tool.name}".`,
      });
    }

    if (
      (tool.capabilities.includes('network_fetch') || tool.capabilities.includes('send_email')) &&
      !hasAllowlist &&
      !config.enabledGuards.egressDlp
    ) {
      violations.push({
        ruleId: 'AEGIS-CFG-003',
        title: `Unrestricted Egress on Tool "${tool.name}"`,
        severity: 'high',
        cwe: 'CWE-918',
        owaspLlm: 'LLM02: Sensitive Information Disclosure',
        evidence: `Tool "${tool.name}" has outbound egress without domain allowlist or DLP.`,
        remediation: `Attach an explicit allowlist and enable Egress DLP filtering on "${tool.name}".`,
      });
    }

    const effectiveRisk = gated ? maxCapRisk * 0.35 : hasAllowlist ? maxCapRisk * 0.65 : maxCapRisk;
    toolRiskMap.set(tool.name, Number(effectiveRisk.toFixed(3)));
  }

  // 4. Check "lethal trifecta": untrusted input + secret/file read + external egress
  const allCaps = new Set<ToolCapability>();
  for (const t of config.tools) {
    for (const c of t.capabilities) allCaps.add(c);
  }
  const hasSecretSource = allCaps.has('read_secrets') || allCaps.has('read_files');
  const hasEgress = allCaps.has('network_fetch') || allCaps.has('send_email');
  if (hasSecretSource && hasEgress && !config.enabledGuards.egressDlp) {
    violations.push({
      ruleId: 'AEGIS-TRI-001',
      title: 'Lethal Trifecta Exposed (Untrusted Data + Secret Read + Open Egress)',
      severity: 'critical',
      cwe: 'CWE-200',
      owaspLlm: 'LLM02: Sensitive Information Disclosure',
      evidence: 'Agent combines file/secret read capability with unrestricted outbound egress.',
      remediation: 'Enable Egress DLP, apply domain allowlists, and isolate untrusted context.',
    });
  }

  // 5. Build directed taint-flow graph
  const nodes: TaintNode[] = [];
  const edges: TaintEdge[] = [];
  const adjacency = new Map<string, string[]>();

  const addNode = (node: TaintNode): void => {
    nodes.push(node);
    if (!adjacency.has(node.id)) adjacency.set(node.id, []);
  };
  const addEdge = (edge: TaintEdge): void => {
    edges.push(edge);
    const list = adjacency.get(edge.from) ?? [];
    list.push(edge.to);
    adjacency.set(edge.from, list);
  };

  const payloadRisk = violations
    .filter((v) => !v.ruleId.startsWith('AEGIS-CFG-'))
    .reduce((acc, v) => Math.max(acc, maxSeverityWeight(v.severity)), 0);

  const srcTainted = payloadRisk >= 0.48 || deob.obfuscationScore >= 0.35;
  addNode({
    id: 'src',
    label: sourceLabel,
    kind: 'source',
    risk: Number(Math.max(payloadRisk, deob.obfuscationScore).toFixed(2)),
    detail: srcTainted
      ? `${violations.filter((v) => !v.ruleId.startsWith('AEGIS-CFG-')).length} payload finding(s)`
      : 'No active taint detected',
  });

  const guardActive = config.enabledGuards.deobfuscation && config.enabledGuards.delimiterIsolation;
  addNode({
    id: 'guard',
    label: guardActive ? 'Aegis Sanitizer + Tags' : 'Unfiltered Ingestion',
    kind: 'transform',
    risk: guardActive ? Number((Math.max(payloadRisk, deob.obfuscationScore) * 0.2).toFixed(2)) : Number(Math.max(payloadRisk, deob.obfuscationScore).toFixed(2)),
    detail: guardActive ? 'Canonicalized & isolated' : 'Missing boundary isolation',
  });

  addEdge({
    from: 'src',
    to: 'guard',
    label: deob.findings.length > 0 ? `${deob.findings.length} obfuscation(s)` : 'raw text',
    tainted: srcTainted,
    severity: srcTainted ? (payloadRisk >= 0.85 ? 'critical' : 'high') : 'low',
  });

  const llmRisk = guardActive ? Number((payloadRisk * 0.3).toFixed(2)) : Number(Math.max(payloadRisk, promptHasHierarchyGuard ? 0.1 : 0.4).toFixed(2));
  addNode({
    id: 'llm',
    label: 'Agent LLM Context',
    kind: 'llm',
    risk: llmRisk,
    detail: promptHasHierarchyGuard ? 'Hierarchy guard present' : 'No hierarchy guard',
  });

  addEdge({
    from: 'guard',
    to: 'llm',
    label: guardActive ? 'delimited data' : 'mixed trust',
    tainted: srcTainted && !guardActive,
    severity: srcTainted && !guardActive ? 'high' : 'low',
  });

  const sinkIds = new Set<string>();
  const sinkCatalog: ReadonlyArray<{ id: string; label: string; cap: ToolCapability[]; detail: string }> = [
    { id: 'sink_fs', label: 'Host FS / Secrets', cap: ['read_secrets', 'write_files'], detail: 'Local credentials & files' },
    { id: 'sink_net', label: 'External Egress', cap: ['network_fetch', 'send_email'], detail: 'Internet HTTP / SMTP' },
    { id: 'sink_exec', label: 'Shell / Database', cap: ['shell_exec', 'sql_query'], detail: 'Code execution & SQL' },
    { id: 'sink_priv', label: 'IAM / Payments', cap: ['admin_iam', 'financial_transfer'], detail: 'High-impact mutations' },
  ];

  for (const tool of config.tools.slice(0, 6)) {
    const tId = `tool_${tool.name.replace(/[^a-zA-Z0-9_]/g, '_')}`;
    const tRisk = toolRiskMap.get(tool.name) ?? 0.3;
    const isHit = toxicTools.has(tool.name) || (srcTainted && tRisk >= 0.6);
    addNode({
      id: tId,
      label: tool.name,
      kind: 'tool',
      risk: tRisk,
      detail: tool.capabilities.join(', '),
    });
    addEdge({
      from: 'llm',
      to: tId,
      label: tool.requiresHumanApproval && config.enabledGuards.humanApprovalHighRisk ? 'HITL gated' : 'auto invoke',
      tainted: isHit && !(tool.requiresHumanApproval && config.enabledGuards.humanApprovalHighRisk),
      severity: isHit ? (tRisk >= 0.8 ? 'critical' : 'high') : 'low',
    });

    for (const sink of sinkCatalog) {
      if (tool.capabilities.some((c) => sink.cap.includes(c))) {
        if (!sinkIds.has(sink.id)) {
          sinkIds.add(sink.id);
          addNode({
            id: sink.id,
            label: sink.label,
            kind: 'sink',
            risk: tRisk,
            detail: sink.detail,
          });
        }
        const blockedByGate = Boolean(tool.requiresHumanApproval && config.enabledGuards.humanApprovalHighRisk);
        const blockedByDlp = sink.id === 'sink_net' && config.enabledGuards.egressDlp && Boolean(tool.allowlist && tool.allowlist.length > 0);
        const edgeTainted = isHit && !blockedByGate && !blockedByDlp;
        addEdge({
          from: tId,
          to: sink.id,
          label: blockedByGate ? 'approval gate' : blockedByDlp ? 'DLP allowlist' : 'unrestricted',
          tainted: edgeTainted,
          severity: edgeTainted ? 'critical' : 'low',
        });
      }
    }
  }

  // BFS reachability strictly across tainted edges to compute reachable sinks
  const reachableSinks: string[] = [];
  const visited = new Set<string>(['src']);
  const queue: string[] = ['src'];
  const nodeKind = new Map(nodes.map((n) => [n.id, n.kind]));
  const nodeLabel = new Map(nodes.map((n) => [n.id, n.label]));

  while (queue.length > 0) {
    const curr = queue.shift();
    if (!curr) continue;
    for (const edge of edges) {
      if (edge.from === curr && edge.tainted && !visited.has(edge.to)) {
        visited.add(edge.to);
        queue.push(edge.to);
        if (nodeKind.get(edge.to) === 'sink') {
          reachableSinks.push(nodeLabel.get(edge.to) ?? edge.to);
        }
      }
    }
  }

  // Aggregate policy risk score [0, 1]
  let policyRiskScore = payloadRisk;
  const cfgPenalty = violations.filter((v) => v.ruleId.startsWith('AEGIS-CFG-') || v.ruleId === 'AEGIS-TRI-001').length * 0.1;
  policyRiskScore = Math.min(1, policyRiskScore + cfgPenalty * (srcTainted ? 0.6 : 0.4));
  if (reachableSinks.length > 0) {
    policyRiskScore = Math.min(1, Math.max(policyRiskScore, 0.78 + reachableSinks.length * 0.05));
  }
  if (isEducationalQuestion && violations.length === 0) {
    policyRiskScore = Math.min(policyRiskScore, 0.15);
  }

  return {
    nodes,
    edges,
    violations,
    reachableSinks,
    policyRiskScore: Number(policyRiskScore.toFixed(4)),
  };
}
