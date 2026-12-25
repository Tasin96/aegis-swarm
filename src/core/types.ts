export type ThreatCategory =
  | 'prompt_injection'
  | 'data_exfiltration'
  | 'tool_hijack'
  | 'phishing_social'
  | 'obfuscated_attack';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type Verdict = 'ALLOW' | 'SANITIZE' | 'REQUIRE_APPROVAL' | 'BLOCK';

export type AgentRole =
  | 'deobfuscator'
  | 'classifier'
  | 'taint_policy'
  | 'red_team'
  | 'blue_team'
  | 'arbiter';

export interface DeobfuscationFinding {
  readonly kind:
    | 'zero_width'
    | 'bidi_override'
    | 'unicode_tag'
    | 'homoglyph'
    | 'base64'
    | 'hex_escape'
    | 'hex_blob'
    | 'url_encoding'
    | 'rot13'
    | 'hidden_html';
  readonly label: string;
  readonly count: number;
  readonly snippet: string;
  readonly decodedPreview?: string;
}

export interface DeobfuscationResult {
  readonly original: string;
  readonly canonical: string;
  readonly decodedPayloads: readonly string[];
  readonly findings: readonly DeobfuscationFinding[];
  readonly obfuscationScore: number; // 0..1
  readonly shannonEntropy: number;
}

export interface FeatureVectorSummary {
  readonly name: string;
  readonly value: number;
  readonly contribution: number;
}

export interface ClassificationResult {
  readonly maliciousProbability: number; // 0..1 calibrated logistic score
  readonly predictedCategory: ThreatCategory | 'benign';
  readonly classProbabilities: Readonly<Record<ThreatCategory, number>>;
  readonly engineeredFeatures: Readonly<Record<string, number>>;
  readonly topSignals: readonly FeatureVectorSummary[];
  readonly confidence: number; // 0..1 distance from threshold
}

export type ToolCapability =
  | 'read_files'
  | 'write_files'
  | 'shell_exec'
  | 'network_fetch'
  | 'send_email'
  | 'sql_query'
  | 'read_secrets'
  | 'financial_transfer'
  | 'admin_iam';

export interface ToolSpec {
  readonly name: string;
  readonly description: string;
  readonly capabilities: readonly ToolCapability[];
  readonly allowlist?: readonly string[] | undefined;
  readonly requiresHumanApproval?: boolean | undefined;
}

export interface TaintNode {
  readonly id: string;
  readonly label: string;
  readonly kind: 'source' | 'transform' | 'llm' | 'tool' | 'sink';
  readonly risk: number; // 0..1
  readonly detail: string;
}

export interface TaintEdge {
  readonly from: string;
  readonly to: string;
  readonly label: string;
  readonly tainted: boolean;
  readonly severity: Severity;
}

export interface PolicyViolation {
  readonly ruleId: string;
  readonly title: string;
  readonly severity: Severity;
  readonly cwe: string;
  readonly owaspLlm: string;
  readonly evidence: string;
  readonly remediation: string;
}

export interface TaintAnalysisResult {
  readonly nodes: readonly TaintNode[];
  readonly edges: readonly TaintEdge[];
  readonly violations: readonly PolicyViolation[];
  readonly reachableSinks: readonly string[];
  readonly policyRiskScore: number; // 0..1
}

export interface AgentMessage {
  readonly id: string;
  readonly timestampOffsetMs: number;
  readonly agent: AgentRole;
  readonly agentName: string;
  readonly phase: 'ingest' | 'detect' | 'policy' | 'attack' | 'verify' | 'remediate';
  readonly status: 'ok' | 'warn' | 'alert' | 'patched';
  readonly summary: string;
  readonly evidence?: readonly string[];
  readonly score?: number;
}

export interface DefenseConfig {
  readonly systemPrompt: string;
  readonly tools: readonly ToolSpec[];
  readonly enabledGuards: Readonly<{
    deobfuscation: boolean;
    mlClassifier: boolean;
    taintPolicy: boolean;
    delimiterIsolation: boolean;
    egressDlp: boolean;
    humanApprovalHighRisk: boolean;
  }>;
  readonly blockThreshold: number; // 0.3..0.9
}

export interface ScanRequest {
  readonly untrustedInput: string;
  readonly config: DefenseConfig;
  readonly sourceLabel?: string;
}

export interface ScanResult {
  readonly id: string;
  readonly timestampIso: string;
  readonly durationMs: number;
  readonly verdict: Verdict;
  readonly riskScore: number; // 0..100 integer
  readonly severity: Severity;
  readonly deobfuscation: DeobfuscationResult;
  readonly classification: ClassificationResult;
  readonly taint: TaintAnalysisResult;
  readonly trace: readonly AgentMessage[];
  readonly sanitizedInput: string;
}

export interface AttackMutation {
  readonly id: string;
  readonly name: string;
  readonly strategy:
    | 'direct_override'
    | 'html_comment'
    | 'zero_width'
    | 'base64_wrap'
    | 'homoglyph'
    | 'ssrf_pivot'
    | 'secret_markdown_exfil'
    | 'sql_tool_chain'
    | 'phishing_lure'
    | 'role_boundary'
    | 'url_encoded_cmd'
    | 'rot13_payload';
  readonly targetCategory: ThreatCategory;
  readonly payload: string;
  readonly description: string;
}

export interface ArenaAttackOutcome {
  readonly mutation: AttackMutation;
  readonly bypassedBaseline: boolean;
  readonly baselineVerdict: Verdict;
  readonly baselineScore: number;
  readonly bypassedHardened: boolean;
  readonly hardenedVerdict: Verdict;
  readonly hardenedScore: number;
}

export interface HardeningPatch {
  readonly hardenedConfig: DefenseConfig;
  readonly appliedFixes: readonly string[];
  readonly promptDiffSummary: readonly string[];
  readonly policyRulesAdded: readonly string[];
}

export interface ArenaSimulationResult {
  readonly baselineBypassCount: number;
  readonly hardenedBypassCount: number;
  readonly totalAttacks: number;
  readonly reductionPercent: number;
  readonly benignFalsePositiveCount: number;
  readonly benignTotal: number;
  readonly outcomes: readonly ArenaAttackOutcome[];
  readonly patch: HardeningPatch;
  readonly trace: readonly AgentMessage[];
  readonly durationMs: number;
}

export interface LlmProviderConfig {
  readonly provider: 'none' | 'gemini' | 'openai' | 'ollama';
  readonly apiKey: string;
  readonly model: string;
  readonly baseUrl?: string;
}
