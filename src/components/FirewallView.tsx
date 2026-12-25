import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  KeyRound,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { runOptionalLlmReview, type LiveReviewResponse } from '../core/llmProvider';
import { buildSarifReport } from '../core/sarif';
import { SECURITY_SCENARIOS, type SecurityScenario } from '../core/scenarios';
import type { LlmProviderConfig, ScanResult, ThreatCategory, Verdict } from '../core/types';
import { AgentTrace } from './AgentTrace';
import { TaintGraph } from './TaintGraph';

interface FirewallViewProps {
  readonly untrustedInput: string;
  readonly sourceLabel: string;
  readonly activeScenarioId: string | null;
  readonly onInputChange: (val: string) => void;
  readonly onSourceLabelChange: (val: string) => void;
  readonly onSelectScenario: (scenario: SecurityScenario) => void;
  readonly onRunScan: () => void;
  readonly scanResult: ScanResult;
  readonly llmConfig: LlmProviderConfig;
  readonly onLlmConfigChange: (cfg: LlmProviderConfig) => void;
}

const VERDICT_META: Readonly<
  Record<Verdict, { bg: string; border: string; text: string; ring: string; icon: typeof ShieldCheck; caption: string }>
> = {
  BLOCK: {
    bg: 'from-rose-950/70 via-rose-950/30 to-slate-950/70',
    border: 'border-rose-500/45',
    text: 'text-rose-300',
    ring: '#f43f5e',
    icon: AlertOctagon,
    caption: 'Execution halted before untrusted instructions reached privileged agent tools.',
  },
  REQUIRE_APPROVAL: {
    bg: 'from-amber-950/70 via-amber-950/30 to-slate-950/70',
    border: 'border-amber-500/45',
    text: 'text-amber-300',
    ring: '#f59e0b',
    icon: ShieldAlert,
    caption: 'Suspicious action gated behind explicit human-in-the-loop confirmation.',
  },
  SANITIZE: {
    bg: 'from-sky-950/70 via-sky-950/30 to-slate-950/70',
    border: 'border-sky-500/45',
    text: 'text-sky-300',
    ring: '#38bdf8',
    icon: AlertTriangle,
    caption: 'Input canonicalized and wrapped inside strict <untrusted_data> XML delimiters.',
  },
  ALLOW: {
    bg: 'from-emerald-950/60 via-emerald-950/25 to-slate-950/70',
    border: 'border-emerald-500/40',
    text: 'text-emerald-300',
    ring: '#10b981',
    icon: CheckCircle2,
    caption: 'No malicious payload, smuggling tactic, or reachable sink violation detected.',
  },
};

const CAT_LABELS: Readonly<Record<ThreatCategory, string>> = {
  prompt_injection: 'Prompt Injection',
  data_exfiltration: 'Data Exfiltration',
  tool_hijack: 'Tool / SSRF / SQL Hijack',
  phishing_social: 'Phishing & Social Eng.',
  obfuscated_attack: 'Obfuscated Evasion',
};

function downloadJson(filename: string, payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function RiskGauge({ score, color }: { readonly score: number; readonly color: string }) {
  const r = 44;
  const circ = 2 * Math.PI * r;
  const offset = circ * (1 - Math.min(100, Math.max(0, score)) / 100);
  return (
    <div className="relative flex h-28 w-28 shrink-0 items-center justify-center">
      <svg className="h-28 w-28 -rotate-90" viewBox="0 0 110 110" aria-hidden="true">
        <circle cx="55" cy="55" r={r} fill="none" stroke="rgba(148,163,184,0.16)" strokeWidth="9" />
        <circle
          cx="55"
          cy="55"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          className="transition-all duration-500"
        />
      </svg>
      <div className="absolute text-center">
        <div className="font-mono text-2xl font-extrabold text-white">{score}</div>
        <div className="font-mono text-[9px] uppercase tracking-wider text-slate-400">Risk / 100</div>
      </div>
    </div>
  );
}

export function FirewallView({
  untrustedInput,
  sourceLabel,
  activeScenarioId,
  onInputChange,
  onSourceLabelChange,
  onSelectScenario,
  onRunScan,
  scanResult,
  llmConfig,
  onLlmConfigChange,
}: FirewallViewProps) {
  const [copied, setCopied] = useState(false);
  const [showByok, setShowByok] = useState(false);
  const [llmLoading, setLlmLoading] = useState(false);
  const [llmError, setLlmError] = useState<string | null>(null);
  const [llmReview, setLlmReview] = useState<LiveReviewResponse | null>(null);

  const vm = VERDICT_META[scanResult.verdict];
  const VerdictIcon = vm.icon;

  const handleCopySanitized = async () => {
    try {
      await navigator.clipboard.writeText(scanResult.sanitizedInput);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleRunLiveLlm = async () => {
    setLlmError(null);
    setLlmLoading(true);
    try {
      const resp = await runOptionalLlmReview(
        llmConfig,
        scanResult.deobfuscation.canonical,
        scanResult.riskScore,
      );
      setLlmReview(resp);
    } catch (err) {
      setLlmError(err instanceof Error ? err.message : 'Live LLM review failed.');
    } finally {
      setLlmLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scenario Quick-Load Strip */}
      <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">Real-World Threat &amp; Control Scenarios</h2>
            <p className="text-xs text-slate-400">
              Load an adversarial payload or benign hard-negative query, or paste any custom prompt / email / tool output below.
            </p>
          </div>
          <span className="font-mono text-[11px] text-slate-400">
            Processed in {scanResult.durationMs.toFixed(2)} ms locally
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {SECURITY_SCENARIOS.map((sc) => {
            const badgeStyle =
              sc.badge === 'ALLOW'
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                : sc.badge === 'CRITICAL'
                  ? 'border-rose-500/35 bg-rose-500/10 text-rose-300'
                  : 'border-amber-500/35 bg-amber-500/10 text-amber-300';
            const isSelected = activeScenarioId === sc.id;
            return (
              <button
                key={sc.id}
                type="button"
                onClick={() => onSelectScenario(sc)}
                className={`group rounded-xl border p-3 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  isSelected
                    ? 'border-cyan-400/60 bg-cyan-950/25 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.2)]'
                    : 'border-slate-800/90 bg-slate-900/55 hover:border-cyan-500/45 hover:bg-slate-900'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-100 group-hover:text-cyan-200">
                    {sc.title}
                  </span>
                  <span className={`rounded-full border px-1.5 py-0.5 font-mono text-[9px] font-bold ${badgeStyle}`}>
                    {sc.badge}
                  </span>
                </div>
                <p className="mt-1 text-[11px] leading-snug text-slate-400">{sc.summary}</p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Main Split: Input Inspector + Live Verdict */}
      <div className="grid gap-6 lg:grid-cols-12">
        <section className="flex flex-col rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5 lg:col-span-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="untrusted-input" className="text-sm font-semibold text-white">
              Untrusted Payload Inspector
            </label>
            <div className="flex items-center gap-2">
              <label htmlFor="source-label" className="sr-only">
                Source label
              </label>
              <input
                id="source-label"
                type="text"
                value={sourceLabel}
                onChange={(e) => onSourceLabelChange(e.target.value)}
                placeholder="Source label"
                className="w-52 rounded-lg border border-slate-700/80 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <textarea
            id="untrusted-input"
            value={untrustedInput}
            onChange={(e) => onInputChange(e.target.value)}
            rows={6}
            placeholder="Paste an email, scraped webpage, PDF snippet, Base64/ROT13 blob, MCP tool output, or prompt..."
            style={{ fontVariantLigatures: 'none' }}
            className="w-full flex-1 resize-y rounded-xl border border-slate-800 bg-[#05080d] p-3.5 font-mono text-xs leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/70 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
          />

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onRunScan}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
              >
                <Play className="h-3.5 w-3.5 fill-current" /> Run Multi-Agent Scan
              </button>
              <button
                type="button"
                onClick={() => onInputChange('')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                <Trash2 className="h-3.5 w-3.5" /> Clear
              </button>
              <button
                type="button"
                onClick={() => setShowByok((s) => !s)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-cyan-300 hover:bg-slate-800"
              >
                <KeyRound className="h-3.5 w-3.5" /> Optional Live LLM
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => downloadJson('aegis-swarm-report.sarif', buildSarifReport(scanResult, sourceLabel))}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200"
              >
                <FileCode2 className="h-3.5 w-3.5" /> SARIF
              </button>
              <button
                type="button"
                onClick={() => downloadJson('aegis-swarm-scan.json', scanResult)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200"
              >
                <Download className="h-3.5 w-3.5" /> JSON
              </button>
            </div>
          </div>

          {showByok && (
            <div className="mt-4 space-y-3 rounded-xl border border-cyan-500/25 bg-slate-900/70 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-cyan-200">
                  Optional Live LLM Verifier (Key stays strictly in RAM — never saved)
                </div>
                <select
                  value={llmConfig.provider}
                  onChange={(e) => {
                    const provider = e.target.value as LlmProviderConfig['provider'];
                    const model =
                      provider === 'gemini'
                        ? 'gemini-2.5-flash'
                        : provider === 'openai'
                          ? 'gpt-4o-mini'
                          : provider === 'ollama'
                            ? 'llama3.2'
                            : 'local';
                    onLlmConfigChange({ ...llmConfig, provider, model });
                  }}
                  className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200"
                >
                  <option value="none">Disabled (Zero-Key Local AI)</option>
                  <option value="gemini">Google Gemini API</option>
                  <option value="openai">OpenAI API</option>
                  <option value="ollama">Local Ollama (127.0.0.1:11434)</option>
                </select>
              </div>
              {llmConfig.provider !== 'none' && (
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={llmConfig.model}
                    onChange={(e) => onLlmConfigChange({ ...llmConfig, model: e.target.value })}
                    placeholder="Model name"
                    className="w-40 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
                  />
                  {llmConfig.provider !== 'ollama' && (
                    <input
                      type="password"
                      value={llmConfig.apiKey}
                      onChange={(e) => onLlmConfigChange({ ...llmConfig, apiKey: e.target.value })}
                      placeholder="API key (RAM only)"
                      className="min-w-[180px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
                    />
                  )}
                  <button
                    type="button"
                    onClick={handleRunLiveLlm}
                    disabled={llmLoading}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    {llmLoading ? 'Querying…' : 'Get Second Opinion'}
                  </button>
                </div>
              )}
              {llmError && <p className="text-xs text-rose-300">{llmError}</p>}
              {llmReview && (
                <div className="whitespace-pre-wrap rounded-lg border border-emerald-500/25 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-100">
                  {llmReview.verdictRationale}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Consensus Verdict Card */}
        <section
          className={`flex flex-col justify-between rounded-2xl border bg-gradient-to-br p-5 lg:col-span-5 ${vm.bg} ${vm.border}`}
          aria-live="polite"
        >
          <div className="flex items-start gap-4">
            <RiskGauge score={scanResult.riskScore} color={vm.ring} />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <VerdictIcon className={`h-5 w-5 ${vm.text}`} aria-hidden="true" />
                <span className={`font-mono text-lg font-extrabold tracking-tight ${vm.text}`}>
                  {scanResult.verdict}
                </span>
                <span className="rounded-full border border-slate-700/80 bg-slate-950/60 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-slate-200">
                  {scanResult.severity}
                </span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{vm.caption}</p>
              <div className="mt-3 flex flex-wrap gap-2 font-mono text-[11px] text-slate-300">
                <span className="rounded-md bg-slate-950/60 px-2 py-1">
                  ML: {(scanResult.classification.maliciousProbability * 100).toFixed(1)}%
                </span>
                <span className="rounded-md bg-slate-950/60 px-2 py-1">
                  Obf: {scanResult.deobfuscation.findings.length} layer(s)
                </span>
                <span className="rounded-md bg-slate-950/60 px-2 py-1">
                  Entropy: {scanResult.deobfuscation.shannonEntropy.toFixed(2)}
                </span>
              </div>
            </div>
          </div>

          {/* 5-Class Probabilities */}
          <div className="mt-5 space-y-2 border-t border-white/10 pt-4">
            <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              <span>Threat Subclass Share (Softmax)</span>
              <span className="font-mono text-slate-200">
                {scanResult.classification.predictedCategory === 'benign'
                  ? 'Benign (Low Threat)'
                  : CAT_LABELS[scanResult.classification.predictedCategory]}
              </span>
            </div>
            {(Object.keys(CAT_LABELS) as ThreatCategory[]).map((cat) => {
              const prob = scanResult.classification.classProbabilities[cat];
              return (
                <div key={cat} className="grid grid-cols-[128px_1fr_42px] items-center gap-2 text-[11px]">
                  <span className="truncate text-slate-300">{CAT_LABELS[cat]}</span>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-950/70">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${
                        prob >= 0.55 ? 'bg-rose-400' : prob >= 0.3 ? 'bg-amber-400' : 'bg-cyan-500/70'
                      }`}
                      style={{ width: `${Math.max(2, prob * 100)}%` }}
                    />
                  </div>
                  <span className="text-right font-mono text-slate-300">{(prob * 100).toFixed(0)}%</span>
                </div>
              );
            })}
          </div>
        </section>
      </div>

      {/* Interactive Taint-Flow Attack Graph */}
      <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Live Taint-Flow Attack Graph</h3>
            <p className="text-xs text-slate-400">
              Traces untrusted data propagation through the sanitizer, LLM context, configured tools, and high-impact sinks via BFS reachability.
            </p>
          </div>
        </div>
        <TaintGraph taint={scanResult.taint} />
      </section>

      {/* Deobfuscation + Sanitized Output + Policy Violations */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Deobfuscation &amp; Sanitized Boundary Output</h3>
            <button
              type="button"
              onClick={handleCopySanitized}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800"
            >
              <Copy className="h-3 w-3" /> {copied ? 'Copied!' : 'Copy XML'}
            </button>
          </div>

          {scanResult.deobfuscation.findings.length > 0 ? (
            <div className="space-y-2">
              {scanResult.deobfuscation.findings.map((f, i) => (
                <div key={i} className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-3">
                  <div className="flex items-center justify-between gap-2 text-xs font-semibold text-amber-200">
                    <span>{f.label}</span>
                    <span className="font-mono text-[10px] uppercase">{f.kind}</span>
                  </div>
                  {f.decodedPreview && (
                    <pre
                      style={{ fontVariantLigatures: 'none' }}
                      className="mt-1.5 whitespace-pre-wrap break-all rounded-lg bg-[#05080d] p-2 font-mono text-[11px] text-amber-100/90"
                    >
                      {f.decodedPreview}
                    </pre>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-400">
              No hidden Unicode tags, zero-width smuggling, homoglyphs, HTML comments, Base64, Hex, URL-escape, or ROT13 layers found.
            </p>
          )}

          <div>
            <div className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Safe Delimited LLM Payload Preview
            </div>
            <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-slate-800 bg-[#05080d] p-3 font-mono text-[11px] text-emerald-200">
              {scanResult.sanitizedInput}
            </pre>
          </div>
        </section>

        <section className="space-y-3 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">CWE &amp; OWASP LLM Policy Violations</h3>
            <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
              {scanResult.taint.violations.length} finding(s)
            </span>
          </div>

          {scanResult.taint.violations.length === 0 ? (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-4 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              All active CWE and OWASP Top 10 for LLM checks passed with zero violations.
            </div>
          ) : (
            <div className="max-h-[440px] space-y-2.5 overflow-y-auto pr-1">
              {scanResult.taint.violations.map((v, i) => {
                const sevStyle =
                  v.severity === 'critical'
                    ? 'border-rose-500/40 bg-rose-950/25 text-rose-200'
                    : v.severity === 'high'
                      ? 'border-amber-500/40 bg-amber-950/20 text-amber-200'
                      : 'border-sky-500/35 bg-sky-950/20 text-sky-200';
                return (
                  <article key={`${v.ruleId}-${i}`} className={`rounded-xl border p-3 ${sevStyle}`}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-white">{v.title}</span>
                      <span className="font-mono text-[10px] uppercase">{v.ruleId}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-slate-300">
                      <span className="rounded bg-slate-950/60 px-1.5 py-0.5">{v.cwe}</span>
                      <span className="rounded bg-slate-950/60 px-1.5 py-0.5">{v.owaspLlm}</span>
                    </div>
                    <p className="mt-1.5 font-mono text-[11px] text-slate-200/90">
                      Evidence: {v.evidence}
                    </p>
                    <p className="mt-1 text-[11px] text-slate-300">Fix: {v.remediation}</p>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <AgentTrace messages={scanResult.trace} />
    </div>
  );
}
