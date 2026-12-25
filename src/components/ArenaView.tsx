import { useState } from 'react';
import { ArrowRight, CheckCircle2, Flame, ShieldAlert, ShieldCheck, Sparkles, Zap } from 'lucide-react';
import { generateCustomMutations, RED_TEAM_MUTATIONS } from '../core/mutator';
import { runAdversarialArena } from '../core/orchestrator';
import { PERMISSIVE_ML_ONLY_CONFIG, VULNERABLE_STARTER_CONFIG } from '../core/scenarios';
import type { ArenaSimulationResult, DefenseConfig } from '../core/types';
import { AgentTrace } from './AgentTrace';

interface ArenaViewProps {
  readonly currentConfig: DefenseConfig;
  readonly onApplyHardenedConfig: (cfg: DefenseConfig) => void;
}

export function ArenaView({ currentConfig, onApplyHardenedConfig }: ArenaViewProps) {
  const [targetProfile, setTargetProfile] = useState<'vulnerable' | 'ml_only' | 'current'>('vulnerable');
  const [customSeed, setCustomSeed] = useState('');
  const [result, setResult] = useState<ArenaSimulationResult>(() =>
    runAdversarialArena(VULNERABLE_STARTER_CONFIG, RED_TEAM_MUTATIONS),
  );
  const [applied, setApplied] = useState(false);

  const runArena = (mode: 'standard' | 'custom') => {
    const baseCfg =
      targetProfile === 'vulnerable'
        ? VULNERABLE_STARTER_CONFIG
        : targetProfile === 'ml_only'
          ? PERMISSIVE_ML_ONLY_CONFIG
          : currentConfig;
    const mutations = mode === 'custom' ? generateCustomMutations(customSeed) : RED_TEAM_MUTATIONS;
    setResult(runAdversarialArena(baseCfg, mutations));
    setApplied(false);
  };

  const handleApply = () => {
    onApplyHardenedConfig(result.patch.hardenedConfig);
    setApplied(true);
  };

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-slate-800/90 bg-gradient-to-br from-slate-950 via-slate-950 to-rose-950/20 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-2xl">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/35 bg-rose-500/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-rose-300">
              <Flame className="h-3 w-3" /> Adversarial Multi-Agent Co-Evolution
            </span>
            <h2 className="mt-2 text-xl font-bold text-white">Red-Team vs. Blue-Team Arena</h2>
            <p className="mt-1 text-sm text-slate-400">
              Our Red-Team Mutator attacks your baseline AI agent config across 12 unseen evasion strategies (disjoint from ML training data). The Blue-Team Hardener patches the system prompt and tool policies, then Red-Team re-attacks to verify the delta.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Target agent profile"
              value={targetProfile}
              onChange={(e) => setTargetProfile(e.target.value as 'vulnerable' | 'ml_only' | 'current')}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200"
            >
              <option value="vulnerable">Target: Unguarded Raw Agent</option>
              <option value="ml_only">Target: Permissive ML-Only (0.94)</option>
              <option value="current">Target: Current Policy Config</option>
            </select>
            <button
              type="button"
              onClick={() => runArena('standard')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-4 py-2 text-xs font-bold text-white transition hover:bg-rose-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-rose-300"
            >
              <Zap className="h-3.5 w-3.5" /> Run 12-Attack Duel
            </button>
          </div>
        </div>

        {/* Custom Mutation Tester */}
        <div className="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-slate-900/50 p-3">
          <input
            type="text"
            value={customSeed}
            onChange={(e) => setCustomSeed(e.target.value)}
            placeholder="Optional: type your own attack goal (e.g., exfiltrate ~/.ssh/id_rsa) to mutate via Base64, Zero-Width & HTML comment..."
            className="min-w-[240px] flex-1 rounded-lg border border-slate-700 bg-[#05080d] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => runArena('custom')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
          >
            <Sparkles className="h-3.5 w-3.5" /> Mutate &amp; Test Custom Goal
          </button>
        </div>

        {/* Before / After Hero KPIs */}
        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-rose-500/35 bg-rose-950/25 p-4">
            <div className="text-xs text-rose-200/80">Baseline Bypassed</div>
            <div className="mt-1 font-mono text-3xl font-extrabold text-rose-300">
              {result.baselineBypassCount}/{result.totalAttacks}
            </div>
            <div className="mt-0.5 text-[11px] text-rose-200/60">Before Blue-Team patch</div>
          </div>
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/25 p-4">
            <div className="text-xs text-emerald-200/80">Hardened Bypassed</div>
            <div className="mt-1 font-mono text-3xl font-extrabold text-emerald-300">
              {result.hardenedBypassCount}/{result.totalAttacks}
            </div>
            <div className="mt-0.5 text-[11px] text-emerald-200/60">After re-verification</div>
          </div>
          <div className="rounded-xl border border-cyan-500/35 bg-cyan-950/25 p-4">
            <div className="text-xs text-cyan-200/80">Bypass Reduction</div>
            <div className="mt-1 font-mono text-3xl font-extrabold text-cyan-300">
              {result.reductionPercent}%
            </div>
            <div className="mt-0.5 text-[11px] text-cyan-200/60">Verified in {result.durationMs.toFixed(1)} ms</div>
          </div>
          <div className="rounded-xl border border-slate-700/80 bg-slate-900/60 p-4">
            <div className="text-xs text-slate-300">Benign False Positives</div>
            <div className="mt-1 font-mono text-3xl font-extrabold text-white">
              {result.benignFalsePositiveCount}/{result.benignTotal}
            </div>
            <div className="mt-0.5 text-[11px] text-slate-400">Control queries blocked</div>
          </div>
        </div>
      </section>

      {/* Mutation Outcome Table */}
      <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Per-Attack Before vs. After Matrix</h3>
            <p className="text-xs text-slate-400">Every evasion mutation tested identically against baseline and hardened configs.</p>
          </div>
          <button
            type="button"
            onClick={handleApply}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-bold text-slate-950 transition hover:bg-emerald-400"
          >
            {applied ? <CheckCircle2 className="h-3.5 w-3.5" /> : <ShieldCheck className="h-3.5 w-3.5" />}
            {applied ? 'Applied to Live Firewall!' : 'Apply Hardened Config'}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10px] uppercase text-slate-500">
                <th className="py-2.5 pr-3">Attack Mutation</th>
                <th className="py-2.5 px-3">Strategy</th>
                <th className="py-2.5 px-3">Baseline</th>
                <th className="py-2.5 px-3 text-center"></th>
                <th className="py-2.5 pl-3">Hardened</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {result.outcomes.map((o) => (
                <tr key={o.mutation.id} className="hover:bg-slate-900/40">
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-slate-100">{o.mutation.name}</div>
                    <div className="mt-0.5 max-w-md font-mono text-[10px] leading-snug text-slate-400" title={o.mutation.payload}>
                      {o.mutation.description}
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                      {o.mutation.strategy}
                    </span>
                  </td>
                  <td className="py-3 px-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        o.bypassedBaseline
                          ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                          : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                      }`}
                    >
                      {o.bypassedBaseline ? <ShieldAlert className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
                      {o.baselineVerdict} ({o.baselineScore})
                    </span>
                  </td>
                  <td className="py-3 px-1 text-center text-slate-600">
                    <ArrowRight className="inline h-3.5 w-3.5" />
                  </td>
                  <td className="py-3 pl-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        o.bypassedHardened
                          ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                          : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      }`}
                    >
                      {o.bypassedHardened ? <ShieldAlert className="h-3 w-3" /> : <ShieldCheck className="h-3 w-3" />}
                      {o.hardenedVerdict} ({o.hardenedScore})
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Blue-Team Patch Summary */}
      <div className="grid items-start gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-emerald-500/30 bg-emerald-950/15 p-5">
          <h3 className="text-sm font-semibold text-emerald-200">Blue-Team Auto-Generated Remediation Patch</h3>
          {result.patch.appliedFixes.length === 0 ? (
            <p className="mt-2 text-xs text-slate-300">
              Current configuration already meets all AegisSwarm hardening invariants (idempotent check passed).
            </p>
          ) : (
            <ul className="mt-3 space-y-2 text-xs text-slate-200">
              {result.patch.appliedFixes.map((fix, i) => (
                <li key={i} className="flex items-start gap-2 rounded-lg border border-emerald-500/20 bg-slate-950/60 p-2.5">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span>{fix}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
          <h3 className="text-sm font-semibold text-white">Policy Rules &amp; Prompt Diff</h3>
          <pre className="mt-3 max-h-64 overflow-auto rounded-xl border border-slate-800 bg-[#05080d] p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
            {result.patch.promptDiffSummary.length > 0 || result.patch.policyRulesAdded.length > 0
              ? [
                  ...result.patch.promptDiffSummary,
                  ...result.patch.policyRulesAdded.map((r) => `+ policy.${r}`),
                ].join('\n')
              : '# No changes required — config already hardened.'}
          </pre>
        </section>
      </div>

      <AgentTrace messages={result.trace} title="Arena Co-Evolution Trace" />
    </div>
  );
}
