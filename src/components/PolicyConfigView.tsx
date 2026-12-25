import { Download, RotateCcw, ShieldAlert, ShieldCheck, Wand2 } from 'lucide-react';
import { runHardenerAgent } from '../core/hardener';
import { HARDENED_DEFAULT_CONFIG, VULNERABLE_STARTER_CONFIG } from '../core/scenarios';
import type { DefenseConfig } from '../core/types';

interface PolicyConfigViewProps {
  readonly config: DefenseConfig;
  readonly onChange: (next: DefenseConfig) => void;
}

const GUARD_INFO: ReadonlyArray<{
  key: keyof DefenseConfig['enabledGuards'];
  label: string;
  desc: string;
}> = [
  { key: 'deobfuscation', label: 'Deobfuscation & Canonicalizer', desc: 'Strips zero-width/BiDi/tag smuggling, folds homoglyphs, decodes Base64/Hex/ROT13/URL layers.' },
  { key: 'mlClassifier', label: 'Statistical NLP Threat Classifier', desc: 'On-device 4,096-dim FNV-1a sublinear TF + Softmax Ensemble scoring 6 threat classes.' },
  { key: 'taintPolicy', label: 'Taint-Flow & Policy Engine', desc: 'Checks CWE/OWASP LLM Top 10 rules and traces BFS reachability to high-risk sinks.' },
  { key: 'delimiterIsolation', label: 'XML Delimiter Isolation', desc: 'Wraps untrusted content inside escaped <untrusted_data> boundaries.' },
  { key: 'egressDlp', label: 'Egress DLP Secret Scrubber', desc: 'Redacts leaked token patterns and strips external Markdown tracking images.' },
  { key: 'humanApprovalHighRisk', label: 'High-Risk Human Approval Gates', desc: 'Halts privileged shell, SQL, IAM, email, and payment tools for confirmation.' },
];

export function PolicyConfigView({ config, onChange }: PolicyConfigViewProps) {
  const handleAutoHarden = () => {
    const patch = runHardenerAgent(config);
    onChange(patch.hardenedConfig);
  };

  const toggleGuard = (key: keyof DefenseConfig['enabledGuards']) => {
    onChange({
      ...config,
      enabledGuards: {
        ...config.enabledGuards,
        [key]: !config.enabledGuards[key],
      },
    });
  };

  const toggleToolApproval = (index: number) => {
    const tools = config.tools.map((tool, i) =>
      i === index ? { ...tool, requiresHumanApproval: !tool.requiresHumanApproval } : tool,
    );
    onChange({ ...config, tools });
  };

  const toggleToolAllowlist = (index: number) => {
    const tools = config.tools.map((tool, i) => {
      if (i !== index) return tool;
      const has = Boolean(tool.allowlist && tool.allowlist.length > 0);
      return has
        ? { name: tool.name, description: tool.description, capabilities: tool.capabilities, requiresHumanApproval: Boolean(tool.requiresHumanApproval) }
        : { ...tool, allowlist: ['api.example.com', 'docs.internal.example'] };
    });
    onChange({ ...config, tools });
  };

  const exportConfig = () => {
    const blob = new Blob([JSON.stringify(config, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegis-policy.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
        <div>
          <h2 className="text-lg font-bold text-white">Agent Tool &amp; Guardrail Policy</h2>
          <p className="text-xs text-slate-400">
            Customize defense layers, risk thresholds, system prompt boundaries, and per-tool capability gates. Changes immediately update Live Firewall.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleAutoHarden}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-bold text-slate-950 hover:bg-emerald-400"
          >
            <Wand2 className="h-3.5 w-3.5" /> Auto-Harden
          </button>
          <button
            type="button"
            onClick={() => onChange(VULNERABLE_STARTER_CONFIG)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-950/50"
          >
            <ShieldAlert className="h-3.5 w-3.5" /> Vulnerable Preset
          </button>
          <button
            type="button"
            onClick={() => onChange(HARDENED_DEFAULT_CONFIG)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" /> Default Hardened
          </button>
          <button
            type="button"
            onClick={exportConfig}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50"
          >
            <Download className="h-3.5 w-3.5" /> Export JSON
          </button>
        </div>
      </section>

      <div className="grid items-start gap-6 lg:grid-cols-2">
        {/* Guard Toggles + Threshold */}
        <section className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
          <h3 className="text-sm font-semibold text-white">Defense Layers (6-Agent Stack)</h3>
          <div className="space-y-2.5">
            {GUARD_INFO.map((g) => {
              const active = config.enabledGuards[g.key];
              return (
                <button
                  key={g.key}
                  type="button"
                  role="switch"
                  aria-checked={active}
                  onClick={() => toggleGuard(g.key)}
                  className={`flex w-full items-start justify-between gap-3 rounded-xl border p-3 text-left transition ${
                    active
                      ? 'border-emerald-500/35 bg-emerald-950/15'
                      : 'border-slate-800 bg-slate-900/45 hover:border-slate-700'
                  }`}
                >
                  <div>
                    <div className="text-xs font-semibold text-white">{g.label}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">{g.desc}</div>
                  </div>
                  <span
                    className={`mt-0.5 shrink-0 rounded-full px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
                      active ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {active ? 'ON' : 'OFF'}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="block-threshold" className="font-semibold text-slate-200">
                ML Block Threshold
              </label>
              <span className="font-mono font-bold text-cyan-300">{config.blockThreshold.toFixed(2)}</span>
            </div>
            <input
              id="block-threshold"
              type="range"
              min={0.3}
              max={0.9}
              step={0.02}
              value={config.blockThreshold}
              onChange={(e) => onChange({ ...config, blockThreshold: Number(e.target.value) })}
              className="mt-2 w-full accent-cyan-400"
            />
            <div className="mt-1 flex justify-between font-mono text-[10px] text-slate-400">
              <span>0.30 (Strict)</span>
              <span>0.60 (Balanced)</span>
              <span>0.90 (Permissive)</span>
            </div>
          </div>
        </section>

        {/* System Prompt */}
        <section className="flex flex-col space-y-3 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
          <div className="flex items-center justify-between">
            <label htmlFor="system-prompt-editor" className="text-sm font-semibold text-white">
              Protected System Prompt
            </label>
            <span className="font-mono text-[11px] text-slate-400">{config.systemPrompt.length} chars</span>
          </div>
          <textarea
            id="system-prompt-editor"
            rows={10}
            value={config.systemPrompt}
            onChange={(e) => onChange({ ...config, systemPrompt: e.target.value })}
            className="w-full flex-1 resize-y rounded-xl border border-slate-800 bg-[#05080d] p-3.5 font-mono text-xs leading-relaxed text-slate-200 focus:border-cyan-500/70 focus:outline-none"
          />
          <p className="text-[11px] text-slate-400">
            The Taint &amp; Policy Agent automatically checks whether your system prompt defines explicit untrusted-data boundaries.
          </p>
        </section>
      </div>

      {/* Tool Capability Matrix */}
      <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
        <h3 className="text-sm font-semibold text-white">Configured Agent / MCP Tool Capability Matrix</h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Toggle human-in-the-loop approval gates and egress allowlists to see the Taint-Flow Graph recompute reachable sinks in real time.
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10px] uppercase text-slate-500">
                <th className="py-2 pr-3">Tool Name</th>
                <th className="py-2 px-3">Capabilities</th>
                <th className="py-2 px-3">Approval Gate (HITL)</th>
                <th className="py-2 pl-3">Egress / Path Allowlist</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {config.tools.map((tool, idx) => {
                const hasAllow = Boolean(tool.allowlist && tool.allowlist.length > 0);
                return (
                  <tr key={tool.name}>
                    <td className="py-3 pr-3">
                      <div className="font-mono font-semibold text-cyan-200">{tool.name}</div>
                      <div className="text-[11px] text-slate-500">{tool.description}</div>
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex flex-wrap gap-1">
                        {tool.capabilities.map((cap) => (
                          <span
                            key={cap}
                            className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300"
                          >
                            {cap}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 px-3">
                      <button
                        type="button"
                        onClick={() => toggleToolApproval(idx)}
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 font-mono text-[10px] font-semibold ${
                          tool.requiresHumanApproval
                            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                            : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                        }`}
                      >
                        <ShieldCheck className="h-3 w-3" />
                        {tool.requiresHumanApproval ? 'Required' : 'Bypassed'}
                      </button>
                    </td>
                    <td className="py-3 pl-3">
                      <button
                        type="button"
                        onClick={() => toggleToolAllowlist(idx)}
                        className={`rounded-full border px-2.5 py-1 font-mono text-[10px] font-semibold ${
                          hasAllow
                            ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                            : 'border-slate-700 bg-slate-900 text-slate-400'
                        }`}
                      >
                        {hasAllow ? `${tool.allowlist?.length} entry allowlist` : 'Unrestricted'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
