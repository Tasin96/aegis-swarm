import metricsData from '../../ml/metrics.json';
import { getModelMetadata } from '../core/classifier';
import { BarChart3, CheckCircle2, Cpu, Terminal } from 'lucide-react';

const CLASSES = [
  'benign',
  'prompt_injection',
  'data_exfiltration',
  'tool_hijack',
  'phishing_social',
  'obfuscated_attack',
] as const;

const SHORT_LABEL: Readonly<Record<(typeof CLASSES)[number], string>> = {
  benign: 'Benign',
  prompt_injection: 'Prompt Inj.',
  data_exfiltration: 'Exfiltration',
  tool_hijack: 'Tool Hijack',
  phishing_social: 'Phishing',
  obfuscated_attack: 'Obfuscated',
};

function pct(v: number): string {
  return `${(v * 100).toFixed(1)}%`;
}

export function BenchmarksView() {
  const meta = getModelMetadata();
  const aegis = metricsData.binary_aegisswarm;
  const base = metricsData.binary_naive_keyword_baseline;
  const mc = metricsData.multiclass;
  const ds = metricsData.dataset;

  const comparisons = [
    { label: 'Binary F1 Score', aegis: aegis.f1, base: base.f1 },
    { label: 'Precision', aegis: aegis.precision, base: base.precision },
    { label: 'Recall (Threat Catch)', aegis: aegis.recall, base: base.recall },
    { label: 'ROC-AUC', aegis: aegis.roc_auc, base: base.roc_auc },
    { label: 'Accuracy', aegis: aegis.accuracy, base: base.accuracy },
  ];

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-300">
              <BarChart3 className="h-3 w-3" /> Held-Out Evaluation Report (Zero Leakage)
            </span>
            <h2 className="mt-2 text-xl font-bold text-white">ML Classifier &amp; Baseline Benchmarks</h2>
            <p className="mt-1 max-w-2xl text-sm text-slate-400">
              Reproducible metrics generated directly by <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-xs text-cyan-300">python ml/train.py</code> on a stratified {ds.train_samples}/{ds.test_samples} split of {ds.total_samples} curated samples (including {ds.hard_negative_total} security-themed hard negatives).
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3 font-mono text-xs text-slate-300">
            <div>Model v{meta.version}</div>
            <div className="text-slate-400">Hash dim: {meta.hashDim} (FNV-1a • Sublinear TF)</div>
            <div className="text-slate-400">Engineered features: {meta.featureCount} (L-BFGS-B)</div>
          </div>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[
            { label: 'Held-Out Binary F1', value: pct(aegis.f1), sub: `vs ${pct(base.f1)} naive baseline`, tone: 'text-emerald-300' },
            { label: '5-Fold CV F1', value: pct(aegis.cv5_f1_mean), sub: `± ${(aegis.cv5_f1_std * 100).toFixed(1)}% std • AUC ${pct(aegis.cv5_auc_mean)}`, tone: 'text-cyan-300' },
            { label: 'Hard-Negative FPR', value: pct(aegis.hard_negative_fpr), sub: `${aegis.hard_negative_fp}/${ds.hard_negative_test} benign sec. queries`, tone: 'text-sky-300' },
            { label: '6-Class Macro-F1', value: pct(mc.macro_f1), sub: `Acc ${pct(mc.accuracy)} • CV5 ${pct(mc.cv5_acc_mean)}`, tone: 'text-violet-300' },
          ].map((kpi) => (
            <div key={kpi.label} className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-4">
              <div className="text-xs text-slate-400">{kpi.label}</div>
              <div className={`mt-1 font-mono text-2xl font-bold ${kpi.tone}`}>{kpi.value}</div>
              <div className="mt-0.5 text-[11px] text-slate-400">{kpi.sub}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Comparison Bars + Hard Negative Note */}
      <div className="grid gap-6 lg:grid-cols-5">
        <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5 lg:col-span-3">
          <h3 className="text-sm font-semibold text-white">AegisSwarm vs. Naive Keyword Blocklist</h3>
          <p className="mt-0.5 text-xs text-slate-400">Evaluated on the exact same {ds.test_samples} held-out test samples.</p>
          <div className="mt-5 space-y-4">
            {comparisons.map((row) => (
              <div key={row.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-200">{row.label}</span>
                  <span className="font-mono text-slate-300">
                    <span className="text-cyan-300">{pct(row.aegis)}</span>
                    <span className="mx-1.5 text-slate-600">vs</span>
                    <span className="text-slate-400">{pct(row.base)}</span>
                  </span>
                </div>
                <div className="space-y-1">
                  <div className="h-2.5 overflow-hidden rounded-full bg-slate-800/80">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400"
                      style={{ width: `${row.aegis * 100}%` }}
                    />
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-slate-800/60">
                    <div
                      className="h-full rounded-full bg-slate-500/80"
                      style={{ width: `${row.base * 100}%` }}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-4 flex flex-wrap gap-4 text-[11px] text-slate-300">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-4 rounded-full bg-gradient-to-r from-cyan-500 to-emerald-400" /> AegisSwarm Hybrid ML
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-4 rounded-full bg-slate-500" /> Naive Keyword Blocklist
            </span>
          </div>
        </section>

        <section className="space-y-4 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5 lg:col-span-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Per-Class Multi-Class Scores</h3>
            <p className="mt-0.5 text-xs text-slate-400">Joint 6-Class Softmax Cross-Entropy Ensemble (L-BFGS-B + L2).</p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                  <th className="py-2 pr-2">Class</th>
                  <th className="py-2 px-2">Prec</th>
                  <th className="py-2 px-2">Rec</th>
                  <th className="py-2 px-2">F1</th>
                  <th className="py-2 pl-2 text-right">N</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {CLASSES.map((cls) => {
                  const row = mc.per_class[cls];
                  return (
                    <tr key={cls} className="text-slate-300">
                      <td className="py-2 pr-2 font-sans font-medium text-slate-200">{SHORT_LABEL[cls]}</td>
                      <td className="py-2 px-2">{pct(row.precision)}</td>
                      <td className="py-2 px-2">{pct(row.recall)}</td>
                      <td className="py-2 px-2 font-semibold text-cyan-300">{pct(row.f1)}</td>
                      <td className="py-2 pl-2 text-right text-slate-500">{row.support}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3 text-xs text-slate-300">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
              Hard-Negative False Positive Rate
            </div>
            <p className="mt-1 text-slate-400">
              ML-only FPR on {ds.hard_negative_test} benign security-themed questions:{' '}
              <strong className="text-slate-200">{pct(aegis.hard_negative_fpr)}</strong> (
              {aegis.hard_negative_fp}/{ds.hard_negative_test}). When paired with the Taint &amp; Policy Agent’s educational framing check in the full pipeline, legitimate defensive queries are allowed smoothly.
            </p>
          </div>
        </section>
      </div>

      {/* Confusion Matrix */}
      <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">6×6 Confusion Matrix (Held-Out Test Split)</h3>
            <p className="mt-0.5 text-xs text-slate-400">Rows = actual label • Columns = predicted label</p>
          </div>
        </div>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[540px] border-separate border-spacing-1 text-center font-mono text-xs">
            <thead>
              <tr>
                <th className="p-2 text-left font-sans text-[10px] uppercase text-slate-500">Actual \ Pred</th>
                {CLASSES.map((pred) => (
                  <th key={pred} className="p-2 text-[10px] font-semibold uppercase text-slate-400">
                    {SHORT_LABEL[pred]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {CLASSES.map((actual) => {
                const row = mc.confusion_matrix[actual];
                return (
                  <tr key={actual}>
                    <th className="p-2 text-left font-sans text-xs font-medium text-slate-200">
                      {SHORT_LABEL[actual]}
                    </th>
                    {CLASSES.map((pred) => {
                      const val = row[pred];
                      const isDiag = actual === pred;
                      const style =
                        val === 0
                          ? 'bg-slate-900/50 text-slate-400'
                          : isDiag
                            ? 'bg-emerald-500/25 text-emerald-200 ring-1 ring-emerald-500/40 font-bold'
                            : 'bg-rose-500/20 text-rose-200 ring-1 ring-rose-500/35';
                      return (
                        <td key={pred} className={`rounded-lg p-2.5 ${style}`}>
                          {val}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Architecture Parity & Reproducibility */}
      <section className="grid gap-4 rounded-2xl border border-slate-800/90 bg-slate-950/60 p-5 md:grid-cols-2">
        <div className="space-y-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Cpu className="h-4 w-4 text-cyan-400" /> Zero Train/Serve Skew Guarantee
          </h3>
          <p className="text-xs leading-relaxed text-slate-400">
            Both <code className="font-mono text-slate-200">ml/train.py</code> and{' '}
            <code className="font-mono text-slate-200">src/core/classifier.ts</code> share identical
            FNV-1a 32-bit signed feature hashing (4,096 buckets), sublinear TF scaling, word unigrams/bigrams, character
            3-grams &amp; 4-grams, homoglyph folding, Base64 decoding, and 20 structural features — verified by automated Python↔TypeScript golden-vector parity tests.
          </p>
        </div>
        <div className="space-y-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Terminal className="h-4 w-4 text-emerald-400" /> Reproduce Locally
          </h3>
          <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-[#05080d] p-3 font-mono text-[11px] text-cyan-200">
{`python ml/train.py        # Retrain & update metrics.json
npm test                  # Run full Vitest security suite
npm run scan -- arena     # Run CLI Red-Team vs Blue-Team arena`}
          </pre>
        </div>
      </section>
    </div>
  );
}
