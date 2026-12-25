import { Cpu, Flame, Lock, ShieldCheck, SlidersHorizontal, BarChart3 } from 'lucide-react';

export type ActiveTab = 'firewall' | 'arena' | 'config' | 'benchmarks';

interface HeaderProps {
  readonly activeTab: ActiveTab;
  readonly onTabChange: (tab: ActiveTab) => void;
  readonly allGuardsEnabled: boolean;
  readonly llmProvider: string;
}

const TABS: ReadonlyArray<{
  id: ActiveTab;
  label: string;
  shortLabel: string;
  icon: typeof ShieldCheck;
}> = [
  { id: 'firewall', label: 'Live Firewall', shortLabel: 'Firewall', icon: ShieldCheck },
  { id: 'arena', label: 'Red-Team Arena', shortLabel: 'Arena', icon: Flame },
  { id: 'config', label: 'Agent Policy', shortLabel: 'Policy', icon: SlidersHorizontal },
  { id: 'benchmarks', label: 'ML Benchmarks', shortLabel: 'Metrics', icon: BarChart3 },
];

export function Header({ activeTab, onTabChange, allGuardsEnabled, llmProvider }: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#06090f]/85 backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-2.5 sm:px-6 lg:flex-nowrap">
        <div className="flex items-center gap-3">
          <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/40 bg-gradient-to-br from-cyan-500/20 via-sky-500/10 to-emerald-500/20 shadow-[0_0_24px_rgba(6,182,212,0.22)]">
            <ShieldCheck className="h-5 w-5 text-cyan-300" aria-hidden="true" />
            <span
              className="absolute -right-0.5 -top-0.5 h-2.5 w-2.5 rounded-full border-2 border-[#06090f] bg-emerald-400"
              aria-hidden="true"
            />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-bold tracking-tight text-white sm:text-lg">
                Aegis<span className="text-cyan-400">Swarm</span>
              </h1>
              <span className="hidden rounded-full border border-slate-700/80 bg-slate-900/80 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-300 sm:inline-block">
                v1.0 • Multi-Agent SOC
              </span>
            </div>
            <p className="text-[11px] text-slate-400">
              AI Agent Firewall &amp; Adversarial Red-Team Lab
            </p>
          </div>
        </div>

        <nav
          aria-label="Primary workspace navigation"
          className="flex items-center gap-1 rounded-xl border border-slate-800/90 bg-slate-950/70 p-1"
        >
          {TABS.map(({ id, label, shortLabel, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => onTabChange(id)}
                aria-current={active ? 'page' : undefined}
                className={`flex items-center gap-1.5 whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 sm:px-3 ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.35)]'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5 sm:h-4 sm:w-4" aria-hidden="true" />
                <span className="hidden sm:inline">{label}</span>
                <span className="sm:hidden">{shortLabel}</span>
              </button>
            );
          })}
        </nav>

        <div className="hidden shrink-0 items-center gap-2 xl:flex">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
              allGuardsEnabled
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                : 'border-amber-500/35 bg-amber-500/10 text-amber-300'
            }`}
          >
            <Lock className="h-3 w-3" aria-hidden="true" />
            {allGuardsEnabled ? '6/6 Guards Active' : 'Reduced Protection'}
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-700/80 bg-slate-900/70 px-2.5 py-1 font-mono text-[11px] text-slate-300">
            <Cpu className="h-3 w-3 text-cyan-400" aria-hidden="true" />
            {llmProvider === 'none' ? 'Local Zero-Key AI' : `BYOK: ${llmProvider}`}
          </span>
        </div>
      </div>
    </header>
  );
}
