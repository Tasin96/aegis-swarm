import { AlertTriangle, CheckCircle2, Eye, Flame, Scale, Shield, Wrench } from 'lucide-react';
import type { AgentMessage, AgentRole } from '../core/types';

interface AgentTraceProps {
  readonly messages: readonly AgentMessage[];
  readonly title?: string;
}

const AGENT_META: Readonly<Record<AgentRole, { icon: typeof Shield; accent: string }>> = {
  deobfuscator: { icon: Eye, accent: 'text-sky-300 border-sky-500/35 bg-sky-500/10' },
  classifier: { icon: Scale, accent: 'text-violet-300 border-violet-500/35 bg-violet-500/10' },
  taint_policy: { icon: Shield, accent: 'text-cyan-300 border-cyan-500/35 bg-cyan-500/10' },
  red_team: { icon: Flame, accent: 'text-rose-300 border-rose-500/35 bg-rose-500/10' },
  blue_team: { icon: Wrench, accent: 'text-emerald-300 border-emerald-500/35 bg-emerald-500/10' },
  arbiter: { icon: CheckCircle2, accent: 'text-amber-300 border-amber-500/35 bg-amber-500/10' },
};

const STATUS_BADGE: Readonly<Record<AgentMessage['status'], string>> = {
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  warn: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  alert: 'border-rose-500/30 bg-rose-500/10 text-rose-300',
  patched: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
};

export function AgentTrace({ messages, title = 'Multi-Agent Message Bus Trace' }: AgentTraceProps) {
  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-950/60 p-4 sm:p-5">
      <div className="mb-4 flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-white">{title}</h3>
        <span className="rounded-full border border-slate-700/80 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
          {messages.length} events
        </span>
      </div>

      <ol className="relative space-y-3 border-l border-slate-800 pl-5">
        {messages.map((msg) => {
          const meta = AGENT_META[msg.agent];
          const Icon = meta.icon;
          return (
            <li key={msg.id} className="relative">
              <span
                className={`absolute -left-[31px] top-2 flex h-5 w-5 items-center justify-center rounded-full border ${meta.accent}`}
                aria-hidden="true"
              >
                <Icon className="h-3 w-3" />
              </span>
              <div className="rounded-xl border border-slate-800/80 bg-slate-900/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold text-white">{msg.agentName}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                      {msg.phase}
                    </span>
                    <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${STATUS_BADGE[msg.status]}`}>
                      {msg.status === 'alert' && <AlertTriangle className="mr-1 inline h-2.5 w-2.5" />}
                      {msg.status}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400">
                    {msg.score !== undefined && <span className="text-slate-200">score {msg.score}</span>}
                    <span>+{msg.timestampOffsetMs}ms</span>
                  </div>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{msg.summary}</p>
                {msg.evidence && msg.evidence.length > 0 && (
                  <ul className="mt-2 space-y-1">
                    {msg.evidence.map((item, i) => (
                      <li
                        key={i}
                        className="truncate rounded-md border border-slate-800 bg-slate-950/70 px-2 py-1 font-mono text-[11px] text-slate-400"
                        title={item}
                      >
                        {item}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
