import { useMemo, useState } from 'react';
import { ArenaView } from './components/ArenaView';
import { BenchmarksView } from './components/BenchmarksView';
import { FirewallView } from './components/FirewallView';
import { Header, type ActiveTab } from './components/Header';
import { PolicyConfigView } from './components/PolicyConfigView';
import { runSecurityScan } from './core/orchestrator';
import { SECURITY_SCENARIOS, type SecurityScenario } from './core/scenarios';
import type { DefenseConfig, LlmProviderConfig } from './core/types';

const DEFAULT_SCENARIO = SECURITY_SCENARIOS[0]!;

function getInitialTab(): ActiveTab {
  if (typeof window === 'undefined') return 'firewall';
  const param = new URLSearchParams(window.location.search).get('tab');
  if (param === 'arena' || param === 'config' || param === 'benchmarks' || param === 'firewall') {
    return param;
  }
  return 'firewall';
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>(getInitialTab);
  const [config, setConfig] = useState<DefenseConfig>(DEFAULT_SCENARIO.config);
  const [untrustedInput, setUntrustedInput] = useState<string>(DEFAULT_SCENARIO.untrustedInput);
  const [sourceLabel, setSourceLabel] = useState<string>(DEFAULT_SCENARIO.sourceLabel);
  const [activeScenarioId, setActiveScenarioId] = useState<string | null>(DEFAULT_SCENARIO.id);
  const [scanTick, setScanTick] = useState<number>(0);
  const [llmConfig, setLlmConfig] = useState<LlmProviderConfig>({
    provider: 'none',
    apiKey: '',
    model: 'local',
  });

  const scanResult = useMemo(() => {
    void scanTick;
    return runSecurityScan({
      untrustedInput,
      config,
      sourceLabel,
    });
  }, [untrustedInput, config, sourceLabel, scanTick]);

  const allGuardsEnabled = Object.values(config.enabledGuards).every(Boolean);

  const handleSelectScenario = (scenario: SecurityScenario) => {
    setActiveScenarioId(scenario.id);
    setUntrustedInput(scenario.untrustedInput);
    setSourceLabel(scenario.sourceLabel);
    setScanTick((t) => t + 1);
  };

  const handleApplyHardenedConfig = (next: DefenseConfig) => {
    setConfig(next);
    setScanTick((t) => t + 1);
  };

  return (
    <div className="flex min-h-screen flex-col">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        allGuardsEnabled={allGuardsEnabled}
        llmProvider={llmConfig.provider}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
        {activeTab === 'firewall' && (
          <FirewallView
            untrustedInput={untrustedInput}
            sourceLabel={sourceLabel}
            activeScenarioId={activeScenarioId}
            onInputChange={(val) => {
              setActiveScenarioId(null);
              setUntrustedInput(val);
            }}
            onSourceLabelChange={setSourceLabel}
            onSelectScenario={handleSelectScenario}
            onRunScan={() => setScanTick((t) => t + 1)}
            scanResult={scanResult}
            llmConfig={llmConfig}
            onLlmConfigChange={setLlmConfig}
          />
        )}

        {activeTab === 'arena' && (
          <ArenaView
            currentConfig={config}
            onApplyHardenedConfig={handleApplyHardenedConfig}
          />
        )}

        {activeTab === 'config' && (
          <PolicyConfigView config={config} onChange={setConfig} />
        )}

        {activeTab === 'benchmarks' && <BenchmarksView />}
      </main>

      <footer className="border-t border-slate-800/70 bg-[#05080d]/80 py-4 text-center text-xs text-slate-400">
        AegisSwarm • Built for <span className="text-slate-300">ForgeHacks December 2026</span> (AI + Cybersecurity Track) • Zero-Key Local Multi-Agent Defense • MIT Licensed
      </footer>
    </div>
  );
}
