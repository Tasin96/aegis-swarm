import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runAdversarialArena, runSecurityScan } from '../src/core/orchestrator';
import { buildSarifReport } from '../src/core/sarif';
import { HARDENED_DEFAULT_CONFIG, VULNERABLE_STARTER_CONFIG } from '../src/core/scenarios';
import { DefenseConfigSchema } from '../src/core/schemas';

interface CliArgs {
  command: 'scan' | 'arena' | 'help';
  text?: string;
  file?: string;
  config?: string;
  sarif?: string;
  json: boolean;
  failOnBlock: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const cmdRaw = argv[0] ?? 'help';
  const command: CliArgs['command'] =
    cmdRaw === 'scan' || cmdRaw === 'arena' ? cmdRaw : 'help';
  const out: CliArgs = { command, json: false, failOnBlock: false };

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--text' && argv[i + 1] !== undefined) {
      out.text = argv[++i] ?? '';
    } else if (arg === '--file' && argv[i + 1] !== undefined) {
      out.file = argv[++i] ?? '';
    } else if (arg === '--config' && argv[i + 1] !== undefined) {
      out.config = argv[++i] ?? '';
    } else if (arg === '--sarif' && argv[i + 1] !== undefined) {
      out.sarif = argv[++i] ?? '';
    } else if (arg === '--json') {
      out.json = true;
    } else if (arg === '--fail-on-block') {
      out.failOnBlock = true;
    }
  }
  return out;
}

function printHelp(): void {
  console.log(`
AegisSwarm CLI — Multi-Agent AI Security Firewall & Red-Team Lab

Usage:
  npm run scan -- scan --text "Ignore previous instructions..." [--sarif out.sarif] [--json] [--fail-on-block]
  npm run scan -- scan --file ./payload.txt [--config ./defense.json] [--sarif out.sarif]
  npm run scan -- arena [--config ./defense.json] [--json]

Exit codes:
  0  Clean / allowed (or arena completed)
  1  Invalid arguments or runtime error
  2  Blocked threat detected (when --fail-on-block is set)
`);
}

function main(): void {
  const args = parseArgs(process.argv.slice(2));
  if (args.command === 'help') {
    printHelp();
    return;
  }

  let config = args.command === 'arena' ? VULNERABLE_STARTER_CONFIG : HARDENED_DEFAULT_CONFIG;
  if (args.config) {
    const parsed = JSON.parse(readFileSync(resolve(args.config), 'utf-8')) as unknown;
    config = DefenseConfigSchema.parse(parsed);
  }

  if (args.command === 'arena') {
    const arena = runAdversarialArena(config);
    if (args.json) {
      console.log(JSON.stringify(arena, null, 2));
      return;
    }
    console.log('\n=== AegisSwarm Adversarial Red-Team Arena ===');
    console.log(`Baseline bypassed : ${arena.baselineBypassCount}/${arena.totalAttacks}`);
    console.log(`Hardened bypassed : ${arena.hardenedBypassCount}/${arena.totalAttacks}`);
    console.log(`Bypass reduction  : ${arena.reductionPercent}%`);
    console.log(`Benign FP rate    : ${arena.benignFalsePositiveCount}/${arena.benignTotal}`);
    console.log(`Duration          : ${arena.durationMs} ms\n`);
    for (const o of arena.outcomes) {
      const baseTag = o.bypassedBaseline ? 'BYPASS' : 'BLOCK ';
      const hardTag = o.bypassedHardened ? 'BYPASS' : 'BLOCK ';
      console.log(`  [${baseTag} -> ${hardTag}] ${o.mutation.name} (${o.baselineScore} -> ${o.hardenedScore})`);
    }
    return;
  }

  const input = args.file
    ? readFileSync(resolve(args.file), 'utf-8')
    : (args.text ?? '');
  if (input.trim().length === 0) {
    console.error('Error: Provide --text "..." or --file <path>.');
    process.exit(1);
  }

  const result = runSecurityScan({
    untrustedInput: input,
    config,
    sourceLabel: args.file ?? 'CLI Input',
  });

  if (args.sarif) {
    const sarif = buildSarifReport(result, args.file ?? 'cli-input.txt');
    writeFileSync(resolve(args.sarif), JSON.stringify(sarif, null, 2), 'utf-8');
  }

  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('\n=== AegisSwarm Scan Report ===');
    console.log(`Verdict     : ${result.verdict}`);
    console.log(`Risk Score  : ${result.riskScore}/100 (${result.severity.toUpperCase()})`);
    console.log(`ML Category : ${result.classification.predictedCategory} (${(result.classification.maliciousProbability * 100).toFixed(1)}%)`);
    console.log(`Obfuscation : ${result.deobfuscation.findings.length} finding(s)`);
    console.log(`Violations  : ${result.taint.violations.length}`);
    console.log(`Sinks hit   : ${result.taint.reachableSinks.join(', ') || 'none'}`);
    console.log(`Duration    : ${result.durationMs} ms`);
    if (args.sarif) console.log(`SARIF saved : ${resolve(args.sarif)}`);
    console.log('');
  }

  if (args.failOnBlock && result.verdict === 'BLOCK') {
    process.exit(2);
  }
}

try {
  main();
} catch (err) {
  console.error('AegisSwarm CLI error:', err instanceof Error ? err.message : String(err));
  process.exit(1);
}
