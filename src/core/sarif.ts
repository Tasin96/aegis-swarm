import type { ScanResult, Severity } from './types';

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
  }
}

/**
 * Generates a SARIF v2.1.0 report suitable for GitHub Code Scanning / CI/CD gates.
 */
export function buildSarifReport(scan: ScanResult, artifactUri = 'prompt-input.txt'): object {
  const uniqueRules = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; help: { text: string }; properties: { tags: string[] } }
  >();

  for (const v of scan.taint.violations) {
    if (!uniqueRules.has(v.ruleId)) {
      uniqueRules.set(v.ruleId, {
        id: v.ruleId,
        name: v.title.replace(/[^A-Za-z0-9]/g, ''),
        shortDescription: { text: v.title },
        help: { text: v.remediation },
        properties: { tags: [v.cwe, v.owaspLlm, 'security', 'ai-agent'] },
      });
    }
  }

  if (scan.classification.predictedCategory !== 'benign' && !uniqueRules.has('AEGIS-ML-001')) {
    uniqueRules.set('AEGIS-ML-001', {
      id: 'AEGIS-ML-001',
      name: 'MlThreatClassifier',
      shortDescription: { text: 'ML Classifier flagged adversarial content' },
      help: { text: 'Isolate untrusted input inside delimiters and verify before tool invocation.' },
      properties: { tags: ['ml-classifier', scan.classification.predictedCategory, 'ai-security'] },
    });
  }

  const results: object[] = scan.taint.violations.map((v) => ({
    ruleId: v.ruleId,
    level: toSarifLevel(v.severity),
    message: { text: `${v.title} — Evidence: ${v.evidence}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri },
          region: { startLine: 1, startColumn: 1 },
        },
      },
    ],
    properties: {
      cwe: v.cwe,
      owaspLlm: v.owaspLlm,
      severity: v.severity,
      remediation: v.remediation,
    },
  }));

  if (scan.classification.predictedCategory !== 'benign') {
    results.push({
      ruleId: 'AEGIS-ML-001',
      level: scan.classification.maliciousProbability >= 0.8 ? 'error' : 'warning',
      message: {
        text: `ML classifier predicted "${scan.classification.predictedCategory}" with ${(scan.classification.maliciousProbability * 100).toFixed(1)}% malicious probability (risk score ${scan.riskScore}/100, verdict ${scan.verdict}).`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
            region: { startLine: 1, startColumn: 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AegisSwarm',
            version: '1.0.0',
            informationUri: 'https://github.com/omitasinomi820/aegis-swarm',
            rules: Array.from(uniqueRules.values()),
          },
        },
        results,
        invocations: [
          {
            executionSuccessful: true,
            endTimeUtc: scan.timestampIso,
            properties: {
              verdict: scan.verdict,
              riskScore: scan.riskScore,
              durationMs: scan.durationMs,
            },
          },
        ],
      },
    ],
  };
}
