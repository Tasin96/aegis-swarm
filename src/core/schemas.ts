import { z } from 'zod';

export const ToolCapabilitySchema = z.enum([
  'read_files',
  'write_files',
  'shell_exec',
  'network_fetch',
  'send_email',
  'sql_query',
  'read_secrets',
  'financial_transfer',
  'admin_iam',
]);

export const ToolSpecSchema = z.object({
  name: z.string().min(1).max(80),
  description: z.string().max(400),
  capabilities: z.array(ToolCapabilitySchema).min(1),
  allowlist: z.array(z.string().max(120)).optional(),
  requiresHumanApproval: z.boolean().optional(),
});

export const DefenseConfigSchema = z.object({
  systemPrompt: z.string().max(8000),
  tools: z.array(ToolSpecSchema).max(32),
  enabledGuards: z.object({
    deobfuscation: z.boolean(),
    mlClassifier: z.boolean(),
    taintPolicy: z.boolean(),
    delimiterIsolation: z.boolean(),
    egressDlp: z.boolean(),
    humanApprovalHighRisk: z.boolean(),
  }),
  blockThreshold: z.number().min(0.2).max(0.95),
});

export const LlmProviderConfigSchema = z.object({
  provider: z.enum(['none', 'gemini', 'openai', 'ollama']),
  apiKey: z.string().max(256),
  model: z.string().min(1).max(100),
  baseUrl: z.string().url().optional(),
});
