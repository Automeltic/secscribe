export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type FindingType = 'static' | 'dependency';

export interface Finding {
  id: string;
  type: FindingType;
  severity: Severity;
  cweId: string;
  title: string;
  description: string;
  filePath?: string;
  lineStart?: number;
  lineEnd?: number;
  snippet?: string;
  remediation: string;
  packageName?: string;
  packageVersion?: string;
  advisoryUrl?: string;
  createdAt: string;
}

export interface ScanResult {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  findings: Finding[];
  duration: number;
  projectPath: string;
  scannedAt: string;
}

export interface Config {
  excludePatterns: string[];
  severityThresholds: {
    critical: boolean;
    high: boolean;
    medium: boolean;
    low: boolean;
  };
  aiProvider?: 'openai' | 'ollama';
  aiApiKey?: string;
  aiModel?: string;
  ollamaUrl?: string;
  autoCommit: boolean;
  gitPush: boolean;
  ciMode: boolean;
  incremental: boolean;
  sarifOutput: boolean;
  patterns?: CustomPattern[];
}

export interface CustomPattern {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  cweId: string;
  query: string;
  remediation?: string;
}

export interface Project {
  id: number;
  rootPath: string;
  createdAt: string;
}

export interface Scan {
  id: number;
  projectId: number;
  startedAt: string;
  finishedAt?: string;
  durationMs?: number;
  totalFindings: number;
  status: 'running' | 'completed' | 'failed';
}

export interface CacheEntry {
  id: number;
  projectId: number;
  filePath: string;
  fileHash: string;
  lastScannedAt: string;
}

export interface Pattern {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  cweId: string;
  query: string;
  remediation: string;
}

export interface NpmAuditAdvisory {
  url: string;
  title: string;
  severity: string;
  cwe?: string[];
  module_name: string;
  patched_versions?: string;
  vulnerable_versions?: string;
  recommendation: string;
}

export interface NpmAuditResult {
  actions: Array<{
    action: string;
    resolves: Array<{ id: number; path: string }>;
  }>;
  advisories: Record<string, NpmAuditAdvisory>;
}
