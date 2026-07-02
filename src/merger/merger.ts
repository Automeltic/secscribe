import { Finding, Severity, ScanResult } from '../types.js';

export interface MergeOptions {
  removeDuplicates: boolean;
  sortBy: 'severity' | 'file' | 'line' | 'type';
  filterSeverities?: Severity[];
  filterTypes?: ('static' | 'dependency')[];
}

const defaultOptions: MergeOptions = {
  removeDuplicates: true,
  sortBy: 'severity'
};

export function mergeFindings(
  staticFindings: Finding[],
  dependencyFindings: Finding[],
  options: Partial<MergeOptions> = {}
): Finding[] {
  const opts = { ...defaultOptions, ...options };

  let merged: Finding[] = [...staticFindings, ...dependencyFindings];

  if (opts.removeDuplicates) {
    merged = removeDuplicates(merged);
  }

  if (opts.filterSeverities && opts.filterSeverities.length > 0) {
    merged = merged.filter(f => opts.filterSeverities!.includes(f.severity));
  }

  if (opts.filterTypes && opts.filterTypes.length > 0) {
    merged = merged.filter(f => opts.filterTypes!.includes(f.type));
  }

  merged = sortFindings(merged, opts.sortBy);

  return merged;
}

function removeDuplicates(findings: Finding[]): Finding[] {
  const seen = new Map<string, Finding>();

  for (const finding of findings) {
    const key = generateFindingKey(finding);
    if (!seen.has(key)) {
      seen.set(key, finding);
    }
  }

  return Array.from(seen.values());
}

function generateFindingKey(finding: Finding): string {
  const filePath = finding.filePath || '';
  const line = finding.lineStart || 0;
  const cwe = finding.cweId || '';
  const type = finding.type || '';
  const title = finding.title || '';

  return `${type}:${cwe}:${filePath}:${line}:${title}`;
}

function sortFindings(findings: Finding[], sortBy: 'severity' | 'file' | 'line' | 'type'): Finding[] {
  const severityOrder: Record<Severity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1
  };

  switch (sortBy) {
    case 'severity':
      return findings.sort((a, b) => {
        const severityDiff = severityOrder[b.severity] - severityOrder[a.severity];
        if (severityDiff !== 0) return severityDiff;
        return a.title.localeCompare(b.title);
      });

    case 'file':
      return findings.sort((a, b) => {
        const fileDiff = (a.filePath || '').localeCompare(b.filePath || '');
        if (fileDiff !== 0) return fileDiff;
        return (a.lineStart || 0) - (b.lineStart || 0);
      });

    case 'line':
      return findings.sort((a, b) => {
        const fileDiff = (a.filePath || '').localeCompare(b.filePath || '');
        if (fileDiff !== 0) return fileDiff;
        return (a.lineStart || 0) - (b.lineStart || 0);
      });

    case 'type':
      return findings.sort((a, b) => {
        const typeOrder: Record<string, number> = { static: 1, dependency: 2 };
        const typeDiff = typeOrder[a.type] - typeOrder[b.type];
        if (typeDiff !== 0) return typeDiff;
        return severityOrder[b.severity] - severityOrder[a.severity];
      });

    default:
      return findings;
  }
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0
  };

  for (const finding of findings) {
    counts[finding.severity]++;
  }

  return counts;
}

export function groupByFile(findings: Finding[]): Map<string, Finding[]> {
  const grouped = new Map<string, Finding[]>();

  for (const finding of findings) {
    const key = finding.filePath || 'unknown';
    if (!grouped.has(key)) {
      grouped.set(key, []);
    }
    grouped.get(key)!.push(finding);
  }

  return grouped;
}

export function groupByPackage(findings: Finding[]): Map<string, Finding[]> {
  const grouped = new Map<string, Finding[]>();

  for (const finding of findings) {
    if (finding.type === 'dependency') {
      const key = finding.packageName || 'unknown';
      if (!grouped.has(key)) {
        grouped.set(key, []);
      }
      grouped.get(key)!.push(finding);
    }
  }

  return grouped;
}

export function createScanResult(
  findings: Finding[],
  duration: number,
  projectPath: string
): ScanResult {
  const counts = countBySeverity(findings);

  return {
    total: findings.length,
    critical: counts.critical,
    high: counts.high,
    medium: counts.medium,
    low: counts.low,
    findings,
    duration,
    projectPath,
    scannedAt: new Date().toISOString()
  };
}

export function filterFindingsByThreshold(
  findings: Finding[],
  threshold: Severity
): Finding[] {
  const severityOrder: Record<Severity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1
  };

  const thresholdValue = severityOrder[threshold];

  return findings.filter(f => severityOrder[f.severity] >= thresholdValue);
}

export function deduplicateFindings(originalFindings: Finding[]): Finding[] {
  return removeDuplicates(originalFindings);
}
