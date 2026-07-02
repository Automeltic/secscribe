import * as acorn from 'acorn';
import { Finding, Pattern, Severity, Config } from '../types.js';
import { getAllPatterns } from '../patterns/registry.js';
import esquery from 'esquery';

export interface AnalyzeResult {
  findings: Finding[];
  analyzedFiles: number;
  errors: string[];
}

export class Analyzer {
  private patterns: Pattern[];

  constructor(config: Config) {
    this.patterns = [
      ...getAllPatterns(),
      ...((config.patterns || []).map(p => ({
        ...p,
        remediation: p.remediation || 'Review and fix the matched code according to your custom rule'
      })))
    ];
  }

  async analyze(files: Array<{ path: string; content: string }>): Promise<AnalyzeResult> {
    const findings: Finding[] = [];
    const errors: string[] = [];
    let analyzedFiles = 0;

    for (const file of files) {
      try {
        const fileFindings = this.analyzeFile(file.path, file.content);
        findings.push(...fileFindings);
        analyzedFiles++;
      } catch (error) {
        errors.push(`Error analyzing ${file.path}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    return { findings, analyzedFiles, errors };
  }

  private analyzeFile(filePath: string, content: string): Finding[] {
    const findings: Finding[] = [];

    try {
      const ast = acorn.parse(content, {
        sourceType: 'module',
        ecmaVersion: 'latest',
        locations: true,
        ranges: true
      });

      for (const pattern of this.patterns) {
        const matches = this.matchPattern(ast, pattern);
        for (const match of matches) {
          findings.push(this.createFinding(filePath, pattern, match, content));
        }
      }
    } catch (error) {
      console.warn(`Warning: Could not parse ${filePath}: ${error instanceof Error ? error.message : String(error)}`);
    }

    return findings;
  }

  private matchPattern(ast: acorn.Node, pattern: Pattern): acorn.Node[] {
    try {
      const matches = esquery.query(ast, pattern.query);
      return Array.isArray(matches) ? matches : [matches].filter(Boolean);
    } catch (error) {
      console.warn(`Warning: Pattern query error for ${pattern.id}: ${error instanceof Error ? error.message : String(error)}`);
      return [];
    }
  }

  private createFinding(
    filePath: string,
    pattern: Pattern,
    node: acorn.Node,
    content: string
  ): Finding {
    const location = node.loc || { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } };
    const range = 'range' in node ? (node as acorn.Node & { range: [number, number] }).range : undefined;

    const snippet = this.extractSnippet(content, range, location.start.line);

    return {
      id: `${pattern.id}-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      type: 'static',
      severity: pattern.severity,
      cweId: pattern.cweId,
      title: pattern.name,
      description: pattern.description,
      filePath,
      lineStart: location.start.line,
      lineEnd: location.end.line,
      snippet,
      remediation: pattern.remediation,
      createdAt: new Date().toISOString()
    };
  }

  private extractSnippet(content: string, _range: [number, number] | undefined, line: number): string {
    const lines = content.split('\n');
    const startLine = Math.max(0, line - 3);
    const endLine = Math.min(lines.length, line + 2);

    let snippet = '';
    for (let i = startLine; i < endLine; i++) {
      const lineNum = i + 1;
      const prefix = lineNum === line ? '>>> ' : '    ';
      snippet += `${prefix}${lineNum}: ${lines[i]}\n`;
    }

    return snippet.trim();
  }

  analyzeWithCustomRules(files: Array<{ path: string; content: string }>, customQuery: string): Finding[] {
    const findings: Finding[] = [];

    for (const file of files) {
      try {
        const ast = acorn.parse(file.content, {
          sourceType: 'module',
          ecmaVersion: 'latest',
          locations: true,
          ranges: true
        });

        const matches = esquery.query(ast, customQuery);
        const nodes = Array.isArray(matches) ? matches : [matches].filter(Boolean);

        for (const node of nodes) {
          const location = node.loc || { start: { line: 1, column: 0 }, end: { line: 1, column: 0 } };
          findings.push({
            id: `custom-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            type: 'static',
            severity: 'medium',
            cweId: 'CWE-000',
            title: 'Custom Pattern Match',
            description: 'A custom pattern rule was matched',
            filePath: file.path,
            lineStart: location.start.line,
            lineEnd: location.end.line,
            snippet: this.extractSnippet(file.content, 'range' in node ? (node as acorn.Node & { range: [number, number] }).range : undefined, location.start.line),
            remediation: 'Review and fix the matched code according to your custom rule',
            createdAt: new Date().toISOString()
          });
        }
      } catch (error) {
        console.warn(`Warning: Could not analyze ${file.path}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    return findings;
  }
}

export function classifySeverity(cweId: string): Severity {
  const severityMap: Record<string, Severity> = {
    'CWE-79': 'high',
    'CWE-89': 'critical',
    'CWE-78': 'critical',
    'CWE-95': 'high',
    'CWE-22': 'high',
    'CWE-502': 'critical',
    'CWE-798': 'critical',
    'CWE-327': 'high',
    'CWE-611': 'high',
    'CWE-338': 'medium',
    'CWE-352': 'medium',
    'CWE-918': 'high',
    'CWE-1321': 'high',
    'CWE-1333': 'medium'
  };

  return severityMap[cweId] || 'medium';
}

export function getSeverityScore(severity: Severity): number {
  const scores: Record<Severity, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1
  };
  return scores[severity];
}
