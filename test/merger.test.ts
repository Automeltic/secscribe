import { describe, it, expect } from 'vitest';
import {
  mergeFindings,
  countBySeverity,
  groupByFile,
  groupByPackage,
  createScanResult,
  filterFindingsByThreshold,
  deduplicateFindings
} from '../src/merger/merger.js';
import { Finding } from '../src/types.js';

describe('Merger', () => {
  const mockFindings: Finding[] = [
    {
      id: '1',
      type: 'static',
      severity: 'critical',
      cweId: 'CWE-79',
      title: 'XSS Vulnerability',
      description: 'Cross-site scripting',
      filePath: '/src/xss.js',
      lineStart: 10,
      lineEnd: 10,
      snippet: 'element.innerHTML = userInput',
      remediation: 'Use DOMPurify',
      createdAt: new Date().toISOString()
    },
    {
      id: '2',
      type: 'static',
      severity: 'high',
      cweId: 'CWE-89',
      title: 'SQL Injection',
      description: 'SQL injection vulnerability',
      filePath: '/src/sqli.js',
      lineStart: 20,
      lineEnd: 20,
      snippet: 'db.query("SELECT * FROM users WHERE id = " + userId)',
      remediation: 'Use parameterized queries',
      createdAt: new Date().toISOString()
    },
    {
      id: '3',
      type: 'dependency',
      severity: 'high',
      cweId: 'CWE-1321',
      title: 'Prototype Pollution',
      description: 'Vulnerable lodash version',
      filePath: undefined,
      snippet: undefined,
      remediation: 'Update lodash',
      packageName: 'lodash',
      packageVersion: '4.17.19',
      advisoryUrl: 'https://www.npmjs.com/advisories/1673',
      createdAt: new Date().toISOString()
    },
    {
      id: '4',
      type: 'static',
      severity: 'medium',
      cweId: 'CWE-338',
      title: 'Weak Randomness',
      description: 'Math.random used',
      filePath: '/src/random.js',
      lineStart: 5,
      lineEnd: 5,
      snippet: 'const id = Math.random()',
      remediation: 'Use crypto.randomBytes',
      createdAt: new Date().toISOString()
    }
  ];

  describe('mergeFindings', () => {
    it('should merge static and dependency findings', () => {
      const staticFindings = mockFindings.filter(f => f.type === 'static');
      const depFindings = mockFindings.filter(f => f.type === 'dependency');

      const merged = mergeFindings(staticFindings, depFindings);

      expect(merged.length).toBe(staticFindings.length + depFindings.length);
    });

    it('should remove duplicates by default', () => {
      const duplicate: Finding = {
        ...mockFindings[0],
        id: 'duplicate'
      };

      const merged = mergeFindings([mockFindings[0], duplicate], []);

      expect(merged.length).toBe(1);
    });

    it('should sort by severity by default', () => {
      const merged = mergeFindings(mockFindings, []);

      expect(merged[0].severity).toBe('critical');
      expect(merged[merged.length - 1].severity).toBe('medium');
    });

    it('should filter by severity when specified', () => {
      const merged = mergeFindings(mockFindings, [], {
        filterSeverities: ['critical', 'high']
      });

      for (const finding of merged) {
        expect(['critical', 'high']).toContain(finding.severity);
      }
    });

    it('should filter by type when specified', () => {
      const merged = mergeFindings(mockFindings, [], {
        filterTypes: ['dependency']
      });

      expect(merged.every(f => f.type === 'dependency')).toBe(true);
    });
  });

  describe('countBySeverity', () => {
    it('should count findings by severity', () => {
      const counts = countBySeverity(mockFindings);

      expect(counts.critical).toBe(1);
      expect(counts.high).toBe(2);
      expect(counts.medium).toBe(1);
      expect(counts.low).toBe(0);
    });

    it('should handle empty array', () => {
      const counts = countBySeverity([]);

      expect(counts.critical).toBe(0);
      expect(counts.high).toBe(0);
      expect(counts.medium).toBe(0);
      expect(counts.low).toBe(0);
    });
  });

  describe('groupByFile', () => {
    it('should group findings by file path', () => {
      const grouped = groupByFile(mockFindings);

      expect(grouped.has('/src/xss.js')).toBe(true);
      expect(grouped.has('/src/sqli.js')).toBe(true);
      expect(grouped.has('/src/random.js')).toBe(true);
      expect(grouped.get('/src/xss.js')?.length).toBe(1);
    });

    it('should group dependency findings under "unknown"', () => {
      const grouped = groupByFile(mockFindings.filter(f => f.type === 'dependency'));

      expect(grouped.has('unknown')).toBe(true);
    });
  });

  describe('groupByPackage', () => {
    it('should group findings by package name', () => {
      const grouped = groupByPackage(mockFindings);

      expect(grouped.has('lodash')).toBe(true);
      expect(grouped.get('lodash')?.length).toBe(1);
    });

    it('should only include dependency findings', () => {
      const grouped = groupByPackage(mockFindings);

      expect(grouped.size).toBe(1);
    });
  });

  describe('createScanResult', () => {
    it('should create a valid scan result', () => {
      const result = createScanResult(mockFindings, 1500, '/test/project');

      expect(result.total).toBe(4);
      expect(result.critical).toBe(1);
      expect(result.high).toBe(2);
      expect(result.medium).toBe(1);
      expect(result.low).toBe(0);
      expect(result.duration).toBe(1500);
      expect(result.projectPath).toBe('/test/project');
      expect(result.scannedAt).toBeTruthy();
    });
  });

  describe('filterFindingsByThreshold', () => {
    it('should filter findings at or above threshold', () => {
      const filtered = filterFindingsByThreshold(mockFindings, 'high');

      expect(filtered.every(f => f.severity === 'critical' || f.severity === 'high')).toBe(true);
      expect(filtered.length).toBe(3);
    });

    it('should include all findings when threshold is low', () => {
      const filtered = filterFindingsByThreshold(mockFindings, 'low');

      expect(filtered.length).toBe(mockFindings.length);
    });
  });

  describe('deduplicateFindings', () => {
    it('should remove duplicate findings', () => {
      const duplicate1: Finding = { ...mockFindings[0], id: 'dup1' };
      const duplicate2: Finding = { ...mockFindings[0], id: 'dup2' };

      const deduplicated = deduplicateFindings([duplicate1, duplicate2, mockFindings[1]]);

      expect(deduplicated.length).toBe(2);
    });
  });
});
