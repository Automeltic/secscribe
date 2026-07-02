import { describe, it, expect } from 'vitest';
import { owaspPatterns, getPatternById, getPatternsBySeverity, getAllPatterns } from '../src/patterns/registry.js';

describe('Pattern Registry', () => {
  describe('owaspPatterns', () => {
    it('should have at least 10 patterns', () => {
      expect(owaspPatterns.length).toBeGreaterThanOrEqual(10);
    });

    it('should have valid severity levels', () => {
      const validSeverities = ['critical', 'high', 'medium', 'low'];
      for (const pattern of owaspPatterns) {
        expect(validSeverities).toContain(pattern.severity);
      }
    });

    it('should have valid CWE IDs', () => {
      for (const pattern of owaspPatterns) {
        expect(pattern.cweId).toMatch(/^CWE-\d+$/i);
      }
    });

    it('should have remediation guidance', () => {
      for (const pattern of owaspPatterns) {
        expect(pattern.remediation).toBeTruthy();
        expect(pattern.remediation.length).toBeGreaterThan(10);
      }
    });

    it('should have valid esquery patterns', () => {
      for (const pattern of owaspPatterns) {
        expect(pattern.query).toBeTruthy();
        expect(pattern.query.length).toBeGreaterThan(0);
      }
    });
  });

  describe('getPatternById', () => {
    it('should return pattern by ID', () => {
      const pattern = getPatternById('OWASP-001');
      expect(pattern).toBeDefined();
      expect(pattern?.name).toBe('Cross-Site Scripting (XSS)');
    });

    it('should return undefined for unknown ID', () => {
      const pattern = getPatternById('UNKNOWN');
      expect(pattern).toBeUndefined();
    });
  });

  describe('getPatternsBySeverity', () => {
    it('should return only critical patterns', () => {
      const criticalPatterns = getPatternsBySeverity('critical');
      for (const pattern of criticalPatterns) {
        expect(pattern.severity).toBe('critical');
      }
    });

    it('should return empty array for unknown severity', () => {
      const patterns = getPatternsBySeverity('invalid');
      expect(patterns).toEqual([]);
    });
  });

  describe('getAllPatterns', () => {
    it('should return all patterns as array', () => {
      const patterns = getAllPatterns();
      expect(patterns).toBeInstanceOf(Array);
      expect(patterns.length).toBe(owaspPatterns.length);
    });

    it('should return a copy, not the original', () => {
      const patterns1 = getAllPatterns();
      const patterns2 = getAllPatterns();
      expect(patterns1).not.toBe(patterns2);
      expect(patterns1).toEqual(patterns2);
    });
  });
});
