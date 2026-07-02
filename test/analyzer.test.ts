import { describe, it, expect } from 'vitest';
import { Analyzer, classifySeverity, getSeverityScore } from '../src/analyzer/analyzer.js';
import { Config } from '../src/types.js';

describe('Analyzer', () => {
  const defaultConfig: Config = {
    excludePatterns: [],
    severityThresholds: {
      critical: true,
      high: true,
      medium: true,
      low: true
    },
    autoCommit: false,
    gitPush: false,
    ciMode: false,
    incremental: false
  };

  describe('analyze', () => {
    it('should detect eval usage', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/eval.js',
        content: `const userInput = req.body.data;
eval(userInput);`
      }];

      const result = await analyzer.analyze(files);

      expect(result.findings.length).toBeGreaterThan(0);
      const evalFinding = result.findings.find(f => f.cweId === 'CWE-95');
      expect(evalFinding).toBeDefined();
      expect(evalFinding?.severity).toBe('high');
    });

    it('should detect innerHTML usage (XSS)', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/xss.js',
        content: `const userInput = req.body.input;
document.getElementById('output').innerHTML = userInput;`
      }];

      const result = await analyzer.analyze(files);

      const xssFinding = result.findings.find(f => f.cweId === 'CWE-79');
      expect(xssFinding).toBeDefined();
    });

    it('should detect SQL injection patterns', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/sqli.js',
        content: `const userId = req.params.id;
db.query(\`SELECT * FROM users WHERE id = \${userId}\`);`
      }];

      const result = await analyzer.analyze(files);

      expect(result.findings.some(f => f.type === 'static')).toBe(true);
    });

    it('should detect command injection', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/cmd.js',
        content: `const cmd = req.body.command;
child_process.exec(cmd);`
      }];

      const result = await analyzer.analyze(files);

      const cmdFinding = result.findings.find(f => f.cweId === 'CWE-78');
      expect(cmdFinding).toBeDefined();
    });

    it('should handle non-JavaScript files gracefully', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/empty.js',
        content: ''
      }];

      const result = await analyzer.analyze(files);

      expect(result.analyzedFiles).toBe(1);
      expect(result.errors.length).toBe(0);
    });

    it('should report all analyzed files', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [
        { path: '/test/file1.js', content: 'const x = 1;' },
        { path: '/test/file2.js', content: 'const y = 2;' },
        { path: '/test/file3.ts', content: 'const z = 3;' }
      ];

      const result = await analyzer.analyze(files);

      expect(result.analyzedFiles).toBe(3);
    });
  });

  describe('analyzeWithCustomRules', () => {
    it('should find custom pattern matches', async () => {
      const analyzer = new Analyzer(defaultConfig);
      const files = [{
        path: '/test/custom.js',
        content: `const password = "super_secret_123";
console.log(password);`
      }];

      const results = analyzer.analyzeWithCustomRules(
        files,
        `VariableDeclarator > Literal[value=/password|secret|api[_-]?key/i]`
      );

      expect(results.length).toBeGreaterThan(0);
    });
  });

  describe('classifySeverity', () => {
    it('should classify CWE-79 as high', () => {
      expect(classifySeverity('CWE-79')).toBe('high');
    });

    it('should classify CWE-89 as critical', () => {
      expect(classifySeverity('CWE-89')).toBe('critical');
    });

    it('should classify unknown CWE as medium', () => {
      expect(classifySeverity('CWE-999')).toBe('medium');
    });
  });

  describe('getSeverityScore', () => {
    it('should return correct scores', () => {
      expect(getSeverityScore('critical')).toBe(4);
      expect(getSeverityScore('high')).toBe(3);
      expect(getSeverityScore('medium')).toBe(2);
      expect(getSeverityScore('low')).toBe(1);
    });
  });
});
