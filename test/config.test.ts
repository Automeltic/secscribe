import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { loadConfig, mergeConfigs, getConfigFromEnv } from '../src/config/loader.js';
import fs from 'fs';
import path from 'path';

describe('Config Loader', () => {
  const testDir = '/tmp/secscribe-test';
  const testConfigPath = path.join(testDir, 'secscribrc.json');

  beforeEach(() => {
    if (!fs.existsSync(testDir)) {
      fs.mkdirSync(testDir, { recursive: true });
    }
  });

  afterEach(() => {
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe('loadConfig', () => {
    it('should return default config when no config file exists', async () => {
      const config = await loadConfig('/nonexistent');

      expect(config.excludePatterns).toBeDefined();
      expect(Array.isArray(config.excludePatterns)).toBe(true);
      expect(config.severityThresholds).toBeDefined();
    });

    it('should load config from secscribrc.json', async () => {
      fs.writeFileSync(testConfigPath, JSON.stringify({
        excludePatterns: ['custom/**'],
        aiModel: 'gpt-3.5-turbo'
      }), 'utf-8');

      const config = await loadConfig(testDir);

      expect(config.excludePatterns).toContain('custom/**');
      expect(config.aiModel).toBe('gpt-3.5-turbo');
    });

    it('should handle secscribrc.js config', async () => {
      const jsConfigPath = path.join(testDir, 'secscribrc.js');
      fs.writeFileSync(jsConfigPath, `
        module.exports = {
          excludePatterns: ['js-custom/**'],
          aiProvider: 'ollama'
        };
      `, 'utf-8');

      const config = await loadConfig(testDir);

      expect(config.excludePatterns).toContain('js-custom/**');
      expect(config.aiProvider).toBe('ollama');
    });

    it('should merge custom patterns correctly', async () => {
      const configWithPatterns = {
        patterns: [
          {
            id: 'CUSTOM-001',
            name: 'Custom Pattern',
            description: 'A custom detection rule',
            severity: 'high',
            cweId: 'CWE-001',
            query: 'CallExpression[callee.name="dangerous"]'
          }
        ]
      };

      fs.writeFileSync(testConfigPath, JSON.stringify(configWithPatterns), 'utf-8');

      const config = await loadConfig(testDir);

      expect(config.patterns).toBeDefined();
      expect(config.patterns!.length).toBeGreaterThan(0);
    });
  });

  describe('getConfigFromEnv', () => {
    it('should read AI provider from env', () => {
      process.env.SECSCRIBE_AI_PROVIDER = 'ollama';
      process.env.SECSCRIBE_AI_API_KEY = 'test-key';
      process.env.SECSCRIBE_AI_MODEL = 'llama2';
      process.env.SECSCRIBE_OLLAMA_URL = 'http://localhost:11434';
      process.env.SECSCRIBE_INCREMENTAL = 'true';
      process.env.SECSCRIBE_CI_MODE = 'true';

      const envConfig = getConfigFromEnv();

      expect(envConfig.aiProvider).toBe('ollama');
      expect(envConfig.aiApiKey).toBe('test-key');
      expect(envConfig.aiModel).toBe('llama2');
      expect(envConfig.ollamaUrl).toBe('http://localhost:11434');
      expect(envConfig.incremental).toBe(true);
      expect(envConfig.ciMode).toBe(true);

      delete process.env.SECSCRIBE_AI_PROVIDER;
      delete process.env.SECSCRIBE_AI_API_KEY;
      delete process.env.SECSCRIBE_AI_MODEL;
      delete process.env.SECSCRIBE_OLLAMA_URL;
      delete process.env.SECSCRIBE_INCREMENTAL;
      delete process.env.SECSCRIBE_CI_MODE;
    });

    it('should return empty object when no env vars set', () => {
      delete process.env.SECSCRIBE_AI_PROVIDER;
      delete process.env.SECSCRIBE_AI_API_KEY;

      const envConfig = getConfigFromEnv();

      expect(Object.keys(envConfig).length).toBe(0);
    });
  });

  describe('mergeConfigs', () => {
    it('should merge multiple configs', () => {
      const config1 = {
        excludePatterns: ['a/**'],
        severityThresholds: { critical: true, high: false, medium: true, low: true }
      };

      const config2 = {
        excludePatterns: ['b/**'],
        aiProvider: 'ollama' as const
      };

      const merged = mergeConfigs(config1, config2);

      expect(merged.excludePatterns).toContain('a/**');
      expect(merged.excludePatterns).toContain('b/**');
      expect(merged.severityThresholds.critical).toBe(true);
      expect(merged.severityThresholds.high).toBe(false);
      expect(merged.aiProvider).toBe('ollama');
    });

    it('should merge patterns arrays', () => {
      const config1 = {
        patterns: [{ id: 'P1', name: 'Pattern 1', description: '', severity: 'high' as const, cweId: 'CWE-1', query: '', remediation: '' }]
      };

      const config2 = {
        patterns: [{ id: 'P2', name: 'Pattern 2', description: '', severity: 'medium' as const, cweId: 'CWE-2', query: '', remediation: '' }]
      };

      const merged = mergeConfigs(config1, config2);

      expect(merged.patterns).toHaveLength(2);
    });

    it('should prefer later values in merge', () => {
      const config1 = { aiModel: 'gpt-4' };
      const config2 = { aiModel: 'gpt-3.5-turbo' };

      const merged = mergeConfigs(config1, config2);

      expect(merged.aiModel).toBe('gpt-3.5-turbo');
    });
  });
});
