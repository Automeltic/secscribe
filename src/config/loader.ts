import { cosmiconfig } from 'cosmiconfig';
import { Config } from '../types.js';
import path from 'path';
import fs from 'fs';

const moduleName = 'secscribe';

const defaultConfig: Config = {
  excludePatterns: [
    'node_modules/**',
    'dist/**',
    'build/**',
    '.git/**',
    'coverage/**',
    '*.min.js',
    '*.bundle.js'
  ],
  severityThresholds: {
    critical: true,
    high: true,
    medium: true,
    low: true
  },
  aiProvider: 'openai',
  aiModel: 'gpt-4',
  ollamaUrl: 'http://localhost:11434',
  autoCommit: false,
  gitPush: false,
  ciMode: false,
  incremental: true,
  sarifOutput: false,
  patterns: []
};

export async function loadConfig(projectPath?: string): Promise<Config> {
  const explorer = cosmiconfig(moduleName, {
    searchPlaces: [
      'secscribrc',
      'secscribrc.json',
      'secscribrc.yaml',
      'secscribrc.yml',
      'secscribrc.js',
      'secscribrc.ts',
      'package.json'
    ]
  });

  let configPath: string | null = null;
  let loadedConfig: Partial<Config> = {};

  if (projectPath) {
    const possiblePaths = [
      path.join(projectPath, 'secscribrc'),
      path.join(projectPath, 'secscribrc.json'),
      path.join(projectPath, 'secscribrc.yaml'),
      path.join(projectPath, 'secscribrc.yml'),
      path.join(projectPath, 'secscribrc.js'),
      path.join(projectPath, 'secscribrc.ts'),
      path.join(projectPath, 'package.json')
    ];

    for (const p of possiblePaths) {
      if (fs.existsSync(p)) {
        configPath = p;
        break;
      }
    }
  }

  if (configPath) {
    const result = await explorer.load(configPath);
    if (result) {
      loadedConfig = result.config;
    }
  } else {
    const searchPath = projectPath || process.cwd();
    const result = await explorer.search(searchPath);
    if (result) {
      loadedConfig = result.config;
    }
  }

  if (loadedConfig.patterns && Array.isArray(loadedConfig.patterns)) {
    loadedConfig.patterns = loadedConfig.patterns.map(p => ({
      ...p,
      severity: p.severity || 'medium'
    }));
  }

  return {
    ...defaultConfig,
    ...loadedConfig
  };
}

export function getConfigFromEnv(): Partial<Config> {
  const envConfig: Partial<Config> = {};

  if (process.env.SECSCRIBE_AI_PROVIDER) {
    envConfig.aiProvider = process.env.SECSCRIBE_AI_PROVIDER as 'openai' | 'ollama';
  }
  if (process.env.SECSCRIBE_AI_API_KEY) {
    envConfig.aiApiKey = process.env.SECSCRIBE_AI_API_KEY;
  }
  if (process.env.SECSCRIBE_AI_MODEL) {
    envConfig.aiModel = process.env.SECSCRIBE_AI_MODEL;
  }
  if (process.env.SECSCRIBE_OLLAMA_URL) {
    envConfig.ollamaUrl = process.env.SECSCRIBE_OLLAMA_URL;
  }
  if (process.env.SECSCRIBE_INCREMENTAL === 'true') {
    envConfig.incremental = true;
  }
  if (process.env.SECSCRIBE_CI_MODE === 'true') {
    envConfig.ciMode = true;
  }

  return envConfig;
}

export function mergeConfigs(...configs: Partial<Config>[]): Config {
  let result: Config = { ...defaultConfig };

  for (const config of configs) {
    result = {
      ...result,
      ...config,
      excludePatterns: config.excludePatterns
        ? [...result.excludePatterns, ...config.excludePatterns]
        : result.excludePatterns,
      severityThresholds: config.severityThresholds
        ? { ...result.severityThresholds, ...config.severityThresholds }
        : result.severityThresholds,
      patterns: config.patterns
        ? [...(result.patterns || []), ...config.patterns]
        : result.patterns
    };
  }

  return result;
}
