import fs from 'fs';
import path from 'path';
import { Config } from '../types.js';

export interface FileInfo {
  path: string;
  content: string;
  size: number;
}

export async function walkDirectory(
  dirPath: string,
  config: Config
): Promise<FileInfo[]> {
  const files: FileInfo[] = [];

  const ignorePatterns = buildIgnorePatterns(dirPath, config);

  async function walk(currentPath: string): Promise<void> {
    if (!fs.existsSync(currentPath) || !fs.statSync(currentPath).isDirectory()) {
      return;
    }

    const entries = fs.readdirSync(currentPath, { withFileTypes: true });

    for (const entry of entries) {
      const fullPath = path.join(currentPath, entry.name);
      const relativePath = path.relative(dirPath, fullPath);

      if (shouldIgnore(relativePath, ignorePatterns)) {
        continue;
      }

      if (entry.isDirectory()) {
        await walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (isSourceFile(ext)) {
          const content = fs.readFileSync(fullPath, 'utf-8');
          const stats = fs.statSync(fullPath);
          files.push({
            path: fullPath,
            content,
            size: stats.size
          });
        }
      }
    }
  }

  await walk(dirPath);
  return files;
}

function buildIgnorePatterns(dirPath: string, config: Config): string[] {
  const patterns: string[] = [];

  const gitignorePath = path.join(dirPath, '.gitignore');
  if (fs.existsSync(gitignorePath)) {
    const gitignoreContent = fs.readFileSync(gitignorePath, 'utf-8');
    patterns.push(...gitignoreContent.split('\n').filter(l => l.trim() && !l.startsWith('#')));
  }

  const commonIgnorePatterns = [
    'node_modules',
    'dist',
    'build',
    '.git',
    'coverage',
    '.nyc_output',
    '.tern-port'
  ];
  patterns.push(...commonIgnorePatterns);

  patterns.push(...config.excludePatterns);

  return patterns;
}

function shouldIgnore(relativePath: string, patterns: string[]): boolean {
  const fileName = path.basename(relativePath);

  for (const pattern of patterns) {
    if (matchPattern(relativePath, pattern)) {
      return true;
    }
    if (matchPattern(fileName, pattern)) {
      return true;
    }
  }
  return false;
}

function matchPattern(input: string, pattern: string): boolean {
  if (pattern.startsWith('!')) {
    return false;
  }

  if (pattern.endsWith('/')) {
    if (input.startsWith(pattern.slice(0, -1))) {
      return true;
    }
  } else if (pattern.includes('*')) {
    const regex = patternToRegex(pattern);
    if (regex.test(input)) {
      return true;
    }
  } else {
    if (input === pattern || input.startsWith(pattern + '/')) {
      return true;
    }
  }

  return false;
}

function patternToRegex(pattern: string): RegExp {
  let regexStr = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&');

  if (regexStr.includes('**')) {
    regexStr = regexStr.replace(/\*\*/g, '<<DOUBLESTAR>>');
  }
  regexStr = regexStr.replace(/\*/g, '[^/]*');
  regexStr = regexStr.replace(/<<DOUBLESTAR>>/g, '.*');
  regexStr = regexStr.replace(/\?/g, '.');

  if (regexStr.startsWith('.*/')) {
    regexStr = '(.*/)?' + regexStr.slice(3);
  }

  return new RegExp(`^${regexStr}$`);
}

function isSourceFile(ext: string): boolean {
  const sourceExtensions = [
    '.js',
    '.jsx',
    '.ts',
    '.tsx',
    '.mjs',
    '.cjs',
    '.cts',
    '.mts'
  ];
  return sourceExtensions.includes(ext);
}

export async function walkForFiles(
  projectPath: string,
  config: Config
): Promise<string[]> {
  const files = await walkDirectory(projectPath, config);
  return files.map(f => f.path);
}

export function createFileHash(content: string): string {
  let hash = 0;
  for (let i = 0; i < content.length; i++) {
    const char = content.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  return Math.abs(hash).toString(16);
}

export async function getChangedFiles(
  projectPath: string,
  config: Config,
  cacheEntries: Map<string, string>
): Promise<FileInfo[]> {
  const allFiles = await walkDirectory(projectPath, config);

  if (!config.incremental || cacheEntries.size === 0) {
    return allFiles;
  }

  return allFiles.filter(file => {
    const cachedHash = cacheEntries.get(file.path);
    const currentHash = createFileHash(file.content);
    return cachedHash !== currentHash;
  });
}
