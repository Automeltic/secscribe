import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { walkDirectory, createFileHash, getChangedFiles } from '../src/walker/walker.js';
import { Config } from '../src/types.js';
import fs from 'fs';
import path from 'path';

describe('Walker', () => {
  const testDir = '/tmp/secscribe-walker-test';
  const defaultConfig: Config = {
    excludePatterns: ['*.min.js'],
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

  beforeEach(() => {
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
    fs.mkdirSync(testDir, { recursive: true });
  });

  afterEach(() => {
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe('walkDirectory', () => {
    it('should find all JavaScript files', async () => {
      fs.writeFileSync(path.join(testDir, 'file1.js'), 'const x = 1;');
      fs.writeFileSync(path.join(testDir, 'file2.js'), 'const y = 2;');
      fs.writeFileSync(path.join(testDir, 'file3.ts'), 'const z: number = 3;');

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(3);
      expect(files.some(f => f.path.endsWith('file1.js'))).toBe(true);
      expect(files.some(f => f.path.endsWith('file2.js'))).toBe(true);
      expect(files.some(f => f.path.endsWith('file3.ts'))).toBe(true);
    });

    it('should recursively find files in subdirectories', async () => {
      fs.mkdirSync(path.join(testDir, 'src'), { recursive: true });
      fs.mkdirSync(path.join(testDir, 'src', 'utils'), { recursive: true });
      fs.writeFileSync(path.join(testDir, 'src', 'index.js'), 'export default 1;');
      fs.writeFileSync(path.join(testDir, 'src', 'utils', 'helper.js'), 'export const help = 1;');

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(2);
      expect(files.some(f => f.path.includes('src/index.js'))).toBe(true);
      expect(files.some(f => f.path.includes('src/utils/helper.js'))).toBe(true);
    });

    it('should exclude node_modules by default', async () => {
      fs.mkdirSync(path.join(testDir, 'node_modules', 'some-package'), { recursive: true });
      fs.writeFileSync(path.join(testDir, 'node_modules', 'some-package', 'index.js'), 'module.exports = 1;');
      fs.mkdirSync(path.join(testDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(testDir, 'src', 'app.js'), 'const app = 1;');

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(1);
      expect(files[0].path).toContain('src/app.js');
    });

    it('should respect custom exclude patterns', async () => {
      fs.writeFileSync(path.join(testDir, 'include.js'), 'const x = 1;');
      fs.writeFileSync(path.join(testDir, 'exclude.min.js'), 'const y = 1;');

      const config: Config = {
        ...defaultConfig,
        excludePatterns: ['**/*.min.js']
      };

      const files = await walkDirectory(testDir, config);

      expect(files.length).toBe(1);
      expect(files[0].path).toContain('include.js');
    });

    it('should respect .gitignore patterns', async () => {
      fs.writeFileSync(path.join(testDir, '.gitignore'), 'secret.txt\n');
      fs.writeFileSync(path.join(testDir, 'visible.js'), 'const x = 1;');
      fs.writeFileSync(path.join(testDir, 'secret.txt'), 'password = 123');

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(1);
      expect(files[0].path).toContain('visible.js');
    });

    it('should read file contents', async () => {
      const content = 'const greeting = "hello";';
      fs.writeFileSync(path.join(testDir, 'greet.js'), content);

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files[0].content).toBe(content);
    });

    it('should include file size', async () => {
      fs.writeFileSync(path.join(testDir, 'small.js'), 'x');
      fs.writeFileSync(path.join(testDir, 'large.js'), 'x'.repeat(1000));

      const files = await walkDirectory(testDir, defaultConfig);

      const small = files.find(f => f.path.includes('small.js'));
      const large = files.find(f => f.path.includes('large.js'));

      expect(small?.size).toBe(1);
      expect(large?.size).toBe(1000);
    });

    it('should return empty array for empty directory', async () => {
      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(0);
    });

    it('should not include non-source files', async () => {
      fs.writeFileSync(path.join(testDir, 'data.json'), '{"key": "value"}');
      fs.writeFileSync(path.join(testDir, 'readme.md'), '# README');
      fs.writeFileSync(path.join(testDir, 'app.js'), 'const app = 1;');

      const files = await walkDirectory(testDir, defaultConfig);

      expect(files.length).toBe(1);
      expect(files[0].path).toContain('app.js');
    });
  });

  describe('createFileHash', () => {
    it('should create consistent hashes for same content', () => {
      const hash1 = createFileHash('const x = 1;');
      const hash2 = createFileHash('const x = 1;');

      expect(hash1).toBe(hash2);
    });

    it('should create different hashes for different content', () => {
      const hash1 = createFileHash('const x = 1;');
      const hash2 = createFileHash('const y = 2;');

      expect(hash1).not.toBe(hash2);
    });

    it('should handle empty strings', () => {
      const hash = createFileHash('');

      expect(hash).toBeTruthy();
    });

    it('should handle large content', () => {
      const largeContent = 'x'.repeat(100000);
      const hash = createFileHash(largeContent);

      expect(hash).toBeTruthy();
      expect(hash.length).toBeLessThan(20);
    });
  });

  describe('getChangedFiles', () => {
    it('should return all files when no cache exists', async () => {
      fs.writeFileSync(path.join(testDir, 'file1.js'), 'const x = 1;');
      fs.writeFileSync(path.join(testDir, 'file2.js'), 'const y = 2;');

      const config: Config = { ...defaultConfig, incremental: true };
      const changedFiles = await getChangedFiles(testDir, config, new Map());

      expect(changedFiles.length).toBe(2);
    });

    it('should filter out unchanged files when cache exists', async () => {
      fs.writeFileSync(path.join(testDir, 'file1.js'), 'const x = 1;');
      fs.writeFileSync(path.join(testDir, 'file2.js'), 'const y = 2;');

      const hash1 = createFileHash('const x = 1;');
      const cache = new Map([[path.join(testDir, 'file1.js'), hash1]]);

      const config: Config = { ...defaultConfig, incremental: true };
      const changedFiles = await getChangedFiles(testDir, config, cache);

      expect(changedFiles.length).toBe(1);
      expect(changedFiles[0].path).toContain('file2.js');
    });

    it('should detect modified files', async () => {
      fs.writeFileSync(path.join(testDir, 'file1.js'), 'const x = 1;');

      const oldHash = createFileHash('const x = 1;');
      const cache = new Map([[path.join(testDir, 'file1.js'), oldHash]]);

      fs.writeFileSync(path.join(testDir, 'file1.js'), 'const x = 2;');

      const config: Config = { ...defaultConfig, incremental: true };
      const changedFiles = await getChangedFiles(testDir, config, cache);

      expect(changedFiles.length).toBe(1);
    });
  });
});
