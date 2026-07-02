#!/usr/bin/env node

import { Command } from 'commander';
import { loadConfig, mergeConfigs, getConfigFromEnv } from '../config/loader.js';
import { walkDirectory, createFileHash } from '../walker/walker.js';
import { Analyzer } from '../analyzer/analyzer.js';
import { scanDependencies } from '../deps/scanner.js';
import { mergeFindings, createScanResult } from '../merger/merger.js';
import { generateReport, formatReportForCi } from '../report/generator.js';
import { createPatchEngine } from '../patch/engine.js';
import { commitPatch, isGitRepository } from '../git/wrapper.js';
import { createCache } from '../cache/database.js';
import { ScanResult } from '../types.js';
import fs from 'fs';
import path from 'path';
import ora from 'ora';

const program = new Command();

program
  .name('secscribe')
  .description('Lightweight security auditing CLI for JavaScript/TypeScript projects')
  .version('1.0.0');

program
  .command('scan')
  .description('Scan a project for security vulnerabilities')
  .argument('[path]', 'Project path to scan', process.cwd())
  .option('-o, --output <file>', 'Output file path for the report')
  .option('-f, --format <format>', 'Report format (html, json, sarif)', 'html')
  .option('-s, --severity <level>', 'Minimum severity level (critical, high, medium, low)', 'low')
  .option('--ci', 'CI mode with machine-readable output')
  .option('--no-incremental', 'Disable incremental scanning')
  .option('--sarif', 'Generate SARIF output')
  .action(async (projectPath: string, options: any) => {
    const startTime = Date.now();
    const spinner = ora('Initializing scan...').start();

    try {
      const envConfig = getConfigFromEnv();
      const fileConfig = await loadConfig(projectPath);
      const config = mergeConfigs(fileConfig, envConfig, {
        ciMode: options.ci || false,
        incremental: options.incremental !== false,
        sarifOutput: options.sarif || false,
        severityThresholds: {
          critical: ['critical', 'high', 'medium', 'low'].includes(options.severity),
          high: ['high', 'medium', 'low'].includes(options.severity),
          medium: ['medium', 'low'].includes(options.severity),
          low: options.severity === 'low'
        }
      });

      spinner.text = 'Scanning file system...';
      const files = await walkDirectory(projectPath, config);

      if (files.length === 0) {
        spinner.warn('No JavaScript/TypeScript files found');
        return;
      }

      spinner.text = `Analyzing ${files.length} files...`;
      const analyzer = new Analyzer(config);
      const analysisResult = await analyzer.analyze(files);

      spinner.text = 'Scanning dependencies...';
      const depResult = await scanDependencies(projectPath);

      spinner.text = 'Merging results...';
      const allFindings = mergeFindings(analysisResult.findings, depResult.findings, {
        removeDuplicates: true,
        sortBy: 'severity'
      });

      const duration = Date.now() - startTime;
      const scanResult = createScanResult(allFindings, duration, projectPath);

      if (config.incremental) {
        try {
          const cache = createCache(projectPath);
          const project = cache.getOrCreateProject(projectPath);
          const scan = cache.createScan(project.id);
          cache.saveFindings(scan.id, allFindings);

          const fileHashes = files.map(f => ({
            filePath: f.path,
            fileHash: createFileHash(f.content)
          }));
          cache.updateCache(project.id, fileHashes);
          cache.close();
        } catch (error) {
          console.warn('Cache update failed:', error instanceof Error ? error.message : String(error));
        }
      }

      spinner.succeed(`Scan complete: ${scanResult.total} findings`);

      if (options.ci || config.ciMode) {
        console.log(formatReportForCi(scanResult));

        const hasCritical = scanResult.critical > 0;
        const hasHigh = scanResult.high > 0;

        if (options.sarif || config.sarifOutput) {
          const sarifPath = options.output || 'secscribe-results.sarif';
          await generateReport(scanResult, {
            outputPath: sarifPath,
            format: 'sarif',
            includeCodeSnippets: true
          });
          console.log(`SARIF report saved to: ${sarifPath}`);
        }

        process.exit(hasCritical || hasHigh ? 1 : 0);
      }

      const outputPath = options.output || path.join(projectPath, 'secscribe-report.html');
      const format = (options.sarif || config.sarifOutput) ? 'sarif' : options.format;

      spinner.text = 'Generating report...';
      await generateReport(scanResult, {
        outputPath,
        format,
        includeCodeSnippets: true
      });

      spinner.succeed(`Report generated: ${outputPath}`);

      console.log('\nSummary:');
      console.log(`  Critical: ${scanResult.critical}`);
      console.log(`  High: ${scanResult.high}`);
      console.log(`  Medium: ${scanResult.medium}`);
      console.log(`  Low: ${scanResult.low}`);

      if (scanResult.critical > 0 || scanResult.high > 0) {
        process.exit(1);
      }
    } catch (error) {
      spinner.fail(`Scan failed: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    }
  });

program
  .command('fix')
  .description('Automatically fix security vulnerabilities using AI')
  .argument('[path]', 'Project path to fix', process.cwd())
  .option('--ai-provider <provider>', 'AI provider (openai, ollama)', 'openai')
  .option('--ai-model <model>', 'AI model to use')
  .option('--api-key <key>', 'API key for the AI provider')
  .option('--ollama-url <url>', 'Ollama server URL')
  .option('--commit', 'Automatically commit fixes')
  .option('--push', 'Push commits to remote')
  .option('--no-commit', 'Do not commit changes')
  .action(async (projectPath: string, options: any) => {
    const spinner = ora('Analyzing vulnerabilities to fix...').start();

    try {
      const isRepo = await isGitRepository(projectPath);
      if (!isRepo) {
        spinner.fail('Not a git repository. Run "secscribe fix" from within a git repository.');
        return;
      }

      const config = await loadConfig(projectPath);
      const envConfig = getConfigFromEnv();
      const mergedConfig = mergeConfigs(config, envConfig, {
        aiProvider: options.aiProvider || config.aiProvider,
        aiApiKey: options.apiKey || envConfig.aiApiKey,
        aiModel: options.aiModel || config.aiModel,
        ollamaUrl: options.ollamaUrl || config.ollamaUrl,
        autoCommit: options.commit !== false,
        gitPush: options.push || false
      });

      spinner.text = 'Scanning for vulnerabilities...';
      const files = await walkDirectory(projectPath, mergedConfig);
      const analyzer = new Analyzer(mergedConfig);
      const analysisResult = await analyzer.analyze(files);

      const staticFindings = analysisResult.findings.filter(f => f.type === 'static');

      if (staticFindings.length === 0) {
        spinner.succeed('No fixable vulnerabilities found!');
        return;
      }

      spinner.text = `Found ${staticFindings.length} fixable vulnerabilities`;
      const engine = createPatchEngine(mergedConfig, projectPath);

      const patchResults = [];
      let fixedCount = 0;

      for (const finding of staticFindings) {
        spinner.text = `Fixing: ${finding.title} (${finding.filePath}:${finding.lineStart})`;

        const result = await engine.patchFinding(finding);
        patchResults.push(result);

        if (result.success) {
          fixedCount++;
          console.log(`  ✓ Fixed: ${finding.title}`);
        } else {
          console.log(`  ✗ Failed: ${finding.title} - ${result.error}`);
        }
      }

      spinner.succeed(`Fixed ${fixedCount} of ${staticFindings.length} vulnerabilities`);

      if (mergedConfig.autoCommit && fixedCount > 0) {
        spinner.text = 'Committing changes...';

        const patchedFiles = patchResults
          .filter(r => r.success && r.commitHash)
          .map(r => {
            const finding = staticFindings.find(f => f.id === r.findingId);
            return finding?.filePath || '';
          })
          .filter(Boolean);

        if (patchedFiles.length > 0) {
          const commitResult = await commitPatch(
            projectPath,
            patchedFiles,
            `SecScribe: Auto-fix ${fixedCount} security vulnerabilities`,
            mergedConfig.gitPush
          );

          if (commitResult.success) {
            spinner.succeed(`Changes committed: ${commitResult.commitHash}`);
          } else {
            spinner.warn(`Commit failed: ${commitResult.error}`);
          }
        }
      }
    } catch (error) {
      spinner.fail(`Fix failed: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    }
  });

program
  .command('report')
  .description('Generate a report from cached scan results')
  .argument('[path]', 'Project path', process.cwd())
  .option('-o, --output <file>', 'Output file path')
  .option('-f, --format <format>', 'Report format (html, json, sarif)', 'html')
  .action(async (projectPath: string, options: any) => {
    try {
      const cache = createCache(projectPath);
      const project = cache.getOrCreateProject(projectPath);
      const lastScan = cache.getLastScan(project.id);

      if (!lastScan) {
        console.error('No cached scan results found. Run "secscribe scan" first.');
        cache.close();
        return;
      }

      const findings = cache.getScanFindings(lastScan.id);
      const scanResult: ScanResult = {
        total: lastScan.totalFindings,
        critical: findings.filter(f => f.severity === 'critical').length,
        high: findings.filter(f => f.severity === 'high').length,
        medium: findings.filter(f => f.severity === 'medium').length,
        low: findings.filter(f => f.severity === 'low').length,
        findings,
        duration: lastScan.durationMs || 0,
        projectPath,
        scannedAt: lastScan.finishedAt || new Date().toISOString()
      };

      const outputPath = options.output || path.join(projectPath, 'secscribe-report.html');
      await generateReport(scanResult, {
        outputPath,
        format: options.format,
        includeCodeSnippets: true
      });

      console.log(`Report generated: ${outputPath}`);
      cache.close();
    } catch (error) {
      console.error(`Report generation failed: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    }
  });

program
  .command('init')
  .description('Create a SecScribe configuration file')
  .argument('[path]', 'Project path', process.cwd())
  .action(async (projectPath: string) => {
    const configPath = path.join(projectPath, 'secscribrc.json');

    if (fs.existsSync(configPath)) {
      console.error(`Configuration file already exists: ${configPath}`);
      return;
    }

    const defaultConfig = {
      "$schema": "https://raw.githubusercontent.com/secscribe/secscribe/main/schemas/secscribrc.json",
      "excludePatterns": [
        "node_modules/**",
        "dist/**",
        "build/**"
      ],
      "severityThresholds": {
        "critical": true,
        "high": true,
        "medium": true,
        "low": true
      },
      "aiProvider": "openai",
      "aiModel": "gpt-4",
      "autoCommit": false,
      "gitPush": false,
      "ciMode": false,
      "incremental": true
    };

    fs.writeFileSync(configPath, JSON.stringify(defaultConfig, null, 2), 'utf-8');
    console.log(`Configuration file created: ${configPath}`);
  });

program.parse();
