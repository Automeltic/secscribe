import { exec } from 'child_process';
import { promisify } from 'util';
import { Finding, NpmAuditResult, Severity } from '../types.js';
import path from 'path';
import fs from 'fs';

const execAsync = promisify(exec);

export interface DependencyScanResult {
  findings: Finding[];
  scannedAt: string;
}

export async function scanDependencies(projectPath: string): Promise<DependencyScanResult> {
  const findings: Finding[] = [];

  try {
    const { stdout, stderr } = await execAsync('npm audit --json', {
      cwd: projectPath,
      timeout: 120000,
      maxBuffer: 50 * 1024 * 1024
    });

    if (stderr && !stdout) {
      console.warn('npm audit stderr:', stderr);
    }

    let auditResult: NpmAuditResult;

    try {
      auditResult = JSON.parse(stdout);
    } catch (parseError) {
      console.warn('Could not parse npm audit output, attempting to parse alternative format');
      return scanPackageJsonDirect(projectPath);
    }

    if (auditResult.advisories) {
      for (const [advisoryId, advisory] of Object.entries(auditResult.advisories)) {
        const finding = createFindingFromAdvisory(advisoryId, advisory);
        findings.push(finding);
      }
    }

    if (auditResult.actions) {
      for (const action of auditResult.actions) {
        if (action.resolves) {
          for (const resolution of action.resolves) {
            const advisory = auditResult.advisories[resolution.id];
            if (advisory) {
              const finding = createFindingFromAdvisory(resolution.id.toString(), advisory);
              const existingIndex = findings.findIndex(
                f => f.packageName === advisory.module_name && f.cweId === `CWE-${advisory.cwe?.[0] || '000'}`
              );
              if (existingIndex === -1) {
                findings.push(finding);
              }
            }
          }
        }
      }
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      console.warn('npm not found. Please install Node.js and npm to scan dependencies.');
    } else if ((error as NodeJS.ErrnoException).code === 'ETIMEDOUT' || (error as NodeJS.ErrnoException).code === 'ECONNREFUSED') {
      console.warn('Could not connect to npm registry. Check your internet connection.');
    } else {
      console.warn(`npm audit error: ${error instanceof Error ? error.message : String(error)}`);
    }

    return scanPackageJsonDirect(projectPath);
  }

  return {
    findings,
    scannedAt: new Date().toISOString()
  };
}

function createFindingFromAdvisory(advisoryId: string, advisory: any): Finding {
  const severity = mapNpmSeverityToSeverity(advisory.severity);

  let cweId = 'CWE-000';
  if (advisory.cwe && Array.isArray(advisory.cwe) && advisory.cwe.length > 0) {
    const cweParts = advisory.cwe[0].split('.');
    if (cweParts.length > 0) {
      cweId = cweParts[0].toUpperCase().replace(/CWE-/gi, '');
      cweId = `CWE-${cweId.padStart(3, '0')}`;
    }
  }

  let title = advisory.title || 'Unknown vulnerability';
  if (title.length > 100) {
    title = title.substring(0, 97) + '...';
  }

  let description = advisory.title || '';
  if (advisory.description) {
    description = advisory.description;
  }
  if (description.length > 500) {
    description = description.substring(0, 497) + '...';
  }

  let remediation = advisory.recommendation || 'Update to the latest secure version';
  if (advisory.patched_versions && advisory.patched_versions !== '>=0') {
    remediation = `Update ${advisory.module_name} to version ${advisory.patched_versions} or later`;
  } else if (advisory.vulnerable_versions) {
    remediation = `Update ${advisory.module_name} to a version not affected by ${advisory.vulnerable_versions}`;
  }

  return {
    id: `dep-${advisoryId}-${Date.now()}`,
    type: 'dependency',
    severity,
    cweId,
    title,
    description,
    packageName: advisory.module_name,
    packageVersion: advisory.vulnerable_versions,
    advisoryUrl: advisory.url || `https://www.npmjs.com/advisories/${advisoryId}`,
    remediation,
    createdAt: new Date().toISOString()
  };
}

function mapNpmSeverityToSeverity(npmSeverity: string): Severity {
  const severityMap: Record<string, Severity> = {
    critical: 'critical',
    high: 'high',
    moderate: 'medium',
    medium: 'medium',
    low: 'low'
  };

  return severityMap[npmSeverity.toLowerCase()] || 'medium';
}

async function scanPackageJsonDirect(projectPath: string): Promise<DependencyScanResult> {
  const findings: Finding[] = [];
  const packageJsonPath = path.join(projectPath, 'package.json');

  try {
    const packageJson = JSON.parse(fs.readFileSync(packageJsonPath, 'utf-8'));

    const allDependencies = {
      ...packageJson.dependencies,
      ...packageJson.devDependencies,
      ...packageJson.peerDependencies
    };

    console.log(`Scanning ${Object.keys(allDependencies).length} dependencies...`);

    const knownVulnerablePackages: Record<string, { versions: string; cwe: string; severity: Severity; advisory: string }> = {
      'lodash': {
        versions: '<4.17.21',
        cwe: 'CWE-1321',
        severity: 'critical',
        advisory: 'https://www.npmjs.com/advisories/1673'
      },
      'minimist': {
        versions: '<1.2.6',
        cwe: 'CWE-1321',
        severity: 'high',
        advisory: 'https://www.npmjs.com/advisories/1179'
      },
      'axios': {
        versions: '<0.21.1',
        cwe: 'CWE-918',
        severity: 'high',
        advisory: 'https://www.npmjs.com/advisories/1591'
      },
      'moment': {
        versions: '<2.29.2',
        cwe: 'CWE-1333',
        severity: 'medium',
        advisory: 'https://www.npmjs.com/advisories/1523'
      },
      'underscore': {
        versions: '<1.13.6',
        cwe: 'CWE-1333',
        severity: 'medium',
        advisory: 'https://www.npmjs.com/advisories/1596'
      },
      'js-yaml': {
        versions: '<3.13.1',
        cwe: 'CWE-502',
        severity: 'high',
        advisory: 'https://www.npmjs.com/advisories/788'
      },
      'node-fetch': {
        versions: '<2.6.7',
        cwe: 'CWE-918',
        severity: 'high',
        advisory: 'https://www.npmjs.com/advisories/120'
      }
    };

    for (const [pkg, version] of Object.entries(allDependencies)) {
      const versionStr = typeof version === 'string' ? version : '';

      if (knownVulnerablePackages[pkg]) {
        const vuln = knownVulnerablePackages[pkg];
        findings.push({
          id: `dep-known-${pkg}-${Date.now()}`,
          type: 'dependency',
          severity: vuln.severity,
          cweId: vuln.cwe,
          title: `Known vulnerability in ${pkg}`,
          description: `${pkg}@${versionStr} has known security vulnerabilities.`,
          packageName: pkg,
          packageVersion: versionStr,
          advisoryUrl: vuln.advisory,
          remediation: `Update ${pkg} to a secure version`,
          createdAt: new Date().toISOString()
        });
      }
    }
  } catch (error) {
    console.warn(`Could not scan package.json: ${error instanceof Error ? error.message : String(error)}`);
  }

  return {
    findings,
    scannedAt: new Date().toISOString()
  };
}

export function formatDependencyFindings(findings: Finding[]): string {
  const grouped = new Map<string, Finding[]>();

  for (const finding of findings) {
    const key = finding.packageName || 'unknown';
    if (!grouped.has(key)) {
      grouped.set(key, []);
    }
    grouped.get(key)!.push(finding);
  }

  let output = '\n=== Dependency Vulnerabilities ===\n\n';

  for (const [pkg, pkgFindings] of grouped) {
    output += `${pkg}:\n`;
    for (const f of pkgFindings) {
      output += `  [${f.severity.toUpperCase()}] ${f.title}\n`;
      output += `    URL: ${f.advisoryUrl}\n`;
      output += `    Fix: ${f.remediation}\n\n`;
    }
  }

  return output;
}
