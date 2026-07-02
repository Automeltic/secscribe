import Handlebars from 'handlebars';
import fs from 'fs';
import path from 'path';
import { ScanResult, Finding, Severity } from '../types.js';
import { groupByFile, countBySeverity } from '../merger/merger.js';

export interface ReportOptions {
  outputPath: string;
  format: 'html' | 'json' | 'sarif';
  includeCodeSnippets: boolean;
  theme?: 'light' | 'dark';
}

const severityColors: Record<Severity, { bg: string; text: string; border: string }> = {
  critical: { bg: '#dc2626', text: '#ffffff', border: '#991b1b' },
  high: { bg: '#ea580c', text: '#ffffff', border: '#c2410c' },
  medium: { bg: '#ca8a04', text: '#ffffff', border: '#a16207' },
  low: { bg: '#16a34a', text: '#ffffff', border: '#15803d' }
};

Handlebars.registerHelper('severityColor', function(severity: Severity) {
  return severityColors[severity]?.bg || '#6b7280';
});

Handlebars.registerHelper('severityTextColor', function(severity: Severity) {
  return severityColors[severity]?.text || '#ffffff';
});

Handlebars.registerHelper('formatDate', function(dateStr: string) {
  const date = new Date(dateStr);
  return date.toLocaleString();
});

Handlebars.registerHelper('eq', function(a: any, b: any) {
  return a === b;
});

Handlebars.registerHelper('gt', function(a: number, b: number) {
  return a > b;
});

Handlebars.registerHelper('json', function(context: any) {
  return JSON.stringify(context, null, 2);
});

Handlebars.registerHelper('truncate', function(str: string, length: number) {
  if (str.length <= length) return str;
  return str.substring(0, length) + '...';
});

export async function generateReport(
  scanResult: ScanResult,
  options: ReportOptions
): Promise<string> {
  switch (options.format) {
    case 'json':
      return generateJsonReport(scanResult, options);
    case 'sarif':
      return generateSarifReport(scanResult, options);
    case 'html':
    default:
      return generateHtmlReport(scanResult, options);
  }
}

async function generateHtmlReport(
  scanResult: ScanResult,
  options: ReportOptions
): Promise<string> {
  const templatePath = path.join(path.dirname(new URL(import.meta.url).pathname), '..', '..', 'templates', 'report.hbs');

  let template: HandlebarsTemplateDelegate;
  if (fs.existsSync(templatePath)) {
    const templateContent = fs.readFileSync(templatePath, 'utf-8');
    template = Handlebars.compile(templateContent);
  } else {
    template = Handlebars.compile(getDefaultHtmlTemplate());
  }

  const counts = countBySeverity(scanResult.findings);
  const byFile = groupByFile(scanResult.findings);
  const filesWithFindings: Array<{ path: string; findings: Finding[] }> = [];

  for (const [filePath, findings] of byFile) {
    filesWithFindings.push({ path: filePath, findings });
  }

  const staticFindings = scanResult.findings.filter(f => f.type === 'static');
  const depFindings = scanResult.findings.filter(f => f.type === 'dependency');

  const data = {
    projectPath: scanResult.projectPath,
    scannedAt: scanResult.scannedAt,
    duration: scanResult.duration,
    total: scanResult.total,
    critical: scanResult.critical,
    high: scanResult.high,
    medium: scanResult.medium,
    low: scanResult.low,
    findings: scanResult.findings,
    filesWithFindings,
    staticCount: staticFindings.length,
    dependencyCount: depFindings.length,
    counts,
    severityColors
  };

  const html = template(data);

  if (options.outputPath) {
    fs.writeFileSync(options.outputPath, html, 'utf-8');
  }

  return html;
}

function getDefaultHtmlTemplate(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SecScribe Security Report</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif; background: #f3f4f6; color: #1f2937; line-height: 1.6; }
    .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
    header { background: linear-gradient(135deg, #1e3a5f 0%, #0f172a 100%); color: white; padding: 30px; border-radius: 12px; margin-bottom: 24px; }
    header h1 { font-size: 2rem; margin-bottom: 8px; }
    header .meta { opacity: 0.8; font-size: 0.9rem; }
    .severity-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .severity-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }
    .severity-card.critical { border-top: 4px solid #dc2626; }
    .severity-card.high { border-top: 4px solid #ea580c; }
    .severity-card.medium { border-top: 4px solid #ca8a04; }
    .severity-card.low { border-top: 4px solid #16a34a; }
    .severity-card .count { font-size: 2.5rem; font-weight: bold; }
    .severity-card .label { text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; color: #6b7280; }
    .charts-section { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }
    .chart-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
    .chart-card h3 { margin-bottom: 16px; color: #374151; }
    .chart-container { position: relative; height: 250px; }
    .filters { background: white; padding: 16px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); margin-bottom: 24px; display: flex; gap: 16px; flex-wrap: wrap; align-items: center; }
    .filters select, .filters button { padding: 8px 16px; border: 1px solid #d1d5db; border-radius: 6px; background: white; cursor: pointer; font-size: 0.9rem; }
    .filters button { background: #1e3a5f; color: white; border: none; transition: background 0.2s; }
    .filters button:hover { background: #2d4a6f; }
    .filters .count-badge { background: #e5e7eb; padding: 4px 12px; border-radius: 12px; font-size: 0.85rem; }
    .findings-list { display: flex; flex-direction: column; gap: 16px; }
    .finding-card { background: white; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); overflow: hidden; }
    .finding-header { padding: 16px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; transition: background 0.2s; }
    .finding-header:hover { background: #f9fafb; }
    .finding-header .left { display: flex; align-items: center; gap: 12px; }
    .severity-badge { padding: 4px 12px; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; color: white; }
    .severity-badge.critical { background: #dc2626; }
    .severity-badge.high { background: #ea580c; }
    .severity-badge.medium { background: #ca8a04; }
    .severity-badge.low { background: #16a34a; }
    .type-badge { padding: 4px 8px; border-radius: 4px; font-size: 0.7rem; background: #e5e7eb; color: #374151; }
    .finding-title { font-weight: 600; color: #111827; }
    .finding-path { font-size: 0.85rem; color: #6b7280; }
    .finding-details { display: none; padding: 16px; border-top: 1px solid #e5e7eb; }
    .finding-details.expanded { display: block; }
    .detail-section { margin-bottom: 16px; }
    .detail-section:last-child { margin-bottom: 0; }
    .detail-section h4 { font-size: 0.85rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px; }
    .code-snippet { background: #1f2937; color: #e5e7eb; padding: 12px; border-radius: 6px; font-family: 'Monaco', 'Menlo', monospace; font-size: 0.85rem; overflow-x: auto; white-space: pre; }
    .remediation { background: #ecfdf5; border: 1px solid #10b981; padding: 12px; border-radius: 6px; color: #065f46; }
    .advisory-link { display: inline-block; color: #2563eb; text-decoration: none; }
    .advisory-link:hover { text-decoration: underline; }
    .no-findings { text-align: center; padding: 60px 20px; background: white; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
    .no-findings h3 { color: #10b981; font-size: 1.5rem; margin-bottom: 8px; }
    footer { text-align: center; padding: 24px; color: #6b7280; font-size: 0.85rem; }
    @media (max-width: 768px) { .charts-section { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>SecScribe Security Report</h1>
      <div class="meta">
        <div>Project: {{projectPath}}</div>
        <div>Scanned: {{formatDate scannedAt}} | Duration: {{duration}}ms</div>
      </div>
    </header>

    <div class="severity-cards">
      <div class="severity-card critical">
        <div class="count">{{critical}}</div>
        <div class="label">Critical</div>
      </div>
      <div class="severity-card high">
        <div class="count">{{high}}</div>
        <div class="label">High</div>
      </div>
      <div class="severity-card medium">
        <div class="count">{{medium}}</div>
        <div class="label">Medium</div>
      </div>
      <div class="severity-card low">
        <div class="count">{{low}}</div>
        <div class="label">Low</div>
      </div>
    </div>

    <div class="charts-section">
      <div class="chart-card">
        <h3>Severity Distribution</h3>
        <div class="chart-container">
          <canvas id="severityChart"></canvas>
        </div>
      </div>
      <div class="chart-card">
        <h3>Findings by Type</h3>
        <div class="chart-container">
          <canvas id="typeChart"></canvas>
        </div>
      </div>
    </div>

    <div class="filters">
      <select id="severityFilter">
        <option value="all">All Severities</option>
        <option value="critical">Critical Only</option>
        <option value="high">High and above</option>
        <option value="medium">Medium and above</option>
        <option value="low">All</option>
      </select>
      <select id="typeFilter">
        <option value="all">All Types</option>
        <option value="static">Static Analysis</option>
        <option value="dependency">Dependencies</option>
      </select>
      <span class="count-badge"><span id="visibleCount">{{total}}</span> findings</span>
      <button id="expandAll">Expand All</button>
      <button id="collapseAll">Collapse All</button>
    </div>

    {{#if findings.length}}
    <div class="findings-list" id="findingsList">
      {{#each findings}}
      <div class="finding-card" data-severity="{{severity}}" data-type="{{type}}" data-id="{{id}}">
        <div class="finding-header" onclick="toggleFinding('{{id}}')">
          <div class="left">
            <span class="severity-badge {{severity}}">{{severity}}</span>
            <span class="type-badge">{{type}}</span>
            <span class="finding-title">{{title}}</span>
          </div>
          <div class="finding-path">
            {{#if filePath}}{{filePath}}{{/if}}{{#if lineStart}}:{{lineStart}}{{/if}} | {{cweId}}
          </div>
        </div>
        <div class="finding-details" id="details-{{id}}">
          <div class="detail-section">
            <h4>Description</h4>
            <p>{{description}}</p>
          </div>
          {{#if snippet}}
          <div class="detail-section">
            <h4>Code Snippet</h4>
            <pre class="code-snippet">{{snippet}}</pre>
          </div>
          {{/if}}
          <div class="detail-section">
            <h4>Remediation</h4>
            <p class="remediation">{{remediation}}</p>
          </div>
          {{#if advisoryUrl}}
          <div class="detail-section">
            <h4>Advisory</h4>
            <a href="{{advisoryUrl}}" target="_blank" class="advisory-link">{{advisoryUrl}}</a>
          </div>
          {{/if}}
          {{#if packageName}}
          <div class="detail-section">
            <h4>Package</h4>
            <p>{{packageName}}{{#if packageVersion}}@{{packageVersion}}{{/if}}</p>
          </div>
          {{/if}}
        </div>
      </div>
      {{/each}}
    </div>
    {{else}}
    <div class="no-findings">
      <h3>No Security Findings</h3>
      <p>Your project appears to be secure! Keep up the good work.</p>
    </div>
    {{/if}}

    <footer>
      Generated by SecScribe v1.0.0 | <a href="https://github.com/secscribe/secscribe">Learn more</a>
    </footer>
  </div>

  <script>
    const findings = {{json findings}};
    const severityCounts = {{json counts}};
    const staticCount = {{staticCount}};
    const dependencyCount = {{dependencyCount}};

    function toggleFinding(id) {
      const details = document.getElementById('details-' + id);
      details.classList.toggle('expanded');
    }

    document.getElementById('expandAll').addEventListener('click', () => {
      document.querySelectorAll('.finding-details').forEach(el => el.classList.add('expanded'));
    });

    document.getElementById('collapseAll').addEventListener('click', () => {
      document.querySelectorAll('.finding-details').forEach(el => el.classList.remove('expanded'));
    });

    document.getElementById('severityFilter').addEventListener('change', filterFindings);
    document.getElementById('typeFilter').addEventListener('change', filterFindings);

    function filterFindings() {
      const severity = document.getElementById('severityFilter').value;
      const type = document.getElementById('typeFilter').value;
      const severityOrder = { critical: 4, high: 3, medium: 2, low: 1 };
      const threshold = severityOrder[severity] || 0;

      let visible = 0;
      document.querySelectorAll('.finding-card').forEach(card => {
        const cardSeverity = card.dataset.severity;
        const cardType = card.dataset.type;
        const severityOk = severity === 'all' || severityOrder[cardSeverity] >= threshold;
        const typeOk = type === 'all' || cardType === type;
        card.style.display = severityOk && typeOk ? '' : 'none';
        if (severityOk && typeOk) visible++;
      });

      document.getElementById('visibleCount').textContent = visible;
    }

    const severityCtx = document.getElementById('severityChart').getContext('2d');
    new Chart(severityCtx, {
      type: 'doughnut',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low'],
        datasets: [{
          data: [severityCounts.critical, severityCounts.high, severityCounts.medium, severityCounts.low],
          backgroundColor: ['#dc2626', '#ea580c', '#ca8a04', '#16a34a'],
          borderWidth: 0
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: 'bottom' } }
      }
    });

    const typeCtx = document.getElementById('typeChart').getContext('2d');
    new Chart(typeCtx, {
      type: 'bar',
      data: {
        labels: ['Static Analysis', 'Dependencies'],
        datasets: [{
          data: [staticCount, dependencyCount],
          backgroundColor: ['#1e3a5f', '#3b82f6'],
          borderWidth: 0
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true } }
      }
    });
  </script>
</body>
</html>`;
}

async function generateJsonReport(
  scanResult: ScanResult,
  options: ReportOptions
): Promise<string> {
  const output = JSON.stringify(scanResult, null, 2);

  if (options.outputPath) {
    fs.writeFileSync(options.outputPath, output, 'utf-8');
  }

  return output;
}

async function generateSarifReport(
  scanResult: ScanResult,
  options: ReportOptions
): Promise<string> {
  const rules = scanResult.findings.map(f => ({
    id: f.cweId,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: { text: f.remediation }
  }));

  const sarif = {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'SecScribe',
          version: '1.0.0',
          informationUri: 'https://github.com/secscribe/secscribe',
          rules
        }
      },
      results: scanResult.findings.map(f => ({
        ruleId: f.cweId,
        ruleIndex: rules.findIndex(r => r.id === f.cweId),
        level: f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning',
        message: { text: f.description },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.filePath || 'unknown' },
            region: f.lineStart ? { startLine: f.lineStart, endLine: f.lineEnd } : undefined
          }
        }]
      }))
    }]
  };

  const output = JSON.stringify(sarif, null, 2);

  if (options.outputPath) {
    fs.writeFileSync(options.outputPath, output, 'utf-8');
  }

  return output;
}

export function formatReportForCi(scanResult: ScanResult): string {
  const lines: string[] = [
    `SecScribe Scan Results`,
    `=====================`,
    `Project: ${scanResult.projectPath}`,
    `Total Findings: ${scanResult.total}`,
    `  Critical: ${scanResult.critical}`,
    `  High: ${scanResult.high}`,
    `  Medium: ${scanResult.medium}`,
    `  Low: ${scanResult.low}`,
    `Duration: ${scanResult.duration}ms`,
    ``
  ];

  if (scanResult.findings.length > 0) {
    lines.push(`Top Critical Findings:`);
    lines.push(`------------------------`);
    const criticalFindings = scanResult.findings.filter(f => f.severity === 'critical').slice(0, 5);
    for (const f of criticalFindings) {
      lines.push(`  [${f.severity.toUpperCase()}] ${f.title}`);
      if (f.filePath) {
        lines.push(`    File: ${f.filePath}:${f.lineStart || '?'}`);
      }
      if (f.packageName) {
        lines.push(`    Package: ${f.packageName}@${f.packageVersion || 'unknown'}`);
      }
    }
  }

  return lines.join('\n');
}
