# SecScribe

A lightweight Node.js command-line utility for auditing JavaScript/TypeScript projects for security vulnerabilities. SecScribe performs static analysis against OWASP Top 10 patterns, checks dependency vulnerabilities via npm registry, and generates interactive HTML reports.

## Features

- **Static Analysis**: AST-based analysis detecting OWASP Top 10 security patterns
- **Dependency Scanning**: Integration with npm audit for vulnerability detection
- **Interactive HTML Reports**: Self-contained reports with severity charts and remediation guidance
- **AI-Powered Auto-Fix**: Optional AI-assisted code patching using GPT-4 or Ollama
- **Git Integration**: Auto-commit fixes with descriptive messages
- **Incremental Scanning**: SQLite-based caching for faster subsequent scans
- **CI/CD Ready**: JSON output and exit codes for pipeline integration
- **SARIF Export**: Standard format for GitHub Code Scanning integration

## Installation

```bash
npm install -g secscribe
```

Or use npx:

```bash
npx secscribe scan
```

## Quick Start

### Scan a project

```bash
secscribe scan ./my-project
```

### Generate HTML report

```bash
secscribe scan ./my-project -o report.html
```

### Scan and auto-fix vulnerabilities

```bash
secscribe fix ./my-project --commit
```

### CI mode

```bash
secscribe scan ./my-project --ci --json
```

## Commands

### `secscribe scan [path]`

Scan a project for security vulnerabilities.

Options:
- `-o, --output <file>` - Output file path for the report
- `-f, --format <format>` - Report format (html, json, sarif)
- `-s, --severity <level>` - Minimum severity level (critical, high, medium, low)
- `--ci` - CI mode with machine-readable output
- `--no-incremental` - Disable incremental scanning
- `--sarif` - Generate SARIF output

### `secscribe fix [path]`

Automatically fix security vulnerabilities using AI.

Options:
- `--ai-provider <provider>` - AI provider (openai, ollama)
- `--ai-model <model>` - AI model to use
- `--api-key <key>` - API key for the AI provider
- `--ollama-url <url>` - Ollama server URL
- `--commit` - Automatically commit fixes
- `--push` - Push commits to remote

### `secscribe report [path]`

Generate a report from cached scan results.

Options:
- `-o, --output <file>` - Output file path
- `-f, --format <format>` - Report format (html, json, sarif)

### `secscribe init [path]`

Create a SecScribe configuration file.

## Configuration

SecScribe can be configured via `secscribrc.json` in your project root:

```json
{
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
}
```

### Configuration File Locations

SecScribe looks for configuration in the following order:
1. `secscribrc`
2. `secscribrc.json`
3. `secscribrc.yaml`
4. `secscribrc.yml`
5. `secscribrc.js`
6. `secscribrc.ts`
7. `package.json` (secscribe key)

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SECSCRIBE_AI_PROVIDER` | AI provider (openai, ollama) | openai |
| `SECSCRIBE_AI_API_KEY` | OpenAI API key | - |
| `SECSCRIBE_AI_MODEL` | AI model to use | gpt-4 |
| `SECSCRIBE_OLLAMA_URL` | Ollama server URL | http://localhost:11434 |
| `SECSCRIBE_INCREMENTAL` | Enable incremental scanning | true |
| `SECSCRIBE_CI_MODE` | Enable CI mode | false |

## Detected Patterns

### Static Analysis Patterns

- **CWE-79**: Cross-Site Scripting (XSS)
- **CWE-89**: SQL Injection
- **CWE-78**: Command Injection
- **CWE-95**: Eval Usage
- **CWE-22**: Path Traversal
- **CWE-502**: Insecure Deserialization
- **CWE-798**: Hardcoded Secrets
- **CWE-327**: Weak Cryptography
- **CWE-611**: XML External Entity (XXE)
- **CWE-338**: Insecure Randomness
- **CWE-352**: Cross-Site Request Forgery (CSRF)
- **CWE-918**: Server-Side Request Forgery (SSRF)
- **CWE-1321**: Prototype Pollution
- **CWE-22**: Zip Slip
- **CWE-1333**: Regex Injection (ReDoS)

## HTML Report Features

- Severity distribution pie chart
- Findings by type bar chart
- Filter by severity and type
- Expandable finding cards with code snippets
- Step-by-step remediation instructions
- Links to advisories for dependency vulnerabilities

## CI/CD Integration

### GitHub Actions

```yaml
- name: Run SecScribe
  run: npx secscribe scan --ci --sarif
  env:
    SECSCRIBE_AI_API_KEY: ${{ secrets.OPENAI_API_KEY }}

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v2
  with:
    sarif_file: secscribe-results.sarif
```

### Exit Codes

- `0` - Scan completed with no findings above threshold
- `1` - Scan found critical or high severity vulnerabilities
- `2` - Scan failed due to error

## Development

### Building

```bash
npm install
npm run build
```

### Testing

```bash
npm test
```

### Running Locally

```bash
npm run build
node dist/cli.js scan ./test-project
```

## License

MIT
