import { Finding, Config } from '../types.js';
import { GitWrapper } from '../git/wrapper.js';
import fs from 'fs';
import path from 'path';

export interface PatchResult {
  findingId: string;
  success: boolean;
  originalCode: string;
  patchedCode: string;
  commitHash?: string;
  error?: string;
}

export interface AiPatchConfig {
  provider: 'openai' | 'ollama';
  apiKey?: string;
  model: string;
  ollamaUrl?: string;
}

export class AiPatchEngine {
  private config: AiPatchConfig;
  private git: GitWrapper | null = null;
  private _currentFinding: Finding | null = null;

  constructor(config: AiPatchConfig, repoPath?: string) {
    this.config = config;
    if (repoPath) {
      this.git = new GitWrapper(repoPath);
    }
  }

  async patchFinding(finding: Finding): Promise<PatchResult> {
    const result: PatchResult = {
      findingId: finding.id,
      success: false,
      originalCode: finding.snippet || '',
      patchedCode: ''
    };

    if (!finding.filePath) {
      result.error = 'No file path associated with finding';
      return result;
    }

    try {
      const fileContent = fs.readFileSync(finding.filePath, 'utf-8');

      const prompt = this.buildPrompt(finding, fileContent);

      const patchedCode = await this.callAi(prompt);

      if (!patchedCode || patchedCode.trim() === '') {
        result.error = 'AI did not return any patched code';
        return result;
      }

      result.patchedCode = this.cleanPatchedCode(patchedCode);

      if (this.git && result.patchedCode !== finding.snippet) {
        this._currentFinding = finding;
        const success = await this.applyPatch(finding.filePath, result.patchedCode);
        this._currentFinding = null;
        if (success) {
          const commitHash = await this.git.commit(
            `SecScribe: Fix ${finding.cweId} - ${finding.title}\n\nRemediated security vulnerability in ${path.basename(finding.filePath)}`
          );
          result.commitHash = commitHash || undefined;
        }
      }

      result.success = true;
    } catch (error) {
      result.error = error instanceof Error ? error.message : String(error);
    }

    return result;
  }

  async patchFindings(findings: Finding[], _autoCommit: boolean = false): Promise<PatchResult[]> {
    const results: PatchResult[] = [];

    for (const finding of findings) {
      if (finding.type === 'static' && finding.filePath) {
        const result = await this.patchFinding(finding);
        results.push(result);
      }
    }

    return results;
  }

  private buildPrompt(finding: Finding, fileContent: string): string {
    const lines = fileContent.split('\n');
    const startLine = Math.max(0, (finding.lineStart || 1) - 5);
    const endLine = Math.min(lines.length, (finding.lineEnd || finding.lineStart || 1) + 5);

    const context = lines.slice(startLine, endLine).join('\n');

    return `You are a security expert. Given the following vulnerable code snippet and its context, provide a secure replacement.

VULNERABILITY DETAILS:
- Type: ${finding.type}
- CWE: ${finding.cweId}
- Title: ${finding.title}
- Description: ${finding.description}

CODE SNIPPET (around line ${finding.lineStart}):
\`\`\`javascript
${finding.snippet || 'No snippet available'}
\`\`\`

CONTEXT (surrounding code):
\`\`\`javascript
${context}
\`\`\`

REMEDIATION GUIDANCE:
${finding.remediation}

INSTRUCTIONS:
1. Provide ONLY the corrected code block
2. Preserve the exact same interface/behavior
3. Do NOT add comments explaining the change
4. Do NOT wrap the code in markdown backticks
5. Output ONLY the replacement code that fixes this vulnerability

SECURE REPLACEMENT:`;
  }

  private async callAi(prompt: string): Promise<string> {
    if (this.config.provider === 'openai') {
      return this.callOpenAi(prompt);
    } else {
      return this.callOllama(prompt);
    }
  }

  private async callOpenAi(prompt: string): Promise<string> {
    const apiKey = this.config.apiKey || process.env.OPENAI_API_KEY;

    if (!apiKey) {
      throw new Error('OpenAI API key not configured. Set OPENAI_API_KEY environment variable or provide aiApiKey in config.');
    }

    const response = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${apiKey}`
      },
      body: JSON.stringify({
        model: this.config.model || 'gpt-4',
        messages: [
          {
            role: 'system',
            content: 'You are a security expert. Provide only corrected code without any explanations or markdown formatting.'
          },
          {
            role: 'user',
            content: prompt
          }
        ],
        temperature: 0.1,
        max_tokens: 2000
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`OpenAI API error: ${response.status} ${errorText}`);
    }

    const data = await response.json() as { choices: Array<{ message: { content: string } }> };
    return data.choices[0]?.message?.content || '';
  }

  private async callOllama(prompt: string): Promise<string> {
    const url = this.config.ollamaUrl || 'http://localhost:11434';

    const response = await fetch(`${url}/api/generate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: this.config.model || 'llama2',
        prompt,
        stream: false
      })
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Ollama API error: ${response.status} ${errorText}`);
    }

    const data = await response.json() as { response: string };
    return data.response || '';
  }

  private cleanPatchedCode(code: string): string {
    let cleaned = code.trim();

    if (cleaned.startsWith('```javascript')) {
      cleaned = cleaned.slice(13);
    } else if (cleaned.startsWith('```')) {
      cleaned = cleaned.slice(3);
    }

    if (cleaned.endsWith('```')) {
      cleaned = cleaned.slice(0, -3);
    }

    return cleaned.trim();
  }

  private async applyPatch(filePath: string, patchedCode: string): Promise<boolean> {
    try {
      const originalContent = fs.readFileSync(filePath, 'utf-8');
      const lines = originalContent.split('\n');
      const startLine = (this._currentFinding?.lineStart || 1) - 1;
      const endLine = this._currentFinding?.lineEnd || startLine + 1;

      const before = lines.slice(0, startLine);
      const after = lines.slice(endLine);
      const patchedContent = [...before, patchedCode, ...after].join('\n');

      fs.writeFileSync(filePath, patchedContent, 'utf-8');
      return true;
    } catch (error) {
      console.error('Failed to apply patch:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }
}

export function createPatchEngine(config: Config, repoPath?: string): AiPatchEngine {
  return new AiPatchEngine({
    provider: config.aiProvider || 'openai',
    apiKey: config.aiApiKey,
    model: config.aiModel || 'gpt-4',
    ollamaUrl: config.ollamaUrl
  }, repoPath);
}

export async function patchWithAi(
  finding: Finding,
  config: Config,
  repoPath?: string
): Promise<PatchResult> {
  const engine = createPatchEngine(config, repoPath);
  return engine.patchFinding(finding);
}
