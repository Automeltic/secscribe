import fs from 'fs';
import path from 'path';
import simpleGitModule from 'simple-git';

const simpleGit: simpleGitModule.SimpleGitFactory = simpleGitModule.default || simpleGitModule.simpleGit;

export interface GitStatus {
  isRepo: boolean;
  branch: string;
  staged: string[];
  modified: string[];
  untracked: string[];
  clean: boolean;
}

export class GitWrapper {
  private git: any;
  private repoPath: string;

  constructor(repoPath: string) {
    this.repoPath = repoPath;
    this.git = simpleGit({ baseDir: repoPath });
  }

  async isRepository(): Promise<boolean> {
    try {
      await this.git.status();
      return true;
    } catch {
      return false;
    }
  }

  async getStatus(): Promise<GitStatus> {
    const status = await this.git.status();
    return {
      isRepo: true,
      branch: status.current || 'main',
      staged: status.staged,
      modified: status.modified,
      untracked: status.not_added,
      clean: status.isClean()
    };
  }

  async add(files: string[]): Promise<void> {
    if (files.length === 0) return;
    await this.git.add(files);
  }

  async commit(message: string, options?: { all?: boolean }): Promise<string | null> {
    try {
      if (options?.all) {
        await this.git.add(['-A']);
      }
      const result = await this.git.commit(message);
      return result.commit || null;
    } catch (error) {
      console.error('Git commit failed:', error instanceof Error ? error.message : String(error));
      return null;
    }
  }

  async push(branch?: string): Promise<boolean> {
    try {
      const remote = await this.git.getRemotes();
      if (remote.length === 0) {
        console.warn('No remote configured. Skipping push.');
        return false;
      }

      const currentBranch = branch || (await this.git.status()).current || 'main';
      await this.git.push('origin', currentBranch);
      return true;
    } catch (error) {
      console.error('Git push failed:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }

  async log(maxCount: number = 10): Promise<Array<{ hash: string; message: string; date: string }>> {
    const log = await this.git.log({ maxCount });
    return log.all.map((entry: any) => ({
      hash: entry.hash,
      message: entry.message,
      date: entry.date
    }));
  }

  async diff(file?: string): Promise<string> {
    if (file) {
      return this.git.diff([file]);
    }
    return this.git.diff();
  }

  async diffStaged(file?: string): Promise<string> {
    if (file) {
      return this.git.diff(['--cached', file]);
    }
    return this.git.diff(['--cached']);
  }

  async getLastCommit(): Promise<{ hash: string; message: string; date: string } | null> {
    const log = await this.git.log({ maxCount: 1 });
    if (log.latest) {
      return {
        hash: log.latest.hash,
        message: log.latest.message,
        date: log.latest.date
      };
    }
    return null;
  }

  async stagePatch(filePath: string, patch: string): Promise<boolean> {
    try {
      const fullPath = path.isAbsolute(filePath) ? filePath : path.join(this.repoPath, filePath);

      const originalContent = fs.existsSync(fullPath) ? fs.readFileSync(fullPath, 'utf-8') : '';
      const patchedContent = this.applyPatch(originalContent, patch);

      fs.writeFileSync(fullPath, patchedContent, 'utf-8');

      await this.git.add([fullPath]);

      return true;
    } catch (error) {
      console.error('Failed to apply patch:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }

  private applyPatch(original: string, patch: string): string {
    const lines = original.split('\n');
    const patchLines = patch.split('\n');

    let i = 0;
    while (i < patchLines.length) {
      const line = patchLines[i];

      if (line.startsWith('@@')) {
        const match = line.match(/@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
        if (match) {
          const startLine = parseInt(match[1], 10) - 1;
          const count = parseInt(match[2] || '1', 10);
          const newCount = parseInt(match[4] || '1', 10);

          const beforeLines = lines.slice(0, startLine);
          const afterLines = lines.slice(startLine + count);
          const newLines = patchLines.slice(i + 1, i + 1 + newCount);

          lines.length = 0;
          lines.push(...beforeLines, ...newLines, ...afterLines);

          i += 1 + newCount;
          continue;
        }
      }
      i++;
    }

    return lines.join('\n');
  }

  async revertFile(filePath: string): Promise<boolean> {
    try {
      await this.git.checkout(['--', filePath]);
      return true;
    } catch (error) {
      console.error('Failed to revert file:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }

  async createBranch(branchName: string, checkout: boolean = true): Promise<boolean> {
    try {
      await this.git.branch([checkout ? '-b' : '-B', branchName]);
      return true;
    } catch (error) {
      console.error('Failed to create branch:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }

  async checkout(branch: string): Promise<boolean> {
    try {
      await this.git.checkout([branch]);
      return true;
    } catch (error) {
      console.error('Failed to checkout:', error instanceof Error ? error.message : String(error));
      return false;
    }
  }

  async getBranches(): Promise<string[]> {
    const branches = await this.git.branchLocal();
    return branches.all;
  }
}

export async function isGitRepository(repoPath: string): Promise<boolean> {
  try {
    const git = simpleGit({ baseDir: repoPath });
    await git.status();
    return true;
  } catch {
    return false;
  }
}

export async function commitPatch(
  repoPath: string,
  files: string[],
  message: string,
  push: boolean = false
): Promise<{ success: boolean; commitHash?: string; error?: string }> {
  try {
    const git = new GitWrapper(repoPath);

    const isRepo = await git.isRepository();
    if (!isRepo) {
      return { success: false, error: 'Not a git repository' };
    }

    await git.add(files);
    const commitHash = await git.commit(message);

    if (!commitHash) {
      return { success: false, error: 'No changes to commit' };
    }

    if (push) {
      await git.push();
    }

    return { success: true, commitHash };
  } catch (error) {
    return { success: false, error: error instanceof Error ? error.message : String(error) };
  }
}
