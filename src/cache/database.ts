import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { Project, Scan, Finding } from '../types.js';

export class CacheDatabase {
  private db: Database.Database;
  private dbPath: string;

  constructor(projectPath: string) {
    this.dbPath = path.join(projectPath, '.secscribe', 'cache.db');

    const dir = path.dirname(this.dbPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    this.db = new Database(this.dbPath);
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        root_path TEXT UNIQUE NOT NULL,
        created_at TEXT DEFAULT (datetime('now'))
      );

      CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        duration_ms INTEGER,
        total_findings INTEGER DEFAULT 0,
        status TEXT DEFAULT 'running',
        FOREIGN KEY (project_id) REFERENCES projects(id)
      );

      CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL,
        type TEXT NOT NULL,
        severity TEXT NOT NULL,
        cwe_id TEXT,
        title TEXT NOT NULL,
        description TEXT,
        file_path TEXT,
        line_start INTEGER,
        line_end INTEGER,
        snippet TEXT,
        remediation TEXT,
        package_name TEXT,
        package_version TEXT,
        advisory_url TEXT,
        created_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY (scan_id) REFERENCES scans(id)
      );

      CREATE TABLE IF NOT EXISTS cache_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL,
        file_path TEXT NOT NULL,
        file_hash TEXT NOT NULL,
        last_scanned_at TEXT NOT NULL,
        FOREIGN KEY (project_id) REFERENCES projects(id),
        UNIQUE(project_id, file_path)
      );

      CREATE INDEX IF NOT EXISTS idx_cache_project ON cache_entries(project_id);
      CREATE INDEX IF NOT EXISTS idx_cache_file ON cache_entries(file_path);
      CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
      CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
    `);
  }

  getOrCreateProject(rootPath: string): Project {
    const stmt = this.db.prepare(`
      INSERT INTO projects (root_path) VALUES (?)
      ON CONFLICT(root_path) DO UPDATE SET root_path = root_path
      RETURNING *
    `);

    const row = stmt.get(rootPath) as any;
    return {
      id: row.id,
      rootPath: row.root_path,
      createdAt: row.created_at
    };
  }

  createScan(projectId: number): Scan {
    const stmt = this.db.prepare(`
      INSERT INTO scans (project_id, started_at, status) VALUES (?, ?, 'running')
      RETURNING *
    `);

    const now = new Date().toISOString();
    const row = stmt.get(projectId, now) as any;

    return {
      id: row.id,
      projectId: row.project_id,
      startedAt: row.started_at,
      status: row.status,
      totalFindings: 0
    };
  }

  completeScan(scanId: number, totalFindings: number, durationMs: number): void {
    const stmt = this.db.prepare(`
      UPDATE scans
      SET finished_at = ?, duration_ms = ?, total_findings = ?, status = 'completed'
      WHERE id = ?
    `);

    stmt.run(new Date().toISOString(), durationMs, totalFindings, scanId);
  }

  failScan(scanId: number): void {
    const stmt = this.db.prepare(`
      UPDATE scans SET finished_at = ?, status = 'failed' WHERE id = ?
    `);

    stmt.run(new Date().toISOString(), scanId);
  }

  saveFindings(scanId: number, findings: Finding[]): void {
    const stmt = this.db.prepare(`
      INSERT INTO findings (
        scan_id, type, severity, cwe_id, title, description,
        file_path, line_start, line_end, snippet, remediation,
        package_name, package_version, advisory_url
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertMany = this.db.transaction((finds: Finding[]) => {
      for (const f of finds) {
        stmt.run(
          scanId,
          f.type,
          f.severity,
          f.cweId,
          f.title,
          f.description,
          f.filePath || null,
          f.lineStart || null,
          f.lineEnd || null,
          f.snippet || null,
          f.remediation,
          f.packageName || null,
          f.packageVersion || null,
          f.advisoryUrl || null
        );
      }
    });

    insertMany(findings);
  }

  getCacheEntries(projectId: number): Map<string, string> {
    const stmt = this.db.prepare(`
      SELECT file_path, file_hash FROM cache_entries WHERE project_id = ?
    `);

    const rows = stmt.all(projectId) as any[];
    const map = new Map<string, string>();

    for (const row of rows) {
      map.set(row.file_path, row.file_hash);
    }

    return map;
  }

  updateCache(projectId: number, entries: Array<{ filePath: string; fileHash: string }>): void {
    const stmt = this.db.prepare(`
      INSERT INTO cache_entries (project_id, file_path, file_hash, last_scanned_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(project_id, file_path) DO UPDATE SET
        file_hash = excluded.file_hash,
        last_scanned_at = excluded.last_scanned_at
    `);

    const now = new Date().toISOString();
    const updateMany = this.db.transaction((ents: typeof entries) => {
      for (const e of ents) {
        stmt.run(projectId, e.filePath, e.fileHash, now);
      }
    });

    updateMany(entries);
  }

  getLastScan(projectId: number): Scan | null {
    const stmt = this.db.prepare(`
      SELECT * FROM scans
      WHERE project_id = ? AND status = 'completed'
      ORDER BY finished_at DESC
      LIMIT 1
    `);

    const row = stmt.get(projectId) as any;
    if (!row) return null;

    return {
      id: row.id,
      projectId: row.project_id,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      durationMs: row.duration_ms,
      totalFindings: row.total_findings,
      status: row.status
    };
  }

  getScanFindings(scanId: number): Finding[] {
    const stmt = this.db.prepare(`
      SELECT * FROM findings WHERE scan_id = ? ORDER BY severity, id
    `);

    const rows = stmt.all(scanId) as any[];

    return rows.map(row => ({
      id: `cached-${row.id}`,
      type: row.type as 'static' | 'dependency',
      severity: row.severity as any,
      cweId: row.cwe_id,
      title: row.title,
      description: row.description || '',
      filePath: row.file_path || undefined,
      lineStart: row.line_start || undefined,
      lineEnd: row.line_end || undefined,
      snippet: row.snippet || undefined,
      remediation: row.remediation || '',
      packageName: row.package_name || undefined,
      packageVersion: row.package_version || undefined,
      advisoryUrl: row.advisory_url || undefined,
      createdAt: row.created_at
    }));
  }

  getAllFindings(projectId: number): Finding[] {
    const stmt = this.db.prepare(`
      SELECT f.* FROM findings f
      JOIN scans s ON f.scan_id = s.id
      WHERE s.project_id = ? AND s.status = 'completed'
      ORDER BY f.severity, f.id
    `);

    const rows = stmt.all(projectId) as any[];

    return rows.map(row => ({
      id: `cached-${row.id}`,
      type: row.type as 'static' | 'dependency',
      severity: row.severity as any,
      cweId: row.cwe_id,
      title: row.title,
      description: row.description || '',
      filePath: row.file_path || undefined,
      lineStart: row.line_start || undefined,
      lineEnd: row.line_end || undefined,
      snippet: row.snippet || undefined,
      remediation: row.remediation || '',
      packageName: row.package_name || undefined,
      packageVersion: row.package_version || undefined,
      advisoryUrl: row.advisory_url || undefined,
      createdAt: row.created_at
    }));
  }

  close(): void {
    this.db.close();
  }

  clear(projectId?: number): void {
    if (projectId) {
      this.db.prepare('DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE project_id = ?)').run(projectId);
      this.db.prepare('DELETE FROM scans WHERE project_id = ?').run(projectId);
      this.db.prepare('DELETE FROM cache_entries WHERE project_id = ?').run(projectId);
    } else {
      this.db.exec('DELETE FROM findings');
      this.db.exec('DELETE FROM scans');
      this.db.exec('DELETE FROM cache_entries');
    }
  }
}

export function createCache(projectPath: string): CacheDatabase {
  return new CacheDatabase(projectPath);
}
