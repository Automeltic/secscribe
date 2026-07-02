export { loadConfig, mergeConfigs, getConfigFromEnv } from './config/loader.js';
export { walkDirectory, createFileHash, getChangedFiles } from './walker/walker.js';
export { Analyzer, classifySeverity, getSeverityScore } from './analyzer/analyzer.js';
export { scanDependencies, formatDependencyFindings } from './deps/scanner.js';
export { owaspPatterns, getPatternById, getPatternsBySeverity, getAllPatterns } from './patterns/registry.js';
export {
  mergeFindings,
  countBySeverity,
  groupByFile,
  groupByPackage,
  createScanResult,
  filterFindingsByThreshold,
  deduplicateFindings
} from './merger/merger.js';
export { generateReport, formatReportForCi } from './report/generator.js';
export { AiPatchEngine, createPatchEngine, patchWithAi } from './patch/engine.js';
export { GitWrapper, commitPatch, isGitRepository } from './git/wrapper.js';
export { CacheDatabase, createCache } from './cache/database.js';
export * from './types.js';
