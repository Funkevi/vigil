export type Eco = "npm" | "pypi";
export type Verdict = "clean" | "low" | "suspicious" | "malicious";
export type Sev = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  rule: string;
  title: string;
  severity: Sev;
  stage: string;
  category: string;
  confidence: number;
  description: string;
  file?: string | null;
  line?: number | null;
  snippet?: string | null;
  context?: string | null;
  evidence: Record<string, any>;
  source: string;
}

export interface Vulnerability {
  id: string;
  summary: string;
  severity?: string | null;
  aliases: string[];
  malicious: boolean;
  package?: string | null;
  version?: string | null;
  fixed?: string | null;
  url?: string | null;
}

export interface Provenance {
  status: "verified" | "failed" | "absent" | "unsupported" | "error";
  summary: string;
  slsa_level: number;
  builder?: string | null;
  source_repo?: string | null;
  source_commit?: string | null;
  source_ref?: string | null;
  workflow?: string | null;
  issuer?: string | null;
  identity?: string | null;
  rekor_log_index?: number | null;
  rekor_url?: string | null;
  repo_matches_metadata?: boolean | null;
  predicate_type?: string | null;
  subject_digest_match?: boolean | null;
  details: string[];
}

export interface Dynamic {
  status: "completed" | "unavailable" | "error" | "skipped" | "timeout";
  backend?: string | null;
  message: string;
  duration_s?: number | null;
  processes: { phase: string; pid: number; path: string; argv: string[]; ts?: string }[];
  network: { phase: string; ip: string; port: number; result?: string }[];
  dns: { qname: string; qtype?: string; t?: number }[];
  http: Record<string, any>[];
  file_reads: { phase: string; path: string; process?: string }[];
  file_writes: { path: string; change: string; kind: string; size?: number }[];
  honeytoken_hits: { token: string; where: string; encoding: string }[];
  phases: { phase: string; rc: number; status: string; duration: number; stdout: string; stderr: string }[];
}

export interface Meta {
  ecosystem: Eco;
  name: string;
  version: string;
  description: string;
  license?: string | null;
  homepage?: string | null;
  repository?: string | null;
  author?: string | null;
  maintainers: { name?: string | null; email?: string | null }[];
  publisher?: string | null;
  previous_version?: string | null;
  previous_publisher?: string | null;
  published_at?: string | null;
  created_at?: string | null;
  versions_count: number;
  latest_version?: string | null;
  dependencies: Record<string, string>;
  scripts: Record<string, string>;
  downloads_last_month?: number | null;
  deprecated?: string | null;
  has_provenance_flag: boolean;
  keywords: string[];
}

export interface Lookalike { target: string; technique: string; distance: number; target_downloads?: number | null; score: number }
export interface DepNode { name: string; version?: string | null; spec?: string | null; depth: number; parent?: string | null; flags: string[]; license?: string | null }
export interface Decoded { file: string; line?: number | null; encoding: string; preview: string; size: number }
export interface FileEntry { path: string; size: number; flagged?: boolean; context?: string | null; lang?: string | null }

export interface ScanResult {
  id: string;
  kind: "package";
  created_at: string;
  duration_s: number;
  ecosystem: Eco;
  name: string;
  version: string;
  score: number;
  verdict: Verdict;
  headline: string;
  story: string[];
  recommendation: string;
  meta?: Meta | null;
  artifacts: { filename: string; kind: string; url?: string | null; size: number; sha256: string; sha512: string; hash_verified?: boolean | null; file_count: number }[];
  findings: Finding[];
  name_analysis: { is_popular: boolean; popularity_rank?: number | null; lookalikes: Lookalike[]; suggestion?: string | null; internal_match?: string | null };
  provenance: Provenance;
  vulnerabilities: Vulnerability[];
  dynamic: Dynamic;
  decoded_payloads: Decoded[];
  dependencies: DepNode[];
  files: FileEntry[];
  stage_scores: Record<string, number>;
  timings: Record<string, number>;
  warnings: string[];
  options: Record<string, any>;
}

export interface ProjectDep {
  ecosystem: Eco;
  name: string;
  version?: string | null;
  spec?: string | null;
  purl: string;
  direct: boolean;
  dev: boolean;
  optional: boolean;
  source_file: string;
  license?: string | null;
  remote?: string | null;
  install_script?: boolean | null;
  exists?: boolean | null;
  published_at?: string | null;
  deprecated?: string | null;
  score: number;
  verdict: Verdict;
  reasons: string[];
  findings: Finding[];
  vulnerabilities: Vulnerability[];
  deep_scanned: boolean;
  deep_scan_id?: string | null;
  lookalike_of?: string | null;
}

export interface ProjectResult {
  id: string;
  kind: "project";
  created_at: string;
  duration_s: number;
  name: string;
  files: string[];
  ecosystems: string[];
  score: number;
  verdict: Verdict;
  headline: string;
  story: string[];
  recommendation: string;
  deps: ProjectDep[];
  counts: Record<string, number>;
  timings: Record<string, number>;
  warnings: string[];
}

export interface FileChange { path: string; change: "added" | "removed" | "modified"; old_size?: number | null; new_size?: number | null; added_lines: number; removed_lines: number; patch?: string | null; context?: string | null; flagged: boolean }

export interface DiffResult {
  id: string;
  kind: "diff";
  created_at: string;
  duration_s: number;
  ecosystem: Eco;
  name: string;
  from_version: string;
  to_version: string;
  score_from: number;
  score_to: number;
  verdict: Verdict;
  headline: string;
  summary: string[];
  files: FileChange[];
  new_findings: Finding[];
  resolved_findings: Finding[];
  hooks_from: Record<string, string>;
  hooks_to: Record<string, string>;
  deps_added: Record<string, string>;
  deps_removed: Record<string, string>;
  deps_changed: Record<string, [string, string]>;
  publisher_from?: string | null;
  publisher_to?: string | null;
  maintainers_added: string[];
  maintainers_removed: string[];
  provenance_from?: string | null;
  provenance_to?: string | null;
  warnings: string[];
}

export type AnyResult = ScanResult | ProjectResult | DiffResult;

export interface JobEvent { type: string; stage?: string; status?: string; message?: string; level?: string; t?: number; result_id?: string; code?: string; verdict?: Verdict }

export interface SystemInfo {
  version: string;
  sandbox: { available: boolean; backend?: string | null; image_ready?: boolean; message: string };
  auth_required: boolean;
  offline: boolean;
  stats: Record<string, number>;
  stages: { id: string; label: string }[];
  project_stages: { id: string; label: string }[];
  limits: Record<string, number>;
}

export interface HistoryItem { id: string; kind: "package" | "project" | "diff"; ecosystem?: string; name: string; version?: string | null; verdict: Verdict; score: number; headline: string; created_at: string }
