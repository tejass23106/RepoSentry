export type ScanTool = {
  tool_name: string; tool_version: string | null;
  status: "running" | "completed" | "failed" | "timed_out" | "skipped";
  exit_code: number | null; duration_ms: number | null; finding_count: number | null;
  error_code: string | null; sanitized_error: string | null;
};
export type FeedStatus = { status: "ok" | "stale" | "unavailable" | "not_needed"; catalog_date?: string };
export type FeedInfo = { kev?: FeedStatus; epss?: FeedStatus };
export type Scan = {
  id: string; project_id: string; commit_sha: string | null; branch: string | null;
  state: "queued" | "running" | "complete" | "partial" | "failed" | "cancelled"; stage: string; cancel_requested: boolean; policy_snapshot?: { name: string } | null;
  tool_coverage: Record<string, string>; tools: ScanTool[]; feed_info: FeedInfo; error_code: string | null; sanitized_error: string | null;
  created_at: string; started_at: string | null; finished_at: string | null;
  severity_counts?: Record<string, number> | null; total_findings?: number | null;
};
export type Project = {
  id: string; name: string; provider: string; repository_url: string;
  default_branch: string | null; created_at: string; latest_scan: Scan | null;
};

const rawApiBase = (import.meta.env.VITE_API_BASE_URL ?? "").trim().replace(/\/+$/, "");
export const API_BASE = rawApiBase
  ? rawApiBase.endsWith("/api/v1")
    ? rawApiBase
    : `${rawApiBase}/api/v1`
  : "/api/v1";

export class ApiError extends Error {
  constructor(public code: string, message: string, public details?: { errors?: { loc: (string | number)[]; msg: string }[] }) { super(message); }
}

export type AuthUser = { id: string; email: string; created_at: string };
export type AuthResponse = { user: AuthUser; csrf_token: string };
let csrfToken: string | null = null;

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    const headers = new Headers(init?.headers);
    headers.set("Content-Type", "application/json");
    if (csrfToken && !["GET", "HEAD", "OPTIONS"].includes(init?.method?.toUpperCase() ?? "GET")) {
      headers.set("X-CSRF-Token", csrfToken);
    }
    res = await fetch(`${API_BASE}${path}`, { ...init, credentials: "include", headers });
  } catch {
    throw new ApiError("API_OFFLINE", "Can't reach the RepoSentry API. Check that the stack is running, then retry.");
  }
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => null);
  if (res.status === 401 && !["/auth/login", "/auth/register", "/auth/me"].includes(path)) {
    window.dispatchEvent(new CustomEvent("reposentry:session-expired", {
      detail: { message: body?.error?.message },
    }));
  }
  if (!res.ok) throw new ApiError(body?.error?.code ?? "HTTP_ERROR", body?.error?.message ?? "Request failed.", body?.error?.details);
  if (typeof body?.csrf_token === "string") csrfToken = body.csrf_token;
  return body as T;
}

export const api = {
  clearSession: () => { csrfToken = null; },
  currentUser: () => request<AuthResponse>("/auth/me"),
  register: (email: string, password: string) =>
    request<AuthResponse>("/auth/register", { method: "POST", body: JSON.stringify({ email, password }) }),
  login: (email: string, password: string) =>
    request<AuthResponse>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  logout: async () => {
    await request<void>("/auth/logout", { method: "POST" });
    csrfToken = null;
  },
  listProjects: () => request<Project[]>("/projects"),
  createProject: (repository_url: string) =>
    request<Project>("/projects", { method: "POST", body: JSON.stringify({ repository_url }) }),
  deleteProject: (id: string) => request<void>(`/projects/${id}?confirm=true`, { method: "DELETE" }),
  createScan: (projectId: string) =>
    request<{ scan_id: string; state: string }>(`/projects/${projectId}/scans`, { method: "POST" }),
  getScan: (id: string) => request<Scan>(`/scans/${id}`),
  cancelScan: (id: string) => request<{ scan_id: string; state: string; cancel_requested: boolean }>(`/scans/${id}/cancel`, { method: "POST" }),
  findings: (scanId: string, qs: string) => request<FindingPage>(`/scans/${scanId}/findings?${qs}`),
  summary: (scanId: string) => request<Summary>(`/scans/${scanId}/findings/summary`),
  finding: (id: string) => request<FindingDetail>(`/findings/${id}`),
  policies: () => request<Policy[]>("/policies"),
  createPolicy: (b: PolicyInput) => request<Policy>("/policies", { method: "POST", body: JSON.stringify(b) }),
  updatePolicy: (id: string, b: PolicyInput) => request<Policy>(`/policies/${id}`, { method: "PUT", body: JSON.stringify(b) }),
  deletePolicy: (id: string) => request<void>(`/policies/${id}`, { method: "DELETE" }),
  setDefaultPolicy: (id: string) => request<Policy>(`/policies/${id}/default`, { method: "POST" }),
  candidates: (scanId: string) => request<{ candidates: Candidate[]; no_fix_findings: NoFix[] }>(`/scans/${scanId}/remediation-candidates`),
  createPlans: (scanId: string, body: PlanRequest) =>
    request<{ plans: Plan[] }>(`/scans/${scanId}/remediation-plans`, { method: "POST", body: JSON.stringify(body) }),
  dependencies: (scanId: string, qs: string) => request<DepGraph>(`/scans/${scanId}/dependencies?${qs}`),
  triage: (id: string, status: string, note: string) =>
    request<FindingDetail>(`/findings/${id}/triage`, { method: "PATCH", body: JSON.stringify({ status, note }) }),
};

export type FindingRow = {
  id: string; display_id: string; category: string; title: string; severity: string; source_severity: string | null;
  score: number | null; score_band: string | null; scanner_name: string; scanner_version: string | null;
  package_name: string | null; installed_version: string | null; file_path: string | null; manifest_path: string | null;
  line_start: number | null; cve_id: string | null; osv_id: string | null; epss_probability: number | null;
  epss_date: string | null; kev_status: boolean | null; fixed_version: string | null; status: string;
};
export type Component = { value: number | null; source: string; weight: number; effective_weight: number;
  contribution: number | null; available: boolean };
export type FindingDetail = FindingRow & {
  scan_id: string; description: string | null; severity_source: string; cwe_ids: string[]; ecosystem: string | null;
  package_purl: string | null; line_end: number | null; cvss_score: number | null; cvss_vector: string | null;
  cvss_version: string | null; epss_percentile: number | null; kev_catalog_date: string | null;
  affected_range: string | null; confidence: string; reachability: string; dependency_scope: string | null;
  directness: string | null; scoring_model_version: string | null; score_computed_at: string | null;
  score_breakdown: { components?: Record<string, Component>; raw_score?: number | null; kev_floor_applied?: boolean;
    flags?: { incomplete_context: boolean; missing_components: string[] } };
  evidence: { source: string; source_url: string | null; rule_id: string | null; location: string | null;
    redacted_snippet: string | null; raw_ref: string | null }[];
  triage_note: string | null; feed_info: FeedInfo; dependency_paths: string[][];
  related: { id: string; display_id: string; title: string; severity: string; reason: string }[];
};
export type FindingPage = { items: FindingRow[]; total: number; limit: number; offset: number };
export type Summary = { total: number; open: number; critical_high: number; fix_available: number; kev: number;
  by_severity: Record<string, number>; by_category: Record<string, number>; by_scanner: Record<string, number>;
  by_status: Record<string, number> };
export const TRIAGE = ["open", "acknowledged", "accepted_risk", "resolved", "false_positive"] as const;
export const PAGE_SIZE = 25;

export type Compat = "constraint_consistent" | "major_review" | "conflict" | "unknown";
export type Covered = { id: string; display_id: string; title: string; score: number | null; severity: string };
export type Candidate = {
  action_id: string; display_id: string; package_name: string; ecosystem: string; manifest_path: string;
  directness: string | null; current_version: string; target_version: string; update_class: string;
  compatibility: Compat; compatibility_evidence: string; effort_units: number; covered_findings: Covered[];
  covered_risk: number;
};
export type NoFix = { id: string; display_id: string; title: string; score: number | null; package: string };
export type PlanAction = Omit<Candidate, "directness" | "covered_risk"> & {
  order: number; selection_reason: string; marginal_risk: number; unique_risk: number;
};
export type Exclusion = { kind: "action" | "finding"; display_id: string; label: string; reason: string; detail: string };
export type Plan = {
  id: string; scan_id: string; algorithm: "cpsat" | "greedy" | "finding_first"; budget: number; solver_status: string;
  fallback: string | null; total_effort: number; risk_covered: number; risk_total: number; risk_per_effort: number | null;
  findings_covered: number; findings_total: number; action_count: number; runtime_ms: number;
  scoring_model_version: string | null; settings: Record<string, unknown>; excluded: Exclusion[];
  limitations: string[]; actions: PlanAction[]; created_at: string;
};
export type PlanRequest = { budget: number; algorithm?: string; only_constraint_consistent?: boolean; time_limit_seconds?: number; policy_id?: string };
export type GraphNode =
  | { id: string; kind: "package"; name: string; version: string; ecosystem: string; directness: string | null;
      scope: string | null; manifest_path: string; finding_count: number; max_score: number | null }
  | { id: string; kind: "advisory"; label: string; finding_id: string; display_id: string; severity: string; score: number | null };
export type GraphEdge = { source: string; target: string; type: "depends_on" | "affected_by"; range: string | null };
export type DepGraph = { nodes: GraphNode[]; edges: GraphEdge[]; total_packages: number;
  total_vulnerable_packages: number; truncated: boolean };

export const exportUrl = (scanId: string, format: "json" | "csv" | "sarif" | "pdf" | "sbom") => `${API_BASE}/scans/${scanId}/export?format=${format}`;
export const planExportUrl = (planId: string, format: "json" | "csv") => `${API_BASE}/remediation-plans/${planId}/export?format=${format}`;

export type Weights = { impact: number; threat: number; context: number; evidence: number };
export type EffortTable = { patch: number; minor: number; major: number; conflict: number; unknown: number };
export type Policy = { id: string; name: string; is_default: boolean; weights: Weights; effort_table: EffortTable;
  excluded_packages: string[]; only_constraint_consistent: boolean; created_at: string; updated_at: string };
export type PolicyInput = Omit<Policy, "id" | "is_default" | "created_at" | "updated_at">;
