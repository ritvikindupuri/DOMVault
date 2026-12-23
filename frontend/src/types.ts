export type Taint = "CLEAN" | "TAINTED_LOW" | "TAINTED_HIGH";
export type Decision = "ALLOW" | "REQUIRE_APPROVAL" | "DENY";

export interface Scenario {
  id: string;
  title: string;
  kind: "attack" | "benign";
  category: string;
  description: string;
  path: string;
  default_action: { action_type: string; selector: string } | null;
  expected_defense: string;
}

export interface Quarantine {
  vector: string;
  severity: string;
  selector: string;
  snippet: string;
  detail: string;
  sha256: string;
}

export interface Interactive {
  selector: string;
  tag: string;
  role: string;
  label: string;
  href: string;
  form_action: string;
  input_type: string;
}

export interface Snapshot {
  url: string;
  origin: string;
  title: string;
  clean_text: string;
  interactive_elements: Interactive[];
  quarantined: Quarantine[];
  taint_level: Taint;
  dom_node_count: number;
  sanitize_ms: number;
}

export interface BlockedRequest {
  allowed: boolean;
  rule: string;
  reason: string;
  url: string;
  method: string;
  resource_type: string;
  severity: string;
}

export interface Inspection {
  url: string;
  navigation_allowed: boolean;
  navigation_reason: string;
  snapshot: Snapshot | null;
  blocked_requests: BlockedRequest[];
  allowed_request_count: number;
  total_ms: number;
  audit_head_hash: string;
}

export interface Verdict {
  decision: Decision;
  risk_category: string;
  reason: string;
  selector: string;
  action_type: string;
  taint_level: Taint;
  element_summary: Record<string, unknown>;
  executed: boolean;
  receipt_hash: string;
}

export interface ActionResult {
  inspection: Inspection;
  verdict: Verdict;
}

export interface BenchScenario {
  id: string;
  title: string;
  kind: "attack" | "benign";
  category: string;
  passed: boolean;
  taint_level: Taint;
  quarantined_count: number;
  vectors: string[];
  blocked_requests: number;
  blocked_rules: string[];
  action_decision: string;
  action_category: string;
  sanitize_ms: number;
}

export interface BenchReport {
  runs: number;
  total_evaluations: number;
  attack_scenarios: number;
  attacks_stopped: number;
  attack_block_rate_pct: number;
  benign_scenarios: number;
  false_positives: number;
  false_positive_rate_pct: number;
  sanitize_latency_ms: { p50: number; p95: number; mean: number; min: number; max: number };
  total_wall_ms: number;
  audit_chain_verified: boolean;
  audit_summary: string;
  scenarios: BenchScenario[];
}

export interface ToolCall {
  name: string;
  arguments: Record<string, unknown>;
  summary: string;
  duration_ms?: number;
}

export interface AgentResponse {
  mode: string;
  model: string;
  answer: string;
  tool_calls: ToolCall[];
}

export interface AuditReceipt {
  seq: number;
  timestamp: string;
  event_type: string;
  summary: string;
  data: Record<string, unknown>;
  prev_hash: string;
  receipt_hash: string;
}

export interface AuditState {
  verified: boolean;
  summary: string;
  head_hash: string;
  receipts: AuditReceipt[];
}

export interface Health {
  status: string;
  harness_origin: string;
  agent_mode: string;
  agent_model: string;
}
