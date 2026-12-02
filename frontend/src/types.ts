// 与后端 Pydantic 模型对应（src/campus_aegis/models/*）
export interface MetricItem {
  id: string;
  name: string;
  threshold: string;
  design_target: string;
  actual: number | null;
  actual_secondary?: number | null;
  passed: boolean | null;
  provenance?: string | null;
  instrumentation?: string[];
  subsystems: string[];
  milestone: string;
  verification: string;
}

export interface TaskStepOutcome {
  index: number;
  tool: string;
  status: string;
  duration_ms: number;
  simulated?: boolean;
  error?: string | null;
}

export interface TaskRunResult {
  task_id: string;
  type: string;
  state: string;
  agent_role: string | null;
  duration_ms: number;
  steps: TaskStepOutcome[];
  checkpoint_ids: string[];
  critic: { agree: boolean; reasons: string[]; escalation: string } | null;
  messages: string[];
}

export interface SubGraphNode {
  node_id: string;
  label: string;
  props: Record<string, unknown>;
  confidence: number;
}

export interface SubGraphEdge {
  edge_id: string;
  rel_type: string;
  src_id: string;
  dst_id: string;
  valid_from: string;
  valid_to: string | null;
  confidence: number;
  evidence_ids: string[];
}

// §5.7.2 四段式可解释预警卡片
export type ExplainSectionKey =
  | 'attribution_evidence'
  | 'spatial_responsibility'
  | 'attack_progression'
  | 'response_and_rollback';

export interface ExplainCard {
  card_id: string;
  title: string;
  sections: Record<ExplainSectionKey, { title: string; content: string; citations: string[]; verified: boolean }>;
  citation_verified: boolean;
  sextuple?: {
    conclusion: string;
    confidence: number;
    calibrated_confidence: number | null;
    evidence_chain: { subgraph_ids: string[]; log_ids: string[]; rule_ids: string[]; retrieval_ids: string[] };
    impact: Record<string, unknown>;
    suggested_actions: { action: string; approval_level: string; rollback?: string | null }[];
    counter_evidence: string[];
    uncertainty?: string | null;
  };
}

export interface HealthPayload {
  status: string;
  version: string;
  started: boolean;
  deployment_mode: string;
  env: string;
  bus: { backend: string; stats: Record<string, unknown> };
  command_bus: { backend: string; stats: Record<string, unknown> } | null;
  graph: { backend: string; nodes: number; edges: number; error?: string };
  counts: {
    adapters: number;
    agents: number;
    mcp_tools: number;
    playbooks: number;
    services: number;
  };
}

export interface AgentRoleInfo {
  role: string;
  alias: string;
  responsibilities: string[];
  default_tools: string[];
  sla: Record<string, unknown>;
  design_ref: string;
}

export interface GraphSnapshot {
  backend: string;
  nodes: number;
  edges: number;
  active_edges?: number;
  closed_edges?: number;
  by_label: Record<string, number>;
  by_relation?: Record<string, number>;
  taken_at?: string;
}

export interface DashboardSnapshot {
  generated_at: string;
  deployment_mode: string;
  runtime_profile: string;
  graph?: GraphSnapshot;
  bus?: Record<string, unknown>;
  audit?: {
    backend: string;
    records: number;
    by_category?: Record<string, number>;
    merkle_root?: string;
    head_hash?: string;
  };
  agents?: { count: number };
  tools?: { count: number };
  playbooks?: { count: number };
  adapters?: { count: number };
  orchestrator?: {
    tasks: number;
    states: Record<string, number>;
    success_rate: number;
    queue_len: number;
  };
  detection?: {
    alerts_total: number;
    review_used_today: number;
    review_budget: number;
  };
  soar?: Record<string, unknown>;
  metrics?: MetricItem[];
}

export interface AssetProps {
  device_uuid?: string;
  name?: string;
  type?: string;
  asset_type?: string;
  status?: string;
  criticality?: number;
  zone?: string;
  vlan?: number;
  building?: string;
  floor?: string;
  room?: string;
  switch_port?: string;
  last_seen_src_ip?: string;
  confidence?: number;
  identification_confidence?: number;
  identification_id?: string;
  identification_layer?: string;
  identification_evidence?: string[];
  needs_human_review?: boolean;
  confirmed_asset_type?: string;
  human_confirmation?: Confirmation;
  human_review_head?: Confirmation;
}

export interface Confirmation {
  id: string;
  asset_type: string | null;
  operation?: 'correct' | 'revoke';
  actor: string;
  confirmed_at: string;
  reason: string;
  evidence_ids: string[];
}

export interface AssetNode {
  node_id: string;
  label: string;
  props: AssetProps;
  evidence_ids: string[];
  source: string;
  confidence?: number;
  valid_from?: string;
}

export interface CampusBuildingSummary {
  name: string;
  zone: string;
  total: number;
  registered: number;
  shadow: number;
  identified: number;
  needs_review: number;
  critical: number;
  kinds: Array<{ kind: string; count: number }>;
}

export interface CampusPayload {
  generated_at: string;
  total: number;
  registered: number;
  shadow: number;
  identified: number;
  needs_review: number;
  critical: number;
  building_count: number;
  buildings: CampusBuildingSummary[];
  zones: Array<{ name: string; total: number }>;
}

export interface JobRecord {
  id: string;
  kind: string;
  state: string;
  attempts: number;
  max_attempts: number;
  created_at: number;
  updated_at?: number;
  error: string | null;
  result: unknown;
  actor?: string;
  payload?: unknown;
}

export interface ApprovalDecision {
  approved: boolean;
  auto: boolean;
  mode: string;
  human_signatures: string[];
  machine_signatures: string[];
  decided_at: string;
  reason: string;
  decided_by: string | null;
}

export interface ApprovalRecord {
  request_id: string;
  level: string;
  playbook: string;
  asset_ids: string[];
  asset_criticality: number;
  confidence: number;
  tscore: number | null;
  incident_id: string | null;
  reason: string;
  impact: Record<string, unknown>;
  rollback_plan: string | null;
  requested_by: string;
  created_at: string;
  guardrail_applied: string | null;
  decision: ApprovalDecision;
}

export interface AuditRecord {
  record_id: string;
  ts: string;
  category: string;
  actor: string;
  action: string;
  params_masked: Record<string, unknown>;
  severity: string;
  prev_hash: string;
  record_hash: string;
  immudb_index?: number;
  tamper_detected?: boolean;
  inclusion_proof?: { root: string } & Record<string, unknown>;
}

export interface AdapterInfo {
  source_index: number;
  name: string;
  title: string;
  protocols: string[];
  components: string[];
  core_fields: string[];
  purpose: string;
  design_ref: string;
}

export interface TaskRunResultWithTime extends TaskRunResult {
  started_at: string;
  finished_at?: string | null;
  priority?: string;
  needs_human?: boolean;
  dry_run?: boolean;
  trace_id?: string | null;
  checkpoints?: unknown[];
}