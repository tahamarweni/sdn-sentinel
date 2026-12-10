// Typed client for the SOC API. Authentication is cookie-based (oauth2-proxy);
// an expired session makes the proxy answer 401/redirect, so we reload to re-login.

export type Role = "viewer" | "operator";

export interface Principal {
  username: string;
  subject: string;
  email: string | null;
  groups: string[];
  role: Role;
}

export interface PlatformInfo {
  version: string;
  environment: string;
  python: string;
  server_time_utc: string;
  uptime_s: number;
  logout_url: string;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: "same-origin",
    // The custom header forces a CORS preflight, so no other site can forge a mutation.
    headers: { Accept: "application/json", "X-Sentinel-Request": "1", ...(init?.headers ?? {}) },
    redirect: "manual",
  });
  if (res.type === "opaqueredirect" || res.status === 401) {
    // Session expired: let the auth proxy restart the login flow.
    window.location.reload();
    throw new ApiError(401, "Session expired");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      detail = ((await res.json()) as { detail?: string }).detail ?? detail;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

// ------------------------------------------------------------------ network
export interface PortInfo {
  no: number;
  up: boolean;
  kind?: "host" | "router" | "link" | "mirror" | "unknown";
  rx_dropped?: number;
  tx_dropped?: number;
  rx_errors?: number;
  tx_errors?: number;
  rx_bps: number;
  tx_bps: number;
  rx_packets: number;
  tx_packets: number;
}

export interface SwitchInfo {
  name: string;
  dpid: string;
  role: "core" | "access";
  description: string;
  connected: boolean;
  telemetry: "fresh" | "stale" | "offline";
  ports: PortInfo[];
  flows: Record<string, number>;
  flow_stats?: Record<string, { flows: number; packets: number; bytes: number }>;
  stats_observed_at?: string | null;
  stats_age_s?: number | null;
  port_audit: { missing: number[]; unexpected: number[] } | null;
}

export interface LinkEnd {
  switch: string;
  port: number;
}

export interface LinkInfo {
  id: string;
  a: LinkEnd;
  b: LinkEnd;
  cost: number;
  state: "up" | "down" | "disabled" | "settling";
  in_use: boolean;
  bps: number;
}

export interface HostInfo {
  name: string;
  zone: string;
  ip: string;
  mac: string;
  switch: string;
  port: number;
  role: string;
  attached: boolean;
}

export interface ZoneInfo {
  name: string;
  vlan: number;
  subnet: string;
  access_switch: string | null;
  simulated: boolean;
  diagnostic: boolean;
}

export interface Hop {
  switch: string;
  in_port: number | null;
  out_port: number;
}

export interface NetEvent {
  ts: string;
  source: string;
  kind: string;
  severity: "info" | "warning" | "critical";
  message: string;
  switch?: string;
  link?: string | null;
  since_detect_ms?: number;
  flow_changes?: number;
  paths?: Record<string, { before: string[]; after: string[] }>;
}

export interface FaultImpact {
  lost: number;
  sent: number;
  outage_ms: number;
  t_first_loss_ms: number | null;
  t_first_success_ms: number | null;
}

export interface Fault {
  id: number;
  kind: string;
  target: string;
  method: string;
  actor: string;
  started_at: number;
  restored_at: number | null;
  impact?: FaultImpact;
}

export interface ProbeSummary {
  name: string;
  src: string;
  dst: string;
  interval_s: number;
  reachable: boolean;
  last_rtt_ms: number | null;
  loss_30s_pct: number | null;
  avg_rtt_30s_ms: number | null;
}

export interface LabStatus {
  running: boolean;
  started_at: number | null;
  switches: Record<string, boolean>;
  links: Record<string, boolean>;
  faults: Fault[];
  probes: Record<string, ProbeSummary>;
}

export interface Topology {
  controller_status: "online" | "stale" | "offline";
  state_age_s?: number;
  generated_at?: string;
  controller?: {
    started_at: string;
    listen: string;
    openflow: string;
    hold_down_s: number;
    counters: Record<string, number>;
  };
  switches?: SwitchInfo[];
  links?: LinkInfo[];
  hosts?: HostInfo[];
  zones?: ZoneInfo[];
  paths?: Record<string, Hop[] | null>;
  events?: NetEvent[];
  lab: LabStatus | null;
  lab_status: "online" | "offline";
}

export interface ProbeSeries {
  summary: ProbeSummary;
  series: [number, number | null][];
}

export interface AuditRecord {
  ts: string;
  actor: string;
  role: Role;
  action: string;
  target: string;
  outcome: string;
}

// ------------------------------------------------------------------ segmentation
export interface FwRule {
  id: string;
  owner: string;
  priority: number;
  action: "allow" | "deny";
  src: string[];
  dst: string[];
  proto: "tcp" | "udp" | "icmp" | "any";
  ports: number[];
  log: boolean;
  enabled: boolean;
  temporary: { max_ttl_s: number; scenario: string } | null;
  justification: string;
  src_zones: string[];
  dst_zones: string[];
  dst_hosts: string[];
}

export interface MatrixEntry {
  id: string;
  action: "allow" | "deny";
  proto: FwRule["proto"];
  ports: number[];
  dst_hosts: string[];
}

export interface MatrixCell {
  src: string;
  dst: string;
  mode: "intrazone" | "allow" | "deny";
  entries: MatrixEntry[];
}

export interface ConformanceResult {
  rule: string;
  src: string;
  dst: string;
  proto: string;
  port: number | null;
  expect: "allow" | "deny";
  observed: "allow" | "deny";
  outcome: string;
  elapsed_ms: number | null;
  passed: boolean;
}

export interface Conformance {
  started_at: number;
  finished_at: number;
  actor: string;
  passed: number;
  total: number;
  results: ConformanceResult[];
}

export interface Segmentation {
  default_policy: string;
  zones: { name: string; vlan: number; subnet: string; gateway: string; simulated: boolean }[];
  rules: FwRule[];
  matrix: MatrixCell[];
  probes: number;
  lab_status: "online" | "offline";
  firewall: {
    router: string;
    ip_forward: boolean;
    ruleset_loaded_at: number | null;
    interfaces: { name: string; state: string; addresses: string[] }[];
    counters: Record<string, { packets: number; bytes: number }>;
  } | null;
  conformance: Conformance | null;
}

// ------------------------------------------------------------------ resilience
export interface ResStep { at_s: number; kind: "link" | "switch" | "snapshot"; target: string; state?: "up" | "down" }
export interface ResScenario {
  id: "F01" | "F02" | "F03";
  title: string;
  phase: number;
  fault: { kind: string; link?: string; switch?: string; cycles?: number };
  expected: Record<string, unknown>;
  measures: string[];
  duration_s: number;
  steps: ResStep[];
  probes: { name: string; src: string; dst: string; interval_ms: number }[];
}
export interface Stat { n: number; min: number | null; mean: number | null; max: number | null; stdev: number | null }
export interface Aggregate {
  detect_ms: Stat; reprogram_ms: Stat; confirm_ms: Stat; failover_ms: Stat; recovery_ms: Stat;
  probes: Record<string, { lost: Stat; max_outage_ms: Stat }>;
  passed: number;
  repetitions: number;
}
export interface RunSummary {
  id: string;
  scenario: { id: string; title: string; preferred_core: string; backup_core: string; flaps: number };
  repetitions_planned: number;
  repetitions_done: number;
  actor: string;
  created_at: string;
  finished_at: string | null;
  status: "running" | "completed" | "failed" | "aborted";
  progress: { repetition: number; phase: string; since?: number; duration_s?: number };
  aggregate: Aggregate | null;
  verdict: "PASS" | "FAIL" | null;
  error: string | null;
}
export interface ProbeResult {
  route: string; sent: number; received: number; lost: number; loss_pct: number | null;
  max_outage_ms: number | null; rtt_p50_ms: number | null; rtt_p99_ms: number | null;
  interval_ms: number; series: [number, number | null][];
}
export interface SnapshotResult {
  label: string; offset_s: number; links_down: string[]; switches_down: string[];
  path_t1_t2: string[] | null; checked: number; loops: number; blackholes: number; rules: number;
}
export interface Repetition {
  index: number;
  started_at: number;
  ended_at: number;
  verdict: "PASS" | "FAIL";
  metrics: {
    t0: number | null; t_detect: number | null; t_reprogrammed: number | null; t_confirmed: number | null;
    t_restore: number | null; t_recovery: number | null;
    detect_ms: number | null; reprogram_ms: number | null; confirm_ms: number | null;
    failover_ms: number | null; recovery_ms: number | null; detected_by: string | null;
    path_changes: { offset_s: number; before: string[]; after: string[]; reason: string }[];
  };
  probes: Record<string, ProbeResult>;
  snapshots: SnapshotResult[];
  steps: (ResStep & { ts: number; ok: boolean; error?: string })[];
  checks: { name: string; ok: boolean; detail: string }[];
  rollback: string[];
}
export interface RunDetail extends RunSummary { repetitions: Repetition[] }

// ------------------------------------------------------------------ security (phase 4)
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export interface SecEvent {
  event_id: string;
  timestamp: string;
  ts: number;
  source: "suricata" | "controller" | "sensor" | string;
  scenario_id: string | null;
  test_run_id: string | null;
  is_synthetic: boolean;
  switch_id: string | null;
  dpid: string | null;
  zone: string | null;
  src_zone: string | null;
  dst_zone: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  protocol: string | null;
  vlan: number | null;
  event_type: string;
  classification: string;
  confidence: number | null;
  severity: Severity;
  signature_id: number | null;
  signature: string | null;
  capture_interface: string | null;
  capture_source_switch: string | null;
  community_id: string | null;
  copies: number;
  last_seen: number;
  evidence: Record<string, unknown> & { captures?: { iface: string; switch: string; vlan: number | null }[] };
  action: string;
}
export interface SensorInfo {
  iface: string;
  switch: string;
  key: number;
  state: "ACTIVE" | "STANDBY" | "OFFLINE";
  reason: string;
  pps: number | null;
  observed_at: number | null;
  history: [number, number | null, string][];
  detail?: {
    mirror: boolean | null;
    mirror_tx_packets: number | null;
    tunnel_link_state: string | null;
    switch_alive: boolean | null;
    last_packet_at: number | null;
    transport: string;
    rx_dropped: number | null;
  };
}
export interface ServiceHealth {
  service_id: string;
  status: "ok" | "down" | "stale" | string;
  last_heartbeat: number;
  last_event: number | null;
  error_count: number;
  version: string | null;
  age_s: number;
  detail: Record<string, number | string | null>;
}
export interface SecSummary {
  generated_at: number;
  total: number;
  synthetic: number;
  by_severity: Record<Severity, number>;
  by_source: Record<string, number>;
  by_classification: Record<string, number>;
  top_signatures: { signature: string; signature_id: number | null; source: string; n: number; last: number }[];
  histogram: [number, Severity, number][];
  last_event_at: number | null;
  sensors: SensorInfo[];
  services: ServiceHealth[];
}
export interface DetectionTestDef {
  id: string;
  title: string;
  src: string;
  dst: string;
  expected_class: string;
  detectors: string[];
  kind: string;
  count: number;
  rate_pps: number;
  ports: number;
}
export interface TestRun {
  test_run_id: string;
  scenario_id: string;
  kind: string;
  src: string;
  dst: string;
  actor: string;
  started_at: number;
  ended_at: number | null;
  status: string;
  result: { attempts?: number; open?: number; refused?: number; timeout?: number; error?: string } | null;
  alerts: { event_id: string; ts: number; signature: string; classification: string; severity: Severity; capture_source_switch: string | null; copies: number }[];
}
export interface EventQuery {
  severity?: string[];
  source?: string[];
  zone?: string;
  protocol?: string;
  scenario?: string;
  synthetic?: boolean;
  q?: string;
  since_s?: number;
  limit?: number;
}
export interface Telemetry {
  minutes: number;
  series: Record<string, [number, number, number][]>;
  mirror: Record<string, [number, number][]>;
  drops: { switch_id: string; port_no: number; rx: number; tx: number }[];
  flow_tables: Record<string, Record<string, { flows: number; packets: number; bytes: number }>>;
}

// ------------------------------------------------------------------ phase 5: detection lab
export interface ClassMetrics {
  support: number;
  precision: number | null;
  precision_ci95: number[] | null;
  recall: number | null;
  recall_ci95: number[] | null;
  f1: number | null;
  false_positive_rate: number | null;
  tp: number;
  fp: number;
  fn: number;
}
export interface WindowMetrics {
  windows: number;
  accuracy: number | null;
  macro_f1: number | null;
  per_class: Record<string, ClassMetrics>;
  confusion_matrix: { labels: string[]; matrix: number[][] };
  binary: {
    false_positive_rate: number | null;
    false_positive_rate_ci95: number[] | null;
    detection_rate: number | null;
    detection_rate_ci95: number[] | null;
  };
}
export interface SessionMetrics {
  sessions: number;
  detected: number;
  false_alarm_sessions: number;
  latency_s_median: number | null;
  latency_s_max: number | null;
}
export interface DetectorResult {
  windows: WindowMetrics;
  sessions: Record<string, SessionMetrics>;
  note?: string;
}
export interface LiveSource {
  sessions_alerted: number;
  first_alert_s_median: number;
  first_alert_s_max: number;
}
export interface ModelMeta {
  model_id: string;
  algorithm: string;
  params: Record<string, unknown>;
  classes: string[];
  trained_on: string[];
  trained_windows: number;
  created_at: number;
  created_by: string;
  sklearn: string;
  sha256: string;
  cv_macro_f1: number;
  n_features?: number;
}
export interface EvaluationReport {
  evaluation_id: string;
  kind: "development" | "holdout";
  created_at: number;
  repeated?: boolean;
  campaigns: { development: string[]; holdout: string[] };
  model: ModelMeta;
  protocol: string[];
  dataset: {
    sessions: number;
    sessions_by_class: Record<string, number>;
    sessions_by_scenario: Record<string, number>;
    sessions_by_condition: Record<string, number>;
    windows: number;
    windows_by_class: Record<string, number>;
    windows_by_role: Record<string, number>;
    windows_by_sensor: Record<string, number>;
    excluded_windows: Record<string, number>;
  };
  detectors: Record<string, DetectorResult>;
  by_condition?: Record<string, Record<string, WindowMetrics>>;
  cross_validation?: {
    folds: number;
    grouping: string;
    sessions_per_class: Record<string, number>;
    configs: { params: Record<string, unknown>; macro_f1_mean: number; macro_f1_std: number; fold_scores: number[] }[];
    selected: Record<string, unknown>;
    out_of_fold: WindowMetrics;
  };
  consistency?: { threshold_live_agreement: number; model_live_agreement: number; windows_with_live_model: number };
  feature_importance?: { feature: string; importance: number }[];
  resources: Record<string, unknown>;
  live: Record<string, Record<string, LiveSource | number>>;
}
export interface DetectionRule {
  id: string;
  class: string;
  severity: string;
  conditions: Record<string, { gte: number | null; lte: number | null }>;
}
export interface DetectionOverview {
  detector: (ServiceHealth & { age_s: number }) | null;
  config: {
    window_s: number;
    lookbacks_s: number[];
    classes: string[];
    rules: DetectionRule[];
    ml_min_probability: number;
    cooldown_s: number;
  };
  model: ModelMeta | null;
  detections_24h: Record<string, Record<string, number>>;
  evaluations: {
    evaluation_id: string;
    created_at: number;
    development_campaigns: string;
    holdout_campaigns: string;
    summary: { kind: string; model_id: string; windows: number; sessions: number } & Record<string, number | string | null>;
  }[];
}
export interface Campaign {
  campaign_id: string;
  purpose: "development" | "holdout";
  seed: number;
  actor: string;
  created_at: number;
  started_at: number | null;
  ended_at: number | null;
  status: string;
  sessions_total: number;
  sessions_done: number;
  artifacts: { pcaps: { file: string; bytes?: number; sha256?: string; error?: string }[]; directory: string } | null;
  error: string | null;
  mix?: { expected_class: string; condition: string; status: string; n: number }[];
}
export interface DatasetSession {
  session_id: string;
  seq: number;
  scenario_id: string;
  variant: string;
  expected_class: string;
  sources: string[];
  targets: string[];
  zone: string;
  attack_intensity: string;
  condition: string;
  started_at: number | null;
  ended_at: number | null;
  status: string;
  generators: { kind: string; src: string; dst: string; dsts?: string[]; count: number; rate_pps: number }[];
  alerts: { source: string; det: string | null; classification: string; first_after_s: number; n: number }[];
}
export interface FeatureWindow {
  ts_end: number;
  src_ip: string;
  src_host: string | null;
  src_zone: string | null;
  top_dst: string | null;
  top_dport: number | null;
  sensors: string[];
  features: Record<string, number>;
  rule_class: string;
  rule_id: string | null;
  ml_class: string | null;
  ml_probability: number | null;
  model_id: string | null;
}

function qs(q: EventQuery): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v === undefined || v === "" || v === null) continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, String(x)));
    else p.set(k, String(v));
  }
  return p.toString();
}


// ------------------------------------------------------------------ incident response (phase 6)
export type ActionStatus =
  | "PENDING_APPROVAL"
  | "APPROVED"
  | "REJECTED"
  | "PENDING_EXPIRED"
  | "APPLYING"
  | "VERIFIED_ACTIVE"
  | "ROLLBACK_REQUESTED"
  | "EXPIRED"
  | "ROLLED_BACK"
  | "FAILED";

export interface FlowEvidence {
  table_id: number;
  priority: number;
  cookie: string;
  match: Record<string, string>;
  hard_timeout: number;
  duration_s: number;
  packets_dropped: number;
  bytes_dropped: number;
}

export interface MitigationAction {
  seq: number;
  request_id: string;
  incident_id: string;
  action_type: "BLOCK_ICMP_PAIR" | "BLOCK_TCP_SOURCE_TO_SERVICE";
  status: ActionStatus;
  scope: {
    src_ip: string;
    dst_ip: string;
    proto: "icmp" | "tcp";
    dst_port: number | null;
    src_host: string;
    dst_host: string;
    switch: string;
    in_port: number;
  };
  target_dpid: string;
  duration_s: number;
  reason: string;
  origin: string;
  requested_by: string;
  created_at: number;
  decided_by: string | null;
  decided_at: number | null;
  decision_note: string | null;
  applying_at: number | null;
  verified_at: number | null;
  expires_at: number | null;
  ended_at: number | null;
  cookie: string | null;
  priority: number | null;
  rollback_token: string;
  policy_version: string;
  attempts: number;
  error: string | null;
  evidence: {
    verify?: { at: number; switch: string; dpid: string; flow: FlowEvidence; latency_s: number; method: string };
    last_stats?: { at: number; flow: FlowEvidence };
    absence?: { at: number; method: string };
    removed?: { reason: string; packets_dropped: number; duration_s: number } | null;
    packets_dropped?: number | null;
    forced_delete?: boolean;
    failure?: { at: number; error: string };
  };
}

export interface Incident {
  incident_id: string;
  classification: string;
  src_ip: string | null;
  src_host: string | null;
  target_zone: string | null;
  targets: string[];
  detectors: string[];
  severity: string;
  state: string;
  opened_at: number;
  last_alert_at: number;
  closed_at: number | null;
  alert_count: number;
  escalated: boolean;
  scenario_id: string | null;
  test_run_id: string | null;
  is_synthetic: boolean;
  proposed_action: string;
  proposal_reason: string;
  resolution: string | null;
  evidence: Record<string, unknown>;
  action?: MitigationAction | null;
}

export interface IncidentList {
  incidents: Incident[];
  counts: { open: number; pending_approval: number; active_actions: number; closed_24h: number; opened_24h: number };
  action_outcomes: Record<string, number>;
  config: {
    quiet_close_s: number;
    min_severity: string;
    escalate_after_alerts: number;
    escalate_after_targets: number;
    responses: Record<string, string>;
    default_timeout_s: number;
    max_timeout_s: number;
    pending_approval_ttl_s: number;
    cooldown_s: number;
    critical_targets: string[];
    enabled_actions: string[];
  };
  server_time: number;
}

export interface IcmpRatio {
  seconds: number;
  sent: number;
  replies: number;
  loss: number | null;
}

export interface IncidentDetail {
  incident: Incident;
  timeline: { id: number; ts: number; kind: string; actor: string; detail: Record<string, unknown> }[];
  alerts: {
    event_id: string;
    ts: number;
    source: string;
    classification: string;
    severity: string;
    signature: string | null;
    src_ip: string | null;
    dst_ip: string | null;
    dst_port: number | null;
    confidence: number | null;
    copies: number;
    capture_source_switch: string | null;
    evidence: { detector?: string };
  }[];
  actions: MitigationAction[];
  measures: {
    test_run_id: string;
    scenario_id: string;
    run_status: string;
    time_to_detect_s: number;
    time_to_verified_block_s?: number;
    decision_to_verified_s?: number;
    icmp_before_block?: IcmpRatio;
    icmp_during_block?: IcmpRatio;
    icmp_after_removal?: IcmpRatio;
  } | null;
}

export interface CoverageReport {
  generated_at: number;
  rule: string;
  summary: Record<string, number>;
  scenarios: {
    id: string;
    title: string;
    category: string;
    phase: number;
    expected: string | null;
    status: string;
    evidence: string[];
    measures: Record<string, string | number | boolean | null>;
  }[];
  sources: { file: string; sha256: string }[];
}

const post = <T,>(path: string, body: unknown) =>
  request<T>(path, {
    method: "POST",
    body: JSON.stringify(body),
    headers: { "Content-Type": "application/json" },
  });

// ------------------------------------------------------------------ CRM
export type CrmTier = "GOLD" | "SILVER" | "BRONZE";
export type CrmStatus = "ACTIVE" | "ONBOARDING" | "PROSPECT" | "CHURNED";
export type CrmKind = "CALL" | "EMAIL" | "MEETING" | "NOTE" | "INCIDENT_NOTICE";

export interface CrmClientInput {
  name: string;
  sector: string;
  tier: CrmTier;
  status: CrmStatus;
  contact_name: string;
  contact_email: string;
  contact_phone: string | null;
  zones: string[];
  assets: string[];
  contract_value_eur: number;
  notes: string;
}

export interface CrmClient extends CrmClientInput {
  client_id: number;
  sla_response_min: number;
  created_at: number;
  updated_at: number;
  created_by: string;
  open_incidents?: number;
  incidents_30d?: number;
  last_incident_at?: number | null;
  last_contact_at?: number | null;
  health?: "healthy" | "at_risk" | "critical" | "n/a";
}

export interface CrmInteraction {
  interaction_id: number;
  client_id: number;
  ts: number;
  kind: CrmKind;
  summary: string;
  incident_id: string | null;
  author: string;
  client_name?: string;
}

export interface CrmIncident {
  incident_id: string;
  classification: string;
  src_ip: string | null;
  src_host: string | null;
  target_zone: string | null;
  targets: string[];
  severity: string;
  state: string;
  opened_at: number;
  last_alert_at: number;
  alert_count: number;
  is_synthetic: boolean;
  relation: "source" | "target";
  notified: boolean;
}

export interface CrmClientList {
  clients: CrmClient[];
  kpis: {
    clients: number;
    active: number;
    prospects: number;
    affected_now: number;
    contract_value_eur: number;
    pipeline_value_eur: number;
  };
}

export interface CrmClientDetail {
  client: CrmClient;
  interactions: CrmInteraction[];
  incidents: CrmIncident[];
  assets: { name: string; ip: string | null }[];
}

export interface CrmCatalog {
  zones: { name: string; subnet: string; vlan: number }[];
  hosts: { name: string; zone: string; ip: string; role: string }[];
  tiers: Record<CrmTier, number>;
}

const send = <T,>(method: "PATCH" | "DELETE", path: string, body?: unknown) =>
  request<T>(path, {
    method,
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: { "Content-Type": "application/json" },
  });

// ------------------------------------------------------------------ documentation
export interface DocMeta {
  id: string;
  title: string;
  summary: string;
  category: string;
  category_title: string;
  path: string;
  source_url: string | null;
  words: number;
  reading_min: number;
  updated_at: string;
  sections: number;
}

export interface DocHeading {
  level: number;
  text: string;
  anchor: string;
}

export interface DocPage extends Omit<DocMeta, "sections"> {
  headings: DocHeading[];
  html: string;
  previous: DocMeta | null;
  next: DocMeta | null;
}

export interface DocAsset {
  name: string;
  title: string;
  caption: string;
  url: string;
  bytes: number;
}

export interface EvidenceFile {
  name: string;
  description: string;
  bytes: number;
  updated_at: string;
  url: string;
}

export interface DocsIndex {
  repo_url: string | null;
  categories: { id: string; title: string; documents: DocMeta[] }[];
  diagrams: DocAsset[];
  screenshots: DocAsset[];
  evidence: EvidenceFile[];
  totals: { documents: number; words: number; reading_min: number };
}

export interface DocSearchResult {
  doc_id: string;
  doc_title: string;
  section: string;
  anchor: string;
  snippet: string;
}

export const api = {
  me: () => request<Principal>("/api/v1/me"),
  platform: () => request<PlatformInfo>("/api/v1/platform"),
  topology: () => request<Topology>("/api/v1/topology"),
  probe: (name: string, seconds = 120) =>
    request<ProbeSeries>(`/api/v1/probes/${encodeURIComponent(name)}?seconds=${seconds}`),
  audit: () => request<AuditRecord[]>("/api/v1/audit?limit=20"),
  segmentation: () => request<Segmentation>("/api/v1/segmentation"),
  runConformance: () => post<Conformance>("/api/v1/lab/conformance", {}),
  setLink: (id: string, state: "up" | "down") =>
    post<{ changed: boolean }>(`/api/v1/lab/links/${encodeURIComponent(id)}`, { state }),
  setSwitch: (name: string, state: "up" | "down") =>
    post<{ changed: boolean }>(`/api/v1/lab/switches/${encodeURIComponent(name)}`, { state }),
  resScenarios: () => request<ResScenario[]>("/api/v1/resilience/scenarios"),
  resRuns: () => request<{ active: string | null; runs: RunSummary[] }>("/api/v1/resilience/runs"),
  resRun: (id: string) => request<RunDetail>(`/api/v1/resilience/runs/${encodeURIComponent(id)}`),
  resStart: (scenario: string, repetitions: number) =>
    post<RunSummary>("/api/v1/resilience/runs", { scenario, repetitions }),
  resRestore: () => post<{ restored: string[] }>("/api/v1/resilience/restore", {}),
  secEvents: (q: EventQuery) =>
    request<{ total: number; events: SecEvent[] }>(`/api/v1/security/events?${qs(q)}`),
  secSummary: () => request<SecSummary>("/api/v1/security/summary"),
  secTests: () => request<{ catalogue: DetectionTestDef[]; runs: TestRun[] }>("/api/v1/security/tests"),
  secRunTest: (scenario: string) =>
    post<{ test_run_id: string; scenario: string }>("/api/v1/security/tests", { scenario }),
  setSensor: (iface: string, state: "up" | "down") =>
    post<{ changed: boolean }>(`/api/v1/security/sensors/${encodeURIComponent(iface)}`, { state }),
  telemetry: (minutes = 30) => request<Telemetry>(`/api/v1/network/telemetry?minutes=${minutes}`),
  resFlows: () =>
    request<{
      collected_at: number;
      audit: { checked: number; loops: number; blackholes: number; rules: number };
      path_t1_t2: string[] | null;
    }>("/api/v1/resilience/flows"),
  detOverview: () => request<DetectionOverview>("/api/v1/detection/overview"),
  detWindows: (minutes = 10, flaggedOnly = true) =>
    request<{ windows: FeatureWindow[] }>(`/api/v1/detection/windows?minutes=${minutes}&flagged_only=${flaggedOnly}`),
  detCampaigns: () => request<{ campaigns: Campaign[] }>("/api/v1/detection/campaigns"),
  detCampaign: (id: string) =>
    request<{ campaign: Campaign; sessions: DatasetSession[] }>(`/api/v1/detection/campaigns/${encodeURIComponent(id)}`),
  coverage: () => request<CoverageReport>("/api/v1/report/coverage"),
  incidents: (state: "open" | "closed" | "all" = "all") =>
    request<IncidentList>(`/api/v1/incidents?state=${state}&limit=200`),
  incident: (id: string) => request<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`),
  decide: (
    incidentId: string,
    requestId: string,
    verb: "approve" | "reject" | "rollback",
    body: { confirm: true; note?: string; duration_s?: number },
  ) =>
    post<{ action: MitigationAction }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/actions/${encodeURIComponent(requestId)}/${verb}`,
      body,
    ),
  detEvaluation: (id: string) => request<EvaluationReport>(`/api/v1/detection/evaluations/${encodeURIComponent(id)}`),
  crmClients: () => request<CrmClientList>("/api/v1/crm/clients"),
  crmClient: (id: number) => request<CrmClientDetail>(`/api/v1/crm/clients/${id}`),
  crmCatalog: () => request<CrmCatalog>("/api/v1/crm/catalog"),
  crmActivity: () => request<CrmInteraction[]>("/api/v1/crm/interactions?limit=15"),
  crmCreate: (c: CrmClientInput) => post<CrmClient>("/api/v1/crm/clients", c),
  crmUpdate: (id: number, c: Partial<CrmClientInput>) => send<CrmClient>("PATCH", `/api/v1/crm/clients/${id}`, c),
  crmDelete: (id: number) => send<{ deleted: number }>("DELETE", `/api/v1/crm/clients/${id}`),
  crmLog: (id: number, e: { kind: CrmKind; summary: string; incident_id?: string }) =>
    post<CrmInteraction>(`/api/v1/crm/clients/${id}/interactions`, e),
  docs: () => request<DocsIndex>("/api/v1/docs"),
  doc: (id: string) => request<DocPage>(`/api/v1/docs/${encodeURIComponent(id)}`),
  docSearch: (q: string) =>
    request<{ query: string; results: DocSearchResult[]; total: number }>(
      `/api/v1/docs/search?q=${encodeURIComponent(q)}`,
    ),
};
