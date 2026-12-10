import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BookOpen,
  Briefcase,
  FlaskConical,
  LayoutDashboard,
  Network,
  ShieldCheck,
  ShieldAlert,
  Siren,
  Waypoints,
  Zap,
} from "lucide-react";

// Single registry of platform modules: drives navigation, routing and the
// "module status" shown on the overview. `phase` is the build phase that
// delivers the module; `live` flips to true only once it serves real data.
export interface ModuleDef {
  id: string;
  path: string;
  title: string;
  summary: string;
  icon: LucideIcon;
  phase: number;
  live: boolean;
}

export const MODULES: ModuleDef[] = [
  { id: "overview", path: "/", title: "Overview", summary: "Platform health, KPIs and freshness of every data source.", icon: LayoutDashboard, phase: 0, live: true },
  { id: "topology", path: "/topology", title: "Topology", summary: "Live map of the 7 switches, 5 zones, router and hosts, with active paths.", icon: Network, phase: 1, live: true },
  { id: "segmentation", path: "/segmentation", title: "Segmentation", summary: "Zone matrix, r1 firewall rules with live hits and policy conformance tests.", icon: ShieldCheck, phase: 2, live: true },
  { id: "events", path: "/events", title: "Security Events", summary: "Suricata and controller alerts, GRE capture sensors, labelled detection tests.", icon: ShieldAlert, phase: 4, live: true },
  { id: "incidents", path: "/incidents", title: "Incident Response", summary: "Correlated incidents, human approval, verified OpenFlow mitigations.", icon: Siren, phase: 6, live: true },
  { id: "clients", path: "/clients", title: "Clients (CRM)", summary: "Managed-SOC customers, the incidents that affect them in real time, SLAs and contact history.", icon: Briefcase, phase: 8, live: true },
  { id: "network", path: "/network", title: "OpenFlow & Traffic", summary: "Per-switch and per-port throughput, flow tables, metric freshness.", icon: Activity, phase: 4, live: true },
  { id: "resilience", path: "/resilience", title: "Resilience Lab", summary: "Measured F01–F03 failure campaigns: detection, failover, loops and recovery timelines.", icon: Zap, phase: 3, live: true },
  { id: "experiments", path: "/experiments", title: "Detection Lab", summary: "Behavioural detectors, labelled dataset campaigns, grouped CV and a once-only holdout evaluation.", icon: FlaskConical, phase: 5, live: true },
  { id: "architecture", path: "/architecture", title: "Architecture", summary: "How the platform is built: cloud, network, security and data flows.", icon: Waypoints, phase: 7, live: true },
  { id: "docs", path: "/docs", title: "Documentation", summary: "Reports, design documents, diagrams, screenshots and evidence from the running release, searchable.", icon: BookOpen, phase: 7, live: true },
];
