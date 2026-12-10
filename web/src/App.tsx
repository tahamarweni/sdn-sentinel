import { lazy, Suspense } from "react";
import { Route, Routes } from "react-router-dom";

import { Layout } from "./components/Layout";
import { MODULES } from "./modules";
import { ModulePending } from "./pages/ModulePending";
import { Overview } from "./pages/Overview";

// Heavy pages (graph, charts) load on demand.
const Segmentation = lazy(() =>
  import("./pages/Segmentation").then((m) => ({ default: m.Segmentation })),
);
const Resilience = lazy(() =>
  import("./pages/Resilience").then((m) => ({ default: m.Resilience })),
);
const SecurityEvents = lazy(() =>
  import("./pages/SecurityEvents").then((m) => ({ default: m.SecurityEvents })),
);
const NetworkTraffic = lazy(() =>
  import("./pages/NetworkTraffic").then((m) => ({ default: m.NetworkTraffic })),
);
const DetectionLab = lazy(() =>
  import("./pages/DetectionLab").then((m) => ({ default: m.DetectionLab })),
);
const IncidentResponse = lazy(() =>
  import("./pages/IncidentResponse").then((m) => ({ default: m.IncidentResponse })),
);
const Architecture = lazy(() =>
  import("./pages/Architecture").then((m) => ({ default: m.Architecture })),
);
const Documentation = lazy(() =>
  import("./pages/Documentation").then((m) => ({ default: m.Documentation })),
);
const DocReader = lazy(() => import("./pages/Documentation").then((m) => ({ default: m.DocReader })));
const Clients = lazy(() => import("./pages/Clients").then((m) => ({ default: m.Clients })));
const Topology = lazy(() => import("./pages/Topology").then((m) => ({ default: m.Topology })));

export function App() {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route
          path="/topology"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading topology…</p>}>
              <Topology />
            </Suspense>
          }
        />
        <Route
          path="/segmentation"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading segmentation…</p>}>
              <Segmentation />
            </Suspense>
          }
        />
        <Route
          path="/resilience"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading resilience lab…</p>}>
              <Resilience />
            </Suspense>
          }
        />
        <Route
          path="/architecture"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading architecture…</p>}>
              <Architecture />
            </Suspense>
          }
        />
        <Route
          path="/incidents"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading incident response…</p>}>
              <IncidentResponse />
            </Suspense>
          }
        />
        <Route
          path="/clients"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading clients…</p>}>
              <Clients />
            </Suspense>
          }
        />
        <Route
          path="/experiments"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading detection lab…</p>}>
              <DetectionLab />
            </Suspense>
          }
        />
        <Route
          path="/events"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading security events…</p>}>
              <SecurityEvents />
            </Suspense>
          }
        />
        <Route
          path="/network"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading telemetry…</p>}>
              <NetworkTraffic />
            </Suspense>
          }
        />
        <Route
          path="/docs"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading documentation…</p>}>
              <Documentation />
            </Suspense>
          }
        />
        <Route
          path="/docs/:id"
          element={
            <Suspense fallback={<p className="text-sm text-ink-3">Loading document…</p>}>
              <DocReader />
            </Suspense>
          }
        />
        {MODULES.filter((m) => !m.live).map((m) => (
          <Route key={m.id} path={m.path} element={<ModulePending module={m} />} />
        ))}
        <Route path="*" element={<Overview />} />
      </Routes>
    </Layout>
  );
}
