import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { OverviewPage } from "./pages/OverviewPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { DependenciesPage } from "./pages/DependenciesPage";
import { FindingsPage } from "./pages/FindingsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { ScanPage } from "./pages/ScanPage";
import { ScanLayout } from "./components/ScanLayout";
import { AuthGate, AuthProvider } from "./lib/auth";

const PlannerPage = lazy(() =>
  import("./pages/PlannerPage").then((m) => ({ default: m.PlannerPage }))
);
const ReportsPage = lazy(() =>
  import("./pages/ReportsPage").then((m) => ({ default: m.ReportsPage }))
);

export default function App() {
  return (
    <AuthProvider>
      <AuthGate>
        <Suspense fallback={<div className="p-6 text-ink-2">Loading…</div>}>
          <Routes>
            <Route element={<Layout />}>
              <Route path="/" element={<Navigate to="/overview" replace />} />
              <Route path="/overview" element={<OverviewPage />} />
              <Route path="/projects" element={<ProjectsPage />} />
              <Route path="/settings" element={<SettingsPage />} />

              {/* Scan section routes wrapped in persistent ScanLayout */}
              <Route path="/scans/:scanId" element={<ScanLayout />}>
                <Route index element={<ScanPage />} />
                <Route path="findings" element={<FindingsPage />} />
                <Route path="dependencies" element={<DependenciesPage />} />
                <Route path="remediation" element={<PlannerPage />} />
                <Route path="reports" element={<ReportsPage />} />
              </Route>

              <Route path="*" element={<p>Page not found.</p>} />
            </Route>
          </Routes>
        </Suspense>
      </AuthGate>
    </AuthProvider>
  );
}
