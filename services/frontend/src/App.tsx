import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Footer } from "./components/Footer";
import { NavBar, SideRail } from "./components/NavBar";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { useAuth } from "./contexts/AuthContext";
import { getAssessment, getDashboardAttention, getSetupStatus } from "./lib/api";
import { Assessment } from "./pages/Assessment";
import { Dashboard } from "./pages/Dashboard";
import { Firewall } from "./pages/Firewall";
import Login from "./pages/Login";
import { Scanner } from "./pages/Scanner";
import { Settings } from "./pages/Settings";
import Setup from "./pages/Setup";
import { Threats } from "./pages/Threats";

export default function App() {
  const { isAuthenticated, loading: authLoading } = useAuth();
  const location = useLocation();
  const [setupChecked, setSetupChecked] = useState(false);
  const [configured, setConfigured] = useState(true);
  const assessment = useQuery({
    queryKey: ["assessment"],
    queryFn: getAssessment,
    enabled: isAuthenticated && configured
  });
  const attention = useQuery({
    queryKey: ["dashboard-attention"],
    queryFn: getDashboardAttention,
    enabled: isAuthenticated && configured
  });
  const hasCriticalAttention =
    Array.isArray(attention.data?.items) &&
    attention.data.items.some((item) => item.severity === "critical");
  const alert = Boolean((assessment.data?.fail_count ?? 0) > 0 || hasCriticalAttention);

  useEffect(() => {
    getSetupStatus()
      .then(({ configured: nextConfigured }) => setConfigured(nextConfigured))
      .catch(() => setConfigured(true))
      .finally(() => setSetupChecked(true));
  }, []);

  if (!setupChecked || authLoading) return null;

  if (!configured) {
    return (
      <Routes>
        <Route path="/setup" element={<Setup />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }

  if (location.pathname === "/setup") {
    return <Navigate to={isAuthenticated ? "/" : "/login"} replace />;
  }

  if (location.pathname === "/login") {
    return isAuthenticated ? <Navigate to="/" replace /> : <Login />;
  }

  return (
    <div className="flex min-h-screen flex-col bg-surface-muted text-fg">
      <NavBar alert={alert} />
      <div className="flex min-h-0 flex-1">
        <SideRail />
        <div className="flex min-w-0 flex-1 flex-col">
          <main className="mx-auto w-full max-w-[1440px] flex-1 px-4 py-6 sm:px-6">
            <Routes>
              <Route path="/" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
              <Route path="/firewall" element={<ProtectedRoute><Firewall /></ProtectedRoute>} />
              <Route path="/threats" element={<ProtectedRoute><Threats /></ProtectedRoute>} />
              <Route path="/cve" element={<Navigate to="/threats?tab=cve" replace />} />
              <Route path="/threatfeeds" element={<Navigate to="/threats?tab=feeds" replace />} />
              <Route path="/vlans" element={<Navigate to="/firewall?tab=networks" replace />} />
              <Route
                path="/assessment"
                element={<ProtectedRoute><Assessment /></ProtectedRoute>}
              />
              <Route path="/scanner" element={<ProtectedRoute><Scanner /></ProtectedRoute>} />
              <Route path="/settings" element={<ProtectedRoute><Settings /></ProtectedRoute>} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </main>
          <Footer />
        </div>
      </div>
    </div>
  );
}
