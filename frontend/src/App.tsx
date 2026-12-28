import { useCallback, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { JournalShell } from "./components/JournalShell";
import { checkBackendReadiness } from "./data/api";
import type { HealthCheckResult } from "./data/types";
import { ApplicationsPage } from "./pages/ApplicationsPage";
import { ControlRoomPage } from "./pages/ControlRoomPage";
import { CredentialsPage } from "./pages/CredentialsPage";
import { EventLedgerPage } from "./pages/EventLedgerPage";
import { KeyWorkshopPage } from "./pages/KeyWorkshopPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { RecoveryPage } from "./pages/RecoveryPage";
import { SettingsPage } from "./pages/SettingsPage";

const INITIAL_HEALTH: HealthCheckResult = {
  status: "unchecked",
  source: "fallback",
  checkedAt: new Date().toISOString(),
  detail: "Initial probe pending",
};

const ROUTE_META: Record<string, { edition: string; footer: string }> = {
  "/control-room": { edition: "CONTROL ROOM", footer: "CONTROL ROOM" },
  "/applications": { edition: "APPLICATIONS", footer: "APPLICATIONS" },
  "/credentials": { edition: "CREDENTIALS", footer: "CREDENTIALS" },
  "/key-workshop": { edition: "KEY WORKSHOP", footer: "KEY WORKSHOP" },
  "/policies": { edition: "POLICIES", footer: "POLICIES" },
  "/event-ledger": { edition: "EVENT LEDGER", footer: "EVENT LEDGER" },
  "/recovery": { edition: "RECOVERY", footer: "RECOVERY" },
  "/settings": { edition: "SETTINGS", footer: "SETTINGS" },
};

function RoutedJournal() {
  const { pathname } = useLocation();
  const [health, setHealth] = useState<HealthCheckResult>(INITIAL_HEALTH);

  const runProbe = useCallback(async () => {
    const res = await checkBackendReadiness();
    setHealth(res);
  }, []);

  useEffect(() => {
    void runProbe();
  }, [runProbe]);

  const meta = ROUTE_META[pathname] ?? ROUTE_META["/control-room"];

  return (
    <JournalShell editionLabel={meta.edition} footerTitle={meta.footer} health={health}>
      <Routes>
        <Route path="/" element={<Navigate to="/control-room" replace />} />
        <Route path="/control-room" element={<ControlRoomPage pgStatus={health.status} />} />
        <Route path="/applications" element={<ApplicationsPage />} />
        <Route path="/credentials" element={<CredentialsPage />} />
        <Route path="/key-workshop" element={<KeyWorkshopPage />} />
        <Route path="/policies" element={<PoliciesPage />} />
        <Route path="/event-ledger" element={<EventLedgerPage />} />
        <Route path="/recovery" element={<RecoveryPage />} />
        <Route path="/settings" element={<SettingsPage health={health} onRecheck={() => void runProbe()} />} />
        <Route path="*" element={<Navigate to="/control-room" replace />} />
      </Routes>
    </JournalShell>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <RoutedJournal />
    </BrowserRouter>
  );
}
