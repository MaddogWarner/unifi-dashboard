import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ShieldAlert } from "lucide-react";
import { Button } from "../../components/Button";
import { Card } from "../../components/Card";
import { SeverityBadge } from "../../components/SeverityBadge";
import { StatusCard } from "../../components/StatusCard";
import { acknowledgeCVE, getCVEAlerts, getCVEDevices } from "../../lib/api";

const fieldClass =
  "rounded-md border border-line bg-input px-3 py-1.5 text-sm text-fg placeholder:text-fg-subtle focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500";
const tableHeadClass = "bg-surface-elevated text-[11px] font-semibold uppercase tracking-wider text-fg-muted";

export function CveTab() {
  const queryClient = useQueryClient();
  const [severity, setSeverity] = useState("");
  const [hideAcknowledged, setHideAcknowledged] = useState(true);
  const [affectedOnly, setAffectedOnly] = useState(true);
  const devices = useQuery({ queryKey: ["cve-devices"], queryFn: getCVEDevices });
  const alerts = useQuery({
    queryKey: ["cve-alerts", severity, hideAcknowledged, affectedOnly],
    queryFn: () =>
      getCVEAlerts({
        severity: severity || undefined,
        acknowledged: hideAcknowledged ? false : undefined,
        affected_only: affectedOnly || undefined,
        limit: 100
      })
  });
  const acknowledge = useMutation({
    mutationFn: acknowledgeCVE,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["cve-alerts"] });
      queryClient.invalidateQueries({ queryKey: ["cve-devices"] });
    }
  });
  const counts = useMemo(
    () => ({
      critical: alerts.data?.items.filter((item) => item.severity === "CRITICAL").length ?? 0,
      high: alerts.data?.items.filter((item) => item.severity === "HIGH").length ?? 0
    }),
    [alerts.data]
  );

  return (
    <div className="space-y-6">
      <section className="grid gap-4 md:grid-cols-2">
        <StatusCard icon={ShieldAlert} label="Critical CVEs" value={counts.critical} tone={counts.critical ? "bad" : "good"} />
        <StatusCard icon={AlertTriangle} label="High CVEs" value={counts.high} tone={counts.high ? "warn" : "good"} />
      </section>

      <Card title="Device Inventory">
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className={tableHeadClass}>
              <tr>
                <th className="p-2">Device</th>
                <th>Model</th>
                <th>Firmware</th>
                <th>IP</th>
                <th>Open CVEs</th>
              </tr>
            </thead>
            <tbody>
              {(devices.data ?? []).map((device) => (
                <tr key={device.id} className="border-t border-line hover:bg-hover">
                  <td className="p-2.5 font-medium text-fg">{device.name || device.model || "Unnamed"}</td>
                  <td className="p-2.5">{device.model ?? "-"}</td>
                  <td className="p-2.5 font-mono text-xs text-fg-muted">{device.firmware_version ?? "-"}</td>
                  <td className="p-2.5 font-mono text-xs">{device.ip_address ?? "-"}</td>
                  <td className="p-2.5">
                    {device.active_cves.length ? (
                      <span className="font-semibold text-danger-fg">{device.active_cves.length}</span>
                    ) : (
                      <span className="text-success-fg">Clean</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card
        title="Alerts"
        action={
          <div className="flex flex-wrap items-center gap-3">
            <select
              className={fieldClass}
              value={severity}
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
            </select>
            <label className="flex items-center gap-2 text-sm text-fg-muted">
              <input
                type="checkbox"
                checked={affectedOnly}
                onChange={(event) => setAffectedOnly(event.target.checked)}
              />
              Only affecting my devices
            </label>
            <label className="flex items-center gap-2 text-sm text-fg-muted">
              <input
                type="checkbox"
                checked={hideAcknowledged}
                onChange={(event) => setHideAcknowledged(event.target.checked)}
              />
              Hide acknowledged
            </label>
          </div>
        }
      >
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className={tableHeadClass}>
              <tr>
                <th className="p-2">CVE</th>
                <th>Severity</th>
                <th>CVSS</th>
                <th>Title</th>
                <th>Published</th>
                <th>Affected Devices</th>
                <th>Source</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {(alerts.data?.items ?? []).map((alert) => (
                <tr key={alert.id} className="border-t border-line align-top hover:bg-hover">
                  <td className="p-2.5 font-mono text-xs">
                    <a
                      className="text-brand-ink hover:underline"
                      href={`https://nvd.nist.gov/vuln/detail/${alert.cve_id}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {alert.cve_id}
                    </a>
                  </td>
                  <td className="p-2.5"><SeverityBadge severity={alert.severity} /></td>
                  <td className="p-2.5 tabular-nums">{alert.cvss_score?.toFixed(1) ?? "-"}</td>
                  <td className="max-w-xl p-2.5 text-fg">{alert.title ?? "-"}</td>
                  <td className="p-2.5 tabular-nums text-fg-muted">{alert.published_at ? new Date(alert.published_at).toLocaleDateString() : "-"}</td>
                  <td className="p-2.5">{alert.affected_devices.join(", ") || "-"}</td>
                  <td className="p-2.5 text-fg-muted">{alert.source === "ubiquiti" ? "Ubiquiti" : "NVD"}</td>
                  <td className="p-2.5">
                    {alert.acknowledged_at ? (
                      <span className="text-fg-subtle">Acknowledged</span>
                    ) : (
                      <Button
                        className="py-1"
                        onClick={() => acknowledge.mutate(alert.id)}
                      >
                        Acknowledge
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
              {!alerts.isLoading && (alerts.data?.items.length ?? 0) === 0 ? (
                <tr className="border-t border-line">
                  <td className="p-4 text-center text-sm text-fg-muted" colSpan={8}>
                    {affectedOnly
                      ? "No active CVEs affecting your tracked devices."
                      : "No CVE alerts match these filters."}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
