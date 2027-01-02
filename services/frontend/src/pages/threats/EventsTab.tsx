import { useQuery } from "@tanstack/react-query";
import { Card } from "../../components/Card";
import { SeverityBadge } from "../../components/SeverityBadge";
import { getIdsStatus, getThreats } from "../../lib/api";

export function EventsTab() {
  const threats = useQuery({ queryKey: ["threats"], queryFn: getThreats });
  const ids = useQuery({ queryKey: ["ids-status"], queryFn: getIdsStatus });
  return (
    <div className="space-y-6">
      <Card title="IDS/IPS Status">
        <div className="grid gap-3 text-sm md:grid-cols-3">
          <div className="flex items-center justify-between rounded-md border border-line bg-surface-elevated px-3.5 py-2.5">
            <span className="text-fg-muted">Enabled</span>
            <strong className={ids.data?.enabled ? "text-success-fg" : "text-fg"}>
              {ids.data?.enabled ? "Yes" : "No"}
            </strong>
          </div>
          <div className="flex items-center justify-between rounded-md border border-line bg-surface-elevated px-3.5 py-2.5">
            <span className="text-fg-muted">Mode</span>
            <strong className="text-fg">{ids.data?.mode ?? "Unknown"}</strong>
          </div>
          <div className="flex items-center justify-between rounded-md border border-line bg-surface-elevated px-3.5 py-2.5">
            <span className="text-fg-muted">Sensitivity</span>
            <strong className="text-fg">{ids.data?.sensitivity ?? "Unknown"}</strong>
          </div>
        </div>
      </Card>
      <Card title="Threat Events">
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-surface-elevated text-[11px] font-semibold uppercase tracking-wider text-fg-muted">
              <tr>
                <th className="p-2.5">Time</th>
                <th className="p-2.5">Severity</th>
                <th className="p-2.5">Signature</th>
                <th className="p-2.5">Source</th>
                <th className="p-2.5">Destination</th>
                <th className="p-2.5">Action</th>
              </tr>
            </thead>
            <tbody>
              {(threats.data ?? []).map((event) => (
                <tr key={event.id} className="border-t border-line hover:bg-hover">
                  <td className="whitespace-nowrap p-2.5 tabular-nums text-fg-muted">
                    {new Date(event.timestamp).toLocaleString()}
                  </td>
                  <td className="p-2.5"><SeverityBadge severity={event.severity} /></td>
                  <td className="p-2.5 font-medium text-fg">{event.signature_name ?? event.category ?? "Unknown"}</td>
                  <td className="p-2.5 font-mono text-xs">{event.src_ip}</td>
                  <td className="p-2.5 font-mono text-xs">{event.dst_ip}</td>
                  <td className="p-2.5">{event.action}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
