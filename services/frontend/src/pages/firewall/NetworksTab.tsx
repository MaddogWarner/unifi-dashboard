import { useQuery } from "@tanstack/react-query";
import { Card } from "../../components/Card";
import { getNetworks } from "../../lib/api";

export function NetworksTab() {
  const networks = useQuery({ queryKey: ["networks"], queryFn: getNetworks });
  return (
    <div className="space-y-6">
      <Card title="Networks and VLANs">
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-sm">
            <thead className="bg-surface-elevated text-[11px] font-semibold uppercase tracking-wider text-fg-muted">
              <tr>
                <th className="p-2.5">Name</th>
                <th className="p-2.5">VLAN</th>
                <th className="p-2.5">Zone</th>
                <th className="p-2.5">Subnet</th>
                <th className="p-2.5">Purpose</th>
                <th className="p-2.5">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {(networks.data ?? []).map((network) => (
                <tr key={network.id} className="border-t border-line hover:bg-hover">
                  <td className="p-2.5 font-medium text-fg">{network.name}</td>
                  <td className="p-2.5 tabular-nums">{network.vlan_id ?? "Untagged"}</td>
                  <td className="p-2.5">{network.zone ?? "Unassigned"}</td>
                  <td className="p-2.5 font-mono text-xs">{network.subnet ?? "-"}</td>
                  <td className="p-2.5 text-fg-muted">{network.purpose ?? "-"}</td>
                  <td className="p-2.5">{network.enabled ? "Yes" : "No"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
