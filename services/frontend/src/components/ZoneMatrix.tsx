import type { FirewallPolicy } from "../lib/api";
import { Fragment } from "react";

type Props = {
  policies: FirewallPolicy[];
  selected?: { src: string; dst: string } | null;
  onSelect?: (pair: { src: string; dst: string }) => void;
  emptyMessage?: string;
};

type CellSummary = {
  label: string | null;
  total: number;
  breakdown: string | null;
};

function normaliseAction(action: string) {
  const value = action.toLowerCase();
  if (value === "accept") return "allow";
  if (value === "drop" || value === "deny") return "block";
  return value;
}

function summariseCell(matches: FirewallPolicy[]): CellSummary {
  const enabledCounts = matches
    .filter((policy) => policy.enabled)
    .reduce<Record<string, number>>((counts, policy) => {
      const action = normaliseAction(policy.action);
      counts[action] = (counts[action] ?? 0) + 1;
      return counts;
    }, {});
  const actions = Object.keys(enabledCounts);
  if (actions.length === 0) return { label: null, total: matches.length, breakdown: null };
  if (actions.length === 1) return { label: actions[0].toUpperCase(), total: matches.length, breakdown: null };
  const breakdown = actions
    .sort()
    .map((action) => `${enabledCounts[action]} ${action}`)
    .join(" · ");
  return { label: "MIXED", total: matches.length, breakdown };
}

function cellTone(label: string | null) {
  if (label === "ALLOW") return "bg-success-bg text-success-fg hover:bg-emerald-500/20";
  if (label === "BLOCK") return "bg-danger-bg text-danger-fg hover:bg-rose-500/22";
  if (label === "REJECT") return "bg-warning-bg text-warning-fg hover:bg-amber-500/22";
  if (label === "MIXED") return "bg-brand-soft text-brand-ink hover:bg-brand-500/22";
  return "bg-surface text-fg-muted hover:bg-hover";
}

export function ZoneMatrix({ policies, selected, onSelect, emptyMessage }: Props) {
  const zones = Array.from(
    new Set(policies.flatMap((policy) => [policy.src_zone, policy.dst_zone]).filter(Boolean) as string[])
  ).sort();

  if (zones.length === 0) {
    return (
      <div className="rounded-lg border border-line bg-surface p-6 text-sm text-fg-muted">
        {emptyMessage ?? "No zone policy data synced yet."}
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-surface">
      <div className="grid min-w-[680px]" style={{ gridTemplateColumns: `140px repeat(${zones.length}, minmax(92px, 1fr))` }}>
        <div className="border-b border-line bg-surface-elevated p-3 text-[11px] font-semibold uppercase tracking-wider text-fg-muted">
          Source
        </div>
        {zones.map((zone) => (
          <div
            key={zone}
            className="border-b border-l border-line bg-surface-elevated p-3 text-[11px] font-semibold uppercase tracking-wider text-fg-muted"
          >
            {zone}
          </div>
        ))}
        {zones.map((src) => (
          <Fragment key={src}>
            <div key={`${src}-label`} className="border-b border-line bg-surface-elevated/40 p-3 text-xs font-semibold text-fg">
              {src}
            </div>
            {zones.map((dst) => {
              const matches = policies.filter((policy) => policy.src_zone === src && policy.dst_zone === dst);
              const summary = summariseCell(matches);
              const isSelected = selected?.src === src && selected.dst === dst;
              return (
                <button
                  key={`${src}-${dst}`}
                  type="button"
                  className={`min-h-20 border-b border-l border-line p-2.5 text-left text-xs transition-colors ${cellTone(summary.label)} ${
                    isSelected ? "ring-2 ring-inset ring-brand-500" : ""
                  }`}
                  onClick={() => onSelect?.({ src, dst })}
                >
                  <div className="font-semibold tracking-wide">{summary.label ?? "None"}</div>
                  <div className="mt-0.5 tabular-nums opacity-85">
                    {summary.total === 1 ? "1 policy" : `${summary.total} policies`}
                  </div>
                  {summary.breakdown ? <div className="mt-1 text-[11px] opacity-80">{summary.breakdown}</div> : null}
                </button>
              );
            })}
          </Fragment>
        ))}
      </div>
    </div>
  );
}
