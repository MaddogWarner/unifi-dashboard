import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { AlertTriangle, CheckCircle2, CircleAlert, CircleMinus, CircleX } from "lucide-react";
import { Badge } from "../components/Badge";
import { Card } from "../components/Card";
import { EmptyState } from "../components/EmptyState";
import { PageHeader } from "../components/PageHeader";
import { ScoreRing } from "../components/ScoreRing";
import type { AssessmentReport, CheckStatus } from "../lib/api";
import { getAssessment, getAssessmentHistory, getPolicyConflicts } from "../lib/api";

type Check = AssessmentReport["checks"][number];

const statusOrder: Record<CheckStatus, number> = { fail: 0, warn: 1, pass: 2, not_applicable: 3 };
const statusIcon = { pass: CheckCircle2, warn: CircleAlert, fail: CircleX, not_applicable: CircleMinus };
const statusColour = {
  pass: "text-success-fg",
  warn: "text-warning-fg",
  fail: "text-danger-fg",
  not_applicable: "text-fg-subtle"
};
const axisTick = { fill: "var(--fg-muted)", fontSize: 11 };

function evidenceLabel(type: string) {
  return type
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function CheckCard({ check }: { check: Check }) {
  const Icon = statusIcon[check.status];
  return (
    <Card>
      <div className="flex items-start gap-3">
        <Icon aria-hidden className={`mt-1 h-5 w-5 shrink-0 ${statusColour[check.status]}`} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-semibold text-fg">{check.label}</h3>
            {typeof check.weight === "number" ? (
              <span className="rounded-full border border-line bg-surface-elevated px-2 py-0.5 text-[11px] font-medium tabular-nums text-fg-muted">
                {check.status === "not_applicable" ? "N/A" : `${check.weight} pts`}
              </span>
            ) : null}
          </div>
          <p className="mt-1 text-sm text-fg">{check.detail}</p>
          <p className="mt-2 text-sm text-fg-muted">{check.recommendation}</p>
          {(check.evidence?.length ?? 0) > 0 ? (
            <div className="mt-4 overflow-x-auto rounded-md border border-line">
              <table className="min-w-full text-left text-xs">
                <thead className="bg-surface-elevated text-[11px] uppercase tracking-wider text-fg-muted">
                  <tr>
                    <th className="p-2">Evidence</th>
                    <th className="p-2">Host</th>
                    <th className="p-2">Port</th>
                    <th className="p-2">Service</th>
                    <th className="p-2">Source</th>
                    <th className="p-2">Observed</th>
                  </tr>
                </thead>
                <tbody>
                  {check.evidence?.map((item, index) => (
                    <tr key={`${check.check_id}-${index}`} className="border-t border-line hover:bg-hover">
                      <td className="p-2 font-medium text-fg">{evidenceLabel(item.type)}</td>
                      <td className="p-2 font-mono">{item.target_ip ?? "-"}</td>
                      <td className="p-2 tabular-nums">{item.port ? `${item.port}/${item.protocol ?? "tcp"}` : "-"}</td>
                      <td className="p-2">{item.service ?? item.reason ?? "-"}</td>
                      <td className="p-2">{item.matched_name ?? item.source ?? "-"}</td>
                      <td className="p-2 tabular-nums text-fg-muted">{item.observed_at ? new Date(item.observed_at).toLocaleString() : "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      </div>
    </Card>
  );
}

export function Assessment() {
  const assessment = useQuery({ queryKey: ["assessment"], queryFn: getAssessment });
  const conflicts = useQuery({ queryKey: ["assessment-conflicts"], queryFn: getPolicyConflicts });
  const [historyDays, setHistoryDays] = useState(30);
  const history = useQuery({
    queryKey: ["assessment-history", historyDays],
    queryFn: () => getAssessmentHistory(historyDays)
  });

  const checks = [...(assessment.data?.checks ?? [])].sort((a, b) => statusOrder[a.status] - statusOrder[b.status]);
  const open = checks.filter((check) => check.status === "fail" || check.status === "warn");
  const passing = checks.filter((check) => check.status === "pass");
  const notApplicable = checks.filter((check) => check.status === "not_applicable");
  const conflictRows = conflicts.data ?? [];

  return (
    <div className="space-y-6">
      <PageHeader title="Security Assessment" description="Risk-weighted checks, evidence, policy conflicts, and remediation guidance." />
      <Card title="Current score">
        <div className="flex flex-wrap items-center gap-6">
          <ScoreRing score={assessment.data?.score ?? null} />
          <div className="flex flex-wrap gap-2">
            <Badge tone="success">{assessment.data?.pass_count ?? 0} pass</Badge>
            <Badge tone="warning">{assessment.data?.warn_count ?? 0} warn</Badge>
            <Badge tone="danger">{assessment.data?.fail_count ?? 0} fail</Badge>
            {(assessment.data?.not_applicable_count ?? 0) > 0 ? (
              <Badge tone="neutral">{assessment.data?.not_applicable_count} N/A</Badge>
            ) : null}
          </div>
        </div>
      </Card>
      {conflictRows.length > 0 ? (
        <Card
          title="Policy conflicts"
          action={<Badge tone="warning">{conflictRows.length} detected</Badge>}
        >
          <ul className="divide-y divide-line text-sm">
            {conflictRows.map((conflict, index) => (
              <li key={`${conflict.policy_a_id}-${conflict.policy_b_id}-${index}`} className="flex items-start gap-2.5 py-2.5 first:pt-0 last:pb-0">
                <AlertTriangle aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-warning-fg" />
                <div className="min-w-0">
                  <span className="mr-2 rounded bg-warning-bg px-1.5 py-0.5 text-[11px] font-medium uppercase text-warning-fg">
                    {conflict.conflict_type}
                  </span>
                  <span className="text-fg">{conflict.description}</span>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
      <Card
        title="Score history"
        action={
          <select
            aria-label="History range"
            className="rounded-md border border-line bg-input px-3 py-1.5 text-sm text-fg focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500"
            value={historyDays}
            onChange={(event) => setHistoryDays(Number(event.target.value))}
          >
            <option value={7}>7 days</option>
            <option value={30}>30 days</option>
            <option value={90}>90 days</option>
          </select>
        }
      >
        {(history.data?.length ?? 0) >= 2 ? (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={history.data}>
                <defs>
                  <linearGradient id="unifiScoreFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#006fff" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#006fff" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--line)" strokeOpacity={0.7} />
                <XAxis
                  dataKey="created_at"
                  tick={axisTick}
                  stroke="var(--line)"
                  tickFormatter={(value: string) => new Date(value).toLocaleDateString()}
                />
                <YAxis domain={[0, 100]} tick={axisTick} stroke="var(--line)" />
                <Tooltip
                  contentStyle={{
                    background: "var(--surface-elevated)",
                    border: "1px solid var(--line-strong)",
                    borderRadius: 8,
                    color: "var(--fg)",
                    fontSize: 12,
                    boxShadow: "0 12px 28px rgba(0, 0, 0, 0.28)"
                  }}
                  labelFormatter={(value) => new Date(String(value)).toLocaleString()}
                  formatter={(value, name, item) =>
                    name === "score"
                      ? [
                          `${value}% (pass ${item.payload.pass_count}, warn ${item.payload.warn_count}, fail ${item.payload.fail_count})`,
                          "Score"
                        ]
                      : [value, name]
                  }
                />
                <Area
                  type="monotone"
                  dataKey="score"
                  stroke="#006fff"
                  strokeWidth={2}
                  fill="url(#unifiScoreFill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <EmptyState title="No history yet" detail="History builds up as the assessment runs — check back tomorrow." />
        )}
      </Card>
      {open.map((check) => (
        <CheckCard key={check.check_id} check={check} />
      ))}
      {passing.length > 0 ? (
        <details className="group rounded-lg border border-line bg-surface">
          <summary className="cursor-pointer rounded-lg px-4 py-3 text-sm font-medium text-fg hover:bg-hover focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500">
            {passing.length} passing {passing.length === 1 ? "check" : "checks"}
          </summary>
          <div className="space-y-4 p-4 pt-0">
            {passing.map((check) => (
              <CheckCard key={check.check_id} check={check} />
            ))}
          </div>
        </details>
      ) : null}
      {notApplicable.length > 0 ? (
        <details className="group rounded-lg border border-line bg-surface">
          <summary className="cursor-pointer rounded-lg px-4 py-3 text-sm font-medium text-fg-muted hover:bg-hover focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500">
            {notApplicable.length} not applicable {notApplicable.length === 1 ? "check" : "checks"}
          </summary>
          <div className="space-y-4 p-4 pt-0">
            {notApplicable.map((check) => (
              <CheckCard key={check.check_id} check={check} />
            ))}
          </div>
        </details>
      ) : null}
    </div>
  );
}
