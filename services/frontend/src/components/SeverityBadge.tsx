type Props = {
  severity: string | null | undefined;
};

export function SeverityBadge({ severity }: Props) {
  const value = (severity || "info").toLowerCase();
  const cls =
    value === "critical"
      ? "border-rose-500/30 bg-danger-bg text-danger-fg"
      : value === "high"
        ? "border-orange-500/30 bg-orange-500/12 text-orange-700 dark:text-orange-300"
        : value === "medium"
          ? "border-amber-500/30 bg-warning-bg text-warning-fg"
          : value === "low"
            ? "border-brand-500/30 bg-brand-soft text-brand-ink"
            : "border-line bg-hover text-fg-muted";
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${cls}`}>
      {value}
    </span>
  );
}
