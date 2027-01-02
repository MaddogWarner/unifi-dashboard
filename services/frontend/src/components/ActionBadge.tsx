type Props = {
  action: string | null;
};

function actionTone(action: string | null) {
  const normalised = action?.toLowerCase();
  if (normalised === "allow" || normalised === "accept") {
    return "border-emerald-500/25 bg-success-bg text-success-fg";
  }
  if (normalised === "block" || normalised === "drop" || normalised === "deny") {
    return "border-rose-500/25 bg-danger-bg text-danger-fg";
  }
  if (normalised === "reject") {
    return "border-amber-500/25 bg-warning-bg text-warning-fg";
  }
  return "border-line bg-hover text-fg-muted";
}

export function ActionBadge({ action }: Props) {
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium uppercase tracking-wide ${actionTone(action)}`}>
      {action ?? "Unknown"}
    </span>
  );
}
