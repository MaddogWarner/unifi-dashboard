import type { ReactNode } from "react";

type Props = {
  tone?: "neutral" | "success" | "warning" | "danger";
  children: ReactNode;
};

const tones = {
  neutral: "bg-hover text-fg-muted border-line",
  success: "bg-success-bg text-success-fg border-emerald-500/25",
  warning: "bg-warning-bg text-warning-fg border-amber-500/25",
  danger: "bg-danger-bg text-danger-fg border-rose-500/25"
};

export function Badge({ tone = "neutral", children }: Props) {
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium ${tones[tone]}`}>
      {children}
    </span>
  );
}
