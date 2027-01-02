import type { ReactNode } from "react";

type Props = {
  title?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
};

export function Card({ title, action, children, className = "" }: Props) {
  return (
    <section className={`rounded-lg border border-line bg-surface ${className}`}>
      {title ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
            <h2 className="text-sm font-semibold tracking-tight text-fg">{title}</h2>
            {action ? <div className="shrink-0">{action}</div> : null}
          </div>
          <div className="p-4">{children}</div>
        </>
      ) : (
        <div className="p-4">{children}</div>
      )}
    </section>
  );
}
