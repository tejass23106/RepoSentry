import * as React from "react";

export interface PageHeaderProps {
  title: string;
  action?: React.ReactNode;
  children?: React.ReactNode;
}

/** Page-level `<h1>` with optional action slot on the right. */
export function PageHeader({ title, action, children }: PageHeaderProps) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold text-ink">{title}</h1>
        {children}
      </div>
      {action && <div className="flex items-center gap-2">{action}</div>}
    </div>
  );
}
