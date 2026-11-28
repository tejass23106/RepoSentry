import * as React from "react";

/** Consistent card/panel wrapper. */
export function Card({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={["rounded-xl border border-line bg-surface", className].join(" ")}>
      {children}
    </div>
  );
}

export function CardBody({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={["p-4", className].join(" ")}>{children}</div>;
}
