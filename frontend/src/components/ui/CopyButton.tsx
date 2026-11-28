import * as React from "react";
import { Copy, Check } from "lucide-react";

export interface CopyButtonProps {
  value: string;
  label?: string;
  "aria-label"?: string;
}

/** Copies `value` to clipboard; shows a tick for 1.5 s. */
export function CopyButton({ value, label, "aria-label": ariaLabel }: CopyButtonProps) {
  const [copied, setCopied] = React.useState(false);

  const copy = () => {
    navigator.clipboard.writeText(value).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <button
      type="button"
      onClick={copy}
      aria-label={ariaLabel ?? `Copy ${label ?? value}`}
      className={[
        "inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-xs text-ink-2",
        "hover:bg-subtle transition-colors",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand",
      ].join(" ")}
    >
      {copied ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
      {label && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}
