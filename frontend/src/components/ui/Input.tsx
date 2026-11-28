import * as React from "react";

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  hasError?: boolean;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(
  ({ hasError, className = "", ...props }, ref) => (
    <input
      ref={ref}
      aria-invalid={hasError || props["aria-invalid"]}
      className={[
        "w-full rounded-md border bg-surface px-3 py-1.5 text-sm text-ink",
        "placeholder:text-ink-2",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand focus-visible:outline-offset-1",
        hasError ? "border-sev-critical" : "border-line",
        className,
      ].join(" ")}
      {...props}
    />
  ),
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement> & { hasError?: boolean }>(
  ({ hasError, className = "", ...props }, ref) => (
    <textarea
      ref={ref}
      aria-invalid={hasError || props["aria-invalid"]}
      className={[
        "w-full rounded-md border bg-surface px-3 py-1.5 text-sm text-ink",
        "placeholder:text-ink-2 resize-y",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand focus-visible:outline-offset-1",
        hasError ? "border-sev-critical" : "border-line",
        className,
      ].join(" ")}
      {...props}
    />
  ),
);
Textarea.displayName = "Textarea";
