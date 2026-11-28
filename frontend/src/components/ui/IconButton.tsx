import * as React from "react";

export interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  /** Required: describes the action for screen readers. */
  "aria-label": string;
  size?: "sm" | "md";
}

export const IconButton = React.forwardRef<HTMLButtonElement, IconButtonProps>(
  ({ size = "md", className = "", children, ...props }, ref) => (
    <button
      ref={ref}
      className={[
        "inline-flex items-center justify-center rounded-md border border-line bg-surface text-ink",
        "hover:bg-subtle transition-colors",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand focus-visible:outline-offset-2",
        "disabled:opacity-50",
        size === "sm" ? "h-7 w-7" : "h-9 w-9",
        className,
      ].join(" ")}
      {...props}
    >
      {children}
    </button>
  ),
);
IconButton.displayName = "IconButton";
