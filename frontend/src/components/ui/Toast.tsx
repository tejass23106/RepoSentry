/**
 * Toast notification system built on Radix Toast.
 * Usage:
 *   1. Mount <Toaster /> once at the app root (inside <ToastProvider>).
 *   2. Call useToast().toast({ title, description?, variant? }) anywhere.
 */
import * as React from "react";
import * as RadixToast from "@radix-ui/react-toast";
import { X } from "lucide-react";

export const ToastProvider = RadixToast.Provider;
export const ToastViewport = () => (
  <RadixToast.Viewport className="fixed bottom-4 right-4 z-[100] flex flex-col gap-2 w-80 max-w-[100vw]" />
);

export type ToastVariant = "default" | "success" | "error";

const variantClasses: Record<ToastVariant, string> = {
  default: "bg-surface border-line text-ink",
  success: "bg-sev-low-bg border-sev-low text-sev-low",
  error: "bg-sev-critical-bg border-sev-critical text-sev-critical",
};

export interface ToastProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  variant?: ToastVariant;
}

export function Toast({ open, onOpenChange, title, description, variant = "default" }: ToastProps) {
  return (
    <RadixToast.Root
      open={open}
      onOpenChange={onOpenChange}
      duration={4000}
      className={[
        "flex items-start gap-3 rounded-xl border p-4 shadow-[0_4px_16px_rgba(0,0,0,.12)]",
        "data-[state=open]:animate-[slide-in-right_160ms_ease]",
        "data-[state=closed]:animate-[fade-out_120ms_ease]",
        variantClasses[variant],
      ].join(" ")}
    >
      <div className="flex-1 min-w-0">
        <RadixToast.Title className="text-sm font-semibold">{title}</RadixToast.Title>
        {description && <RadixToast.Description className="mt-0.5 text-xs opacity-80">{description}</RadixToast.Description>}
      </div>
      <RadixToast.Close aria-label="Dismiss notification" className="shrink-0 rounded p-0.5 hover:bg-black/10 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand">
        <X size={14} aria-hidden />
      </RadixToast.Close>
    </RadixToast.Root>
  );
}

/** Simple imperative toast hook. */
export type ToastOptions = { title: string; description?: string; variant?: ToastVariant };

interface ToastState extends ToastOptions { id: number; open: boolean }

const ToastContext = React.createContext<{ toast: (opts: ToastOptions) => void }>({ toast: () => {} });

export function Toaster({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<ToastState[]>([]);
  const counter = React.useRef(0);

  const toast = React.useCallback((opts: ToastOptions) => {
    const id = ++counter.current;
    setToasts((prev) => [...prev, { ...opts, id, open: true }]);
  }, []);

  const dismiss = (id: number) =>
    setToasts((prev) => prev.map((t) => (t.id === id ? { ...t, open: false } : t)));

  return (
    <ToastContext.Provider value={{ toast }}>
      <ToastProvider swipeDirection="right">
        {children}
        {toasts.map((t) => (
          <Toast key={t.id} open={t.open} onOpenChange={(o) => !o && dismiss(t.id)}
            title={t.title} description={t.description} variant={t.variant} />
        ))}
        <ToastViewport />
      </ToastProvider>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return React.useContext(ToastContext);
}
