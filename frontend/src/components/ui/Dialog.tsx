/**
 * Accessible dialog built on Radix Dialog.
 * Focus is trapped, Escape closes, focus restores to the trigger on close.
 */
import * as React from "react";
import * as RadixDialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";

export const Dialog = RadixDialog.Root;
export const DialogTrigger = RadixDialog.Trigger;
export const DialogClose = RadixDialog.Close;

export interface DialogContentProps {
  title: string;
  description?: string;
  children: React.ReactNode;
  /** Width class. Defaults to "max-w-lg". */
  className?: string;
  onClose?: () => void;
}

export function DialogContent({ title, description, children, className = "max-w-lg", onClose }: DialogContentProps) {
  return (
    <RadixDialog.Portal>
      {/* Scrim */}
      <RadixDialog.Overlay className="fixed inset-0 z-40 bg-ink/30 backdrop-blur-[1px] data-[state=open]:animate-[fade-in_120ms_ease]" />
      {/* Panel */}
      <RadixDialog.Content
        className={[
          "fixed left-1/2 top-1/2 z-50 w-[90vw] -translate-x-1/2 -translate-y-1/2",
          "rounded-xl border border-line bg-surface p-6 shadow-[0_8px_32px_rgba(0,0,0,.16)]",
          "data-[state=open]:animate-[dialog-in_160ms_ease]",
          className,
        ].join(" ")}
        onEscapeKeyDown={onClose}
      >
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <RadixDialog.Title className="text-base font-semibold text-ink">{title}</RadixDialog.Title>
            {description && (
              <RadixDialog.Description className="mt-1 text-sm text-ink-2">{description}</RadixDialog.Description>
            )}
          </div>
          <RadixDialog.Close
            aria-label="Close dialog"
            className="rounded-md border border-line p-1 hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            <X size={16} aria-hidden />
          </RadixDialog.Close>
        </div>
        {children}
      </RadixDialog.Content>
    </RadixDialog.Portal>
  );
}

/** Pre-built confirm dialog for destructive actions. */
export interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel: string;
  onConfirm: () => void;
  isPending?: boolean;
}

export function ConfirmDialog({ open, onOpenChange, title, description, confirmLabel, onConfirm, isPending }: ConfirmDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={title} description={description} className="max-w-sm" onClose={() => onOpenChange(false)}>
        <div className="flex justify-end gap-2 pt-2">
          <DialogClose asChild>
            <button className="rounded-md border border-line bg-surface px-4 py-2 text-sm hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand">
              Cancel
            </button>
          </DialogClose>
          <button
            onClick={onConfirm}
            disabled={isPending}
            className="rounded-md bg-sev-critical px-4 py-2 text-sm font-medium text-white hover:bg-sev-critical/90 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            {isPending ? "Deleting…" : confirmLabel}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
