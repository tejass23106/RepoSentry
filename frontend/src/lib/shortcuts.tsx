import * as React from "react";
import { Dialog, DialogClose, DialogContent } from "../components/ui/Dialog";

const SHORTCUTS_KEY = "reposentry-shortcuts-enabled";

function readEnabled(): boolean {
  try {
    const v = window.localStorage.getItem(SHORTCUTS_KEY);
    if (v === "false") return false;
  } catch {
    // ignore storage errors
  }
  return true;
}

export function isEditableElement(el: EventTarget | null): boolean {
  if (!(el instanceof HTMLElement)) return false;
  const tag = el.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (el.isContentEditable) return true;
  return false;
}

interface ShortcutsContextValue {
  enabled: boolean;
  setEnabled: (val: boolean) => void;
  helpOpen: boolean;
  setHelpOpen: (val: boolean) => void;
}

const ShortcutsContext = React.createContext<ShortcutsContextValue>({
  enabled: true,
  setEnabled: () => {},
  helpOpen: false,
  setHelpOpen: () => {},
});

const SHORTCUT_LIST = [
  { key: "/", desc: "Focus the search field on the current page" },
  { key: "j", desc: "Move to the next row (when findings list has focus)" },
  { key: "k", desc: "Move to the previous row (when findings list has focus)" },
  { key: "Enter", desc: "Open the selected finding (when findings list has focus)" },
  { key: "?", desc: "Open this keyboard shortcuts help dialog" },
];

export function ShortcutsProvider({ children }: { children: React.ReactNode }) {
  const [enabled, setEnabledState] = React.useState<boolean>(readEnabled);
  const [helpOpen, setHelpOpen] = React.useState(false);

  const setEnabled = React.useCallback((val: boolean) => {
    setEnabledState(val);
    try {
      window.localStorage.setItem(SHORTCUTS_KEY, String(val));
    } catch {
      // ignore storage errors
    }
  }, []);

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!enabled) return;
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (isEditableElement(e.target)) return;

      if (e.key === "?") {
        e.preventDefault();
        setHelpOpen((open) => !open);
        return;
      }

      if (e.key === "/") {
        const searchEl = document.querySelector<HTMLInputElement>(
          '[data-shortcut-search], input#q, input#dq, input#cand-search, input[type="search"]'
        );
        if (searchEl) {
          e.preventDefault();
          searchEl.focus();
          searchEl.select?.();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);

  return (
    <ShortcutsContext.Provider value={{ enabled, setEnabled, helpOpen, setHelpOpen }}>
      {children}
      <Dialog open={helpOpen} onOpenChange={setHelpOpen}>
        <DialogContent
          title="Keyboard shortcuts"
          description="Single-key row shortcuts apply only when the findings table or list has focus."
          className="max-w-md"
          onClose={() => setHelpOpen(false)}
        >
          <div className="space-y-4">
            <ul className="divide-y divide-line border-y border-line text-sm">
              {SHORTCUT_LIST.map((s) => (
                <li key={s.key} className="flex items-center justify-between gap-4 py-2">
                  <span className="text-ink-2 text-xs">{s.desc}</span>
                  <kbd className="shrink-0 rounded border border-line bg-subtle px-2 py-0.5 font-mono text-xs font-medium text-ink">
                    {s.key}
                  </kbd>
                </li>
              ))}
            </ul>

            <label className="flex items-center gap-2 text-xs text-ink">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-line"
              />
              Enable keyboard shortcuts
            </label>

            <div className="flex justify-end">
              <DialogClose asChild>
                <button
                  type="button"
                  className="rounded-md border border-line bg-surface px-3 py-1.5 text-xs font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  Close
                </button>
              </DialogClose>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </ShortcutsContext.Provider>
  );
}

export function useShortcuts() {
  return React.useContext(ShortcutsContext);
}
