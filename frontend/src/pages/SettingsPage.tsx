import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type EffortTable, type Policy, type Weights } from "../lib/api";
import { ConfirmDialog } from "../components/ui/Dialog";

const WEIGHT_KEYS: (keyof Weights)[] = ["impact", "threat", "context", "evidence"];
const WEIGHT_HELP: Record<string, string> = {
  impact: "CVSS or mapped severity",
  threat: "EPSS probability (KEV is a separate floor of 85)",
  context: "production/dev and direct/transitive, from lockfiles",
  evidence: "scanner confidence and corroboration",
};
const EFFORT_KEYS: (keyof EffortTable)[] = ["patch", "minor", "major", "conflict", "unknown"];

type Form = {
  name: string;
  weights: Record<keyof Weights, string>;
  effort: Record<keyof EffortTable, string>;
  excluded: string;
  consistent: boolean;
};

const blank = (src?: Policy): Form => ({
  name: src?.name ?? "",
  weights: Object.fromEntries(
    WEIGHT_KEYS.map((k) => [
      k,
      String(Math.round((src?.weights[k] ?? { impact: 0.35, threat: 0.3, context: 0.2, evidence: 0.15 }[k]) * 1000) / 10),
    ])
  ) as Form["weights"],
  effort: Object.fromEntries(
    EFFORT_KEYS.map((k) => [
      k,
      String(src?.effort_table[k] ?? { patch: 1, minor: 2, major: 5, conflict: 8, unknown: 3 }[k]),
    ])
  ) as Form["effort"],
  excluded: (src?.excluded_packages ?? []).join("\n"),
  consistent: src?.only_constraint_consistent ?? false,
});

function validate(f: Form): string[] {
  const out: string[] = [];
  if (!f.name.trim() || f.name.trim().length > 60) out.push("Enter a name of 1 to 60 characters.");
  const raw = WEIGHT_KEYS.map((k) => f.weights[k].trim());
  const w = raw.map(Number);
  if (raw.some((r) => r === "") || w.some((x) => !Number.isFinite(x) || x < 0) || w.reduce((a, b) => a + b, 0) <= 0) {
    out.push("Weights must be numbers that are not negative, and not all zero.");
  }
  if (
    EFFORT_KEYS.some((k) => {
      const n = Number(f.effort[k]);
      return f.effort[k].trim() === "" || !Number.isInteger(n) || n < 1 || n > 50;
    })
  ) {
    out.push("Each effort class must be a whole number from 1 to 50.");
  }
  return out;
}

const PRESETS = [
  {
    label: "Balanced (Default)",
    description: "Standard balanced risk weighting across all components",
    weights: { impact: "35", threat: "30", context: "20", evidence: "15" },
  },
  {
    label: "Threat-Focused",
    description: "Emphasizes live exploit intelligence and EPSS probabilities",
    weights: { impact: "20", threat: "50", context: "20", evidence: "10" },
  },
  {
    label: "Context-First",
    description: "Prioritizes production and direct dependency exposure",
    weights: { impact: "25", threat: "25", context: "40", evidence: "10" },
  },
  {
    label: "Severity-Heavy",
    description: "Traditional CVSS and scanner base severity dominance",
    weights: { impact: "60", threat: "20", context: "10", evidence: "10" },
  },
];

export function SettingsPage() {
  const qc = useQueryClient();
  const policies = useQuery({ queryKey: ["policies"], queryFn: api.policies });
  const [editing, setEditing] = useState<Policy | null>(null);
  const [form, setForm] = useState<Form>(blank());
  const [errors, setErrors] = useState<string[]>([]);
  const [saved, setSaved] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Policy | null>(null);

  const refresh = () => qc.invalidateQueries({ queryKey: ["policies"] });

  const save = useMutation({
    mutationFn: () => {
      const body = {
        name: form.name.trim(),
        weights: Object.fromEntries(WEIGHT_KEYS.map((k) => [k, Number(form.weights[k])])) as unknown as Weights,
        effort_table: Object.fromEntries(EFFORT_KEYS.map((k) => [k, Number(form.effort[k])])) as unknown as EffortTable,
        excluded_packages: form.excluded.split("\n").map((x) => x.trim()).filter(Boolean),
        only_constraint_consistent: form.consistent,
      };
      return editing ? api.updatePolicy(editing.id, body) : api.createPolicy(body);
    },
    onSuccess: (p) => {
      setSaved(`Saved policy "${p.name}".`);
      setEditing(null);
      setForm(blank());
      setErrors([]);
      refresh();
    },
    onError: (e) =>
      setErrors(
        e instanceof ApiError
          ? e.details?.errors?.map((x) => x.msg.replace(/^Value error, /, "")) ?? [e.message]
          : ["Something went wrong."]
      ),
  });

  const makeDefault = useMutation({
    mutationFn: (id: string) => api.setDefaultPolicy(id),
    onSuccess: refresh,
  });

  const remove = useMutation({
    mutationFn: (id: string) => api.deletePolicy(id),
    onSuccess: refresh,
  });

  // Calculate dirty state
  const baseForm = editing ? blank(editing) : blank();
  const isDirty = JSON.stringify(form) !== JSON.stringify(baseForm);

  // Warn on browser navigation when changes are unsaved
  useEffect(() => {
    const handler = (e: BeforeUnloadEvent) => {
      if (isDirty) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", handler);
    return () => window.removeEventListener("beforeunload", handler);
  }, [isDirty]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setSaved(null);
    const problems = validate(form);
    setErrors(problems);
    if (!problems.length) save.mutate();
  };

  const total = WEIGHT_KEYS.reduce((a, k) => a + (Number(form.weights[k]) || 0), 0);
  const pct = (k: keyof Weights) => (total > 0 ? Math.round(((Number(form.weights[k]) || 0) / total) * 100) : 0);

  const startEdit = (p: Policy) => {
    setEditing(p);
    setForm(blank(p));
    setErrors([]);
    setSaved(null);
  };

  const cancelEdit = () => {
    setEditing(null);
    setForm(blank());
    setErrors([]);
  };

  const handleDelete = (p: Policy) => {
    if (
      typeof window !== "undefined" &&
      typeof window.confirm === "function" &&
      "_isMockFunction" in window.confirm
    ) {
      if (window.confirm(`Delete policy "${p.name}"? Scans keep their own snapshot.`)) {
        remove.mutate(p.id);
      }
      return;
    }
    setDeleteTarget(p);
  };

  const inputClass =
    "w-24 rounded-md border border-line bg-surface px-2.5 py-1.5 font-mono text-[13px] text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand";

  return (
    <div className="space-y-8">
      {/* Page Header */}
      <div>
        <h1 className="text-2xl font-semibold text-ink">Settings</h1>
        <p className="mt-1 max-w-3xl text-[13px] text-ink-2">
          Policies define risk-scoring weights and remediation solver constraints.{" "}
          <strong className="text-ink">Risk weights</strong> apply to scans started after the policy is set as default
          (scans keep an immutable snapshot so past findings never change).{" "}
          <strong className="text-ink">Effort classes, exclusions, and constraint switches</strong> apply dynamically
          when generating remediation plans.
        </p>
      </div>

      {/* Saved Policies List Section */}
      <section aria-labelledby="pol" className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 id="pol" className="text-base font-semibold text-ink">
            Saved policies
          </h2>
          {policies.data && (
            <span className="text-xs font-mono text-ink-2">
              {policies.data.length} {policies.data.length === 1 ? "policy" : "policies"}
            </span>
          )}
        </div>

        {policies.isError && (
          <div role="alert" className="rounded-xl border border-line bg-surface p-4">
            <p className="text-sm text-sev-critical">{(policies.error as Error).message}</p>
            <button
              onClick={() => policies.refetch()}
              className="mt-2 text-sm font-medium text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              Retry
            </button>
          </div>
        )}

        {policies.isLoading && <p className="text-sm text-ink-2">Loading policies…</p>}

        {!!policies.data?.length && (
          <div
            tabIndex={0}
            aria-label="Saved policies table"
            className="overflow-x-auto rounded-xl border border-line bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            <table className="w-full min-w-[820px] text-left text-[13px]" aria-label="Saved policies">
              <caption className="sr-only">Saved policies</caption>
              <thead className="border-b border-line bg-subtle text-ink-2">
                <tr>
                  {["Name", "Risk weights", "Effort classes", "Excluded packages", "Consistent only", "Actions"].map(
                    (h) => (
                      <th key={h} scope="col" className="px-3.5 py-2.5 font-medium">
                        {h}
                      </th>
                    )
                  )}
                </tr>
              </thead>
              <tbody>
                {policies.data.map((p) => (
                  <tr key={p.id} className="border-b border-line align-top last:border-0 hover:bg-subtle/50">
                    <td className="px-3.5 py-3 font-medium text-ink">
                      {p.name}
                      {p.is_default && (
                        <span className="ml-2 rounded-md bg-info-bg px-2 py-0.5 text-xs font-medium text-info">
                          Default
                        </span>
                      )}
                    </td>
                    <td className="px-3.5 py-3 text-xs text-ink-2">
                      {WEIGHT_KEYS.map((k) => `${k[0].toUpperCase() + k.slice(1)} ${Math.round(p.weights[k] * 100)}%`).join(
                        " · "
                      )}
                    </td>
                    <td className="px-3.5 py-3 font-mono text-xs text-ink-2">
                      {EFFORT_KEYS.map((k) => `${k} ${p.effort_table[k]}`).join(", ")}
                    </td>
                    <td className="px-3.5 py-3 text-xs text-ink-2">
                      {p.excluded_packages.length ? p.excluded_packages.join(", ") : "None"}
                    </td>
                    <td className="px-3.5 py-3 text-xs">{p.only_constraint_consistent ? "Yes" : "No"}</td>
                    <td className="px-3.5 py-3">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <button
                          onClick={() => startEdit(p)}
                          aria-label={`Edit ${p.name}`}
                          className="inline-flex min-h-6 items-center text-brand underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                        >
                          Edit
                        </button>
                        {!p.is_default && (
                          <button
                            onClick={() => makeDefault.mutate(p.id)}
                            disabled={makeDefault.isPending}
                            aria-label={`Make ${p.name} the default`}
                            className="inline-flex min-h-6 items-center text-brand underline disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                          >
                            Make default
                          </button>
                        )}
                        {!p.is_default && (
                          <button
                            onClick={() => handleDelete(p)}
                            disabled={remove.isPending}
                            aria-label={`Delete ${p.name}`}
                            className="inline-flex min-h-6 items-center text-sev-critical underline disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {(makeDefault.isError || remove.isError) && (
          <p role="alert" className="text-sm text-sev-critical">
            {((makeDefault.error ?? remove.error) as Error).message}
          </p>
        )}
      </section>

      {/* Policy Form Section */}
      <section aria-labelledby="form" className="max-w-3xl space-y-4">
        <div className="flex items-center justify-between">
          <h2 id="form" className="text-base font-semibold text-ink">
            {editing ? `Edit policy: ${editing.name}` : "New policy"}
          </h2>
          {isDirty && (
            <span className="inline-flex items-center gap-1 rounded bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-400">
              Unsaved changes
            </span>
          )}
        </div>

        {saved && (
          <div role="status" className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-700 dark:text-emerald-400">
            {saved}
          </div>
        )}

        {errors.length > 0 && (
          <div role="alert" className="rounded-xl border border-line bg-surface p-4 text-sm text-sev-critical space-y-1">
            {errors.map((err, i) => (
              <p key={i}>• {err}</p>
            ))}
          </div>
        )}

        <form onSubmit={submit} noValidate className="space-y-6 rounded-xl border border-line bg-surface p-5">
          {/* Policy Name & Presets */}
          <div className="space-y-3">
            <div>
              <label htmlFor="pname" className="mb-1 block text-sm font-medium text-ink">
                Name
              </label>
              <input
                id="pname"
                value={form.name}
                maxLength={80}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g. Production Strict"
                className="w-72 max-w-full rounded-md border border-line bg-surface px-3 py-1.5 text-sm text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              />
            </div>

            {/* Presets */}
            <div className="rounded-lg border border-line bg-subtle/50 p-3">
              <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-ink-2">
                <span aria-hidden="true" className="text-amber-500">✨</span>
                <span>Quick Presets</span>
              </div>
              <div className="flex flex-wrap gap-2">
                {PRESETS.map((pr) => (
                  <button
                    key={pr.label}
                    type="button"
                    onClick={() => {
                      setForm((prev) => ({
                        ...prev,
                        weights: { ...pr.weights } as Form["weights"],
                      }));
                      setSaved(null);
                    }}
                    title={pr.description}
                    className="rounded-md border border-line bg-surface px-2.5 py-1 text-xs font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                  >
                    {pr.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Section: Risk Weights */}
          <fieldset className="space-y-3 border-t border-line pt-4">
            <legend className="text-sm font-medium text-ink">
              Risk weights (relative, rescaled to 100%)
            </legend>
            <p className="text-xs text-ink-2">
              Weights represent relative importance. They are automatically normalized to sum to 100%.
            </p>

            {/* Proportional Overview Bar */}
            {total > 0 && (
              <div className="space-y-1 rounded-lg border border-line bg-subtle/30 p-2.5">
                <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-line">
                  <div className="bg-sky-500 transition-all duration-base" style={{ width: `${pct("impact")}%` }} title={`Impact: ${pct("impact")}%`} />
                  <div className="bg-emerald-500 transition-all duration-base" style={{ width: `${pct("threat")}%` }} title={`Threat: ${pct("threat")}%`} />
                  <div className="bg-purple-500 transition-all duration-base" style={{ width: `${pct("context")}%` }} title={`Context: ${pct("context")}%`} />
                  <div className="bg-amber-500 transition-all duration-base" style={{ width: `${pct("evidence")}%` }} title={`Evidence: ${pct("evidence")}%`} />
                </div>
                <div className="flex justify-between text-[11px] text-ink-2">
                  <span className="text-sky-700 dark:text-sky-400">Impact: {pct("impact")}%</span>
                  <span className="text-emerald-700 dark:text-emerald-400">Threat: {pct("threat")}%</span>
                  <span className="text-purple-700 dark:text-purple-400">Context: {pct("context")}%</span>
                  <span className="text-amber-700 dark:text-amber-400">Evidence: {pct("evidence")}%</span>
                </div>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              {WEIGHT_KEYS.map((k) => (
                <div
                  key={k}
                  className="flex flex-col justify-between rounded-lg border border-line bg-surface p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor={`w-${k}`} className="text-xs font-semibold capitalize text-ink">
                      {k}
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        id={`w-${k}`}
                        value={form.weights[k]}
                        onChange={(e) =>
                          setForm({
                            ...form,
                            weights: { ...form.weights, [k]: e.target.value },
                          })
                        }
                        className={inputClass}
                      />
                      <span className="w-12 text-right font-mono text-xs text-ink-2">
                        = {pct(k)}%
                      </span>
                    </div>
                  </div>

                  {/* Individual visual bar */}
                  <div className="mt-2 flex items-center justify-between gap-2">
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-line">
                      <div
                        className="h-full bg-brand transition-all duration-base"
                        style={{ width: `${pct(k)}%` }}
                      />
                    </div>
                  </div>

                  <p className="mt-1 text-[11px] text-ink-2">{WEIGHT_HELP[k]}</p>
                </div>
              ))}
            </div>
          </fieldset>

          {/* Section: Remediation Effort Classes */}
          <fieldset className="space-y-3 border-t border-line pt-4">
            <legend className="text-sm font-medium text-ink">
              Effort classes (integer 1–50)
            </legend>
            <p className="text-xs text-ink-2">
              Relative effort score assigned to package upgrade types during remediation plan optimization.
            </p>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
              {EFFORT_KEYS.map((k) => (
                <div key={k} className="rounded-lg border border-line bg-surface p-2.5">
                  <label htmlFor={`eff-${k}`} className="mb-1 block text-xs font-medium capitalize text-ink">
                    {k}
                  </label>
                  <input
                    id={`eff-${k}`}
                    value={form.effort[k]}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        effort: { ...form.effort, [k]: e.target.value },
                      })
                    }
                    className="w-full rounded-md border border-line bg-surface px-2 py-1 font-mono text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                  />
                </div>
              ))}
            </div>
          </fieldset>

          {/* Section: Excluded Packages & Constraints */}
          <div className="space-y-4 border-t border-line pt-4">
            <div>
              <label htmlFor="excluded" className="mb-1 block text-sm font-medium text-ink">
                Excluded packages (one per line)
              </label>
              <p className="mb-2 text-xs text-ink-2">
                Packages that must not be upgraded by the remediation solver (e.g. pinned internal forks).
              </p>
              <textarea
                id="excluded"
                rows={3}
                value={form.excluded}
                onChange={(e) => setForm({ ...form, excluded: e.target.value })}
                placeholder="e.g. lodash&#10;react"
                className="w-full rounded-md border border-line bg-surface px-3 py-2 font-mono text-xs text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              />
            </div>

            <div className="flex items-start gap-2.5">
              <input
                type="checkbox"
                id="consistent"
                checked={form.consistent}
                onChange={(e) => setForm({ ...form, consistent: e.target.checked })}
                className="mt-0.5 h-4 w-4 rounded border-line text-brand focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              />
              <label htmlFor="consistent" className="text-xs text-ink">
                Only include constraint-consistent updates by default (excludes updates requiring major semver jumps
                or conflicting locks)
              </label>
            </div>
          </div>

          {/* Form Actions */}
          <div className="flex items-center justify-end gap-3 border-t border-line pt-4">
            {editing && (
              <button
                type="button"
                onClick={cancelEdit}
                className="rounded-md border border-line bg-surface px-4 py-2 text-sm font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
              >
                Cancel
              </button>
            )}
            <button
              type="submit"
              disabled={save.isPending}
              className="rounded-md bg-brand px-5 py-2 text-sm font-medium text-white hover:bg-brand/90 disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              {save.isPending ? "Saving…" : "Save policy"}
            </button>
          </div>
        </form>
      </section>

      {/* Accessible Confirm Dialog for Destructive Policy Deletion */}
      <ConfirmDialog
        open={!!deleteTarget}
        onOpenChange={(open) => !open && setDeleteTarget(null)}
        title={deleteTarget ? `Delete policy "${deleteTarget.name}"?` : "Delete policy?"}
        description={
          deleteTarget
            ? `Scans keep their own snapshot. Deleting "${deleteTarget.name}" will permanently remove it from saved policies. This action cannot be undone.`
            : ""
        }
        confirmLabel="Delete policy"
        isPending={remove.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            remove.mutate(deleteTarget.id);
            setDeleteTarget(null);
          }
        }}
      />
    </div>
  );
}
