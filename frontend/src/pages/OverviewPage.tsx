import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { Card, CardBody } from "../components/ui/Card";
import { StatusBadge } from "../components/StatusBadge";
import { FolderGit2 } from "lucide-react";

export function OverviewPage() {
  const projects = useQuery({ queryKey: ["projects"], queryFn: api.listProjects });

  return (
    <div className="space-y-8">
      <section className="rounded-xl border border-line bg-surface p-6 sm:p-8">
        <div className="max-w-2xl space-y-4">
          <span className="inline-flex items-center rounded-full border border-line bg-subtle px-3 py-1 text-[11px] font-semibold uppercase tracking-wider text-ink-2">
            PUBLIC REPOSITORY SECURITY SCAN
          </span>

          <h1 className="text-3xl font-bold tracking-tight text-ink sm:text-4xl">
            Know what to <span className="text-brand">fix first.</span>
          </h1>

          <p className="text-sm leading-relaxed text-ink-2 sm:text-base">
            Add a public GitHub repository and RepoSentry checks its code, dependencies, leaked secrets and infrastructure settings. Every finding is ranked and explained, so you can see what needs attention first.
          </p>

          <p className="text-xs leading-relaxed text-ink-2 sm:text-sm">
            Export the report as a PDF and use it as a checklist to resolve the vulnerabilities in your project.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link
              to="/projects"
              className="inline-flex items-center justify-center gap-2 rounded-md bg-brand px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-brand/90 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
            >
              Add a repository
            </Link>
            <Link
              to="/projects"
              className="inline-flex items-center justify-center gap-2 rounded-md border border-line bg-surface px-4 py-2 text-sm font-medium text-ink transition-colors hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
            >
              View projects
            </Link>
          </div>
        </div>
      </section>

      {projects.isLoading && <p className="text-sm text-ink-2">Loading overview…</p>}

      {projects.data && projects.data.length === 0 && (
        <p className="text-xs text-ink-2">
          No repositories added yet. Use <span className="font-medium text-ink">Add a repository</span> above to start your first scan.
        </p>
      )}

      {!!projects.data?.length && (
        <div className="space-y-4">
          <h2 className="text-sm font-semibold text-ink">Recent Repositories</h2>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {projects.data.map((p) => (
              <Card key={p.id} className="hover:border-brand/40 transition-colors">
                <CardBody className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <FolderGit2 size={16} className="text-brand shrink-0" aria-hidden="true" />
                      <span className="font-semibold text-sm text-ink">{p.name}</span>
                    </div>
                    {p.latest_scan && <StatusBadge state={p.latest_scan.state} />}
                  </div>

                  <p className="font-mono text-xs text-ink-2 truncate">{p.repository_url}</p>

                  <div className="pt-2 border-t border-line flex items-center justify-between text-xs">
                    {p.latest_scan ? (
                      <Link
                        to={`/scans/${p.latest_scan.id}`}
                        className="text-brand underline font-medium"
                      >
                        View latest scan
                      </Link>
                    ) : (
                      <span className="text-ink-2">No scans yet</span>
                    )}

                    <Link to="/projects" className="text-ink-2 hover:text-ink">
                      Project details →
                    </Link>
                  </div>
                </CardBody>
              </Card>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
