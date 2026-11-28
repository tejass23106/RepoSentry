import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, exportUrl } from "../lib/api";
import { Card, CardBody } from "../components/ui/Card";
import { FileText, Database, Table, ShieldCheck, Layers } from "lucide-react";

export function ReportsPage() {
  const { scanId = "" } = useParams();
  const scan = useQuery({ queryKey: ["scan", scanId], queryFn: () => api.getScan(scanId) });

  const finished = !!scan.data && (scan.data.state === "complete" || scan.data.state === "partial");

  const reports = [
    {
      format: "pdf" as const,
      name: "Executive & Technical PDF Report",
      icon: FileText,
      ext: ".pdf",
      description:
        "Comprehensive report including cover details, scanner coverage, top findings with CVSS/EPSS scoring rationale, candidate updates, and plan summary.",
    },
    {
      format: "json" as const,
      name: "Reproducibility JSON Bundle",
      icon: Database,
      ext: ".json",
      description:
        "Complete machine-readable record including exact commit SHA, tool versions, feed snapshots, scoring model inputs, and all normalized findings.",
    },
    {
      format: "csv" as const,
      name: "Spreadsheet CSV Export",
      icon: Table,
      ext: ".csv",
      description:
        "Flat tabular export of all findings with formulas sanitized to protect against spreadsheet injection vulnerabilities.",
    },
    {
      format: "sarif" as const,
      name: "OASIS SARIF 2.1.0",
      icon: ShieldCheck,
      ext: ".sarif",
      description:
        "Standard Static Analysis Results Interchange Format document with one run per scanner, rule definitions, and suppression metadata.",
    },
    {
      format: "sbom" as const,
      name: "CycloneDX 1.5 SBOM",
      icon: Layers,
      ext: ".cdx.json",
      description:
        "Software Bill of Materials with parsed dependency components, dependency graph relationships, and known vulnerability associations.",
    },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-ink">Reports & Exports</h2>
        <p className="text-xs text-ink-2 mt-1">
          Download security scan results and reproducibility bundles in standard formats.
        </p>
      </div>

      {!finished && (
        <div role="status" className="rounded-xl border border-line bg-subtle p-6 text-center text-ink-2">
          {scan.data?.state === "cancelled"
            ? "Reports are not available for cancelled scans."
            : scan.data?.state === "failed"
            ? "Reports are not available for failed scans."
            : "Reports will be available once the scan finishes."}
        </div>
      )}

      {finished && (
        <div className="grid gap-4 sm:grid-cols-2">
          {reports.map((r) => {
            const Icon = r.icon;
            return (
              <Card key={r.format} className="flex flex-col justify-between">
                <CardBody className="space-y-3">
                  <div className="flex items-start gap-3">
                    <div className="rounded-md border border-line bg-subtle p-2 text-brand">
                      <Icon size={20} aria-hidden="true" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-ink">{r.name}</h3>
                      <span className="font-mono text-xs text-ink-2">{r.ext}</span>
                    </div>
                  </div>
                  <p className="text-xs text-ink-2">{r.description}</p>
                </CardBody>
                <div className="border-t border-line p-3 bg-subtle/50 flex justify-end">
                  <a
                    href={exportUrl(scanId, r.format)}
                    download
                    className="inline-flex items-center gap-1.5 rounded-md bg-brand px-3 py-1.5 text-xs font-medium text-white hover:bg-brand/90 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                  >
                    Download {r.format.toUpperCase()}
                  </a>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
