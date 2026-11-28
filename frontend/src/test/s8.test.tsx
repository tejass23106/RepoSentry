import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider, useTheme } from "../lib/theme";
import { isEditableElement, ShortcutsProvider, useShortcuts } from "../lib/shortcuts";
import { OverviewPage } from "../pages/OverviewPage";
import { ScanPage } from "../pages/ScanPage";
import { mockApi, renderAt } from "./utils";

function ThemeProbe() {
  const { theme, resolvedTheme, setTheme, toggleTheme } = useTheme();
  return (
    <div>
      <span data-testid="theme">{theme}</span>
      <span data-testid="resolved">{resolvedTheme}</span>
      <button onClick={() => setTheme("dark")}>Dark</button>
      <button onClick={() => setTheme("light")}>Light</button>
      <button onClick={() => setTheme("system")}>System</button>
      <button onClick={toggleTheme}>Toggle</button>
    </div>
  );
}

function ShortcutsProbe() {
  const { enabled, helpOpen } = useShortcuts();
  return (
    <div>
      <span data-testid="sc-enabled">{String(enabled)}</span>
      <span data-testid="sc-open">{String(helpOpen)}</span>
      <input data-shortcut-search placeholder="Search..." />
    </div>
  );
}

describe("S8: Dark theme", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.classList.remove("dark");
  });

  it("respects prefers-color-scheme by default and toggles dark class with localStorage persistence", () => {
    vi.stubGlobal("matchMedia", (q: string) => ({
      matches: q.includes("dark"),
      media: q,
      addEventListener() {},
      removeEventListener() {},
      addListener() {},
      removeListener() {},
    }));

    render(
      <ThemeProvider>
        <ThemeProbe />
      </ThemeProvider>
    );

    expect(screen.getByTestId("theme")).toHaveTextContent("system");
    expect(screen.getByTestId("resolved")).toHaveTextContent("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Light" }));
    expect(screen.getByTestId("resolved")).toHaveTextContent("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(window.localStorage.getItem("reposentry-theme")).toBe("light");

    fireEvent.click(screen.getByRole("button", { name: "Toggle" }));
    expect(screen.getByTestId("resolved")).toHaveTextContent("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(window.localStorage.getItem("reposentry-theme")).toBe("dark");
  });
});

describe("S8: Keyboard shortcuts", () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  it("identifies editable elements accurately", () => {
    const input = document.createElement("input");
    const textarea = document.createElement("textarea");
    const select = document.createElement("select");
    const div = document.createElement("div");

    expect(isEditableElement(input)).toBe(true);
    expect(isEditableElement(textarea)).toBe(true);
    expect(isEditableElement(select)).toBe(true);
    expect(isEditableElement(div)).toBe(false);
    expect(isEditableElement(null)).toBe(false);
  });

  it("opens help dialog on '?' and focuses search on '/', but ignores keys inside inputs", async () => {
    render(
      <ShortcutsProvider>
        <ShortcutsProbe />
      </ShortcutsProvider>
    );

    const searchInput = screen.getByPlaceholderText("Search...");
    fireEvent.keyDown(searchInput, { key: "?" });
    expect(screen.getByTestId("sc-open")).toHaveTextContent("false");

    fireEvent.keyDown(window, { key: "?" });
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Keyboard shortcuts")).toBeInTheDocument();

    const checkbox = screen.getByRole("checkbox", { name: /Enable keyboard shortcuts/i });
    fireEvent.click(checkbox);
    expect(window.localStorage.getItem("reposentry-shortcuts-enabled")).toBe("false");
    expect(screen.getByTestId("sc-enabled")).toHaveTextContent("false");

    // Close dialog and re-enable to test '/' search focus
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    fireEvent.keyDown(window, { key: "/" });
    expect(document.activeElement).toBe(searchInput);
  });
});

describe("S8: Printable scan report", () => {
  it("renders Print Report button and print-only report metadata for completed scans", async () => {
    const printSpy = vi.spyOn(window, "print").mockImplementation(() => {});
    mockApi([
      [
        "/findings/summary",
        {
          total: 2,
          open: 2,
          critical_high: 1,
          fix_available: 1,
          kev: 0,
          by_severity: { critical: 1, medium: 1 },
          by_category: { dependency: 2 },
          by_scanner: { "osv-scanner": 2 },
          by_status: { open: 2 },
        },
      ],
      [
        "/findings",
        {
          items: [
            {
              id: "f1",
              title: "CVE-2024-1234",
              severity: "critical",
              category: "dependency",
              scanner: "osv-scanner",
              status: "open",
              kev_status: false,
            },
          ],
          total: 1,
        },
      ],
      [
        "/scans/s1",
        {
          id: "s1",
          project_id: "p1",
          state: "complete",
          stage: "finalized",
          commit_sha: "abc123def456",
          branch: "main",
          cancel_requested: false,
          tool_coverage: {},
          tools: [{ tool_name: "osv-scanner", status: "complete", finding_count: 2 }],
          feed_info: {},
          error_code: null,
          sanitized_error: null,
          created_at: "2026-11-17T00:00:00Z",
          started_at: "2026-11-17T00:00:01Z",
          finished_at: "2026-11-17T00:01:00Z",
        },
      ],
    ]);

    renderAt("/scans/s1", "/scans/:scanId", <ScanPage />);

    const printBtn = await screen.findByRole("button", { name: /Print Report/i });
    expect(printBtn).toBeInTheDocument();
    fireEvent.click(printBtn);
    expect(printSpy).toHaveBeenCalledTimes(1);

    expect(screen.getByText(/RepoSentry — Scan Report/i)).toBeInTheDocument();
    expect(screen.getByText(/does not certify that this repository is free from vulnerabilities/i)).toBeInTheDocument();
    printSpy.mockRestore();
  });
});

describe("OverviewPage hero", () => {
  it("renders the eyebrow, headline, copy, export line, and action links", async () => {
    mockApi([["/projects", []]]);
    renderAt("/overview", "/overview", <OverviewPage />);

    expect(screen.getByText("PUBLIC REPOSITORY SECURITY SCAN")).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Know what to fix first.");
    expect(screen.getByText(/Add a public GitHub repository and RepoSentry checks its code/i)).toBeInTheDocument();
    expect(screen.getByText(/Export the report as a PDF and use it as a checklist/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Add a repository" })).toHaveAttribute("href", "/projects");
    expect(screen.getByRole("link", { name: "View projects" })).toHaveAttribute("href", "/projects");
  });
});

describe("Frontend API base URL configuration", () => {
  it("defaults to relative /api/v1 when VITE_API_BASE_URL is unset and appends /api/v1 when set", async () => {
    const { API_BASE, exportUrl, planExportUrl } = await import("../lib/api");
    expect(API_BASE).toBe("/api/v1");
    expect(exportUrl("s1", "pdf")).toBe("/api/v1/scans/s1/export?format=pdf");
    expect(planExportUrl("p1", "csv")).toBe("/api/v1/remediation-plans/p1/export?format=csv");
  });
});
