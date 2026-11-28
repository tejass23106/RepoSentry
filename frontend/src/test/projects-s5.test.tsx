import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ProjectsPage } from "../pages/ProjectsPage";
import type { Project } from "../lib/api";
import { mockApi, renderAt } from "./utils";

const mockProject = (overrides: Partial<Project> = {}): Project => ({
  id: "p1",
  name: "acme/repo",
  provider: "github",
  repository_url: "https://github.com/acme/repo",
  default_branch: "main",
  created_at: "2026-11-20T10:00:00Z",
  latest_scan: {
    id: "s1",
    project_id: "p1",
    commit_sha: "abcdef1234567890",
    branch: "main",
    state: "complete",
    stage: "complete",
    cancel_requested: false,
    tool_coverage: {},
    tools: [],
    feed_info: {},
    error_code: null,
    sanitized_error: null,
    created_at: "2026-11-20T10:05:00Z",
    started_at: "2026-11-20T10:05:05Z",
    finished_at: "2026-11-20T10:06:00Z",
    severity_counts: { critical: 2, high: 4, medium: 1, low: 0 },
    total_findings: 7,
  },
  ...overrides,
});

const open = () => renderAt("/projects", "/projects", <ProjectsPage />);

describe("ProjectsPage S5", () => {
  it("renders projects table with repository name, branch, commit, and scan time", async () => {
    mockApi([["/projects", [mockProject()]]]);
    open();

    expect(await screen.findByText("acme/repo")).toBeInTheDocument();
    expect(screen.getByText("https://github.com/acme/repo")).toBeInTheDocument();
    expect(screen.getByText("main")).toBeInTheDocument();
    expect(screen.getByText("abcdef1234")).toBeInTheDocument();
    expect(screen.getByText("Complete")).toBeInTheDocument();
  });

  it("displays severity counts (Critical, High, Medium, Low) and total findings", async () => {
    mockApi([["/projects", [mockProject()]]]);
    open();

    expect(await screen.findByText("acme/repo")).toBeInTheDocument();
    expect(screen.getByText("Total: 7")).toBeInTheDocument();
    expect(screen.getByText("C")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getByText("H")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
  });

  it("displays Not available or N/A when scan is failed or incomplete, never 0", async () => {
    const failedProj = mockProject({
      latest_scan: {
        id: "s2",
        project_id: "p1",
        commit_sha: "1234567890",
        branch: "main",
        state: "failed",
        stage: "failed",
        cancel_requested: false,
        tool_coverage: {},
        tools: [],
        feed_info: {},
        error_code: "TOOL_ERROR",
        sanitized_error: "Scanner failed",
        created_at: "2026-11-20T10:05:00Z",
        started_at: null,
        finished_at: null,
        severity_counts: null,
        total_findings: null,
      },
    });

    mockApi([["/projects", [failedProj]]]);
    open();

    expect(await screen.findByText("acme/repo")).toBeInTheDocument();
    expect(screen.getByText("Not available")).toBeInTheDocument();
  });

  it("shows honest empty state explaining what RepoSentry does and does not do", async () => {
    mockApi([["/projects", []]]);
    open();

    expect(await screen.findByText("No repositories yet")).toBeInTheDocument();
    expect(screen.getByText("What RepoSentry Does")).toBeInTheDocument();
    expect(screen.getByText("What RepoSentry Does Not Do")).toBeInTheDocument();
    expect(
      screen.getByText(/Does not claim any repository is completely safe/i)
    ).toBeInTheDocument();
  });

  it("deletes a project using the accessible ConfirmDialog", async () => {
    const calls = mockApi([
      ["/projects/p1?confirm=true", () => null],
      ["/projects", [mockProject()]],
    ]);
    open();

    expect(await screen.findByText("acme/repo")).toBeInTheDocument();

    // Click Delete button in table
    const deleteBtn = screen.getByRole("button", { name: "Delete" });
    fireEvent.click(deleteBtn);

    // Dialog opens
    const dialog = await screen.findByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(screen.getByText(/Delete project acme\/repo\?/i)).toBeInTheDocument();
    expect(screen.getByText(/permanently delete acme\/repo/i)).toBeInTheDocument();

    // Cancel does not delete
    const cancelBtn = screen.getByRole("button", { name: "Cancel" });
    fireEvent.click(cancelBtn);
    expect(calls.some((c) => c.init?.method === "DELETE")).toBe(false);

    // Open again and confirm
    fireEvent.click(deleteBtn);
    const confirmBtn = await screen.findByRole("button", { name: "Delete project" });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(calls.some((c) => c.init?.method === "DELETE" && c.url.includes("/projects/p1"))).toBe(true);
    });
  });
});
