import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SettingsPage } from "../pages/SettingsPage";
import type { Policy } from "../lib/api";
import { mockApi, renderAt } from "./utils";

const pol = (o: Partial<Policy> = {}): Policy => ({
  id: "p1",
  name: "Default",
  is_default: true,
  weights: { impact: 0.35, threat: 0.3, context: 0.2, evidence: 0.15 },
  effort_table: { patch: 1, minor: 2, major: 5, conflict: 8, unknown: 3 },
  excluded_packages: [],
  only_constraint_consistent: false,
  created_at: "2026-11-18T00:00:00Z",
  updated_at: "2026-11-18T00:00:00Z",
  ...o,
});

const other = pol({
  id: "p2",
  name: "Strict",
  is_default: false,
  weights: { impact: 0.2, threat: 0.5, context: 0.2, evidence: 0.1 },
});

const open = () => renderAt("/settings", "/settings", <SettingsPage />);

describe("SettingsPage S5 additions", () => {
  it("provides quick presets that update weights accordingly", async () => {
    mockApi([["/policies", [pol()]]]);
    open();

    await screen.findByRole("table");

    const threatPreset = screen.getByRole("button", { name: "Threat-Focused" });
    fireEvent.click(threatPreset);

    // Form inputs should update
    const impactInput = screen.getByLabelText(/^impact/i) as HTMLInputElement;
    const threatInput = screen.getByLabelText(/^threat/i) as HTMLInputElement;
    expect(impactInput.value).toBe("20");
    expect(threatInput.value).toBe("50");
  });

  it("shows unsaved changes badge when form is modified", async () => {
    mockApi([["/policies", [pol()]]]);
    open();

    await screen.findByRole("table");
    expect(screen.queryByText("Unsaved changes")).not.toBeInTheDocument();

    const nameInput = screen.getByLabelText("Name");
    fireEvent.change(nameInput, { target: { value: "New Policy Name" } });

    expect(screen.getByText("Unsaved changes")).toBeInTheDocument();
  });

  it("deletes a policy using the accessible ConfirmDialog", async () => {
    const calls = mockApi([
      ["/policies/p2", () => null],
      ["/policies", [pol(), other]],
    ]);
    open();

    const deleteBtn = await screen.findByRole("button", { name: "Delete Strict" });
    fireEvent.click(deleteBtn);

    const dialog = await screen.findByRole("dialog");
    expect(dialog).toBeInTheDocument();
    expect(screen.getByText(/Delete policy "Strict"\?/i)).toBeInTheDocument();
    expect(screen.getByText(/permanently remove it from saved policies/i)).toBeInTheDocument();

    // Cancel does not delete
    const cancelBtn = screen.getByRole("button", { name: "Cancel" });
    fireEvent.click(cancelBtn);
    expect(calls.some((c) => c.init?.method === "DELETE")).toBe(false);

    // Open again and confirm
    fireEvent.click(deleteBtn);
    const confirmBtn = await screen.findByRole("button", { name: "Delete policy" });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(calls.some((c) => c.init?.method === "DELETE" && c.url.endsWith("/policies/p2"))).toBe(true);
    });
  });
});
