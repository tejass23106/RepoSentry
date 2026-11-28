


import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SettingsPage } from "../pages/SettingsPage";
import type { Policy } from "../lib/api";
import { mockApi, renderAt } from "./utils";

const pol = (o: Partial<Policy> = {}): Policy => ({ id: "p1", name: "Default", is_default: true, weights: { impact: 0.35, threat: 0.3, context: 0.2, evidence: 0.15 },
  effort_table: { patch: 1, minor: 2, major: 5, conflict: 8, unknown: 3 }, excluded_packages: [], only_constraint_consistent: false,
  created_at: "2026-11-18T00:00:00Z", updated_at: "2026-11-18T00:00:00Z", ...o });
const other = pol({ id: "p2", name: "Strict", is_default: false, excluded_packages: ["lodash"], only_constraint_consistent: true });
const open = () => renderAt("/settings", "/settings", <SettingsPage />);
const type = (label: RegExp | string, v: string) => fireEvent.change(screen.getByLabelText(label), { target: { value: v } });
afterEach(() => vi.unstubAllGlobals());

describe("SettingsPage", () => {
  it("lists policies with text labels for default, weights, effort and exclusions", async () => {
    mockApi([["/policies", [pol(), other]]]);
    open();
    const table = await screen.findByRole("table", { name: "Saved policies" });
    expect(within(table).getByText("Default", { selector: "span" })).toBeInTheDocument();
    expect(table).toHaveTextContent("Impact 35% · Threat 30% · Context 20% · Evidence 15%");
    expect(table).toHaveTextContent("patch 1, minor 2, major 5, conflict 8, unknown 3");
    expect(table).toHaveTextContent("lodash");
    expect(screen.getByRole("button", { name: "Edit Default" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete Default" })).toBeNull();  // the default cannot be deleted
    expect(screen.getByRole("button", { name: "Delete Strict" })).toBeInTheDocument();
  });

  it.each([
    ["an empty name", () => type("Name", "  "), /name of 1 to 60/],
    ["a negative weight", () => { type("Name", "x"); type(/^impact/i, "-1"); }, /Weights must be numbers/],
    ["all-zero weights", () => { type("Name", "x"); for (const k of ["impact", "threat", "context", "evidence"]) type(new RegExp(`^${k}`, "i"), "0"); }, /not all zero/],
    ["a blank weight", () => { type("Name", "x"); type(/^threat/i, ""); }, /Weights must be numbers/],
    ["effort 0", () => { type("Name", "x"); type(/^patch$/i, "0"); }, /whole number from 1 to 50/],
    ["fractional effort", () => { type("Name", "x"); type(/^major$/i, "2.5"); }, /whole number from 1 to 50/],
    ["effort over 50", () => { type("Name", "x"); type(/^conflict$/i, "51"); }, /whole number from 1 to 50/],
  ])("rejects %s without calling the API", async (_n, act, msg) => {
    const calls = mockApi([["/policies", [pol()]]]);
    open();
    await screen.findByRole("table");
    act();
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(msg);
    expect(calls.some((c) => c.init?.method === "POST" || c.init?.method === "PUT")).toBe(false);
  });

  it("shows the live normalised percentage for each weight", async () => {
    mockApi([["/policies", [pol()]]]);
    open();
    await screen.findByRole("table");
    type(/^impact/i, "2"); type(/^threat/i, "1"); type(/^context/i, "1"); type(/^evidence/i, "0");
    expect(screen.getByLabelText(/^impact/i).closest("div")).toHaveTextContent("= 50%");
    expect(screen.getByLabelText(/^evidence/i).closest("div")).toHaveTextContent("= 0%");
  });

  it("creates a policy with numbers and a cleaned package list", async () => {
    const calls = mockApi([["/policies", (_u: string, init?: RequestInit) => init?.method === "POST" ? pol({ id: "p9", name: "Mine", is_default: false }) : [pol()]]]);
    open();
    await screen.findByRole("table");
    type("Name", "Mine"); type(/^impact/i, "50"); type(/^patch$/i, "2");
    type("Excluded packages (one per line)", "lodash\n  @scope/pkg \n\n");
    fireEvent.click(screen.getByLabelText(/Only include constraint-consistent/));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByRole("status")).toHaveTextContent('Saved policy "Mine".');
    const post = calls.find((c) => c.init?.method === "POST")!;
    expect(JSON.parse(String(post.init!.body))).toEqual({ name: "Mine", weights: { impact: 50, threat: 30, context: 20, evidence: 15 },
      effort_table: { patch: 2, minor: 2, major: 5, conflict: 8, unknown: 3 }, excluded_packages: ["lodash", "@scope/pkg"], only_constraint_consistent: true });
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("");  // form reset
  });

  it("shows the server's own validation messages", async () => {
    vi.stubGlobal("fetch", vi.fn(async (_u: string, init?: RequestInit) => init?.method === "POST"
      ? { ok: false, status: 409, json: async () => ({ error: { code: "POLICY_EXISTS", message: "A policy with this name already exists.", details: {} } }) }
      : { ok: true, status: 200, json: async () => [pol()] }));
    open();
    await screen.findByRole("table");
    type("Name", "Default");
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("A policy with this name already exists.");
  });

  it("edits an existing policy with a PUT and can cancel", async () => {
    const calls = mockApi([["/policies/p2", () => other], ["/policies", [pol(), other]]]);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Edit Strict" }));
    expect(await screen.findByRole("heading", { name: "Edit policy: Strict" })).toBeInTheDocument();
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("Strict");
    expect((screen.getByLabelText(/^impact/i) as HTMLInputElement).value).toBe("35");
    expect((screen.getByLabelText("Excluded packages (one per line)") as HTMLTextAreaElement).value).toBe("lodash");
    expect((screen.getByLabelText(/Only include constraint-consistent/) as HTMLInputElement).checked).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("heading", { name: "New policy" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Edit Strict" }));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.some((c) => c.init?.method === "PUT" && c.url.endsWith("/policies/p2"))).toBe(true));
  });

  it("makes a policy the default and deletes only after confirmation", async () => {
    const calls = mockApi([["/default", () => ({ ...other, is_default: true })], ["/policies/p2", () => null], ["/policies", [pol(), other]]]);
    open();
    fireEvent.click(await screen.findByRole("button", { name: "Make Strict the default" }));
    await waitFor(() => expect(calls.some((c) => c.init?.method === "POST" && c.url.endsWith("/policies/p2/default"))).toBe(true));
    vi.stubGlobal("confirm", vi.fn(() => false));
    fireEvent.click(screen.getByRole("button", { name: "Delete Strict" }));
    expect(calls.some((c) => c.init?.method === "DELETE")).toBe(false);
    vi.stubGlobal("confirm", vi.fn(() => true));
    fireEvent.click(screen.getByRole("button", { name: "Delete Strict" }));
    await waitFor(() => expect(calls.some((c) => c.init?.method === "DELETE" && c.url.endsWith("/policies/p2"))).toBe(true));
  });
});
