import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AuthGate, AuthProvider } from "../lib/auth";
import { api } from "../lib/api";

describe("account authentication", () => {
  beforeEach(() => {
    api.clearSession();
  });

  it("registers, sends cookies and attaches the CSRF token to later mutations", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.endsWith("/auth/me")) {
        return new Response(JSON.stringify({ error: { code: "UNAUTHORIZED", message: "Sign in." } }), { status: 401 });
      }
      if (url.endsWith("/auth/register")) {
        return new Response(JSON.stringify({
          user: { id: "user-1", email: "private@example.com", created_at: "2025-01-01T00:00:00Z" },
          csrf_token: "csrf-test-token",
        }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      return new Response(JSON.stringify({ id: "project-1" }), { status: 201 });
    }));

    render(
      <AuthProvider>
        <AuthGate><p>Private workspace</p></AuthGate>
      </AuthProvider>,
    );

    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Create account" }));
    await user.type(screen.getByLabelText("Email"), "private@example.com");
    await user.type(screen.getByLabelText(/Password/), "a sufficiently long password");
    await user.click(screen.getByRole("button", { name: "Create account" }));

    expect(await screen.findByText("Private workspace")).toBeInTheDocument();
    await api.createProject("https://github.com/acme/widget");

    const registerRequest = calls.find(({ url }) => url.endsWith("/auth/register"));
    const mutationRequest = calls.find(({ url }) => url.endsWith("/projects"));
    expect(registerRequest?.init?.credentials).toBe("include");
    expect((mutationRequest?.init?.headers as Headers).get("X-CSRF-Token")).toBe("csrf-test-token");
    expect(mutationRequest?.init?.credentials).toBe("include");
  });
});
