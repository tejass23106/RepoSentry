import type { ReactElement } from "react";
import { render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi } from "vitest";

export function renderAt(path: string, route: string, ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}><MemoryRouter initialEntries={[path]}>
      <Routes><Route path={route} element={ui} /></Routes></MemoryRouter></QueryClientProvider>);
}

type Handler = (url: string, init?: RequestInit) => unknown;
/** Route fake API responses by URL substring (first match wins). */
export function mockApi(routes: [string, Handler | unknown][]) {
  const calls: { url: string; init?: RequestInit }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const hit = routes.find(([k]) => url.includes(k));
    if (!hit) return { ok: false, status: 404, json: async () => ({ error: { code: "NOT_FOUND", message: "no route" } }) };
    const body = typeof hit[1] === "function" ? (hit[1] as Handler)(url, init) : hit[1];
    return { ok: true, status: 200, json: async () => body };
  }));
  return calls;
}

export const setNarrow = (narrow: boolean) =>
  vi.stubGlobal("matchMedia", (q: string) => ({ matches: narrow, media: q, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }));
