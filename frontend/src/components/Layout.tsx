import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import * as RadixDialog from "@radix-ui/react-dialog";
import { LayoutDashboard, FolderGit2, Settings, Menu, X, Shield, Sun, Moon, Keyboard } from "lucide-react";
import { IconButton } from "./ui/IconButton";
import { useTheme } from "../lib/theme";
import { useShortcuts } from "../lib/shortcuts";
import { useAuth } from "../lib/auth";

const NAV_ITEMS = [
  { to: "/overview", label: "Overview", icon: LayoutDashboard },
  { to: "/projects", label: "Projects", icon: FolderGit2 },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Layout() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { resolvedTheme, toggleTheme } = useTheme();
  const { setHelpOpen } = useShortcuts();
  const { user, logout } = useAuth();
  const [logoutError, setLogoutError] = useState("");

  async function signOut() {
    setLogoutError("");
    try {
      await logout();
    } catch (error) {
      setLogoutError(error instanceof Error ? error.message : "Unable to sign out.");
    }
  }

  return (
    <div className="min-h-screen bg-canvas md:flex">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded-md focus:bg-surface focus:p-3 focus:shadow-md focus:text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
      >
        Skip to content
      </a>

      {/* Mobile Top App Bar (<md) */}
      <div className="flex h-14 w-full items-center justify-between border-b border-line bg-surface px-4 md:hidden">
        <div className="flex items-center gap-2">
          <Shield size={18} className="text-brand" aria-hidden="true" />
          <span className="font-semibold text-brand text-base">RepoSentry</span>
        </div>
        <IconButton
          size="sm"
          aria-label="Open navigation menu"
          onClick={() => setMobileOpen(true)}
        >
          <Menu size={18} aria-hidden="true" />
        </IconButton>
      </div>

      {/* Mobile Navigation Drawer (<md) using Radix Dialog */}
      <RadixDialog.Root open={mobileOpen} onOpenChange={setMobileOpen}>
        <RadixDialog.Portal>
          <RadixDialog.Overlay className="fixed inset-0 z-40 bg-ink/30 backdrop-blur-[1px] data-[state=open]:animate-[fade-in_120ms_ease]" />
          <RadixDialog.Content
            aria-describedby={undefined}
            className="fixed inset-y-0 left-0 z-50 flex w-64 flex-col justify-between border-r border-line bg-surface p-4 shadow-[0_8px_32px_rgba(0,0,0,.16)] data-[state=open]:animate-[fade-in_120ms_ease]"
            onEscapeKeyDown={() => setMobileOpen(false)}
          >
            <div>
              <div className="flex items-center justify-between pb-4 border-b border-line">
                <div className="flex items-center gap-2">
                  <Shield size={18} className="text-brand" aria-hidden="true" />
                  <RadixDialog.Title className="text-base font-semibold text-brand">
                    RepoSentry
                  </RadixDialog.Title>
                </div>
                <RadixDialog.Close asChild>
                  <IconButton size="sm" aria-label="Close navigation menu">
                    <X size={16} aria-hidden="true" />
                  </IconButton>
                </RadixDialog.Close>
              </div>

              <nav aria-label="Mobile Primary" className="mt-4 flex flex-col gap-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      onClick={() => setMobileOpen(false)}
                      className={({ isActive }) =>
                        `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                          isActive
                            ? "bg-brand text-white shadow-sm"
                            : "text-ink hover:bg-subtle"
                        }`
                      }
                    >
                      <Icon size={16} aria-hidden="true" />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
              </nav>
            </div>

            <div className="space-y-2 border-t border-line pt-4 text-xs text-ink-2">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate">{user?.email}</span>
                <button type="button" onClick={() => void signOut()} className="font-medium text-brand underline">
                  Sign out
                </button>
              </div>
              {logoutError && <p role="alert" className="text-red-600">{logoutError}</p>}
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={toggleTheme}
                  aria-label={`Switch to ${resolvedTheme === "dark" ? "light" : "dark"} theme`}
                  className="flex flex-1 items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  {resolvedTheme === "dark" ? <Sun size={14} aria-hidden="true" /> : <Moon size={14} aria-hidden="true" />}
                  <span>{resolvedTheme === "dark" ? "Light theme" : "Dark theme"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMobileOpen(false);
                    setHelpOpen(true);
                  }}
                  aria-label="Keyboard shortcuts"
                  className="rounded-md border border-line bg-surface p-1.5 text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
                >
                  <Keyboard size={14} aria-hidden="true" />
                </button>
              </div>
              <div>RepoSentry · Defensive Analysis</div>
            </div>
          </RadixDialog.Content>
        </RadixDialog.Portal>
      </RadixDialog.Root>

      {/* Desktop Persistent Sidebar (>=md) */}
      <aside className="hidden border-r border-line bg-surface md:flex md:w-56 md:shrink-0 md:flex-col md:justify-between">
        <div>
          <div className="flex h-16 items-center gap-2 px-6 text-base font-semibold text-brand border-b border-line/50">
            <Shield size={20} className="text-brand" aria-hidden="true" />
            <span>RepoSentry</span>
          </div>

          <nav aria-label="Primary" className="flex flex-col gap-1 p-3">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                      isActive
                        ? "bg-brand text-white shadow-sm"
                        : "text-ink hover:bg-subtle"
                    }`
                  }
                >
                  <Icon size={16} aria-hidden="true" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div className="space-y-2 border-t border-line/50 p-3 text-[11px] text-ink-2">
          <div className="flex items-center justify-between gap-2 px-1">
            <span className="truncate">{user?.email}</span>
            <button type="button" onClick={() => void signOut()} className="font-medium text-brand underline">
              Sign out
            </button>
          </div>
          {logoutError && <p role="alert" className="px-1 text-red-600">{logoutError}</p>}
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${resolvedTheme === "dark" ? "light" : "dark"} theme`}
              className="flex flex-1 items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1.5 text-xs font-medium text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              {resolvedTheme === "dark" ? <Sun size={14} aria-hidden="true" /> : <Moon size={14} aria-hidden="true" />}
              <span>{resolvedTheme === "dark" ? "Light theme" : "Dark theme"}</span>
            </button>
            <button
              type="button"
              onClick={() => setHelpOpen(true)}
              aria-label="Keyboard shortcuts"
              title="Keyboard shortcuts (?)"
              className="rounded-md border border-line bg-surface p-1.5 text-ink hover:bg-subtle focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
            >
              <Keyboard size={14} aria-hidden="true" />
            </button>
          </div>
          <div className="px-1">Defensive Repository Analysis</div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main id="main" tabIndex={-1} className="min-w-0 flex-1 p-4 md:p-6 outline-none">
        <div className="mx-auto max-w-[1440px]">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
