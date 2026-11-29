import { createContext, useCallback, useContext, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, api, type AuthUser } from "./api";

type AuthContextValue = {
  user: AuthUser | null;
  loading: boolean;
  restoreError: string | null;
  sessionNotice: string | null;
  retryRestore: () => Promise<void>;
  logout: () => Promise<void>;
  authenticate: (email: string, password: string, register: boolean) => Promise<void>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const restoreSession = useCallback(async () => {
    setLoading(true);
    setRestoreError(null);
    try {
      const { user: current } = await api.currentUser();
      setUser(current);
      setSessionNotice(null);
    } catch (error: unknown) {
      if (error instanceof ApiError && error.code === "UNAUTHORIZED") {
        api.clearSession();
        setUser(null);
        setSessionNotice(error.message.toLowerCase().includes("expired")
          ? "Your session has expired. Please sign in again."
          : null);
      } else {
        setRestoreError(error instanceof ApiError && error.code === "API_OFFLINE"
          ? error.message
          : "Unable to verify your session. Check your connection and retry.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const expire = (event: Event) => {
      const message = (event as CustomEvent<{ message?: string }>).detail?.message;
      api.clearSession();
      setUser(null);
      setSessionNotice(message?.toLowerCase().includes("expired")
        ? "Your session has expired. Please sign in again."
        : "Your session is no longer valid. Please sign in again.");
    };
    window.addEventListener("reposentry:session-expired", expire);
    void restoreSession();
    return () => window.removeEventListener("reposentry:session-expired", expire);
  }, [restoreSession]);

  const value = useMemo<AuthContextValue>(() => ({
    user,
    loading,
    restoreError,
    sessionNotice,
    retryRestore: restoreSession,
    authenticate: async (email, password, register) => {
      setRestoreError(null);
      setSessionNotice(null);
      const result = register ? await api.register(email, password) : await api.login(email, password);
      setUser(result.user);
    },
    logout: async () => {
      await api.logout();
      setUser(null);
      setSessionNotice("You have signed out.");
    },
  }), [user, loading, restoreError, sessionNotice, restoreSession]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider.");
  return value;
}

export function AuthGate({ children }: { children: ReactNode }) {
  const { user, loading, restoreError, sessionNotice, retryRestore, authenticate } = useAuth();
  const [register, setRegister] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (loading) return <div className="p-6 text-ink-2" role="status">Restoring your session…</div>;
  if (restoreError) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-canvas p-4">
        <div role="alert" className="w-full max-w-sm space-y-3 rounded-lg border border-line bg-surface p-6 shadow-sm">
          <h1 className="text-xl font-semibold text-ink">Unable to verify your session</h1>
          <p className="text-sm text-ink-2">{restoreError}</p>
          <button
            type="button"
            onClick={() => void retryRestore()}
            className="rounded-md bg-brand px-3 py-2 text-sm font-semibold text-white focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand"
          >
            Retry
          </button>
        </div>
      </main>
    );
  }
  if (user) return children;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await authenticate(email, password, register);
      setRegister(false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Unable to sign in.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-canvas p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg border border-line bg-surface p-6 shadow-sm">
        <div>
          <h1 className="text-xl font-semibold text-ink">{register ? "Create your account" : "Sign in to RepoSentry"}</h1>
          <p className="mt-1 text-sm text-ink-2">Your repository scans are private to your account.</p>
        </div>
        {sessionNotice && <p role="status" className="text-sm text-ink-2">{sessionNotice}</p>}
        <label className="block space-y-1 text-sm font-medium text-ink">
          Email
          <input
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            className="w-full rounded-md border border-line bg-surface px-3 py-2"
          />
        </label>
        <label className="block space-y-1 text-sm font-medium text-ink">
          Password
          <input
            type="password"
            autoComplete={register ? "new-password" : "current-password"}
            minLength={register ? 12 : undefined}
            maxLength={128}
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className="w-full rounded-md border border-line bg-surface px-3 py-2"
          />
          {register && <span className="block text-xs font-normal text-ink-2">Use at least 12 characters.</span>}
        </label>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <button
          type="submit"
          disabled={busy}
          className="w-full rounded-md bg-brand px-3 py-2 text-sm font-semibold text-white disabled:opacity-60"
        >
          {busy ? "Please wait…" : register ? "Create account" : "Sign in"}
        </button>
        <p className="text-center text-sm text-ink-2">
          {register ? "Already have an account?" : "New to RepoSentry?"}{" "}
          <button
            type="button"
            onClick={() => { setRegister(!register); setError(""); }}
            className="font-medium text-brand underline"
          >
            {register ? "Sign in" : "Create account"}
          </button>
        </p>
      </form>
    </main>
  );
}
