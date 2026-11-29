import { createContext, useContext, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, api, type AuthUser } from "./api";

type AuthContextValue = {
  user: AuthUser | null;
  loading: boolean;
  logout: () => Promise<void>;
  authenticate: (email: string, password: string, register: boolean) => Promise<void>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const expire = () => {
      api.clearSession();
      setUser(null);
    };
    window.addEventListener("reposentry:session-expired", expire);
    api.currentUser()
      .then(({ user: current }) => setUser(current))
      .catch((error: unknown) => {
        if (!(error instanceof ApiError) || error.code !== "UNAUTHORIZED") {
          console.error("Unable to restore the RepoSentry session.", error);
        }
      })
      .finally(() => setLoading(false));
    return () => window.removeEventListener("reposentry:session-expired", expire);
  }, []);

  const value = useMemo<AuthContextValue>(() => ({
    user,
    loading,
    authenticate: async (email, password, register) => {
      const result = register ? await api.register(email, password) : await api.login(email, password);
      setUser(result.user);
    },
    logout: async () => {
      await api.logout();
      setUser(null);
    },
  }), [user, loading]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider.");
  return value;
}

export function AuthGate({ children }: { children: ReactNode }) {
  const { user, loading, authenticate } = useAuth();
  const [register, setRegister] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  if (loading) return <div className="p-6 text-ink-2" role="status">Restoring your session…</div>;
  if (user) return children;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await authenticate(email, password, register);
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
