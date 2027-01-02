import { Eye, EyeOff, Info, Moon, Sun } from "lucide-react";
import type { FormEvent } from "react";
import { useState } from "react";

import { UniFiConsoleIllustration, UniFiWordmark } from "../components/UniFiBrand";
import { useAuth } from "../contexts/AuthContext";
import { useTheme } from "../contexts/ThemeContext";
import { apiLogin, apiRegister } from "../lib/api";

const underlineFieldClass =
  "w-full border-0 border-b border-line-strong bg-transparent py-2.5 text-sm text-fg placeholder:text-fg-subtle transition-colors focus:border-brand-600 focus:outline-none";

export default function Setup() {
  const auth = useAuth();
  const { theme, setTheme } = useTheme();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    if (password !== confirm) {
      setError("Passwords do not match");
      return;
    }
    if (password.length < 12) {
      setError("Password must be at least 12 characters");
      return;
    }

    setLoading(true);
    try {
      await apiRegister(email, password);
      const token = await apiLogin(email, password);
      await auth.login(token);
      window.location.href = "/";
    } catch (err) {
      setError(err instanceof Error ? err.message : "Setup failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="relative flex min-h-screen bg-surface-muted text-fg">
      <button
        type="button"
        onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
        aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        className="fixed right-4 top-4 z-10 inline-flex h-9 w-9 items-center justify-center rounded-md border border-line bg-surface text-fg-muted transition-colors hover:bg-hover hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
      >
        {theme === "dark" ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
      </button>

      <div className="flex w-full flex-col justify-between bg-surface px-8 py-12 sm:px-12 lg:w-[440px] lg:shrink-0 lg:border-r lg:border-line">
        <div className="mx-auto w-full max-w-xs pt-4 sm:pt-10">
          <div className="mb-10 flex justify-center">
            <UniFiWordmark suffix="OS" size="lg" />
          </div>

          <div className="mb-8">
            <h1 className="text-xl font-semibold text-fg">First-time setup</h1>
            <p className="mt-1 text-sm text-fg-muted">
              Create the initial administrator account.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-5">
            <div className="group">
              <label
                htmlFor="setup-email"
                className="block text-xs font-medium text-fg-muted transition-colors group-focus-within:text-brand-600"
              >
                Email
              </label>
              <input
                id="setup-email"
                type="email"
                autoComplete="username"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                required
                className={underlineFieldClass}
              />
            </div>

            <div className="group">
              <label
                htmlFor="setup-password"
                className="block text-xs font-medium text-fg-muted transition-colors group-focus-within:text-brand-600"
              >
                Password <span className="font-normal text-fg-subtle">(min 12 characters)</span>
              </label>
              <div className="relative flex items-center">
                <input
                  id="setup-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="new-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  required
                  className={`${underlineFieldClass} pr-9`}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((current) => !current)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  className="absolute right-0 rounded p-1 text-fg-subtle transition-colors hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
                >
                  {showPassword ? <Eye className="h-4 w-4" aria-hidden="true" /> : <EyeOff className="h-4 w-4" aria-hidden="true" />}
                </button>
              </div>
            </div>

            <div className="group">
              <label
                htmlFor="setup-confirm"
                className="block text-xs font-medium text-fg-muted transition-colors group-focus-within:text-brand-600"
              >
                Confirm password
              </label>
              <input
                id="setup-confirm"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                value={confirm}
                onChange={(event) => setConfirm(event.target.value)}
                required
                className={underlineFieldClass}
              />
            </div>

            {error ? (
              <p role="alert" className="rounded-md bg-danger-bg px-3 py-2 text-xs font-medium text-danger-fg">
                {error}
              </p>
            ) : null}

            <button
              type="submit"
              disabled={loading || !email || !password || !confirm}
              className="mt-2 w-full rounded-md bg-brand-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-brand-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2 focus-visible:ring-offset-surface disabled:cursor-not-allowed disabled:bg-brand-300 dark:disabled:bg-brand-900/60 dark:disabled:text-fg-muted"
            >
              {loading ? "Creating account..." : "Create account"}
            </button>
          </form>

          <div className="mt-8 flex items-start gap-3 rounded-lg bg-surface-muted p-4 text-xs leading-relaxed text-fg-muted">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-brand-ink" aria-hidden="true" />
            <p>
              This account manages local dashboard access and UniFi console integration settings.
            </p>
          </div>
        </div>

        <p className="mt-10 text-center text-xs text-fg-subtle">
          UniFi Security Dashboard
        </p>
      </div>

      <div className="hidden flex-1 flex-col items-center justify-center bg-surface-muted px-12 lg:flex">
        <UniFiConsoleIllustration />
        <p className="mt-2 text-3xl font-extralight tracking-tight text-fg/85">
          UniFi Security Console
        </p>
        <p className="mt-2 text-sm text-fg-muted">
          Initial Console Provisioning
        </p>
      </div>
    </div>
  );
}
