import { Eye, EyeOff, Info, Moon, Sun } from "lucide-react";
import type { FormEvent } from "react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { UniFiConsoleIllustration, UniFiWordmark } from "../components/UniFiBrand";
import { useAuth } from "../contexts/AuthContext";
import { useTheme } from "../contexts/ThemeContext";
import { apiLogin } from "../lib/api";

const underlineFieldClass =
  "w-full border-0 border-b border-line-strong bg-transparent py-2.5 text-sm text-fg placeholder:text-fg-subtle transition-colors focus:border-brand-600 focus:outline-none";

export default function Login() {
  const { login } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const token = await apiLogin(email, password);
      await login(token);
      navigate("/");
    } catch {
      setError("Invalid email or password");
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

      {/* Left auth panel — UniFi OS crisp white / carbon panel */}
      <div className="flex w-full flex-col justify-between bg-surface px-8 py-12 sm:px-12 lg:w-[440px] lg:shrink-0 lg:border-r lg:border-line">
        <div className="mx-auto w-full max-w-xs pt-6 sm:pt-12">
          <div className="mb-12 flex justify-center">
            <UniFiWordmark suffix="OS" size="lg" />
          </div>

          <h1 className="sr-only">UniFi Security Dashboard</h1>

          <form onSubmit={handleSubmit} className="space-y-6">
            <div className="group">
              <label
                htmlFor="login-email"
                className="block text-xs font-medium text-fg-muted transition-colors group-focus-within:text-brand-600"
              >
                Email
              </label>
              <input
                id="login-email"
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
                htmlFor="login-password"
                className="block text-xs font-medium text-fg-muted transition-colors group-focus-within:text-brand-600"
              >
                Password
              </label>
              <div className="relative flex items-center">
                <input
                  id="login-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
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

            {error ? (
              <p role="alert" className="rounded-md bg-danger-bg px-3 py-2 text-xs font-medium text-danger-fg">
                {error}
              </p>
            ) : null}

            <button
              type="submit"
              disabled={loading || !email || !password}
              className="mt-2 w-full rounded-md bg-brand-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-brand-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-2 focus-visible:ring-offset-surface disabled:cursor-not-allowed disabled:bg-brand-300 dark:disabled:bg-brand-900/60 dark:disabled:text-fg-muted"
            >
              {loading ? "Signing in..." : "Sign In"}
            </button>
          </form>

          <div className="mt-8 flex items-start gap-3 rounded-lg bg-surface-muted p-4 text-xs leading-relaxed text-fg-muted">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-brand-ink" aria-hidden="true" />
            <p>
              Local UniFi Security Console. Firewall policy health, syslog telemetry, and threat posture are served directly from your local network.
            </p>
          </div>
        </div>

        <p className="mt-10 text-center text-xs text-fg-subtle">
          UniFi Security Dashboard
        </p>
      </div>

      {/* Right hardware showcase panel — UniFi OS architectural studio canvas */}
      <div className="hidden flex-1 flex-col items-center justify-center bg-surface-muted px-12 lg:flex">
        <UniFiConsoleIllustration />
        <p className="mt-2 text-3xl font-extralight tracking-tight text-fg/85">
          UniFi Security Console
        </p>
        <p className="mt-2 text-sm text-fg-muted">
          Local Firewall, IDS/IPS &amp; Policy Intelligence
        </p>
      </div>
    </div>
  );
}
