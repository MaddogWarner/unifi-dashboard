import {
  Activity,
  ClipboardCheck,
  Gauge,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  Settings,
  Shield,
  Sun,
  X
} from "lucide-react";
import { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";

import { useAuth } from "../contexts/AuthContext";
import { useTheme } from "../contexts/ThemeContext";
import { UniFiWordmark } from "./UniFiBrand";

const primaryLinks = [
  { to: "/", label: "Dashboard", icon: Gauge, end: true },
  { to: "/firewall", label: "Firewall", icon: Shield, end: false },
  { to: "/threats", label: "Threats", icon: Activity, end: false },
  { to: "/assessment", label: "Assessment", icon: ClipboardCheck, end: false },
  { to: "/scanner", label: "Scanner", icon: Radar, end: false }
];

const bottomLinks = [
  { to: "/settings", label: "Settings", icon: Settings, end: false }
];

const allLinks = [...primaryLinks, ...bottomLinks];

export function NavBar({ alert }: { alert: boolean }) {
  const { logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  async function handleLogout() {
    setMobileOpen(false);
    await logout();
    navigate("/login");
  }

  function toggleTheme() {
    setTheme(theme === "dark" ? "light" : "dark");
  }

  return (
    <header className="sticky top-0 z-30 border-b border-line bg-chrome">
      <div className="flex h-12 items-center justify-between gap-3 px-3 sm:px-4">
        {/* Left: Console status pill + Active App switcher pill (UniFi OS style) */}
        <div className="flex min-w-0 items-center gap-2">
          <button
            type="button"
            onClick={() => setMobileOpen((current) => !current)}
            aria-expanded={mobileOpen}
            aria-controls="mobile-navigation"
            aria-label={mobileOpen ? "Close navigation menu" : "Open navigation menu"}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-fg-muted hover:bg-hover hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 md:hidden"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>

          <NavLink
            to="/"
            className="flex min-w-0 items-center gap-2 rounded-md px-2 py-1 text-sm font-medium text-fg hover:bg-hover"
          >
            <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" aria-hidden="true" />
            <span className="truncate">UniFi Console</span>
          </NavLink>

          <span className="hidden h-4 w-px bg-line sm:inline-block" aria-hidden="true" />

          <div className="hidden items-center gap-2 rounded-md bg-brand-soft px-2.5 py-1 text-xs font-medium text-brand-ink sm:flex">
            <span className="flex h-4 w-4 items-center justify-center rounded-full bg-brand-600 text-white">
              <Shield className="h-2.5 w-2.5" aria-hidden="true" />
            </span>
            <span>Security</span>
          </div>
        </div>

        {/* Center: Subtle UniFi OS wordmark */}
        <div className="pointer-events-none hidden md:flex items-center">
          <UniFiWordmark suffix="" size="sm" />
        </div>

        {/* Right: Alert indicator, theme toggle, sign out */}
        <div className="flex items-center gap-1.5">
          {alert ? (
            <NavLink
              to="/assessment"
              className="inline-flex items-center gap-1.5 rounded-full bg-danger-bg px-2.5 py-1 text-xs font-medium text-danger-fg hover:opacity-90"
              title="Assessment or drift alert"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-rose-500" aria-hidden="true" />
              <span className="hidden sm:inline">Alert</span>
              <span className="sr-only">Assessment or drift alert</span>
            </NavLink>
          ) : null}

          <button
            type="button"
            onClick={toggleTheme}
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-fg-muted transition-colors hover:bg-hover hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <button
            type="button"
            onClick={handleLogout}
            className="hidden items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium text-fg-muted transition-colors hover:bg-hover hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 md:inline-flex"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sign out</span>
          </button>
        </div>
      </div>

      {/* Mobile slide-down drawer */}
      {mobileOpen ? (
        <div id="mobile-navigation" className="border-t border-line bg-chrome px-3 py-3 md:hidden">
          <nav aria-label="Mobile navigation" className="flex flex-col gap-1">
            {allLinks.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-brand-soft text-brand-ink"
                      : "text-fg-muted hover:bg-hover hover:text-fg"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{label}</span>
              </NavLink>
            ))}
            <button
              type="button"
              onClick={handleLogout}
              className="mt-2 flex items-center gap-3 rounded-md border-t border-line px-3 pt-3 pb-2 text-sm font-medium text-fg-muted hover:bg-hover hover:text-fg"
            >
              <LogOut className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Sign out</span>
            </button>
          </nav>
        </div>
      ) : null}
    </header>
  );
}

export function SideRail() {
  const [expanded, setExpanded] = useState(false);

  const renderRailLink = ({
    to,
    label,
    icon: Icon,
    end
  }: {
    to: string;
    label: string;
    icon: typeof Gauge;
    end: boolean;
  }) => (
    <NavLink
      key={to}
      to={to}
      end={end}
      title={expanded ? undefined : label}
      aria-label={label}
      className={({ isActive }) =>
        `group relative flex items-center rounded-md transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
          expanded ? "gap-3 px-3 py-2 text-sm font-medium" : "h-10 w-10 justify-center"
        } ${
          isActive
            ? "bg-brand-soft text-brand-ink"
            : "text-fg-muted hover:bg-hover hover:text-fg"
        }`
      }
    >
      {({ isActive }) => (
        <>
          {isActive ? (
            <span
              className="absolute -left-2 top-1/2 h-5 w-0.5 -translate-y-1/2 rounded-r bg-brand-600"
              aria-hidden="true"
            />
          ) : null}
          <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden="true" />
          {expanded ? <span className="truncate">{label}</span> : null}
        </>
      )}
    </NavLink>
  );

  return (
    <aside
      aria-label="Primary navigation"
      className={`sticky top-12 hidden h-[calc(100vh-3rem)] shrink-0 flex-col justify-between border-r border-line bg-chrome py-3 transition-[width] duration-150 md:flex ${
        expanded ? "w-48 px-2" : "w-14 items-center px-2"
      }`}
    >
      <nav className={`flex flex-col gap-1 ${expanded ? "w-full" : "items-center"}`}>
        {primaryLinks.map(renderRailLink)}
      </nav>

      <div className={`flex flex-col gap-1 border-t border-line pt-3 ${expanded ? "w-full" : "items-center"}`}>
        {bottomLinks.map(renderRailLink)}
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          title={expanded ? "Collapse sidebar" : "Expand sidebar"}
          aria-label={expanded ? "Collapse sidebar" : "Expand sidebar"}
          className={`flex items-center rounded-md text-fg-subtle transition-colors hover:bg-hover hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 ${
            expanded ? "gap-3 px-3 py-2 text-xs font-medium" : "h-10 w-10 justify-center"
          }`}
        >
          {expanded ? (
            <>
              <PanelLeftClose className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Collapse</span>
            </>
          ) : (
            <PanelLeftOpen className="h-4 w-4 shrink-0" aria-hidden="true" />
          )}
        </button>
      </div>
    </aside>
  );
}
