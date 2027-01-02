import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { apiLogout, getCurrentUser, getSessionUser } from "../lib/api";
import type { UserInfo } from "../lib/api";
import { useTheme } from "./ThemeContext";
import type { Theme } from "./ThemeContext";

interface AuthContextType {
  user: UserInfo | null;
  loading: boolean;
  login: () => Promise<void>;
  logout: () => Promise<void>;
  isAuthenticated: boolean;
  isSuperuser: boolean;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const { setTheme } = useTheme();

  useEffect(() => {
    // Remove any legacy JWT left in localStorage from earlier versions.
    localStorage.removeItem("auth_token");
    getSessionUser()
      .then((sessionUser) => {
        setUser(sessionUser);
        if (sessionUser) {
          setTheme(sessionUser.theme === "dark" ? "dark" : ("light" as Theme));
        }
      })
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, [setTheme]);

  const login = useCallback(async () => {
    const nextUser = await getCurrentUser();
    setUser(nextUser);
    setTheme(nextUser.theme === "dark" ? "dark" : ("light" as Theme));
  }, [setTheme]);

  const logout = useCallback(async () => {
    await apiLogout();
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        logout,
        isAuthenticated: Boolean(user),
        isSuperuser: Boolean(user?.is_superuser)
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextType {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
