import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import {
  api,
  ApiError,
  clearSession,
  getSession,
  setSession,
  syncSessionFromStorage,
} from "../lib/api";

const AuthContext = createContext(null);

function normaliseError(error) {
  if (error instanceof ApiError) return error;
  return new ApiError({
    code: "NETWORK_ERROR",
    message:
      "Cannot reach the MDefender API. Check your connection or start the backend on :8001.",
    status: 0,
  });
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => getSession()?.user ?? null);
  const [status, setStatus] = useState(() => (getSession() ? "restoring" : "anonymous"));
  const [verificationRequired, setVerificationRequired] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function restore() {
      const existing = getSession();
      if (!existing) {
        setStatus("anonymous");
        return;
      }
      try {
        const me = await api.me();
        if (cancelled) return;
        setUser(me);
        setSession({ ...getSession(), user: me });
        setStatus("authenticated");
      } catch (error) {
        if (cancelled) return;
        const authRejected =
          error instanceof ApiError && (error.status === 401 || error.status === 403);
        if (authRejected || !existing?.user) {
          clearSession();
          setUser(null);
          setStatus("anonymous");
        } else {
          // Transient offline/restart outage: retain existing valid local session state
          setUser(existing.user);
          setStatus("authenticated");
        }
      }
    }

    restore();

    const onCleared = () => {
      setUser(null);
      setStatus("anonymous");
      setVerificationRequired(false);
    };

    const onStorage = (event) => {
      if (event.key && event.key !== "mdefender.auth.v1") return;
      const next = syncSessionFromStorage();
      if (!next) {
        onCleared();
      } else {
        setUser(next.user ?? null);
        setStatus(next.user ? "authenticated" : "anonymous");
      }
    };

    window.addEventListener("mdefender:session-cleared", onCleared);
    window.addEventListener("storage", onStorage);
    return () => {
      cancelled = true;
      window.removeEventListener("mdefender:session-cleared", onCleared);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const applySession = useCallback((payload, remember = true) => {
    setSession(
      {
        access_token: payload.access_token,
        refresh_token: payload.refresh_token,
        user: payload.user,
      },
      remember,
    );
    setUser(payload.user);
    setVerificationRequired(Boolean(payload.verification_required));
    setStatus("authenticated");
  }, []);

  const login = useCallback(
    async (email, password, rememberMe = true) => {
      try {
        const payload = await api.login({ email, password, remember_me: rememberMe });
        if (payload.mfa_required) {
          return { mfaRequired: true, tempToken: payload.temp_token };
        }
        applySession(payload, rememberMe);
        return { mfaRequired: false, user: payload.user };
      } catch (error) {
        throw normaliseError(error);
      }
    },
    [applySession],
  );

  const register = useCallback(
    async (values) => {
      try {
        const payload = await api.register({
          name: values.name,
          email: values.email,
          password: values.password,
          confirm_password: values.confirmPassword,
          accept_terms: values.acceptTerms,
        });
        applySession(payload);
        return {
          verificationRequired: payload.verification_required,
          devVerificationUrl: payload.dev_verification_url ?? null,
        };
      } catch (error) {
        throw normaliseError(error);
      }
    },
    [applySession],
  );

  const completeMfa = useCallback(
    async (tempToken, code) => {
      try {
        const payload = await api.challenge2fa(tempToken, code);
        applySession(payload);
        return payload.user;
      } catch (error) {
        throw normaliseError(error);
      }
    },
    [applySession],
  );

  const google = useCallback(
    async (credential) => {
      try {
        const payload = await api.google(credential);
        applySession(payload);
        return payload.user;
      } catch (error) {
        throw normaliseError(error);
      }
    },
    [applySession],
  );

  const logout = useCallback(async () => {
    const session = getSession();
    try {
      await api.logout({ refresh_token: session?.refresh_token ?? null, all_sessions: false });
    } catch {
      /* the local session is cleared regardless */
    }
    clearSession();
    setUser(null);
    setStatus("anonymous");
    setVerificationRequired(false);
  }, []);

  const verifyEmail = useCallback(async (token) => {
    try {
      const payload = await api.verifyEmail(token);
      setUser((current) => (current ? { ...current, email_verified: true } : current));
      return payload.data ?? payload;
    } catch (error) {
      throw normaliseError(error);
    }
  }, []);

  const refreshUser = useCallback(async () => {
    const me = await api.me();
    setUser(me);
    const session = getSession();
    if (session) setSession({ ...session, user: me });
    return me;
  }, []);

  const value = useMemo(
    () => ({
      user,
      status,
      isAuthenticated: status === "authenticated",
      verificationRequired,
      login,
      register,
      completeMfa,
      google,
      logout,
      verifyEmail,
      refreshUser,
      setVerificationRequired,
    }),
    [
      user,
      status,
      verificationRequired,
      login,
      register,
      completeMfa,
      google,
      logout,
      verifyEmail,
      refreshUser,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// The provider and its hook live together on purpose; the hook is the public API.
// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
