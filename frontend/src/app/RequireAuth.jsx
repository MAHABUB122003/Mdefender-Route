import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../lib/auth";

export function RequireAuth() {
  const { status } = useAuth();
  const location = useLocation();

  if (status === "restoring") {
    return (
      <div className="flex min-h-screen items-center justify-center bg-paper">
        <span className="font-mono text-[0.625rem] uppercase tracking-[0.18em] text-faint">
          Restoring session
        </span>
      </div>
    );
  }

  if (status !== "authenticated") {
    return (
      <Navigate
        to="/signin"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    );
  }

  return <Outlet />;
}
