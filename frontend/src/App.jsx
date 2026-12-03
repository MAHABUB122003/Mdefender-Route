import { lazy, Suspense, useEffect } from "react";
import {
  BrowserRouter,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { AuthProvider } from "./lib/auth";
import { SiteHeader } from "./components/site/SiteHeader";
import { SiteFooter } from "./components/site/SiteFooter";
import { Home } from "./pages/site/Home";
import { LegalPage } from "./components/site/LegalPage";
import { NotFound, Stub } from "./pages/site/Stub";
import { SignIn } from "./pages/auth/SignIn";
import { SignUp } from "./pages/auth/SignUp";
import { ForgotPassword } from "./pages/auth/ForgotPassword";
import { ResetPassword } from "./pages/auth/ResetPassword";
import { VerifyEmail } from "./pages/auth/VerifyEmail";
import { VerifyPending } from "./pages/auth/VerifyPending";
import { TwoFactor } from "./pages/auth/TwoFactor";
import { Dashboard } from "./pages/app/Dashboard";
import { RequireAuth } from "./app/RequireAuth";
import { ErrorBoundary } from "./app/ErrorBoundary";
import { OfflineBanner } from "./app/OfflineBanner";

const Features = lazy(() =>
  import("./pages/site/Features").then((module) => ({ default: module.Features })),
);
const HowItWorks = lazy(() =>
  import("./pages/site/HowItWorks").then((module) => ({ default: module.HowItWorks })),
);
const Pricing = lazy(() =>
  import("./pages/site/Pricing").then((module) => ({ default: module.Pricing })),
);
const Faq = lazy(() =>
  import("./pages/site/Faq").then((module) => ({ default: module.Faq })),
);
const About = lazy(() =>
  import("./pages/site/About").then((module) => ({ default: module.About })),
);
const Contact = lazy(() =>
  import("./pages/site/Contact").then((module) => ({ default: module.Contact })),
);
const Docs = lazy(() =>
  import("./pages/site/Docs").then((module) => ({ default: module.Docs })),
);
const DemoLogin = lazy(() =>
  import("./pages/dev/DemoLogin").then((module) => ({ default: module.DemoLogin })),
);

const legalRoutes = [
  ["/privacy", "privacy"],
  ["/terms", "terms"],
  ["/security", "security"],
  ["/acceptable-use", "acceptable-use"],
  ["/data-retention", "data-retention"],
  ["/cookies", "cookies"],
  ["/refund", "refund"],
  ["/responsible-disclosure", "responsible-disclosure"],
];

function ScrollManager() {
  const { pathname, hash } = useLocation();

  useEffect(() => {
    if (hash) {
      const target = document.querySelector(hash);
      if (target) {
        target.scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
    }
    window.scrollTo(0, 0);
  }, [pathname, hash]);

  return null;
}

function RouteFallback() {
  return (
    <div className="u-container flex min-h-[60vh] items-center justify-center">
      <span className="font-mono text-[0.625rem] uppercase tracking-[0.18em] text-faint">
        Loading
      </span>
    </div>
  );
}

function SiteLayout() {
  return (
    <div className="flex min-h-screen flex-col">
      <SiteHeader />
      <main className="flex-1">
        <Suspense fallback={<RouteFallback />}>
          <Outlet />
        </Suspense>
      </main>
      <SiteFooter />
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ScrollManager />
        <OfflineBanner />
        <ErrorBoundary>
          <Routes>
          <Route element={<SiteLayout />}>
            <Route path="/" element={<Home />} />
            <Route path="/features" element={<Features />} />
            <Route path="/how-it-works" element={<HowItWorks />} />
            <Route path="/pricing" element={<Pricing />} />
            <Route path="/faq" element={<Faq />} />
            <Route path="/about" element={<About />} />
            <Route path="/contact" element={<Contact />} />
            <Route path="/docs" element={<Docs />} />
            {legalRoutes.map(([path, slug]) => (
              <Route key={path} path={path} element={<LegalPage slug={slug} />} />
            ))}
            <Route path="/status" element={<Stub />} />
            <Route path="*" element={<NotFound />} />
          </Route>

          <Route path="/signin" element={<SignIn />} />
          <Route path="/signup" element={<SignUp />} />
          <Route path="/forgot-password" element={<ForgotPassword />} />
          <Route path="/reset-password" element={<ResetPassword />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/verify-pending" element={<VerifyPending />} />
          <Route path="/two-factor" element={<TwoFactor />} />

          <Route element={<RequireAuth />}>
            <Route path="/app" element={<Dashboard />} />
          </Route>

          {/* Development-only shortcut; never registered in production. */}
          {import.meta.env.DEV ? (
            <Route path="/demo" element={<DemoLogin />} />
          ) : null}
        </Routes>
        </ErrorBoundary>
      </AuthProvider>
    </BrowserRouter>
  );
}
