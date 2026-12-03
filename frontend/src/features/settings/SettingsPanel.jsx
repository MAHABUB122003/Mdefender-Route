import { useCallback, useEffect, useState } from "react";
import { Alert, Field, PasswordInput, TextInput } from "../../components/auth/Field";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Panel } from "../../components/app/ui";
import { api } from "../../lib/api";
import { useAuth } from "../../lib/auth";
import { cn } from "../../lib/cn";
import { scorePassword } from "../../lib/password";

const TIMEZONES = [
  "Asia/Dhaka",
  "Asia/Kolkata",
  "Asia/Karachi",
  "Asia/Dubai",
  "Asia/Singapore",
  "Europe/London",
  "America/New_York",
  "UTC",
];

function Toggle({ checked, onChange, label, hint }) {
  return (
    <div className="flex items-start justify-between gap-4 border-t border-line py-3.5 first:border-t-0 first:pt-0">
      <div>
        <p className="text-[0.8125rem] text-ink">{label}</p>
        {hint ? <p className="mt-0.5 max-w-[52ch] text-[0.6875rem] text-muted">{hint}</p> : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={cn(
          "relative mt-0.5 inline-flex h-[22px] w-[38px] shrink-0 items-center rounded-full border transition-colors",
          checked ? "border-ink bg-ink" : "border-line-strong bg-transparent",
        )}
      >
        <span
          className={cn(
            "size-[14px] rounded-full transition-transform",
            checked ? "translate-x-[19px] bg-paper" : "translate-x-[3px] bg-faint",
          )}
        />
      </button>
    </div>
  );
}

export function SettingsPanel() {
  const { user, refreshUser, logout } = useAuth();
  const [profile, setProfile] = useState({
    name: user?.name ?? "",
    timezone: "Asia/Dhaka",
    mode: "simple",
  });
  const [passwords, setPasswords] = useState({ current: "", next: "", confirm: "" });
  const [prefs, setPrefs] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [mfa, setMfa] = useState({ setup: null, code: "", busy: false });
  const [disablePassword, setDisablePassword] = useState("");
  const [showAllSessions, setShowAllSessions] = useState(false);
  const [deleteForm, setDeleteForm] = useState({ password: "", confirm: "" });
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null);

  const load = useCallback(async () => {
    try {
      const [preferenceData, sessionList] = await Promise.all([
        api.preferences(),
        api.sessions(),
      ]);
      setPrefs(preferenceData.data);
      setSessions(sessionList);
      setProfile((current) => ({
        ...current,
        name: user?.name ?? current.name,
        mode: user?.mode ?? current.mode,
        timezone: user?.timezone ?? current.timezone,
      }));
    } catch (apiError) {
      setError(apiError.message);
    }
  }, [user]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    load();
  }, [load]);

  const saveProfile = async (event) => {
    event.preventDefault();
    setError(null);
    setStatus(null);
    if (profile.name.trim().length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }
    setBusy("profile");
    try {
      await api.updateProfile({ ...profile, name: profile.name.trim() });
      await refreshUser();
      setStatus("Profile saved.");
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(null);
    }
  };

  const savePassword = async (event) => {
    event.preventDefault();
    setError(null);
    setStatus(null);
    if (!passwords.current) {
      setError("Enter your current password.");
      return;
    }
    const strength = scorePassword(passwords.next);
    if (strength.missing.length > 0) {
      setError(`New password needs ${strength.missing.join(", ")}.`);
      return;
    }
    if (passwords.next !== passwords.confirm) {
      setError("New password and confirmation do not match.");
      return;
    }
    setBusy("password");
    try {
      await api.changePassword({
        current_password: passwords.current,
        new_password: passwords.next,
        confirm_password: passwords.confirm,
      });
      setPasswords({ current: "", next: "", confirm: "" });
      setStatus("Password changed. Other sessions were signed out.");
      await load();
    } catch (apiError) {
      setError(
        apiError.details?.problems ? apiError.details.problems.join(" ") : apiError.message,
      );
    } finally {
      setBusy(null);
    }
  };

  const togglePref = async (key, value) => {
    const next = { ...prefs, [key]: value };
    setPrefs(next);
    try {
      await api.setPreferences({ [key]: value });
    } catch (apiError) {
      setError(apiError.message);
      load();
    }
  };

  const startMfa = async () => {
    setMfa((current) => ({ ...current, busy: true }));
    try {
      const setup = await api.setup2fa();
      setMfa({ setup, code: "", busy: false });
    } catch (apiError) {
      setError(apiError.message);
      setMfa((current) => ({ ...current, busy: false }));
    }
  };

  const confirmMfa = async () => {
    setMfa((current) => ({ ...current, busy: true }));
    try {
      await api.enable2fa(mfa.code.trim());
      setMfa({ setup: null, code: "", busy: false });
      setStatus("Two-factor authentication enabled.");
      await refreshUser();
    } catch (apiError) {
      setError(apiError.message);
      setMfa((current) => ({ ...current, busy: false }));
    }
  };

  const disableMfa = async () => {
    setBusy("mfa");
    setError(null);
    try {
      await api.disable2fa(disablePassword);
      setDisablePassword("");
      setStatus("Two-factor authentication disabled.");
      await refreshUser();
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(null);
    }
  };

  const revoke = async (id) => {
    await api.revokeSession(id);
    setSessions((current) => current.filter((session) => session.id !== id));
  };

  const removeAccount = async (event) => {
    event.preventDefault();
    setError(null);
    setStatus(null);
    if (!deleteForm.password) {
      setError("Enter your password to confirm account deletion.");
      return;
    }
    if (deleteForm.confirm.trim().toUpperCase() !== "DELETE") {
      setError('Type "DELETE" in the confirmation field to delete your account.');
      return;
    }
    setBusy("delete");
    try {
      await api.deleteAccount(deleteForm);
      await logout();
      window.location.assign("/signin");
    } catch (apiError) {
      setError(apiError.message);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <p className="font-mono text-[0.5625rem] uppercase tracking-[0.14em] text-faint">
          Account
        </p>
        <h1 className="mt-2 text-display-m">Settings</h1>
        <p className="mt-2 max-w-[62ch] text-[0.8125rem] leading-relaxed text-muted">
          Profile, security and data controls for {user?.email}.
        </p>
      </div>

      {error ? <Alert tone="danger" title="Settings">{error}</Alert> : null}
      {status ? <Alert tone="success">{status}</Alert> : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <Panel title="Profile">
          <form onSubmit={saveProfile} className="space-y-4">
            <Field label="Full name" htmlFor="profile-name">
              <TextInput
                id="profile-name"
                value={profile.name}
                onChange={(event) =>
                  setProfile((current) => ({ ...current, name: event.target.value }))
                }
              />
            </Field>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Timezone" htmlFor="profile-tz">
                <select
                  id="profile-tz"
                  value={profile.timezone}
                  onChange={(event) =>
                    setProfile((current) => ({ ...current, timezone: event.target.value }))
                  }
                  className="w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2.5 text-[0.875rem] text-ink outline-none focus:border-ink"
                >
                  {TIMEZONES.map((zone) => (
                    <option key={zone} value={zone}>
                      {zone}
                    </option>
                  ))}
                </select>
              </Field>

              <Field label="Interface" htmlFor="profile-mode">
                <select
                  id="profile-mode"
                  value={profile.mode}
                  onChange={(event) =>
                    setProfile((current) => ({ ...current, mode: event.target.value }))
                  }
                  className="w-full rounded-xs border border-line-strong bg-paper-raised px-3 py-2.5 text-[0.875rem] text-ink outline-none focus:border-ink"
                >
                  <option value="simple">Simple</option>
                  <option value="advanced">Advanced</option>
                </select>
              </Field>
            </div>

            <div className="flex items-center justify-between gap-3 border-t border-line pt-3">
              <p className="text-[0.6875rem] text-muted">
                Email changes require verification and are not available yet.
              </p>
              <Button type="submit" size="sm" loading={busy === "profile"}>
                Save
              </Button>
            </div>
          </form>
        </Panel>

        <Panel title="Password">
          <form onSubmit={savePassword} className="space-y-3.5">
            <Field label="Current password" htmlFor="current">
              <PasswordInput
                id="current"
                autoComplete="current-password"
                value={passwords.current}
                onChange={(event) =>
                  setPasswords((current) => ({ ...current, current: event.target.value }))
                }
                placeholder="Current password"
              />
            </Field>
            <Field label="New password" htmlFor="next">
              <PasswordInput
                id="next"
                autoComplete="new-password"
                value={passwords.next}
                onChange={(event) =>
                  setPasswords((current) => ({ ...current, next: event.target.value }))
                }
                placeholder="At least 8 characters"
              />
            </Field>
            <Field label="Confirm new password" htmlFor="confirm">
              <PasswordInput
                id="confirm"
                autoComplete="new-password"
                value={passwords.confirm}
                onChange={(event) =>
                  setPasswords((current) => ({ ...current, confirm: event.target.value }))
                }
                placeholder="Repeat the password"
              />
            </Field>
            <div className="flex justify-end border-t border-line pt-3">
              <Button type="submit" size="sm" loading={busy === "password"}>
                Change password
              </Button>
            </div>
          </form>
        </Panel>

        <Panel
          title="Two-factor authentication"
          action={
            <Badge variant={user?.mfa_enabled ? "signal" : "neutral"}>
              {user?.mfa_enabled ? "enabled" : "off"}
            </Badge>
          }
        >
          {user?.mfa_enabled ? (
            <div className="space-y-3">
              <p className="text-[0.8125rem] leading-relaxed text-muted">
                Two-factor is on. Enter your password to turn it off.
              </p>
              <div className="flex gap-2">
                <PasswordInput
                  value={disablePassword}
                  onChange={(event) => setDisablePassword(event.target.value)}
                  placeholder="Current password"
                  aria-label="Password to disable two-factor"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={disableMfa}
                  loading={busy === "mfa"}
                  disabled={!disablePassword}
                >
                  Disable
                </Button>
              </div>
            </div>
          ) : mfa.setup ? (
            <div className="space-y-3">
              <p className="text-[0.8125rem] text-muted">
                Add this secret to an authenticator app, then enter the six-digit
                code.
              </p>
              <code className="block break-all rounded-xs border border-line bg-paper px-3 py-2 font-mono text-[0.75rem] text-ink">
                {mfa.setup.secret}
              </code>
              <div className="flex gap-2">
                <TextInput
                  value={mfa.code}
                  onChange={(event) =>
                    setMfa((current) => ({ ...current, code: event.target.value }))
                  }
                  placeholder="000000"
                  inputMode="numeric"
                  className="font-mono tracking-[0.2em]"
                />
                <Button
                  size="sm"
                  onClick={confirmMfa}
                  loading={mfa.busy}
                  disabled={mfa.code.trim().length < 6}
                >
                  Enable
                </Button>
              </div>
              <details>
                <summary className="cursor-pointer text-[0.75rem] text-muted">
                  Recovery codes
                </summary>
                <ul className="mt-2 grid grid-cols-2 gap-1 font-mono text-[0.6875rem] text-ink-soft">
                  {mfa.setup.recovery_codes.map((code) => (
                    <li key={code}>{code}</li>
                  ))}
                </ul>
              </details>
            </div>
          ) : (
            <div className="flex items-center justify-between gap-4">
              <p className="max-w-[46ch] text-[0.8125rem] leading-relaxed text-muted">
                Protect sign-in with an authenticator app and recovery codes.
              </p>
              <Button size="sm" variant="secondary" onClick={startMfa} loading={mfa.busy}>
                Set up
              </Button>
            </div>
          )}
        </Panel>

        <Panel
          title="Active sessions"
          action={<Badge variant="neutral">{sessions.length}</Badge>}
        >
          <ul className="divide-y divide-line">
            {(showAllSessions ? sessions : sessions.slice(0, 5)).map((session) => (
              <li key={session.id} className="flex items-center justify-between gap-3 py-2.5">
                <div className="min-w-0">
                  <p className="truncate text-[0.75rem] text-ink">
                    {session.user_agent?.slice(0, 60) || "Unknown device"}
                    {session.current ? (
                      <span className="ml-2 font-mono text-[0.5rem] uppercase tracking-[0.1em] text-signal">
                        this device
                      </span>
                    ) : null}
                  </p>
                  <p className="font-mono text-[0.625rem] text-faint">
                    {session.ip ?? "unknown ip"} ·{" "}
                    {new Date(session.created_at).toLocaleDateString()}
                  </p>
                </div>
                {session.current ? null : (
                  <button
                    type="button"
                    onClick={() => revoke(session.id)}
                    className="shrink-0 text-[0.6875rem] text-muted underline underline-offset-4 hover:text-danger"
                  >
                    Revoke
                  </button>
                )}
              </li>
            ))}
          </ul>
          {sessions.length > 5 ? (
            <button
              type="button"
              onClick={() => setShowAllSessions((value) => !value)}
              className="mt-3 text-[0.75rem] text-muted underline decoration-line-strong underline-offset-4 transition-colors hover:text-ink"
            >
              {showAllSessions
                ? "Show fewer"
                : `Show all ${sessions.length} sessions`}
            </button>
          ) : null}
        </Panel>
      </div>

      <Panel title="Notification preferences">
        {prefs ? (
          <>
            <Toggle
              label="In-app notifications"
              hint="Show alerts in the bell menu."
              checked={prefs.in_app}
              onChange={(value) => togglePref("in_app", value)}
            />
            <Toggle
              label="Email: account and verification"
              hint="Security-relevant account messages."
              checked={prefs.email_verification}
              onChange={(value) => togglePref("email_verification", value)}
            />
            <Toggle
              label="Email: threat alerts"
              hint="One summary per blocked malware or phishing category per day."
              checked={prefs.email_threats}
              onChange={(value) => togglePref("email_threats", value)}
            />
            <Toggle
              label="Email: weekly report"
              hint="A digest of blocked attempts and activity."
              checked={prefs.email_reports}
              onChange={(value) => togglePref("email_reports", value)}
            />
          </>
        ) : (
          <p className="py-3 text-[0.8125rem] text-muted">Loading preferences…</p>
        )}
      </Panel>

      <Panel title="Delete account" className="border-danger/20">
        <p className="max-w-[64ch] text-[0.8125rem] leading-relaxed text-muted">
          Deleting removes your networks, rules, devices and retained events. This
          cannot be undone. Type <span className="font-mono text-ink">DELETE</span>{" "}
          and confirm with your password.
        </p>
        <form onSubmit={removeAccount} className="mt-4 flex flex-wrap items-end gap-3">
          <div className="w-[220px]">
            <Field label="Password" htmlFor="delete-password">
              <PasswordInput
                id="delete-password"
                value={deleteForm.password}
                onChange={(event) =>
                  setDeleteForm((current) => ({ ...current, password: event.target.value }))
                }
                placeholder="Current password"
              />
            </Field>
          </div>
          <div className="w-[160px]">
            <Field label="Type DELETE" htmlFor="delete-confirm">
              <TextInput
                id="delete-confirm"
                value={deleteForm.confirm}
                onChange={(event) =>
                  setDeleteForm((current) => ({ ...current, confirm: event.target.value }))
                }
                placeholder="DELETE"
                className="font-mono"
              />
            </Field>
          </div>
          <Button
            type="submit"
            size="sm"
            variant="danger"
            loading={busy === "delete"}
            disabled={deleteForm.confirm !== "DELETE" || !deleteForm.password}
          >
            Delete account
          </Button>
        </form>
      </Panel>
    </div>
  );
}
