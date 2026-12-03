const BASE_URL = import.meta.env.VITE_API_URL ?? "/api/v1";
const STORAGE_KEY = "mdefender.auth.v1";

/** @typedef {{ access_token: string, refresh_token: string, user: object }} Session */

export class ApiError extends Error {
  constructor({ code, message, details, status }) {
    super(message || "Something went wrong.");
    this.name = "ApiError";
    this.code = code || "UNKNOWN";
    this.details = details ?? null;
    this.status = status ?? 0;
  }
}

/** @type {Session | null} */
let memorySession = null;
let refreshing = null;

function readStorage() {
  try {
    const localRaw = window.localStorage.getItem(STORAGE_KEY);
    if (localRaw) return { session: JSON.parse(localRaw), remember: true };
    const tabRaw = window.sessionStorage.getItem(STORAGE_KEY);
    if (tabRaw) return { session: JSON.parse(tabRaw), remember: false };
    return null;
  } catch {
    return null;
  }
}

let rememberSession = true;

function writeStorage(session, remember = rememberSession) {
  rememberSession = Boolean(remember);
  try {
    window.localStorage.removeItem(STORAGE_KEY);
    window.sessionStorage.removeItem(STORAGE_KEY);
    if (session) {
      const target = rememberSession ? window.localStorage : window.sessionStorage;
      target.setItem(STORAGE_KEY, JSON.stringify(session));
    }
  } catch {
    /* storage can be unavailable in private mode; memory still works */
  }
}

export function getSession() {
  if (!memorySession) {
    const stored = readStorage();
    if (stored) {
      memorySession = stored.session;
      rememberSession = stored.remember;
    }
  }
  return memorySession;
}

export function syncSessionFromStorage() {
  const stored = readStorage();
  if (!stored) {
    memorySession = null;
    return null;
  }
  memorySession = stored.session;
  rememberSession = stored.remember;
  return memorySession;
}

export function setSession(session, remember = rememberSession) {
  memorySession = session ? { ...session } : null;
  writeStorage(memorySession, remember);
}

export function clearSession({ notify = false } = {}) {
  memorySession = null;
  writeStorage(null, true);
  if (notify && typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("mdefender:session-cleared"));
  }
}

async function parse(response) {
  const text = await response.text();
  const payload = text ? JSON.parse(text) : null;

  if (!response.ok) {
    const error = payload?.error ?? {};
    throw new ApiError({
      code: error.code,
      message: error.message,
      details: error.details,
      status: response.status,
    });
  }
  return payload;
}

async function rawRequest(path, { method = "GET", body, token } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return response;
}

async function rotate() {
  if (refreshing) return refreshing;

  const session = getSession();
  if (!session?.refresh_token) throw new ApiError({ code: "NO_SESSION", status: 401 });

  refreshing = (async () => {
    try {
      const response = await rawRequest("/auth/refresh", {
        method: "POST",
        body: { refresh_token: session.refresh_token },
      });
      const payload = await parse(response);
      setSession({
        access_token: payload.access_token,
        refresh_token: payload.refresh_token,
        user: payload.user,
      });
      return payload;
    } catch (error) {
      clearSession({ notify: true });
      throw error;
    } finally {
      refreshing = null;
    }
  })();

  return refreshing;
}

async function request(path, options = {}) {
  const session = getSession();
  let response = await rawRequest(path, { ...options, token: session?.access_token });

  if (response.status === 401 && session?.refresh_token && !options.noRetry) {
    await rotate();
    const refreshed = getSession();
    response = await rawRequest(path, { ...options, token: refreshed?.access_token });
  } else if (response.status === 401 && !options.noRetry && session?.access_token) {
    clearSession({ notify: true });
  }

  if (response.status === 204) return null;
  return parse(response);
}

export const api = {
  baseUrl: BASE_URL,

  register: (payload) =>
    request("/auth/register", { method: "POST", body: payload, noRetry: true }),

  login: (payload) => request("/auth/login", { method: "POST", body: payload, noRetry: true }),

  me: () => request("/auth/me"),

  refresh: () => rotate(),

  logout: (body) => request("/auth/logout", { method: "POST", body }),

  verifyEmail: (token) => request("/auth/verify-email", { method: "POST", body: { token } }),

  resendVerification: (email) =>
    request("/auth/verify-email/resend", { method: "POST", body: { email } }),

  forgotPassword: (email) =>
    request("/auth/forgot-password", { method: "POST", body: { email }, noRetry: true }),

  resetPassword: (payload) =>
    request("/auth/reset-password", { method: "POST", body: payload, noRetry: true }),

  google: (credential) =>
    request("/auth/google", { method: "POST", body: { credential }, noRetry: true }),

  setup2fa: () => request("/auth/2fa/setup", { method: "POST" }),

  enable2fa: (code) => request("/auth/2fa/verify", { method: "POST", body: { code } }),

  disable2fa: (password) =>
    request("/auth/2fa/disable", { method: "POST", body: { password } }),

  challenge2fa: (temp_token, code) =>
    request("/auth/2fa/challenge", {
      method: "POST",
      body: { temp_token, code },
      noRetry: true,
    }),

  sessions: () => request("/auth/sessions"),

  revokeSession: (id) => request(`/auth/sessions/${id}`, { method: "DELETE" }),

  // ---------------------------------------------------------------- networks
  routers: () => request("/routers"),

  networks: () => request("/networks"),

  network: (id) => request(`/networks/${id}`),

  createNetwork: (body) => request("/networks", { method: "POST", body }),

  updateNetwork: (id, body) => request(`/networks/${id}`, { method: "PATCH", body }),

  deleteNetwork: (id) => request(`/networks/${id}`, { method: "DELETE" }),

  startVerification: (id) => request(`/networks/${id}/verify`, { method: "POST" }),

  simulateProbe: (id) => request(`/networks/${id}/verify/simulate`, { method: "POST" }),

  previewClientIp: (id) => request(`/networks/${id}/client-ip`),

  linkNetworkIp: (id) => request(`/networks/${id}/link-ip`, { method: "POST" }),

  unlinkNetworkIp: (id) => request(`/networks/${id}/link-ip`, { method: "DELETE" }),

  rotateLinkToken: (id) => request(`/networks/${id}/link-token/rotate`, { method: "POST" }),

  // ---------------------------------------------------------------- filtering
  overview: (id, range = "24h") => request(`/networks/${id}/overview?range=${range}`),

  events: (id, params = {}) => {
    const query = new URLSearchParams(
      Object.entries(params).filter(([, value]) => value !== undefined && value !== ""),
    ).toString();
    return request(`/networks/${id}/events${query ? `?${query}` : ""}`);
  },

  rules: (id) => request(`/networks/${id}/rules`),

  createRule: (id, body) => request(`/networks/${id}/rules`, { method: "POST", body }),

  deleteRule: (id, ruleId) =>
    request(`/networks/${id}/rules/${ruleId}`, { method: "DELETE" }),

  categories: (id) => request(`/networks/${id}/categories`),

  updateCategories: (id, categories) =>
    request(`/networks/${id}/categories`, { method: "PATCH", body: { categories } }),

  apps: (id) => request(`/networks/${id}/apps`),

  updateApps: (id, apps) =>
    request(`/networks/${id}/apps`, { method: "PATCH", body: { apps } }),

  // ---------------------------------------------------------------- devices
  devices: (id) => request(`/networks/${id}/devices`),

  updateDevice: (id, deviceId, body) =>
    request(`/networks/${id}/devices/${deviceId}`, { method: "PATCH", body }),

  deviceActivity: (id, deviceId) =>
    request(`/networks/${id}/devices/${deviceId}/activity`),

  // ---------------------------------------------------------------- schedules
  schedules: (id) => request(`/networks/${id}/schedules`),

  createSchedule: (id, body) =>
    request(`/networks/${id}/schedules`, { method: "POST", body }),

  toggleSchedule: (id, scheduleId, enabled) =>
    request(`/networks/${id}/schedules/${scheduleId}`, {
      method: "PATCH",
      body: { enabled },
    }),

  deleteSchedule: (id, scheduleId) =>
    request(`/networks/${id}/schedules/${scheduleId}`, { method: "DELETE" }),

  // ---------------------------------------------------------------- family
  family: (id) => request(`/networks/${id}/family`),

  setFamily: (id, mode) =>
    request(`/networks/${id}/family`, { method: "PUT", body: { mode } }),

  // ---------------------------------------------------------------- observability
  notifications: () => request("/notifications"),

  markNotificationRead: (id) =>
    request(`/notifications/${id}/read`, { method: "POST" }),

  markAllNotificationsRead: () => request("/notifications/read-all", { method: "POST" }),

  engine: (id) => request(`/networks/${id}/engine`),

  inspectDomain: (id, domain) =>
    request(`/networks/${id}/engine/inspect`, { method: "POST", body: { domain } }),

  performance: (id, range = "24h") =>
    request(`/networks/${id}/performance?range=${range}`),

  // ---------------------------------------------------------------- billing
  plans: () => request("/billing/plans"),

  subscription: () => request("/billing/subscription"),

  changePlan: (plan, interval) =>
    request("/billing/change", { method: "POST", body: { plan, interval } }),

  cancelSubscription: () => request("/billing/cancel", { method: "POST" }),

  invoices: () => request("/billing/invoices"),

  // ---------------------------------------------------------------- account
  updateProfile: (body) => request("/me", { method: "PATCH", body }),

  changePassword: (body) => request("/me/password", { method: "POST", body }),

  preferences: () => request("/me/notification-preferences"),

  setPreferences: (body) =>
    request("/me/notification-preferences", { method: "PUT", body }),

  deleteAccount: (body) => request("/me", { method: "DELETE", body }),
};
