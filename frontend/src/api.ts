export type Obj = Record<string, unknown>;

export type Identity = {
  user_id: string;
  username: string;
  email?: string;
  role: string;
};

let accessToken: string | null = null;
let unauthorizedHandler: () => void = () => {};

export function setUnauthorizedHandler(handler: () => void) {
  unauthorizedHandler = handler;
}

export function clearSession() {
  accessToken = null;
}

export function object(value: unknown): Obj {
  return value !== null &&
    typeof value === "object" &&
    !Array.isArray(value)
    ? (value as Obj)
    : {};
}

export function redact(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redact);
  }

  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        /password|token|secret|authorization|api.?key/i.test(key)
          ? "[REDACTED]"
          : redact(item),
      ]),
    );
  }

  return value;
}

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function errorMessage(status: number, payload: unknown): string {
  const detail = object(payload).detail;

  if (typeof detail === "string") {
    return detail;
  }

  if (Array.isArray(detail)) {
    return detail
      .map((entry) => {
        const issue = object(entry);
        const field = Array.isArray(issue.loc)
          ? issue.loc.join(".")
          : "request";

        return `${field}: ${String(
          issue.msg ?? "Invalid value",
        )}`;
      })
      .join("; ");
  }

  return `Request failed (HTTP ${status})`;
}

type RequestOptions = {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
};

export async function request(
  path: string,
  options: RequestOptions = {},
): Promise<unknown> {

  if (
    !path.startsWith("/api/v1/") &&
    path !== "/health" &&
    path !== "/openapi.json"
  ) {
    throw new Error("Unsupported API path");
  }

  const headers = new Headers({
    Accept: "application/json",
  });

  const sessionToken = accessToken;

  if (
    sessionToken &&
    path !== "/api/v1/auth/login"
  ) {
    headers.set(
      "Authorization",
      `Bearer ${sessionToken}`,
    );
  }

  if (options.body !== undefined) {
    headers.set(
      "Content-Type",
      "application/json",
    );
  }

  const response = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body:
      options.body === undefined
        ? undefined
        : JSON.stringify(options.body),
    signal: options.signal,
    cache: "no-store",
    credentials: "omit",
  });

  const raw = await response.text();

  let payload: unknown = null;

  if (raw) {
    try {
      payload = JSON.parse(raw);
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    if (
      response.status === 401 &&
      sessionToken &&
      sessionToken === accessToken &&
      path !== "/api/v1/auth/login"
    ) {
      clearSession();
      unauthorizedHandler();
    }

    throw new ApiError(
      response.status,
      errorMessage(response.status, payload),
    );
  }

  return payload;
}

export async function login(
  username: string,
  password: string,
): Promise<Identity> {
  clearSession();

  const response = object(
    await request("/api/v1/auth/login", {
      method: "POST",
      body: { username, password },
    }),
  );

  if (typeof response.access_token !== "string") {
    throw new Error(
      "Authentication response did not contain an access token",
    );
  }

  accessToken = response.access_token;

  try {
    const result = object(
      await request("/api/v1/auth/me"),
    );

    const user = object(
      result.user ?? result,
    );

    if (
      typeof user.username !== "string" ||
      typeof user.role !== "string"
    ) {
      throw new Error(
        "Unexpected identity response",
      );
    }

    return {
      user_id: String(user.user_id ?? user.id ?? ""),
      username: user.username,
      email:
        typeof user.email === "string"
          ? user.email
          : undefined,
      role: user.role,
    };
  } catch (error) {
    clearSession();
    throw error;
  }
}

export async function logout() {
  try {
    if (accessToken) {
      await request("/api/v1/auth/logout", {
        method: "POST",
      });
    }
  } finally {
    clearSession();
  }
}

export function records(value: unknown): Obj[] | null {
  if (Array.isArray(value)) {
    return value.map(object);
  }

  const data = object(value);

  for (const key of [
    "items",
    "data",
    "results",
    "events",
    "alerts",
    "incidents",
    "assets",
    "software",
    "findings",
    "assessments",
    "users",
    "notifications",
    "history",
    "actions",
    "playbooks",
    "entries",
  ]) {
    const candidate = data[key];

    if (Array.isArray(candidate)) {
      return candidate.map(object);
    }

    if (key === "data" && candidate &&
        typeof candidate === "object") {
      const nested = records(candidate);
      if (nested !== null) return nested;
    }
  }

  return null;
}

export function valueText(value: unknown): string {
  if (value === undefined || value === null) {
    return "—";
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (typeof value === "object") {
    return JSON.stringify(redact(value));
  }

  if (
    typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T/.test(value)
  ) {
    const date = new Date(value);

    if (!Number.isNaN(date.getTime())) {
      return date.toLocaleString();
    }
  }

  return String(value);
}

export function label(key: string): string {
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (char) =>
      char.toUpperCase(),
    );
}
