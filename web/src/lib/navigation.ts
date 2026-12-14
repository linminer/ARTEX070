// Only explicit navigation writes history. Rendering and polling never do.
export const NAVIGATION_EVENT = "artex:navigation";

export function updateQuery(values: Record<string, string | null>, mode: "push" | "replace" = "push") {
  const url = new URL(window.location.href);
  for (const [key, value] of Object.entries(values)) {
    if (value === null) url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  if (url.href === window.location.href) return;
  // Next patches these native methods to retain its router state and update
  // useSearchParams. Do not copy private Next history flags into a new entry.
  window.history[mode === "push" ? "pushState" : "replaceState"](null, "", url);
  window.dispatchEvent(new Event(NAVIGATION_EVENT));
}

export function readQuery(search: string, key: string, fallback: string, allowed?: readonly string[]) {
  const value = new URLSearchParams(search).get(key);
  return value !== null && (!allowed || allowed.includes(value)) ? value : fallback;
}

export function findingReturnHref(task: string | null) {
  return task ? `/function/tasks/detail?id=${encodeURIComponent(task)}&tab=findings` : "/function/findings";
}

// Query key used to carry an unauthenticated visitor's intended destination through
// the login/setup round-trip, so sign-in returns them there instead of always
// dropping them on the task list. Client-only (reads window.location).
export const RETURN_TO_KEY = "returnTo";

const DEFAULT_LANDING = "/function/tasks";

// A return path must be a single in-app absolute path — no scheme, no protocol-relative
// "//host", no backslash trick — so it can never drive an open redirect. We also refuse
// the auth pages themselves (they would bounce straight back) and resolve against the
// current origin as defense in depth. Returns the fallback for anything untrusted.
export function sanitizeReturnPath(raw: string | null | undefined, fallback = DEFAULT_LANDING): string {
  if (!raw) return fallback;
  let value = raw;
  try {
    value = decodeURIComponent(raw);
  } catch {
    return fallback;
  }
  if (!value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) return fallback;
  if (value.startsWith("/login") || value.startsWith("/setup")) return fallback;
  try {
    const origin = typeof window === "undefined" ? "http://localhost" : window.location.origin;
    const url = new URL(value, origin);
    if (url.origin !== origin) return fallback;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return fallback;
  }
}

// Reads the validated return destination from a query string (window.location.search).
export function readReturnTo(search: string, fallback = DEFAULT_LANDING): string {
  return sanitizeReturnPath(new URLSearchParams(search).get(RETURN_TO_KEY), fallback);
}

// Builds the /login URL that remembers where the visitor was headed. Pass an explicit
// target, or let it read the current location. Never round-trips the auth pages or "/".
export function loginHrefWithReturn(target?: string): string {
  const here = target ?? (typeof window === "undefined" ? "" : `${window.location.pathname}${window.location.search}`);
  if (!here || here === "/" || here.startsWith("/login") || here.startsWith("/setup")) return "/login";
  return `/login?${RETURN_TO_KEY}=${encodeURIComponent(here)}`;
}
