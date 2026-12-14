import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

const AUTH_PAGES = ["/login", "/setup"];
const DEFAULT_LANDING = "/function/tasks";

// Server-side mirror of sanitizeReturnPath (src/lib/navigation.ts): accept only a single
// in-app absolute path so a crafted ?returnTo can never drive an open redirect.
function safeReturnPath(raw: string | null): string {
  if (!raw) return DEFAULT_LANDING;
  let value = raw;
  try {
    value = decodeURIComponent(raw);
  } catch {
    return DEFAULT_LANDING;
  }
  if (!value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\")) return DEFAULT_LANDING;
  if (AUTH_PAGES.some((p) => value === p || value.startsWith(`${p}/`) || value.startsWith(`${p}?`)))
    return DEFAULT_LANDING;
  return value;
}

export function proxy(request: NextRequest) {
  // Mock demo: no real login; allow every page (the client-side auth guard also allows through).
  if (process.env.NEXT_PUBLIC_MOCK === "1") return NextResponse.next();

  const { pathname, search } = request.nextUrl;
  const token = request.cookies.get("artex_token")?.value;
  const isAuthPage = AUTH_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`));

  // Not logged in → redirect to login, remembering where they were headed
  if (!token && !isAuthPage) {
    const loginUrl = new URL("/login", request.url);
    const here = `${pathname}${search}`;
    if (here && here !== "/") loginUrl.searchParams.set("returnTo", here);
    return NextResponse.redirect(loginUrl);
  }

  // Logged in while visiting the login/setup pages → go to the remembered target or the default
  if (token && isAuthPage) {
    return NextResponse.redirect(new URL(safeReturnPath(request.nextUrl.searchParams.get("returnTo")), request.url));
  }

  return NextResponse.next();
}

export const config = {
  // Skip Next.js internal routes, API routes, favicon, and static files under public/ (images, fonts, etc.)
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)",
  ],
};
