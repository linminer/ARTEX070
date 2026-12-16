"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = { id: "1", name: "ARTEX", username: "artex", email: "", avatar: "", role: "operator" };

// useCurrentUser returns the signed-in user. It seeds synchronously from the
// JWT (username only — enough to render a name immediately) and then replaces
// that with the authoritative record from GET /api/auth/me, whose `role` drives
// the capability guards. The role is fetched, never read from the token, so a
// role change is reflected on the next load rather than lingering for the
// token's lifetime.
export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCurrentUser() ?? FALLBACK);

  useEffect(() => {
    let live = true;
    api
      .me()
      .then((u) => {
        if (!live) return;
        setUser({
          id: u.id,
          name: u.display_name || u.username,
          username: u.username,
          email: u.email,
          avatar: "",
          role: u.role,
        });
      })
      .catch(() => {
        // Keep the JWT-seeded user; a failed /auth/me (offline, transient) must
        // not drop the name already shown. Capability guards stay closed because
        // the seeded role is not "manager".
      });
    return () => {
      live = false;
    };
  }, []);

  return user;
}
