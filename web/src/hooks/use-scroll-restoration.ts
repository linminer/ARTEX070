"use client";

import * as React from "react";

import { usePathname } from "next/navigation";

// The app's list pages scroll the window: the main content area isn't
// height-bounded, so the page grows and the document itself scrolls (the inner
// card's overflow-auto never actually overflows). Next.js App Router resets
// window scroll to the top on client navigation and does not reliably restore
// it on Back — so returning to a list (e.g. after opening a retest session and
// hitting Back) lands at the top instead of where the user was. This hook
// persists window.scrollY per view in sessionStorage and restores it once the
// content has rendered, so the document is at full height and the saved offset
// is reachable.
//
// `ready` should become true when the page's data is on screen (the document
// has its final height). `viewKey` distinguishes independent views of the same
// route — the active filters and page number — so each remembers its own
// position and a forward move to a new view starts at the top instead of
// inheriting the previous view's offset.
export function useScrollRestoration(ready: boolean, viewKey = "") {
  const pathname = usePathname();
  const storageKey = `artex:scroll:${pathname}${viewKey ? `:${viewKey}` : ""}`;

  // Saving is suppressed until the one-shot restore for the current key has run.
  // Without this, the browser's scroll-to-top on (re)mount — or App Router's own
  // reset — fires a scroll event that would clobber the saved offset with 0
  // before we ever read it back.
  const canSave = React.useRef(false);
  const restored = React.useRef(false);

  // Re-arm both guards whenever the key changes (a new view, or a real remount
  // under a new key) so that view restores again and saving is re-suppressed
  // until it does.
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-arm the one-shot guards whenever the view key changes
  React.useEffect(() => {
    restored.current = false;
    canSave.current = false;
  }, [storageKey]);

  // Persist window scroll as the user scrolls (coalesced to one write per
  // frame), but only once the restore for this key has completed.
  React.useEffect(() => {
    let frame = 0;
    const onScroll = () => {
      if (!canSave.current || frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        try {
          sessionStorage.setItem(storageKey, String(window.scrollY));
        } catch {
          // sessionStorage can throw (private mode / quota); scroll memory is a
          // convenience, so a failed write is silently ignored.
        }
      });
    };
    // Pressing a navigation link (a retest's "View session", a sidebar item)
    // moves focus to it on pointer-down, and the browser scrolls that element
    // into view — jumping window.scrollY away from where the user actually is a
    // frame before the route changes. That jump fires a scroll event that would
    // overwrite the saved position with the wrong value. So on pointer-down of a
    // link, flush the user's real current position and freeze saving, before the
    // focus jump lands. `click` is a late backup for keyboard activation.
    const freezeAt = (e: Event) => {
      const target = e.target as Element | null;
      if (!target?.closest?.("a[href]")) return;
      if (e.type === "pointerdown" && canSave.current) {
        try {
          sessionStorage.setItem(storageKey, String(window.scrollY));
        } catch {
          // Ignore: scroll memory is a convenience (see above).
        }
      }
      canSave.current = false;
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    document.addEventListener("pointerdown", freezeAt, true);
    document.addEventListener("click", freezeAt, true);
    return () => {
      window.removeEventListener("scroll", onScroll);
      document.removeEventListener("pointerdown", freezeAt, true);
      document.removeEventListener("click", freezeAt, true);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [storageKey]);

  // Restore once, after the content is ready so the saved offset is reachable.
  // Re-enable saving afterward, whether or not there was anything to restore.
  React.useEffect(() => {
    if (restored.current || !ready) return;
    restored.current = true;
    let saved: string | null = null;
    try {
      saved = sessionStorage.getItem(storageKey);
    } catch {
      canSave.current = true;
      return;
    }
    const top = saved == null ? Number.NaN : Number(saved);
    if (!Number.isFinite(top) || top <= 0) {
      canSave.current = true;
      return;
    }
    // The list's rows render and measure over several frames, so the document
    // isn't immediately tall enough to reach the saved offset. Retry each frame
    // until it is (then do the final, exact scroll) or a frame cap is hit (the
    // content is simply shorter now). Saving stays suppressed throughout, so a
    // clamped intermediate position is never written back over the real one.
    let raf = 0;
    let attempts = 0;
    const tryRestore = () => {
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const reachable = max >= top;
      window.scrollTo(0, max > 0 ? Math.min(top, max) : 0);
      attempts += 1;
      if (!reachable && attempts < 60) {
        raf = requestAnimationFrame(tryRestore);
      } else {
        canSave.current = true;
      }
    };
    raf = requestAnimationFrame(tryRestore);
    return () => {
      if (raf) cancelAnimationFrame(raf);
    };
  }, [storageKey, ready]);
}
