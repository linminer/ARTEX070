import {
  findingReturnHref,
  loginHrefWithReturn,
  NAVIGATION_EVENT,
  readQuery,
  readReturnTo,
  sanitizeReturnPath,
  updateQuery,
} from "./navigation.ts";
import assert from "node:assert/strict";
import test from "node:test";

// sanitizeReturnPath / readReturnTo / loginHrefWithReturn resolve against
// window.location.origin; a bare origin is all they need.
function withOrigin(origin = "https://artex.test") {
  globalThis.window = { location: { origin, pathname: "/", search: "" } };
}

function browser(href) {
  const entries = [href];
  let index = 0;
  let notifications = 0;
  globalThis.window = {
    location: { href },
    history: {
      pushState(_state, _title, url) {
        entries.splice(++index, entries.length, String(url));
        window.location.href = String(url);
      },
      replaceState(_state, _title, url) {
        entries[index] = window.location.href = String(url);
      },
    },
    dispatchEvent(event) {
      assert.equal(event.type, NAVIGATION_EVENT);
      notifications++;
    },
  };
  return {
    entries,
    go(delta) {
      index += delta;
      window.location.href = entries[index];
    },
    get notifications() {
      return notifications;
    },
    get search() {
      return new URL(window.location.href).search;
    },
  };
}

test("task tabs survive back and forward without erasing id, focus or hash", () => {
  const b = browser("https://artex.test/function/tasks/detail?id=7&approval=9#event");
  updateQuery({ tab: "findings" });
  updateQuery({ tab: "report" });
  b.go(-1);
  assert.equal(readQuery(b.search, "tab", "sessions"), "findings");
  b.go(-1);
  assert.equal(readQuery(b.search, "tab", "sessions"), "sessions");
  b.go(1);
  assert.equal(readQuery(b.search, "tab", "sessions"), "findings");
  assert.equal(new URL(window.location.href).searchParams.get("id"), "7");
  assert.equal(new URL(window.location.href).searchParams.get("approval"), "9");
  assert.equal(new URL(window.location.href).hash, "#event");
});

test("repeated selection and reads do not create history entries", () => {
  const b = browser("https://artex.test/function/tasks?tab=archived");
  updateQuery({ tab: "archived" });
  readQuery(b.search, "tab", "current");
  assert.equal(b.entries.length, 1);
  assert.equal(b.notifications, 0);
});

test("a new selection after back drops only the forward branch", () => {
  const b = browser("https://artex.test/chat?c=1");
  updateQuery({ c: "2" });
  updateQuery({ c: "3" });
  b.go(-1);
  updateQuery({ c: "4" });
  assert.equal(b.entries.length, 3);
  assert.equal(readQuery(b.search, "c", ""), "4");
});

test("chat switches remove focus only from the new entry and preserve draft", () => {
  const b = browser("https://artex.test/chat?c=1&approval=99");
  updateQuery({ c: "2", approval: null });
  updateQuery({ c: "", approval: null });
  assert.equal(new URL(window.location.href).searchParams.get("c"), "");
  b.go(-1);
  assert.equal(readQuery(b.search, "c", ""), "2");
  b.go(-1);
  assert.equal(new URL(window.location.href).searchParams.get("approval"), "99");
});

test("restoring a preference replaces only the initial entry", () => {
  const b = browser("https://artex.test/function/findings");
  updateQuery({ view: "grouped" }, "replace");
  assert.equal(b.entries.length, 1);
  updateQuery({ view: "asset" });
  b.go(-1);
  assert.equal(readQuery(b.search, "view", "flat"), "grouped");
});

test("missing and invalid tabs fall back without a history write", () => {
  assert.equal(readQuery("?tab=unknown", "tab", "sessions", ["sessions", "findings"]), "sessions");
  assert.equal(readQuery("?id=1", "tab", "sessions"), "sessions");
});

test("finding return destinations are local and preserve the task context", () => {
  assert.equal(findingReturnHref(null), "/function/findings");
  assert.equal(findingReturnHref("7"), "/function/tasks/detail?id=7&tab=findings");
  assert.equal(findingReturnHref("x&tab=report"), "/function/tasks/detail?id=x%26tab%3Dreport&tab=findings");
});

test("sanitizeReturnPath passes a plain in-app path, query and hash included", () => {
  withOrigin();
  assert.equal(sanitizeReturnPath("/function/findings/detail?id=5"), "/function/findings/detail?id=5");
  assert.equal(sanitizeReturnPath("/function/tasks#row"), "/function/tasks#row");
  // Encoded form decodes to the same safe path.
  assert.equal(sanitizeReturnPath("%2Ffunction%2Ftasks"), "/function/tasks");
});

test("sanitizeReturnPath rejects every open-redirect vector and falls back", () => {
  withOrigin();
  for (const evil of [
    "//evil.com",
    "/\\evil.com",
    "https://evil.com",
    "http://evil.com/x",
    "//evil.com/%2e%2e",
    "javascript:alert(1)",
    "%252F%252Fevil.com", // double-encoded // — decodes to %2F%2F..., not a leading /
    " /x", // leading space is not "/"
    "",
    null,
    undefined,
  ]) {
    assert.equal(sanitizeReturnPath(evil), "/function/tasks", `vector: ${String(evil)}`);
  }
  // A caller-supplied fallback is honored.
  assert.equal(sanitizeReturnPath("//evil.com", "/safe"), "/safe");
});

test("sanitizeReturnPath never round-trips the auth pages", () => {
  withOrigin();
  assert.equal(sanitizeReturnPath("/login"), "/function/tasks");
  assert.equal(sanitizeReturnPath("/login?returnTo=/x"), "/function/tasks");
  assert.equal(sanitizeReturnPath("/setup"), "/function/tasks");
});

test("readReturnTo reads and validates the returnTo query param", () => {
  withOrigin();
  assert.equal(readReturnTo("?returnTo=%2Ffunction%2Ffindings"), "/function/findings");
  assert.equal(readReturnTo("?returnTo=%2F%2Fevil.com"), "/function/tasks");
  assert.equal(readReturnTo(""), "/function/tasks");
  assert.equal(readReturnTo("?other=1", "/home"), "/home");
});

test("loginHrefWithReturn remembers a real destination and skips auth pages", () => {
  withOrigin();
  assert.equal(
    loginHrefWithReturn("/function/tasks/detail?id=7"),
    "/login?returnTo=%2Ffunction%2Ftasks%2Fdetail%3Fid%3D7",
  );
  assert.equal(loginHrefWithReturn("/"), "/login");
  assert.equal(loginHrefWithReturn("/login"), "/login");
  assert.equal(loginHrefWithReturn("/setup?x=1"), "/login");
  // Reads window.location when no target is given.
  globalThis.window = { location: { origin: "https://artex.test", pathname: "/function/traffic", search: "?host=a" } };
  assert.equal(loginHrefWithReturn(), "/login?returnTo=%2Ffunction%2Ftraffic%3Fhost%3Da");
});
