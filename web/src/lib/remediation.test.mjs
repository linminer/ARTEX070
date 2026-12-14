import assert from "node:assert/strict";
import test from "node:test";

const { extractRemediation } = await import("./remediation.ts");

const REPORT = `## Overview

A bad thing.

## Impact

Harm.

## Remediation

1. **Revoke now.** Kill the token.
2. Rotate the keys.

### Verification of the fix

Re-run the probe; expect 401.

## References

- CWE-798`;

test("extractRemediation returns the remediation body without the heading", () => {
	const got = extractRemediation(REPORT);
	assert.ok(got);
	assert.ok(got.startsWith("1. **Revoke now.**"));
	// keeps a deeper sub-heading that belongs to the section
	assert.match(got, /### Verification of the fix/);
	// stops at the next same-or-higher-level heading
	assert.doesNotMatch(got, /CWE-798/);
	assert.doesNotMatch(got, /## References/);
});

test("extractRemediation handles the section being last in the report", () => {
	const got = extractRemediation("## Overview\n\nx\n\n## Remediation\n\nPatch it.\n");
	assert.equal(got, "Patch it.");
});

test("extractRemediation matches synonyms and is case-insensitive", () => {
	assert.equal(extractRemediation("# overview\n\nx\n\n# RECOMMENDED FIX\n\nDo the thing."), "Do the thing.");
	assert.equal(extractRemediation("## Mitigation\n\nBlock it."), "Block it.");
});

test("extractRemediation returns null when absent, empty, or nullish", () => {
	assert.equal(extractRemediation("## Overview\n\nNo fix section here."), null);
	assert.equal(extractRemediation("## Remediation\n\n   \n"), null);
	assert.equal(extractRemediation(""), null);
	assert.equal(extractRemediation(null), null);
	assert.equal(extractRemediation(undefined), null);
});

test("extractRemediation does not match an unrelated heading that merely contains 'fix'", () => {
	assert.equal(extractRemediation("## Fixtures used\n\nseed data"), null);
});
