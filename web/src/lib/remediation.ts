// Extracts the remediation guidance from a finding's detailed-report Markdown so the UI
// can surface it as a first-class element instead of leaving it buried in the full report.
//
// The agent writes every report with a dedicated remediation heading (in practice an
// "## Remediation" section), so this reads that section out by heading. It is deliberately
// dependency-free and pure, so it runs under `node --test` and in the browser alike.

// Heading text (after the leading #s) that marks the remediation section. Matched
// case-insensitively; "remediation" covers essentially all current reports, with the
// common synonyms accepted so a differently-worded report still surfaces its fix.
const REMEDIATION_HEADING = /(remediation|recommended\s+fix|fix\s+recommendation|recommendation|mitigation)/i;

// A Markdown ATX heading line, e.g. "## Remediation" → levels captured for comparison.
const HEADING_LINE = /^(#{1,6})\s+(.*\S)\s*$/;

/**
 * Returns the body of the finding's remediation section (Markdown, heading excluded), or
 * null when the report is empty or has no recognizable remediation section. The returned
 * text keeps any sub-headings and list structure so it renders the same as it does inline.
 */
export function extractRemediation(report: string | null | undefined): string | null {
  if (!report) return null;
  const lines = report.split("\n");

  let start = -1;
  let level = 0;
  for (let i = 0; i < lines.length; i++) {
    const m = HEADING_LINE.exec(lines[i]);
    if (m && REMEDIATION_HEADING.test(m[2])) {
      start = i;
      level = m[1].length;
      break;
    }
  }
  if (start === -1) return null;

  // Collect until the next heading at the same or a higher level (a deeper sub-heading
  // stays part of the section), or end of report.
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const m = HEADING_LINE.exec(lines[i]);
    if (m && m[1].length <= level) {
      end = i;
      break;
    }
  }

  const body = lines
    .slice(start + 1, end)
    .join("\n")
    .trim();
  return body.length > 0 ? body : null;
}
