package db

import (
	"context"
	"fmt"
	"time"
)

// Reporting aggregates finding/fix activity for the executive Reporting page.
//
// Data provenance and honesty about limits:
//   - Discovered-over-time and the current snapshot come from the findings table
//     itself (created_at, status, severity) and are EXACT over all history.
//   - Resolved/fixed-over-time, backlog-over-time, MTTR and status-change activity
//     are derived from finding_status_events, which is FORWARD-ONLY: it begins at
//     the 0034 migration deploy. History before that is not reconstructable, so
//     these series are exact only from TrackingSince onward. The frontend labels
//     them accordingly.
//   - Retest-outcomes-over-time come from finding_retests.finished_at and are EXACT.
//
// Backlog-over-time is reconstructed correctly for any T >= first event by anchoring
// on the current open snapshot and walking the per-bucket open-state delta backward:
//
//	backlog(T) = backlog(now) - sum(openDelta for events in (T, now])
//
// openDelta per event = isOpen(to_status) - isOpen(from_status), where isOpen counts
// pending/in_progress/confirmed as open and everything else (incl. NULL) as not open.
// Because every status transition after deploy funnels through SetFindingStatusTx and
// is logged, this sum is complete over the forward window, making the anchored
// reconstruction exact even for findings that predate tracking.

// openFindingStatuses is the set treated as "active backlog": still-reproducing work
// that has not been remediated. fixed and resolved both count as out of the backlog.
var openFindingStatuses = []string{FindingPending, FindingInProgress, FindingConfirmed}

// reportingSeverities is the fixed severity ordering used for every severity-grouped
// series, plus an "unknown" bucket for findings with an empty/unrecognized severity.
var reportingSeverities = []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, "unknown"}

// TimeBucket is one point in a per-bucket time series keyed by the bucket start.
type TimeBucket struct {
	Bucket time.Time `json:"bucket"`
}

// SeverityCounts holds a count per severity (critical/high/medium/low/unknown).
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

func (s *SeverityCounts) add(sev string, n int) {
	switch sev {
	case SeverityCritical:
		s.Critical += n
	case SeverityHigh:
		s.High += n
	case SeverityMedium:
		s.Medium += n
	case SeverityLow:
		s.Low += n
	default:
		s.Unknown += n
	}
}

// Total returns the sum across severities.
func (s SeverityCounts) Total() int { return s.Critical + s.High + s.Medium + s.Low + s.Unknown }

// SeverityBucket is a per-bucket row with counts split by severity.
type SeverityBucket struct {
	Bucket time.Time `json:"bucket"`
	SeverityCounts
}

// ResolutionBucket counts remediation outcomes recorded in a bucket.
type ResolutionBucket struct {
	Bucket   time.Time `json:"bucket"`
	Resolved int       `json:"resolved"`
	Fixed    int       `json:"fixed"`
}

// MTTRBucket is the mean time-to-resolution (hours) for findings first marked
// resolved within the bucket. Count is how many resolutions fed the average.
type MTTRBucket struct {
	Bucket    time.Time `json:"bucket"`
	MeanHours float64   `json:"mean_hours"`
	Count     int       `json:"count"`
}

// RetestBucket counts manual-retest verdicts recorded (finished) in a bucket.
type RetestBucket struct {
	Bucket       time.Time `json:"bucket"`
	Reproduced   int       `json:"reproduced"`
	Fixed        int       `json:"fixed"`
	Inconclusive int       `json:"inconclusive"`
}

// ReportingOverview is the complete payload for the Reporting page.
type ReportingOverview struct {
	RangeStart time.Time `json:"range_start"`
	RangeEnd   time.Time `json:"range_end"`
	Bucket     string    `json:"bucket"` // "day" | "week" | "month"

	// TrackingSince is the timestamp of the earliest status event; series derived
	// from the event log are only meaningful on or after it. Zero if no events yet.
	TrackingSince *time.Time `json:"tracking_since,omitempty"`

	// Current snapshot (exact, all-history).
	TotalFindings      int            `json:"total_findings"`
	OpenFindings       int            `json:"open_findings"`      // pending+in_progress+confirmed
	FixedFindings      int            `json:"fixed_findings"`     // fixed
	ResolvedFindings   int            `json:"resolved_findings"`  // resolved
	StatusDistribution map[string]int `json:"status_distribution"`
	OpenBySeverity     SeverityCounts `json:"open_by_severity"`

	// Window KPIs.
	DiscoveredInRange int      `json:"discovered_in_range"`
	ResolvedInRange   int      `json:"resolved_in_range"`
	FixedInRange      int      `json:"fixed_in_range"`
	MTTRHours         *float64 `json:"mttr_hours,omitempty"` // mean create->resolved over the window; nil if none

	// Time series (one entry per bucket across the full range; empty buckets are zero).
	Discovered  []SeverityBucket   `json:"discovered"`   // by created_at (exact)
	Resolutions []ResolutionBucket `json:"resolutions"`  // resolved/fixed transitions (forward-only)
	Backlog     []SeverityBucket   `json:"backlog"`      // open backlog at bucket end (forward-only)
	MTTRTrend   []MTTRBucket       `json:"mttr_trend"`   // forward-only
	Retests     []RetestBucket     `json:"retests"`      // by finished_at (exact)
}

// bucketTruncField maps a bucket granularity to a date_trunc field name.
func bucketTruncField(bucket string) string {
	switch bucket {
	case "day", "week", "month":
		return bucket
	default:
		return "week"
	}
}

// normalizeBucketStart aligns t to the start of its bucket, matching Postgres date_trunc.
// Weeks are ISO (Monday start) in UTC, to line up with date_trunc('week', ...).
func normalizeBucketStart(t time.Time, bucket string) time.Time {
	t = t.UTC()
	switch bucket {
	case "day":
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	case "month":
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	default: // week (Monday)
		d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		// Go: Sunday=0..Saturday=6. ISO week starts Monday.
		wd := (int(d.Weekday()) + 6) % 7 // Monday=0..Sunday=6
		return d.AddDate(0, 0, -wd)
	}
}

// nextBucket returns the start of the bucket after t.
func nextBucket(t time.Time, bucket string) time.Time {
	switch bucket {
	case "day":
		return t.AddDate(0, 0, 1)
	case "month":
		return t.AddDate(0, 1, 0)
	default:
		return t.AddDate(0, 0, 7)
	}
}

// bucketStarts enumerates every bucket start from range start to end (inclusive of
// the bucket containing end), so series have no gaps.
func bucketStarts(start, end time.Time, bucket string) []time.Time {
	var out []time.Time
	cur := normalizeBucketStart(start, bucket)
	endB := normalizeBucketStart(end, bucket)
	for !cur.After(endB) {
		out = append(out, cur)
		cur = nextBucket(cur, bucket)
	}
	return out
}

// ReportingOverview computes the full Reporting payload for the window [start, end].
// bucket is "day"|"week"|"month" (invalid falls back to "week").
func (d *DB) ReportingOverview(ctx context.Context, start, end time.Time, bucket string) (*ReportingOverview, error) {
	bucket = bucketTruncField(bucket)
	start = start.UTC()
	end = end.UTC()
	if end.Before(start) {
		start, end = end, start
	}
	trunc := bucket // validated above; safe to interpolate into date_trunc literal

	ov := &ReportingOverview{
		RangeStart:         start,
		RangeEnd:           end,
		Bucket:             bucket,
		StatusDistribution: map[string]int{},
	}

	// --- Current snapshot (exact, all-history) ---
	snapRows, err := d.QueryContext(ctx, `SELECT COALESCE(NULLIF(status,''),'pending') AS status,
		       COALESCE(NULLIF(severity,''),'unknown') AS severity, count(*)
		FROM findings GROUP BY 1,2`)
	if err != nil {
		return nil, fmt.Errorf("reporting snapshot: %w", err)
	}
	openSet := map[string]bool{}
	for _, s := range openFindingStatuses {
		openSet[s] = true
	}
	for snapRows.Next() {
		var status, sev string
		var n int
		if err := snapRows.Scan(&status, &sev, &n); err != nil {
			snapRows.Close()
			return nil, err
		}
		ov.TotalFindings += n
		ov.StatusDistribution[status] += n
		switch {
		case openSet[status]:
			ov.OpenFindings += n
			ov.OpenBySeverity.add(sev, n)
		case status == FindingFixed:
			ov.FixedFindings += n
		case status == FindingResolved:
			ov.ResolvedFindings += n
		}
	}
	if err := snapRows.Err(); err != nil {
		snapRows.Close()
		return nil, err
	}
	snapRows.Close()

	// --- TrackingSince: earliest status event ---
	var since *time.Time
	var sinceNT struct{ t time.Time }
	var hasSince bool
	if err := d.QueryRowContext(ctx, `SELECT min(changed_at) IS NOT NULL, COALESCE(min(changed_at), now()) FROM finding_status_events`).
		Scan(&hasSince, &sinceNT.t); err != nil {
		return nil, fmt.Errorf("reporting tracking-since: %w", err)
	}
	if hasSince {
		t := sinceNT.t.UTC()
		since = &t
		ov.TrackingSince = since
	}

	// --- Discovered over time by severity (exact) ---
	discRows, err := d.QueryContext(ctx, `SELECT date_trunc('`+trunc+`', created_at) AS b,
		       COALESCE(NULLIF(severity,''),'unknown') AS severity, count(*)
		FROM findings
		WHERE created_at >= $1 AND created_at < $2
		GROUP BY 1,2`, start, end)
	if err != nil {
		return nil, fmt.Errorf("reporting discovered: %w", err)
	}
	discMap := map[time.Time]*SeverityCounts{}
	for discRows.Next() {
		var b time.Time
		var sev string
		var n int
		if err := discRows.Scan(&b, &sev, &n); err != nil {
			discRows.Close()
			return nil, err
		}
		b = b.UTC()
		if discMap[b] == nil {
			discMap[b] = &SeverityCounts{}
		}
		discMap[b].add(sev, n)
		ov.DiscoveredInRange += n
	}
	if err := discRows.Err(); err != nil {
		discRows.Close()
		return nil, err
	}
	discRows.Close()

	// --- Resolutions (resolved/fixed transitions) over time (forward-only) ---
	resRows, err := d.QueryContext(ctx, `SELECT date_trunc('`+trunc+`', changed_at) AS b, to_status, count(*)
		FROM finding_status_events
		WHERE changed_at >= $1 AND changed_at < $2 AND to_status IN ($3,$4)
		GROUP BY 1,2`, start, end, FindingResolved, FindingFixed)
	if err != nil {
		return nil, fmt.Errorf("reporting resolutions: %w", err)
	}
	resMap := map[time.Time]*ResolutionBucket{}
	for resRows.Next() {
		var b time.Time
		var to string
		var n int
		if err := resRows.Scan(&b, &to, &n); err != nil {
			resRows.Close()
			return nil, err
		}
		b = b.UTC()
		if resMap[b] == nil {
			resMap[b] = &ResolutionBucket{Bucket: b}
		}
		if to == FindingResolved {
			resMap[b].Resolved += n
			ov.ResolvedInRange += n
		} else {
			resMap[b].Fixed += n
			ov.FixedInRange += n
		}
	}
	if err := resRows.Err(); err != nil {
		resRows.Close()
		return nil, err
	}
	resRows.Close()

	// --- Per-bucket open-state delta by severity, over the whole forward window up to end,
	// used to reconstruct backlog. We need deltas from start..end for the in-range walk. ---
	deltaRows, err := d.QueryContext(ctx, `SELECT date_trunc('`+trunc+`', e.changed_at) AS b,
		       COALESCE(NULLIF(f.severity,''),'unknown') AS severity,
		       SUM( (CASE WHEN e.to_status IN ('pending','in_progress','confirmed') THEN 1 ELSE 0 END)
		          - (CASE WHEN e.from_status IN ('pending','in_progress','confirmed') THEN 1 ELSE 0 END) ) AS delta
		FROM finding_status_events e JOIN findings f ON f.id = e.finding_id
		WHERE e.changed_at >= $1 AND e.changed_at < $2
		GROUP BY 1,2`, start, end)
	if err != nil {
		return nil, fmt.Errorf("reporting backlog deltas: %w", err)
	}
	deltaMap := map[time.Time]*SeverityCounts{}
	for deltaRows.Next() {
		var b time.Time
		var sev string
		var delta int
		if err := deltaRows.Scan(&b, &sev, &delta); err != nil {
			deltaRows.Close()
			return nil, err
		}
		b = b.UTC()
		if deltaMap[b] == nil {
			deltaMap[b] = &SeverityCounts{}
		}
		deltaMap[b].add(sev, delta)
	}
	if err := deltaRows.Err(); err != nil {
		deltaRows.Close()
		return nil, err
	}
	deltaRows.Close()

	// --- Deltas strictly AFTER end, to bring the current open snapshot back to end-of-range. ---
	afterEnd := &SeverityCounts{}
	aeRows, err := d.QueryContext(ctx, `SELECT COALESCE(NULLIF(f.severity,''),'unknown') AS severity,
		       SUM( (CASE WHEN e.to_status IN ('pending','in_progress','confirmed') THEN 1 ELSE 0 END)
		          - (CASE WHEN e.from_status IN ('pending','in_progress','confirmed') THEN 1 ELSE 0 END) ) AS delta
		FROM finding_status_events e JOIN findings f ON f.id = e.finding_id
		WHERE e.changed_at >= $1
		GROUP BY 1`, end)
	if err != nil {
		return nil, fmt.Errorf("reporting backlog after-end: %w", err)
	}
	for aeRows.Next() {
		var sev string
		var delta int
		if err := aeRows.Scan(&sev, &delta); err != nil {
			aeRows.Close()
			return nil, err
		}
		afterEnd.add(sev, delta)
	}
	if err := aeRows.Err(); err != nil {
		aeRows.Close()
		return nil, err
	}
	aeRows.Close()

	// --- MTTR trend: first transition to resolved per finding, create->resolved hours ---
	mttrRows, err := d.QueryContext(ctx, `SELECT date_trunc('`+trunc+`', r.changed_at) AS b,
		       avg(EXTRACT(EPOCH FROM (r.changed_at - f.created_at)))/3600.0 AS mean_hours, count(*)
		FROM (SELECT finding_id, min(changed_at) AS changed_at
		      FROM finding_status_events WHERE to_status=$1 GROUP BY finding_id) r
		JOIN findings f ON f.id = r.finding_id
		WHERE r.changed_at >= $2 AND r.changed_at < $3
		GROUP BY 1`, FindingResolved, start, end)
	if err != nil {
		return nil, fmt.Errorf("reporting mttr: %w", err)
	}
	mttrMap := map[time.Time]*MTTRBucket{}
	var mttrWeightedSum float64
	var mttrWeight int
	for mttrRows.Next() {
		var b time.Time
		var mean float64
		var cnt int
		if err := mttrRows.Scan(&b, &mean, &cnt); err != nil {
			mttrRows.Close()
			return nil, err
		}
		b = b.UTC()
		mttrMap[b] = &MTTRBucket{Bucket: b, MeanHours: mean, Count: cnt}
		mttrWeightedSum += mean * float64(cnt)
		mttrWeight += cnt
	}
	if err := mttrRows.Err(); err != nil {
		mttrRows.Close()
		return nil, err
	}
	mttrRows.Close()
	if mttrWeight > 0 {
		m := mttrWeightedSum / float64(mttrWeight)
		ov.MTTRHours = &m
	}

	// --- Retest outcomes over time (exact) ---
	rtRows, err := d.QueryContext(ctx, `SELECT date_trunc('`+trunc+`', finished_at) AS b, verdict, count(*)
		FROM finding_retests
		WHERE finished_at IS NOT NULL AND finished_at >= $1 AND finished_at < $2 AND verdict <> ''
		GROUP BY 1,2`, start, end)
	if err != nil {
		return nil, fmt.Errorf("reporting retests: %w", err)
	}
	rtMap := map[time.Time]*RetestBucket{}
	for rtRows.Next() {
		var b time.Time
		var verdict string
		var n int
		if err := rtRows.Scan(&b, &verdict, &n); err != nil {
			rtRows.Close()
			return nil, err
		}
		b = b.UTC()
		if rtMap[b] == nil {
			rtMap[b] = &RetestBucket{Bucket: b}
		}
		switch verdict {
		case "reproduced":
			rtMap[b].Reproduced += n
		case "fixed":
			rtMap[b].Fixed += n
		case "inconclusive":
			rtMap[b].Inconclusive += n
		}
	}
	if err := rtRows.Err(); err != nil {
		rtRows.Close()
		return nil, err
	}
	rtRows.Close()

	// --- Assemble dense series across every bucket in the range ---
	buckets := bucketStarts(start, end, bucket)

	// Backlog reconstruction: open-at-end-of-range = open_now - afterEnd deltas.
	// Then walk backward bucket by bucket subtracting each bucket's delta to get
	// open-at-start-of-each-bucket; present open-at-END of each bucket.
	endOpen := SeverityCounts{
		Critical: ov.OpenBySeverity.Critical - afterEnd.Critical,
		High:     ov.OpenBySeverity.High - afterEnd.High,
		Medium:   ov.OpenBySeverity.Medium - afterEnd.Medium,
		Low:      ov.OpenBySeverity.Low - afterEnd.Low,
		Unknown:  ov.OpenBySeverity.Unknown - afterEnd.Unknown,
	}
	// backlogEnd[i] = open backlog at the end of buckets[i]. The last bucket's end
	// is end-of-range, so backlogEnd[last] = endOpen. Walking backward: the backlog
	// at the end of bucket i-1 equals backlog at end of bucket i minus bucket i's delta.
	backlogEnd := make([]SeverityCounts, len(buckets))
	if len(buckets) > 0 {
		backlogEnd[len(buckets)-1] = endOpen
		for i := len(buckets) - 1; i > 0; i-- {
			d := deltaMap[buckets[i]]
			prev := backlogEnd[i]
			if d != nil {
				prev.Critical -= d.Critical
				prev.High -= d.High
				prev.Medium -= d.Medium
				prev.Low -= d.Low
				prev.Unknown -= d.Unknown
			}
			backlogEnd[i-1] = prev
		}
	}

	ov.Discovered = make([]SeverityBucket, 0, len(buckets))
	ov.Resolutions = make([]ResolutionBucket, 0, len(buckets))
	ov.Backlog = make([]SeverityBucket, 0, len(buckets))
	ov.MTTRTrend = make([]MTTRBucket, 0, len(buckets))
	ov.Retests = make([]RetestBucket, 0, len(buckets))
	for i, b := range buckets {
		sb := SeverityBucket{Bucket: b}
		if c := discMap[b]; c != nil {
			sb.SeverityCounts = *c
		}
		ov.Discovered = append(ov.Discovered, sb)

		if r := resMap[b]; r != nil {
			ov.Resolutions = append(ov.Resolutions, *r)
		} else {
			ov.Resolutions = append(ov.Resolutions, ResolutionBucket{Bucket: b})
		}

		bl := SeverityBucket{Bucket: b, SeverityCounts: backlogEnd[i]}
		// Guard against tiny negatives from pre-tracking findings closed without a
		// recorded open->closed pair; clamp at zero so the chart never dips below 0.
		bl.Critical = max0(bl.Critical)
		bl.High = max0(bl.High)
		bl.Medium = max0(bl.Medium)
		bl.Low = max0(bl.Low)
		bl.Unknown = max0(bl.Unknown)
		ov.Backlog = append(ov.Backlog, bl)

		if m := mttrMap[b]; m != nil {
			ov.MTTRTrend = append(ov.MTTRTrend, *m)
		} else {
			ov.MTTRTrend = append(ov.MTTRTrend, MTTRBucket{Bucket: b})
		}

		if rt := rtMap[b]; rt != nil {
			ov.Retests = append(ov.Retests, *rt)
		} else {
			ov.Retests = append(ov.Retests, RetestBucket{Bucket: b})
		}
	}

	return ov, nil
}

func max0(n int) int {
	if n < 0 {
		return 0
	}
	return n
}
