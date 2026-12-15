package db

import (
	"testing"
	"time"
)

// UsageRate divides in-window token totals by the window length, counts cache
// tokens only in the cache-inclusive figure, and returns a dense series of
// `buckets` points ending at the current epoch-aligned bucket (idle buckets 0).
// The query sums the whole ledger (no profile filter), so other rows can only
// add to the totals: assert the series shape exactly and the headline figures
// as lower bounds against a distinctive batch this test inserts in-window.
func TestUsageRateWindowAndSeries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	profile := "t-rate-" + time.Now().Format("150405.000000")
	t.Cleanup(func() { d.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })

	// Three in-window calls: 30k I/O tokens and 20k cache tokens in all.
	rows := []LLMUsage{
		{InputTokens: 6_000, OutputTokens: 4_000, CacheRead: 3_000, CacheWrite: 1_000},
		{InputTokens: 5_000, OutputTokens: 5_000, CacheRead: 2_000, CacheWrite: 2_000},
		{InputTokens: 7_000, OutputTokens: 3_000, CacheRead: 1_000, CacheWrite: 1_000},
	}
	const (
		wantIO    = 30_000 // sum(input+output)
		wantCache = 10_000 // sum(cache_read+cache_write)
	)
	for _, r := range rows {
		r.ProfileName, r.Model, r.Status = profile, "m", "ok"
		if err := d.InsertLLMUsage(&r); err != nil {
			t.Fatal(err)
		}
	}

	const window, bucket, buckets = 60, 30, 20
	rate, err := d.UsageRate(window, bucket, buckets)
	if err != nil {
		t.Fatal(err)
	}

	if rate.WindowSec != window || rate.BucketSec != bucket {
		t.Fatalf("echo window/bucket = %d/%d, want %d/%d", rate.WindowSec, rate.BucketSec, window, bucket)
	}
	if rate.Calls < len(rows) {
		t.Fatalf("Calls=%d, want >= %d", rate.Calls, len(rows))
	}
	// Headline = in-window I/O tokens ÷ window; our batch alone forces a floor.
	if floor := float64(wantIO) / float64(window); rate.TokensPerS < floor {
		t.Fatalf("TokensPerS=%.2f, want >= %.2f", rate.TokensPerS, floor)
	}
	// Cache-inclusive figure counts the extra cache tokens on top.
	if floor := float64(wantIO+wantCache) / float64(window); rate.TokensPerSAll < floor {
		t.Fatalf("TokensPerSAll=%.2f, want >= %.2f", rate.TokensPerSAll, floor)
	}
	if rate.TokensPerSAll < rate.TokensPerS {
		t.Fatalf("TokensPerSAll=%.2f < TokensPerS=%.2f", rate.TokensPerSAll, rate.TokensPerS)
	}

	// Dense series: exactly `buckets` points, strictly ascending by bucketSec,
	// ending at the current epoch-aligned bucket.
	if len(rate.Series) != buckets {
		t.Fatalf("len(Series)=%d, want %d", len(rate.Series), buckets)
	}
	for i := 1; i < len(rate.Series); i++ {
		gap := rate.Series[i].T.Unix() - rate.Series[i-1].T.Unix()
		if gap != int64(bucket) {
			t.Fatalf("Series[%d]-[%d] gap = %ds, want %ds", i, i-1, gap, bucket)
		}
	}
	last := rate.Series[len(rate.Series)-1].T.Unix()
	nowBucket := (time.Now().Unix() / int64(bucket)) * int64(bucket)
	if last != nowBucket {
		t.Fatalf("last bucket ts=%d, want current epoch-aligned bucket %d", last, nowBucket)
	}
}
