package server

import (
	"log"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
)

// OperatingMode is the engine's cadence preset. It tunes two axes together:
// per-task active worker concurrency, and a jittered delay sampled before each
// dispatched intent (optionally with occasional longer "quiet windows"). It is
// DISTINCT from the egress noise_profile, which paces the HTTP requests ARTEX
// sends to targets; this paces the dispatch of agent actions by the worker pool.
//
// DEFAULT reproduces the historical behavior EXACTLY: concurrency equals the
// `workers` setting and no delay is added. The mode is read live each
// worker-loop iteration (see currentOperatingMode), so a change applies to
// already-running tasks with no restart.
type OperatingMode string

const (
	// ModeStealth runs a single worker with deliberately uneven gaps between
	// actions — a mix of tight script-like bursts, longer human-at-a-keyboard
	// pauses, and occasional quiet windows — to look less like an automated
	// scanner. See dispatchDelay.
	ModeStealth OperatingMode = "stealth"
	// ModeDefault is today's behavior: concurrency = `workers`, no added delay.
	ModeDefault OperatingMode = "default"
	// ModeAggressive doubles concurrency and adds no delay, for speed.
	ModeAggressive OperatingMode = "aggressive"
)

// Stealth-mode jitter bounds. Each dispatch picks one of three regimes so the
// cadence is deliberately uneven rather than a single recognizable distribution:
//
//   - script burst (the common case): a tight, uniform gap in
//     [stealthJitterMin, stealthJitterMax], like a tool firing calls back to back.
//   - human typing (probability stealthTypingChance): a longer, heavy-tailed gap
//     in [stealthTypingMin, stealthTypingMax] skewed toward the short end — a
//     person composing a command at the keyboard, mostly quick but sometimes
//     pausing to think.
//   - quiet window (probability stealthQuietChance): a long idle gap in
//     [stealthQuietMin, stealthQuietMax], like stepping away from the console.
//
// The longest possible wait (stealthQuietMax) stays well under db.IntentClaimTTL
// so a just-claimed intent cannot go stale before runIntent starts its claim
// heartbeat.
const (
	stealthJitterMin    = 500 * time.Millisecond
	stealthJitterMax    = 3 * time.Second
	stealthTypingChance = 0.35
	stealthTypingMin    = 1500 * time.Millisecond
	stealthTypingMax    = 12 * time.Second
	stealthQuietChance  = 0.05
	stealthQuietMin     = 10 * time.Second
	stealthQuietMax     = 30 * time.Second
)

// workerParkInterval is how long an over-provisioned worker sleeps before it
// re-checks the live desired concurrency. It bounds the latency to scale
// concurrency up or down after a mid-run mode change.
const workerParkInterval = time.Second

// parseOperatingMode normalizes a stored/entered value. An empty value is the
// default (so an unset setting means today's behavior); ok is false for any
// value that is not one of the three presets.
func parseOperatingMode(s string) (mode OperatingMode, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ModeStealth):
		return ModeStealth, true
	case string(ModeDefault), "":
		return ModeDefault, true
	case string(ModeAggressive):
		return ModeAggressive, true
	}
	return ModeDefault, false
}

// workerCount is the number of workers this mode wants active, given the base
// `workers` setting. Default returns base unchanged (exact historical concurrency);
// every mode keeps at least one worker, so worker index 0 never parks.
func (m OperatingMode) workerCount(base int) int {
	if base < 1 {
		base = 1
	}
	switch m {
	case ModeStealth:
		return 1
	case ModeAggressive:
		return base * 2
	default: // ModeDefault and any unknown value
		return base
	}
}

// maxModeWorkers is the largest worker count any mode can request for this base.
// The per-task pool is sized to it so switching to a hotter mode mid-run never
// needs more goroutines than were spawned.
func maxModeWorkers(base int) int {
	return max(
		ModeStealth.workerCount(base),
		ModeDefault.workerCount(base),
		ModeAggressive.workerCount(base),
		1,
	)
}

// skewedDuration returns a duration in [lo, hi] concentrated near lo with a long
// tail toward hi, modeling human timing: most gaps are short, a few are much
// longer. Squaring a uniform sample pulls the mass toward lo while still
// occasionally reaching hi.
func skewedDuration(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	f := rand.Float64()
	return lo + time.Duration(f*f*float64(hi-lo))
}

// dispatchDelay samples the delay to wait before dispatching one claimed intent.
// Default and aggressive return 0 (no delay); only stealth adds a wait. Stealth
// mixes three regimes per dispatch (script burst / human typing / quiet window)
// so the gaps between actions are deliberately inconsistent — see the const block.
func (m OperatingMode) dispatchDelay() time.Duration {
	if m != ModeStealth {
		return 0
	}
	switch r := rand.Float64(); {
	case r < stealthQuietChance:
		// Stepped away from the console: an occasional long idle gap.
		return stealthQuietMin + rand.N(stealthQuietMax-stealthQuietMin+1)
	case r < stealthQuietChance+stealthTypingChance:
		// A person typing at the keyboard: longer, heavy-tailed, short-skewed.
		return skewedDuration(stealthTypingMin, stealthTypingMax)
	default:
		// Script-like burst: tight, uniform gaps.
		return stealthJitterMin + rand.N(stealthJitterMax-stealthJitterMin+1)
	}
}

// activeOperatingMode is the live mode, published lock-free (mirrors the egress
// governor's atomic-pointer live swap). nil before setActiveOperatingMode runs,
// read as ModeDefault, so the engine is safe even before startup wiring.
var activeOperatingMode atomic.Pointer[OperatingMode]

// setActiveOperatingMode publishes mode as the live operating mode.
func setActiveOperatingMode(mode OperatingMode) {
	activeOperatingMode.Store(&mode)
	log.Printf("[cadence] operating mode active: %s", mode)
}

// currentOperatingMode is the live mode read by the worker loop each iteration.
func currentOperatingMode() OperatingMode {
	if p := activeOperatingMode.Load(); p != nil {
		return *p
	}
	return ModeDefault
}

// startupOperatingMode is the mode to apply at startup: the stored
// operating_mode setting when valid, else default (today's behavior).
func startupOperatingMode(pg *db.DB) OperatingMode {
	v, ok, err := pg.GetSetting(settingOperatingMode)
	if err != nil {
		log.Printf("[cadence] read %s setting: %v; using default", settingOperatingMode, err)
		return ModeDefault
	}
	if ok {
		if mode, valid := parseOperatingMode(v); valid {
			return mode
		}
		log.Printf("[cadence] stored %s=%q is not stealth, default or aggressive; using default", settingOperatingMode, v)
	}
	return ModeDefault
}
