package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const (
	// wafirKeyFilename is the ed25519 private key ARTEX signs WAFIR rules with. It
	// lives in config.KeyDir() beside jwt.key / secret.key and, like them, is kept
	// 0600, never overwritten, and unreadable to confined agent processes (see
	// LockDownKeyDir and isolationSpec in isolation_unix.go).
	wafirKeyFilename = "wafir_ed25519.key"
	// wafirKeyEnv overrides the on-disk key with a base64-encoded seed (32 bytes) or
	// full private key (64 bytes). Mirrors ARTEX_SECRET_KEY for secret.key.
	wafirKeyEnv = "ARTEX_WAFIR_SIGNING_KEY"
)

// loadOrCreateWAFIRKey resolves the WAFIR signing key with the same precedence as
// the secret key: env (wafirKeyEnv) → keyDir/wafir_ed25519.key → generate one and
// write it with O_EXCL 0600 (never overwriting an existing key). It returns the
// private key and the opaque publicKeyID a consumer uses to locate the matching
// public key — here the base64 of the public key itself, so a WAFIR rule carries
// everything needed to verify its own signature out of band.
func loadOrCreateWAFIRKey(keyDir string) (ed25519.PrivateKey, string, error) {
	if v := strings.TrimSpace(os.Getenv(wafirKeyEnv)); v != "" {
		priv, err := parseWAFIRKey(v)
		if err != nil {
			return nil, "", fmt.Errorf("%s %w", wafirKeyEnv, err)
		}
		return priv, wafirPublicKeyID(priv), nil
	}
	path := filepath.Join(keyDir, wafirKeyFilename)
	if data, err := os.ReadFile(path); err == nil {
		priv, err := parseWAFIRKey(string(data))
		if err != nil {
			return nil, "", fmt.Errorf("wafir signing key %s %w", path, err)
		}
		return priv, wafirPublicKeyID(priv), nil
	} else if !os.IsNotExist(err) {
		return nil, "", fmt.Errorf("read wafir signing key: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate wafir signing key: %w", err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create wafir key dir: %w", err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("chmod wafir key dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrite a key
	if err != nil {
		return nil, "", fmt.Errorf("write wafir signing key: %w", err)
	}
	seed := base64.StdEncoding.EncodeToString(priv.Seed())
	if _, err = f.WriteString(seed + "\n"); err == nil {
		err = f.Close()
	}
	if err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, "", fmt.Errorf("write wafir signing key: %w", err)
	}
	log.Printf("[wafir] new signing key written to %s", path)
	return priv, wafirPublicKeyID(priv), nil
}

// parseWAFIRKey accepts a base64-encoded ed25519 seed (32 bytes) or full private
// key (64 bytes), with or without surrounding whitespace / a trailing newline.
func parseWAFIRKey(s string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("must be base64-encoded: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("must decode to %d (seed) or %d (private key) bytes, got %d", ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// wafirPublicKeyID is the stable, self-contained key id stamped into every
// signature: the base64 of the public key. A consumer decodes it to get the exact
// verifying key, so no separate key distribution is required for Phase 1.
func wafirPublicKeyID(priv ed25519.PrivateKey) string {
	pub := priv.Public().(ed25519.PublicKey)
	return base64.StdEncoding.EncodeToString(pub)
}
