package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// BundleSchema identifies multi-signature bundles written by agent-catalog.
	BundleSchema = "agent-catalog.signatures/v1"
	// BundleSuffix is appended to a file path to form the default bundle path.
	BundleSuffix = ".sig.json"
)

// BundleEntry is one signature inside a bundle. Every entry signs the raw
// bytes of the bundle's target file with Ed25519 and records the key ID,
// signing time, file basename, SHA-256 digest and base64 signature.
type BundleEntry struct {
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at,omitempty"`
	File      string `json:"file,omitempty"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// SignatureBundle is a deterministic multi-signature sidecar
// (<file>.sig.json, schema agent-catalog.signatures/v1). Signatures are sorted
// by key ID; each key ID appears at most once.
type SignatureBundle struct {
	Schema     string        `json:"schema"`
	Algorithm  string        `json:"algorithm"`
	File       string        `json:"file,omitempty"`
	SHA256     string        `json:"sha256"`
	Signatures []BundleEntry `json:"signatures"`
}

// ThresholdResult is the outcome of verifying a signature (single sidecar or
// bundle) against a set of public keys with an M-of-N threshold.
type ThresholdResult struct {
	Schema         string        `json:"schema"`
	File           string        `json:"file,omitempty"`
	SHA256         string        `json:"sha256"`
	Algorithm      string        `json:"algorithm"`
	SignedAt       string        `json:"signed_at,omitempty"`
	KeyID          string        `json:"key_id,omitempty"`
	Threshold      int           `json:"threshold"`
	Required       int           `json:"required"`
	KeysSupplied   int           `json:"keys_supplied"`
	VerifiedKeyIDs []string      `json:"verified_key_ids"`
	Signatures     []BundleEntry `json:"signatures,omitempty"`
}

// BundlePath returns the default signature bundle path (<file>.sig.json).
func BundlePath(path string) string { return path + BundleSuffix }

// decodeSig decodes a base64 Ed25519 signature.
func decodeSig(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	return raw, nil
}

// SignFileBundle signs the raw bytes of path with every private key in
// privPaths and writes a signature bundle (default <path>.sig.json). At least
// one key is required; duplicate keys (same key ID) are collapsed, keeping the
// first. The write is atomic (temp file + rename) and nothing is written if
// any key cannot be loaded.
func SignFileBundle(path string, privPaths []string, bundlePath string, now time.Time) (SignatureBundle, error) {
	if len(privPaths) == 0 {
		return SignatureBundle{}, fmt.Errorf("at least one private key is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SignatureBundle{}, err
	}
	if strings.TrimSpace(bundlePath) == "" {
		bundlePath = BundlePath(path)
	}
	b := SignatureBundle{
		Schema:    BundleSchema,
		Algorithm: Algorithm,
		File:      filepath.Base(path),
		SHA256:    HashBytes(data),
	}
	seen := map[string]bool{}
	for _, kp := range privPaths {
		if strings.TrimSpace(kp) == "" {
			return SignatureBundle{}, fmt.Errorf("empty private key path")
		}
		sig, err := SignBytes(filepath.Base(path), data, kp, now)
		if err != nil {
			return SignatureBundle{}, err
		}
		if seen[sig.KeyID] {
			continue
		}
		seen[sig.KeyID] = true
		b.Signatures = append(b.Signatures, BundleEntry{
			KeyID: sig.KeyID, SignedAt: sig.SignedAt, File: sig.File, SHA256: sig.SHA256, Signature: sig.Signature,
		})
	}
	sortBundle(&b)
	if err := WriteBundle(b, bundlePath); err != nil {
		return SignatureBundle{}, err
	}
	return b, nil
}

// WriteBundle writes a signature bundle as deterministic indented JSON.
func WriteBundle(b SignatureBundle, path string) error {
	sortBundle(&b)
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(out, '\n'), 0o644)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sortBundle(b *SignatureBundle) {
	sort.SliceStable(b.Signatures, func(i, j int) bool { return b.Signatures[i].KeyID < b.Signatures[j].KeyID })
}

// ReadBundle parses a signature bundle strictly (unknown fields rejected).
func ReadBundle(raw []byte) (SignatureBundle, error) {
	var b SignatureBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return SignatureBundle{}, fmt.Errorf("parse signature bundle: %w", err)
	}
	if b.Schema != BundleSchema {
		return SignatureBundle{}, fmt.Errorf("unsupported signature bundle schema %q (want %s)", b.Schema, BundleSchema)
	}
	if b.Algorithm != Algorithm {
		return SignatureBundle{}, fmt.Errorf("unsupported signature bundle algorithm %q", b.Algorithm)
	}
	if len(b.Signatures) == 0 {
		return SignatureBundle{}, fmt.Errorf("signature bundle has no signatures")
	}
	for i, s := range b.Signatures {
		if s.KeyID == "" || s.Signature == "" {
			return SignatureBundle{}, fmt.Errorf("signature bundle entry %d is missing key_id or signature", i)
		}
		if s.SHA256 != "" && !strings.EqualFold(s.SHA256, b.SHA256) {
			return SignatureBundle{}, fmt.Errorf("signature bundle entry %s sha256 does not match bundle digest", s.KeyID)
		}
	}
	return b, nil
}

// verifyEntry checks one bundle entry against data and a public key. It
// returns nil only when the key ID matches and the Ed25519 signature over the
// raw file bytes verifies.
func verifyEntry(data []byte, pub ed25519.PublicKey, e BundleEntry) error {
	digest := HashBytes(data)
	if !strings.EqualFold(e.SHA256, digest) {
		return fmt.Errorf("file sha256 does not match signed digest (file changed after signing)")
	}
	keyID := KeyID(pub)
	if e.KeyID != keyID {
		return fmt.Errorf("signature key id %q does not match public key %q", e.KeyID, keyID)
	}
	raw, err := decodeSig(e.Signature)
	if err != nil {
		return err
	}
	if len(raw) != ed25519.SignatureSize || !ed25519.Verify(pub, data, raw) {
		return fmt.Errorf("ed25519 signature verification failed")
	}
	return nil
}

// VerifyBundleBytes verifies a bundle against raw file data, a set of public
// keys and a threshold. threshold 0 means "all supplied keys". Distinct
// signatures that verify over the current file bytes are counted; duplicate
// keys are counted once. It fails closed when fewer than the required number
// of signatures verify.
func VerifyBundleBytes(data, rawBundle []byte, pubs []ed25519.PublicKey, threshold int) (ThresholdResult, error) {
	b, err := ReadBundle(rawBundle)
	if err != nil {
		return ThresholdResult{}, err
	}
	keys, err := normalizeKeys(pubs, threshold)
	if err != nil {
		return ThresholdResult{}, err
	}
	digest := HashBytes(data)
	if !strings.EqualFold(b.SHA256, digest) {
		return ThresholdResult{}, fmt.Errorf("file sha256 does not match signed digest (file changed after signing)")
	}
	byKey := map[string]BundleEntry{}
	for _, e := range b.Signatures {
		if _, dup := byKey[e.KeyID]; dup {
			return ThresholdResult{}, fmt.Errorf("signature bundle lists key %s more than once", e.KeyID)
		}
		byKey[e.KeyID] = e
	}
	res := ThresholdResult{
		Schema: BundleSchema, File: b.File, SHA256: digest, Algorithm: b.Algorithm,
		Threshold: keys.threshold, Required: keys.threshold, KeysSupplied: len(keys.keys),
		VerifiedKeyIDs: []string{}, Signatures: b.Signatures,
	}
	matched := 0
	var firstErr error
	for _, pub := range keys.keys {
		kid := KeyID(pub)
		e, ok := byKey[kid]
		if !ok {
			continue
		}
		if err := verifyEntry(data, pub, e); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("key %s: %w", kid, err)
			}
			continue
		}
		matched++
		res.VerifiedKeyIDs = append(res.VerifiedKeyIDs, kid)
	}
	sort.Strings(res.VerifiedKeyIDs)
	if matched < keys.threshold {
		msg := fmt.Sprintf("insufficient valid signatures: %d of %d required (threshold %d-of-%d, %d key(s) supplied)", matched, keys.threshold, keys.threshold, len(keys.keys), len(keys.keys))
		if firstErr != nil {
			msg += ": " + firstErr.Error()
		}
		return res, errors.New(msg)
	}
	if len(res.VerifiedKeyIDs) > 0 {
		res.KeyID = res.VerifiedKeyIDs[0]
		// SignedAt is the earliest valid signing time for deterministic output.
		for _, e := range b.Signatures {
			if e.KeyID == res.VerifiedKeyIDs[0] {
				res.SignedAt = e.SignedAt
			}
		}
	}
	return res, nil
}

type keySet struct {
	keys      []ed25519.PublicKey
	threshold int
}

// normalizeKeys deduplicates public keys by key ID and resolves the default
// threshold (0 => all keys). The threshold must be between 1 and len(keys).
func normalizeKeys(pubs []ed25519.PublicKey, threshold int) (keySet, error) {
	seen := map[string]bool{}
	var keys []ed25519.PublicKey
	for _, p := range pubs {
		if len(p) != ed25519.PublicKeySize {
			return keySet{}, fmt.Errorf("invalid Ed25519 public key length %d", len(p))
		}
		id := KeyID(p)
		if seen[id] {
			continue
		}
		seen[id] = true
		keys = append(keys, p)
	}
	if len(keys) == 0 {
		return keySet{}, fmt.Errorf("at least one public key is required")
	}
	if threshold == 0 {
		threshold = len(keys)
	}
	if threshold < 1 || threshold > len(keys) {
		return keySet{}, fmt.Errorf("invalid threshold %d: must be between 1 and the number of distinct public keys (%d)", threshold, len(keys))
	}
	return keySet{keys: keys, threshold: threshold}, nil
}

// VerifyThresholdFile verifies path against a detached sidecar with a set of
// public key paths and an M-of-N threshold (0 => all supplied keys). When
// sigPath is empty the default sidecar is chosen: <path>.sig.json when it
// exists (signature bundle), otherwise <path>.sig (single signature, backward
// compatible). A single-signature sidecar can only satisfy a threshold of 1.
// Single sidecars may use any schema understood by VerifyBytes (agent-catalog
// and the sibling source artifact schemas).
func VerifyThresholdFile(path string, pubPaths []string, sigPath string, threshold int) (ThresholdResult, error) {
	if len(pubPaths) == 0 {
		return ThresholdResult{}, fmt.Errorf("at least one public key path is required")
	}
	var pubs []ed25519.PublicKey
	for _, p := range pubPaths {
		if strings.TrimSpace(p) == "" {
			return ThresholdResult{}, fmt.Errorf("empty public key path")
		}
		pub, err := LoadPublicKey(p)
		if err != nil {
			return ThresholdResult{}, err
		}
		pubs = append(pubs, pub)
	}
	keys, err := normalizeKeys(pubs, threshold)
	if err != nil {
		return ThresholdResult{}, err
	}
	explicit := strings.TrimSpace(sigPath) != ""
	if !explicit {
		if _, err := os.Stat(BundlePath(path)); err == nil {
			sigPath = BundlePath(path)
		} else {
			sigPath = SignaturePath(path)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ThresholdResult{}, err
	}
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		return ThresholdResult{}, fmt.Errorf("read signature: %w", err)
	}
	isBundle := strings.HasSuffix(sigPath, BundleSuffix)
	if !isBundle && !explicit {
		isBundle = false
	}
	if isBundle {
		return VerifyBundleBytes(data, rawSig, keys.keys, keys.threshold)
	}
	// Single-signature sidecar: try each supplied key; the sidecar itself
	// identifies its key, so at most one supplied key can verify it.
	var firstErr error
	for _, pub := range keys.keys {
		sig, err := VerifyBytes(data, pub, rawSig)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if keys.threshold > 1 {
			return ThresholdResult{}, fmt.Errorf("insufficient valid signatures: single signature sidecar provides 1 of %d required (threshold %d-of-%d); use a %s bundle for multi-signature policies", keys.threshold, keys.threshold, len(keys.keys), BundleSuffix)
		}
		return ThresholdResult{
			Schema: sig.Schema, File: sig.File, SHA256: sig.SHA256, Algorithm: sig.Algorithm, SignedAt: sig.SignedAt,
			KeyID: sig.KeyID, Threshold: 1, Required: 1, KeysSupplied: len(keys.keys), VerifiedKeyIDs: []string{sig.KeyID},
		}, nil
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no public key supplied verifies the signature")
	}
	return ThresholdResult{}, firstErr
}

// VerifySourceFileThreshold verifies an imported source artifact with one or
// more public keys and a threshold (0 => all keys). Sidecar discovery:
// <path>.sig.json bundle when present, else <path>.sig. When no sidecar exists
// it returns (nil, false, nil) unless require is true, in which case it fails.
func VerifySourceFileThreshold(path string, pubPaths []string, threshold int, require bool) (*ThresholdResult, bool, error) {
	bundlePath := BundlePath(path)
	sigPath := SignaturePath(path)
	if _, err := os.Stat(bundlePath); err == nil {
		res, err := VerifyThresholdFile(path, pubPaths, bundlePath, threshold)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", bundlePath, err)
		}
		return &res, true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if _, err := os.Stat(sigPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if require {
				return nil, false, fmt.Errorf("missing signature %s (--require-signature)", sigPath)
			}
			return nil, false, nil
		}
		return nil, false, err
	}
	res, err := VerifyThresholdFile(path, pubPaths, sigPath, threshold)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", sigPath, err)
	}
	return &res, true, nil
}

// RotateFile re-signs the existing sidecar of path after verifying it with the
// old private key. It refuses (without writing anything) when the old key does
// not verify the existing signature, when old and new keys are the same, or
// when no sidecar exists. The new bundle (<path>.sig.json) contains the fresh
// signature from newPrivPath plus any other signatures from the previous
// bundle that still verify against the file and are not from the old key. A
// previous single-signature <path>.sig sidecar is removed after the bundle is
// written. It returns the new bundle and the key IDs carried over.
func RotateFile(path, oldPrivPath, newPrivPath string, now time.Time) (SignatureBundle, error) {
	if strings.TrimSpace(oldPrivPath) == "" || strings.TrimSpace(newPrivPath) == "" {
		return SignatureBundle{}, fmt.Errorf("both --old-key and --new-key are required")
	}
	oldPriv, err := LoadPrivateKey(oldPrivPath)
	if err != nil {
		return SignatureBundle{}, fmt.Errorf("old key: %w", err)
	}
	newPriv, err := LoadPrivateKey(newPrivPath)
	if err != nil {
		return SignatureBundle{}, fmt.Errorf("new key: %w", err)
	}
	oldID := KeyID(oldPriv.Public().(ed25519.PublicKey))
	newID := KeyID(newPriv.Public().(ed25519.PublicKey))
	if oldID == newID {
		return SignatureBundle{}, fmt.Errorf("old key and new key are the same key (%s)", oldID)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SignatureBundle{}, err
	}
	digest := HashBytes(data)
	bundlePath := BundlePath(path)
	singlePath := SignaturePath(path)
	_, bundleErr := os.Stat(bundlePath)
	_, singleErr := os.Stat(singlePath)
	var carried []BundleEntry
	var oldSidecar string
	switch {
	case bundleErr == nil:
		raw, err := os.ReadFile(bundlePath)
		if err != nil {
			return SignatureBundle{}, err
		}
		b, err := ReadBundle(raw)
		if err != nil {
			return SignatureBundle{}, fmt.Errorf("%s: %w", bundlePath, err)
		}
		if !strings.EqualFold(b.SHA256, digest) {
			return SignatureBundle{}, fmt.Errorf("%s: file sha256 does not match signed digest (file changed after signing)", bundlePath)
		}
		foundOld := false
		for _, e := range b.Signatures {
			if e.KeyID == oldID {
				if err := verifyEntry(data, oldPriv.Public().(ed25519.PublicKey), e); err != nil {
					return SignatureBundle{}, fmt.Errorf("%s: old key %s does not verify the existing signature: %w", bundlePath, oldID, err)
				}
				foundOld = true
				continue
			}
			// Other signers' signatures cannot be cryptographically checked
			// without their public keys; carry an entry over only when it is
			// well-formed and its recorded digest matches the current file.
			// It still has to verify against its own key during verification.
			rawSig, derr := decodeSig(e.Signature)
			if derr != nil || len(rawSig) != ed25519.SignatureSize {
				continue
			}
			if strings.EqualFold(e.SHA256, digest) {
				carried = append(carried, e)
			}
		}
		if !foundOld {
			return SignatureBundle{}, fmt.Errorf("%s: no signature from old key %s found in bundle", bundlePath, oldID)
		}
		oldSidecar = bundlePath
	case singleErr == nil:
		raw, err := os.ReadFile(singlePath)
		if err != nil {
			return SignatureBundle{}, err
		}
		if _, err := VerifyBytes(data, oldPriv.Public().(ed25519.PublicKey), raw); err != nil {
			return SignatureBundle{}, fmt.Errorf("%s: old key %s does not verify the existing signature: %w", singlePath, oldID, err)
		}
		oldSidecar = singlePath
	default:
		return SignatureBundle{}, fmt.Errorf("no existing signature sidecar found for %s (looked for %s and %s)", path, bundlePath, singlePath)
	}
	newSig, err := SignBytes(filepath.Base(path), data, newPrivPath, now)
	if err != nil {
		return SignatureBundle{}, err
	}
	// Drop any carried entry with the same key as the new key (new signature wins).
	entries := []BundleEntry{{KeyID: newSig.KeyID, SignedAt: newSig.SignedAt, File: newSig.File, SHA256: newSig.SHA256, Signature: newSig.Signature}}
	for _, e := range carried {
		if e.KeyID == newID {
			continue
		}
		entries = append(entries, e)
	}
	b := SignatureBundle{Schema: BundleSchema, Algorithm: Algorithm, File: filepath.Base(path), SHA256: digest, Signatures: entries}
	sortBundle(&b)
	if err := WriteBundle(b, bundlePath); err != nil {
		return SignatureBundle{}, err
	}
	if oldSidecar == singlePath {
		if err := os.Remove(singlePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return SignatureBundle{}, fmt.Errorf("remove old sidecar %s: %w", singlePath, err)
		}
	}
	return b, nil
}

// RotateFiles verifies every file with the old key before writing any new
// sidecar, so a mismatch on one file leaves all sidecars untouched. It returns
// the new bundle per file (in argument order).
func RotateFiles(paths []string, oldPrivPath, newPrivPath string, now time.Time) ([]SignatureBundle, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("rotate requires at least one file")
	}
	// Pre-flight: check every file's old signature first without writing.
	for _, p := range paths {
		if err := checkRotation(p, oldPrivPath, newPrivPath); err != nil {
			return nil, err
		}
	}
	var out []SignatureBundle
	for _, p := range paths {
		b, err := RotateFile(p, oldPrivPath, newPrivPath, now)
		if err != nil {
			return out, err
		}
		out = append(out, b)
	}
	return out, nil
}

// checkRotation performs the read-only verification part of RotateFile.
func checkRotation(path, oldPrivPath, newPrivPath string) error {
	oldPriv, err := LoadPrivateKey(oldPrivPath)
	if err != nil {
		return fmt.Errorf("old key: %w", err)
	}
	newPriv, err := LoadPrivateKey(newPrivPath)
	if err != nil {
		return fmt.Errorf("new key: %w", err)
	}
	oldID := KeyID(oldPriv.Public().(ed25519.PublicKey))
	newID := KeyID(newPriv.Public().(ed25519.PublicKey))
	if oldID == newID {
		return fmt.Errorf("%s: old key and new key are the same key (%s)", path, oldID)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	digest := HashBytes(data)
	bundlePath := BundlePath(path)
	singlePath := SignaturePath(path)
	if raw, err := os.ReadFile(bundlePath); err == nil {
		b, err := ReadBundle(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", bundlePath, err)
		}
		if !strings.EqualFold(b.SHA256, digest) {
			return fmt.Errorf("%s: file sha256 does not match signed digest (file changed after signing)", bundlePath)
		}
		for _, e := range b.Signatures {
			if e.KeyID == oldID {
				if err := verifyEntry(data, oldPriv.Public().(ed25519.PublicKey), e); err != nil {
					return fmt.Errorf("%s: old key %s does not verify the existing signature: %w", bundlePath, oldID, err)
				}
				return nil
			}
		}
		return fmt.Errorf("%s: no signature from old key %s found in bundle", bundlePath, oldID)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if raw, err := os.ReadFile(singlePath); err == nil {
		if _, err := VerifyBytes(data, oldPriv.Public().(ed25519.PublicKey), raw); err != nil {
			return fmt.Errorf("%s: old key %s does not verify the existing signature: %w", singlePath, oldID, err)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fmt.Errorf("%s: no existing signature sidecar found (looked for %s and %s)", path, bundlePath, singlePath)
}
