package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func genKeys(t *testing.T, dir string) (priv, pub, keyID string) {
	t.Helper()
	priv = filepath.Join(dir, "private.pem")
	pub = filepath.Join(dir, "public.pem")
	keyID, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return priv, pub, keyID
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestKeygenAndLoadKeys(t *testing.T) {
	dir := t.TempDir()
	priv, pub, keyID := genKeys(t, dir)
	if len(keyID) != 16 {
		t.Errorf("key id = %q (want 16 hex chars)", keyID)
	}
	if info, err := os.Stat(priv); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("private key mode = %o (want 600)", info.Mode().Perm())
	}
	if info, err := os.Stat(pub); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o644 {
		t.Errorf("public key mode = %o (want 644)", info.Mode().Perm())
	}
	if _, err := GenerateKeypair(priv, pub); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Errorf("overwrite error = %v", err)
	}
	if _, err := GenerateKeypair(priv, filepath.Join(dir, "other.pem")); err == nil {
		t.Error("overwrite of existing private key should fail")
	}
	if _, err := GenerateKeypair("", ""); err == nil {
		t.Error("empty key paths should fail")
	}
	// Loading with the wrong parser fails.
	if _, err := LoadPublicKey(priv); err == nil {
		t.Error("private key loaded as public key")
	}
	if _, err := LoadPrivateKey(pub); err == nil {
		t.Error("public key loaded as private key")
	}
	if _, err := LoadPublicKey(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("missing public key should fail")
	}
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKey(bad); err == nil || !strings.Contains(err.Error(), "no PEM block") {
		t.Errorf("bad PEM error = %v", err)
	}
	if err := os.WriteFile(bad, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKey(bad); err == nil {
		t.Error("invalid PKIX key should fail")
	}
	loadedPriv, err := LoadPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	loadedPub, err := LoadPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if KeyID(loadedPub) != keyID || !loadedPub.Equal(loadedPriv.Public()) {
		t.Error("loaded key pair mismatch")
	}
}

func TestSignVerifyFileAndTamper(t *testing.T) {
	dir := t.TempDir()
	priv, pub, keyID := genKeys(t, dir)
	target := filepath.Join(dir, "catalog-export.json")
	if err := os.WriteFile(target, []byte("{\"schema\":\"agent-catalog/v1\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	sig, err := SignFile(target, priv, "", fixed)
	if err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	if sig.Schema != SignatureSchema || sig.Algorithm != Algorithm || sig.KeyID != keyID ||
		sig.SignedAt != "2026-12-22T01:02:03Z" || sig.File != "catalog-export.json" ||
		sig.SHA256 != HashBytes([]byte("{\"schema\":\"agent-catalog/v1\"}\n")) || sig.Signature == "" {
		t.Errorf("signature = %+v", sig)
	}
	if _, err := os.Stat(SignaturePath(target)); err != nil {
		t.Errorf("default signature file missing: %v", err)
	}
	// Signature sidecar is deterministic JSON with trailing newline.
	raw, err := os.ReadFile(SignaturePath(target))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), "\n") || !strings.Contains(string(raw), `"schema": "agent-catalog.signature/v1"`) {
		t.Errorf("signature file content = %q", raw)
	}
	verified, err := VerifyFile(target, pub, "")
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if verified != sig {
		t.Errorf("verified signature = %+v, want %+v", verified, sig)
	}

	// Custom signature path.
	other := filepath.Join(dir, "export.csv")
	if err := os.WriteFile(other, []byte("kind,id\nagent,x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	customSig := filepath.Join(dir, "custom.sig")
	if _, err := SignFile(other, priv, customSig, fixed); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(other, pub, customSig); err != nil {
		t.Errorf("custom sig verify: %v", err)
	}
	if _, err := VerifyFile(other, pub, ""); err == nil {
		t.Error("default sig path should be missing for custom-signed file")
	}

	// SignBytes does not require a file on disk.
	bs, err := SignBytes("some/dir/name.json", []byte("data"), priv, time.Time{})
	if err != nil || bs.File != "name.json" || bs.SignedAt == "" {
		t.Errorf("SignBytes = %+v, %v", bs, err)
	}

	// Wrong key.
	otherDir := t.TempDir()
	_, otherPub, _ := genKeys(t, otherDir)
	if _, err := VerifyFile(target, otherPub, ""); err == nil || !strings.Contains(err.Error(), "key id") {
		t.Errorf("wrong key error = %v", err)
	}
	// Missing public key argument.
	if _, err := VerifyFile(target, "", ""); err == nil {
		t.Error("empty public key path should fail")
	}
	// Missing file.
	if _, err := VerifyFile(filepath.Join(dir, "missing.json"), pub, ""); err == nil {
		t.Error("missing target should fail")
	}
	// Missing signature.
	if _, err := VerifyFile(other, pub, filepath.Join(dir, "missing.sig")); err == nil {
		t.Error("missing signature should fail")
	}

	// Tampered file bytes.
	tampered := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tampered, []byte("{\"schema\":\"agent-catalog/v1\"} \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(SignaturePath(tampered), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(tampered, pub, ""); err == nil || !strings.Contains(err.Error(), "sha256 does not match") {
		t.Errorf("tampered file error = %v", err)
	}

	// Tampered signature payload (digest intact, bad base64 or bad signature).
	sigFile := SignaturePath(target)
	origSig, err := os.ReadFile(sigFile)
	if err != nil {
		t.Fatal(err)
	}
	var ws wireSignature
	if err := json.Unmarshal(origSig, &ws); err != nil {
		t.Fatal(err)
	}
	badPayload := ws
	badPayload.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	writeJSON(t, sigFile, badPayload)
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Errorf("bad signature error = %v", err)
	}
	badB64 := ws
	badB64.Signature = "!!!not-base64!!!"
	writeJSON(t, sigFile, badB64)
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "decode signature") {
		t.Errorf("bad base64 error = %v", err)
	}
	badSchema := ws
	badSchema.Schema = "other.signature/v1"
	writeJSON(t, sigFile, badSchema)
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "unsupported signature schema") {
		t.Errorf("bad schema error = %v", err)
	}
	badAlg := ws
	badAlg.Algorithm = "rsa"
	writeJSON(t, sigFile, badAlg)
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "unsupported signature algorithm") {
		t.Errorf("bad algorithm error = %v", err)
	}
	if err := os.WriteFile(sigFile, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(target, pub, ""); err == nil || !strings.Contains(err.Error(), "parse signature") {
		t.Errorf("bad signature JSON error = %v", err)
	}
}

func TestVerifySourceArtifactSchemas(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath, keyID := genKeys(t, dir)
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"schema":"mcpmap.inventory/v1","assets":[]}` + "\n")
	digest := HashBytes(data)
	fixed := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC).Format(time.RFC3339)

	cases := []struct {
		name   string
		schema string
		sig    string
		side   map[string]any
	}{
		{
			name:   "agent-catalog",
			schema: SignatureSchema,
			sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
			side:   map[string]any{"schema": SignatureSchema, "algorithm": "ed25519", "key_id": keyID, "signed_at": fixed, "file": "artifact.json", "sha256": digest},
		},
		{
			name:   "mcpmap",
			schema: SchemaMCPMap,
			sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
			side:   map[string]any{"schema": SchemaMCPMap, "algorithm": "ed25519", "key_id": keyID, "signed_at": fixed, "file": "inventory.json", "sha256": digest},
		},
		{
			name:   "agentir",
			schema: SchemaAgentIR,
			sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
			side:   map[string]any{"schema": SchemaAgentIR, "algorithm": "ed25519", "key_id": keyID, "signed_at": fixed, "file": "manifest.json", "sha256": digest},
		},
		{
			name:   "aig-snapshot",
			schema: SchemaAIG,
			sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(digest))),
			side:   map[string]any{"schema": SchemaAIG, "algorithm": "ed25519", "key_id": "ed25519:" + keyID, "signed_at": fixed, "snapshot_sha256": digest},
		},
		{
			name:   "aig-export",
			schema: SchemaAIGExport,
			sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("aig-file:"+digest))),
			side:   map[string]any{"schema": SchemaAIGExport, "algorithm": "ed25519", "key_id": "ed25519:" + keyID, "signed_at": fixed, "file": "export.json", "sha256": digest},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			side := map[string]any{"algorithm": "ed25519", "signature": tc.sig}
			for k, v := range tc.side {
				side[k] = v
			}
			raw, err := json.Marshal(side)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := VerifyBytes(data, pub, raw)
			if err != nil {
				t.Fatalf("VerifyBytes(%s): %v", tc.name, err)
			}
			if sig.Schema != tc.schema || sig.KeyID == "" || sig.SHA256 != digest {
				t.Errorf("verified = %+v", sig)
			}
			// Tampered content must fail for every schema.
			if _, err := VerifyBytes(append(append([]byte{}, data...), ' '), pub, raw); err == nil {
				t.Errorf("%s: tampered content verified", tc.name)
			}
			// Wrong key must fail for every schema.
			otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
			if _, err := VerifyBytes(data, otherPub, raw); err == nil {
				t.Errorf("%s: wrong key verified", tc.name)
			}
		})
	}
	// Unknown schema.
	if _, err := VerifyBytes(data, pub, []byte(`{"schema":"unknown/v1","algorithm":"ed25519","key_id":"x","signature":"AA=="}`)); err == nil || !strings.Contains(err.Error(), "unsupported signature schema") {
		t.Errorf("unknown schema error = %v", err)
	}
	// Malformed public key length is rejected instead of panicking.
	if _, err := VerifyBytes(data, ed25519.PublicKey{1, 2, 3}, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "invalid Ed25519 public key length") {
		t.Errorf("short public key error = %v", err)
	}
}

func TestVerifySourceFile(t *testing.T) {
	dir := t.TempDir()
	priv, pub, keyID := genKeys(t, dir)
	target := filepath.Join(dir, "inventory.json")
	if err := os.WriteFile(target, []byte(`{"schema":"mcpmap.inventory/v1","assets":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Missing sidecar is optional by default, fatal when required.
	sig, verified, err := VerifySourceFile(target, pub, false)
	if err != nil || verified || sig != nil {
		t.Errorf("missing optional sig = %+v, %v, %v", sig, verified, err)
	}
	if _, _, err := VerifySourceFile(target, pub, true); err == nil || !strings.Contains(err.Error(), "missing signature") {
		t.Errorf("missing required sig error = %v", err)
	}
	// Valid sidecar.
	if _, err := SignFile(target, priv, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	sig, verified, err = VerifySourceFile(target, pub, true)
	if err != nil || !verified || sig == nil || sig.KeyID != keyID {
		t.Errorf("valid sig = %+v, %v, %v", sig, verified, err)
	}
	// Invalid sidecar fails even when not required.
	if err := os.WriteFile(target, []byte(`{"schema":"mcpmap.inventory/v1","assets":[]} `), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifySourceFile(target, pub, false); err == nil || !strings.Contains(err.Error(), "sha256 does not match") {
		t.Errorf("tampered sig error = %v", err)
	}
}
