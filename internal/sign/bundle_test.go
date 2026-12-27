package sign

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func genKey(t *testing.T, dir, name string) (priv, pub, keyID string) {
	t.Helper()
	priv = filepath.Join(dir, name+"-private.pem")
	pub = filepath.Join(dir, name+"-public.pem")
	id, err := GenerateKeypair(priv, pub)
	if err != nil {
		t.Fatalf("GenerateKeypair(%s): %v", name, err)
	}
	return priv, pub, id
}

func writeData(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBundleSignAndThresholdVerify(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, idA := genKey(t, dir, "a")
	privB, pubB, idB := genKey(t, dir, "b")
	privC, pubC, idC := genKey(t, dir, "c")
	privD, pubD, idD := genKey(t, dir, "d")
	file := writeData(t, dir, "artifact.json", "{\"schema\":\"x\"}\n")
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	// 2-of-2: sign with A and B.
	b, err := SignFileBundle(file, []string{privA, privB}, "", now)
	if err != nil {
		t.Fatalf("SignFileBundle: %v", err)
	}
	if b.Schema != BundleSchema || b.Algorithm != Algorithm || b.File != "artifact.json" || len(b.Signatures) != 2 {
		t.Fatalf("bundle = %+v", b)
	}
	if b.Signatures[0].KeyID == b.Signatures[1].KeyID {
		t.Error("duplicate key IDs in bundle")
	}
	if _, err := os.Stat(BundlePath(file)); err != nil {
		t.Errorf("bundle not written to %s: %v", BundlePath(file), err)
	}
	if _, err := os.Stat(SignaturePath(file)); err == nil {
		t.Error("multi-key sign must not write a single .sig sidecar")
	}
	raw, _ := os.ReadFile(BundlePath(file))
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["schema"] != BundleSchema || wire["algorithm"] != "ed25519" {
		t.Errorf("wire bundle = %v", wire)
	}
	sigs := wire["signatures"].([]any)
	first := sigs[0].(map[string]any)
	for _, k := range []string{"key_id", "signed_at", "file", "sha256", "signature"} {
		if _, ok := first[k]; !ok {
			t.Errorf("bundle signature missing %q: %v", k, first)
		}
	}

	// 2-of-2 passes with both keys and default threshold.
	res, err := VerifyThresholdFile(file, []string{pubA, pubB}, "", 0)
	if err != nil {
		t.Fatalf("2-of-2 verify: %v", err)
	}
	if res.Schema != BundleSchema || res.Required != 2 || res.KeysSupplied != 2 || len(res.VerifiedKeyIDs) != 2 || res.KeyID == "" {
		t.Errorf("2-of-2 result = %+v", res)
	}
	if res.SignedAt != "2026-12-22T00:00:00Z" {
		t.Errorf("signed_at = %q", res.SignedAt)
	}
	// Default threshold = all supplied keys: adding an unrelated key to the
	// trusted set now requires 3 signatures, so 2 signatures are insufficient.
	if _, err := VerifyThresholdFile(file, []string{pubA, pubB, pubC}, "", 0); err == nil || !strings.Contains(err.Error(), "insufficient valid signatures") {
		t.Errorf("default threshold with 3 keys should require 3: %v", err)
	}
	// 2-of-3 policy over {A, B, C}: the bundle was signed by A and B.
	// Supplying any two signers passes.
	for _, pair := range [][]string{{pubA, pubB}, {pubA, pubB}} {
		res, err := VerifyThresholdFile(file, pair, "", 2)
		if err != nil {
			t.Errorf("2-of-3 verify %v: %v", pair, err)
			continue
		}
		if res.Required != 2 || res.KeysSupplied != 2 || len(res.VerifiedKeyIDs) != 2 {
			t.Errorf("2-of-3 result = %+v", res)
		}
	}
	// Supplying only one signer plus a non-signer with threshold 2 fails closed.
	for _, pair := range [][]string{{pubA, pubC}, {pubB, pubC}} {
		if _, err := VerifyThresholdFile(file, pair, "", 2); err == nil || !strings.Contains(err.Error(), "1 of 2 required") {
			t.Errorf("2-of-3 verify with non-signer %v = %v", pair, err)
		}
	}
	// 2-of-3 with all three keys supplied: only A and B signed, still passes.
	res, err = VerifyThresholdFile(file, []string{pubA, pubB, pubC}, "", 2)
	if err != nil || len(res.VerifiedKeyIDs) != 2 || res.KeysSupplied != 3 {
		t.Errorf("2-of-3 with 3 keys = %+v, %v", res, err)
	}
	// 3-of-3 with only A and B signing fails closed.
	if _, err := VerifyThresholdFile(file, []string{pubA, pubB, pubC}, "", 3); err == nil || !strings.Contains(err.Error(), "insufficient valid signatures: 2 of 3 required") {
		t.Errorf("3-of-3 with 2 signatures = %v", err)
	}
	// 2-of-2 with a wrong key substituted (A, D): only 1 valid -> fail closed.
	if _, err := VerifyThresholdFile(file, []string{pubA, pubD}, "", 2); err == nil || !strings.Contains(err.Error(), "insufficient valid signatures: 1 of 2 required") {
		t.Errorf("wrong key 2-of-2 = %v", err)
	}
	// Threshold 1 with any trusted signer passes; threshold 1 with only D fails.
	if res, err := VerifyThresholdFile(file, []string{pubA, pubD}, "", 1); err != nil || len(res.VerifiedKeyIDs) != 1 {
		t.Errorf("1-of-2 = %+v, %v", res, err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubD}, "", 1); err == nil {
		t.Error("threshold 1 with unrelated key should fail")
	}
	// Threshold larger than supplied keys / negative threshold / no keys fail.
	if _, err := VerifyThresholdFile(file, []string{pubA, pubB}, "", 3); err == nil || !strings.Contains(err.Error(), "invalid threshold") {
		t.Errorf("threshold > keys = %v", err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubA, pubB}, "", -1); err == nil {
		t.Error("negative threshold should fail")
	}
	if _, err := VerifyThresholdFile(file, nil, "", 1); err == nil {
		t.Error("no keys should fail")
	}
	// Duplicate keys are deduplicated (A, A, B with threshold 0 -> 2-of-2).
	if res, err := VerifyThresholdFile(file, []string{pubA, pubA, pubB}, "", 0); err != nil || res.KeysSupplied != 2 || res.Required != 2 {
		t.Errorf("duplicate keys = %+v, %v", res, err)
	}
	// Explicit --sig pointing at the bundle works.
	if _, err := VerifyThresholdFile(file, []string{pubA, pubB}, BundlePath(file), 2); err != nil {
		t.Errorf("explicit bundle path: %v", err)
	}

	// Tampered file fails for every key.
	tampered := writeData(t, dir, "tampered.json", "{\"schema\":\"x\"} \n")
	rawBundle, _ := os.ReadFile(BundlePath(file))
	if err := os.WriteFile(BundlePath(tampered), rawBundle, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyThresholdFile(tampered, []string{pubA, pubB}, "", 1); err == nil || !strings.Contains(err.Error(), "sha256 does not match") {
		t.Errorf("tampered file = %v", err)
	}
	// Tampered signature bytes fail.
	var tb SignatureBundle
	if err := json.Unmarshal(rawBundle, &tb); err != nil {
		t.Fatal(err)
	}
	goodSig := tb.Signatures[0].Signature
	tb.Signatures[0].Signature = flipBase64(goodSig)
	badSig, _ := json.Marshal(tb)
	// With a 2-of-2 threshold only one signature is still valid, so verification
	// fails closed and reports the tampered signature.
	if _, err := VerifyBundleBytes([]byte("{\"schema\":\"x\"}\n"), badSig, mustKeys(t, pubA, pubB), 2); err == nil || !strings.Contains(err.Error(), "ed25519 signature verification failed") {
		t.Errorf("tampered signature = %v", err)
	}
	// With a 1-of-2 threshold the untouched signature still satisfies the policy.
	if res, err := VerifyBundleBytes([]byte("{\"schema\":\"x\"}\n"), badSig, mustKeys(t, pubA, pubB), 1); err != nil || len(res.VerifiedKeyIDs) != 1 {
		t.Errorf("tampered signature under 1-of-2 = %+v, %v", res, err)
	}
	// Tampered bundle digest fails.
	var tb2 SignatureBundle
	_ = json.Unmarshal(rawBundle, &tb2)
	tb2.SHA256 = strings.Repeat("0", 64)
	badDigest, _ := json.Marshal(tb2)
	if _, err := VerifyBundleBytes([]byte("{\"schema\":\"x\"}\n"), badDigest, mustKeys(t, pubA, pubB), 1); err == nil || !strings.Contains(err.Error(), "sha256 does not match") {
		t.Errorf("tampered bundle digest = %v", err)
	}
	// Duplicate key entry in a bundle is rejected.
	var dup SignatureBundle
	_ = json.Unmarshal(rawBundle, &dup)
	dup.Signatures = append(dup.Signatures, dup.Signatures[0])
	dupRaw, _ := json.Marshal(dup)
	if _, err := VerifyBundleBytes([]byte("{\"schema\":\"x\"}\n"), dupRaw, mustKeys(t, pubA, pubB), 1); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Errorf("duplicate bundle entry = %v", err)
	}
	// Malformed bundles fail closed.
	for _, raw := range []string{`{`, `{"schema":"other","algorithm":"ed25519","sha256":"x","signatures":[]}`,
		`{"schema":"agent-catalog.signatures/v1","algorithm":"rsa","sha256":"x","signatures":[{"key_id":"a","signature":"b"}]}`,
		`{"schema":"agent-catalog.signatures/v1","algorithm":"ed25519","sha256":"x","signatures":[]}`,
		`{"schema":"agent-catalog.signatures/v1","algorithm":"ed25519","sha256":"x","signatures":[{"key_id":"a"}]}`,
		`{"schema":"agent-catalog.signatures/v1","algorithm":"ed25519","sha256":"x","extra":1,"signatures":[{"key_id":"a","signature":"b"}]}`} {
		if _, err := VerifyBundleBytes([]byte("x"), []byte(raw), mustKeys(t, pubA), 1); err == nil {
			t.Errorf("malformed bundle %q should fail", raw)
		}
	}
	// Sign with one key writes the classic single .sig and verifies with the threshold API.
	single := writeData(t, dir, "single.json", "hello\n")
	if _, err := SignFile(single, privA, "", now); err != nil {
		t.Fatal(err)
	}
	sres, err := VerifyThresholdFile(single, []string{pubA}, "", 0)
	if err != nil || sres.Schema != SignatureSchema || sres.KeyID != idA || sres.Threshold != 1 {
		t.Errorf("single sidecar threshold verify = %+v, %v", sres, err)
	}
	if _, err := VerifyThresholdFile(single, []string{pubA, pubB}, "", 2); err == nil || !strings.Contains(err.Error(), "single signature sidecar provides 1 of 2") {
		t.Errorf("single sidecar cannot satisfy 2-of-2: %v", err)
	}
	if _, err := VerifyThresholdFile(single, []string{pubA, pubB}, "", 1); err != nil {
		t.Errorf("single sidecar with threshold 1 and a matching key: %v", err)
	}
	if _, err := VerifyThresholdFile(single, []string{pubB}, "", 1); err == nil || !strings.Contains(err.Error(), "key id") {
		t.Errorf("single sidecar wrong key = %v", err)
	}
	// Errors: missing file, missing sidecar, bad key path.
	if _, err := VerifyThresholdFile(filepath.Join(dir, "missing.json"), []string{pubA}, "", 1); err == nil {
		t.Error("missing file should fail")
	}
	unsig := writeData(t, dir, "unsigned.json", "x")
	if _, err := VerifyThresholdFile(unsig, []string{pubA}, "", 1); err == nil || !strings.Contains(err.Error(), "read signature") {
		t.Errorf("missing sidecar = %v", err)
	}
	if _, err := VerifyThresholdFile(file, []string{filepath.Join(dir, "missing.pem")}, "", 1); err == nil {
		t.Error("missing public key should fail")
	}
	if _, err := SignFileBundle(file, nil, "", now); err == nil {
		t.Error("SignFileBundle without keys should fail")
	}
	if _, err := SignFileBundle(file, []string{privA, filepath.Join(dir, "missing.pem")}, filepath.Join(dir, "never.sig.json"), now); err == nil {
		t.Error("SignFileBundle with missing key should fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "never.sig.json")); err == nil {
		t.Error("failed bundle signing must not write a bundle")
	}
	// Same key repeated collapses to one signature.
	if b, err := SignFileBundle(file, []string{privA, privA}, "", now); err != nil || len(b.Signatures) != 1 {
		t.Errorf("duplicate key bundle = %+v, %v", b, err)
	}
	// Supplying a key for a bundle signed only by that key satisfies 1-of-1.
	if _, err := SignFileBundle(file, []string{privA}, "", now); err != nil {
		t.Fatal(err)
	}
	if res, err := VerifyThresholdFile(file, []string{pubA}, "", 0); err != nil || len(res.VerifiedKeyIDs) != 1 {
		t.Errorf("1-of-1 bundle = %+v, %v", res, err)
	}
	// C signed the file too: 2-of-2 with C and A passes, C and D fails.
	if _, err := SignFileBundle(file, []string{privC, privA}, "", now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubC, pubA}, "", 2); err != nil {
		t.Errorf("C+A 2-of-2: %v", err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubC, pubD}, "", 2); err == nil {
		t.Error("C+D 2-of-2 should fail")
	}
	_ = privD
	_ = pubB
	_ = idB
	_ = idC
	_ = idD
}

func mustKeys(t *testing.T, paths ...string) []ed25519.PublicKey {
	t.Helper()
	var out []ed25519.PublicKey
	for _, p := range paths {
		k, err := LoadPublicKey(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, k)
	}
	return out
}

// flipBase64 returns a valid base64 string of the same length with one
// character changed, so the signature bytes differ but still decode.
func flipBase64(s string) string {
	b := []byte(s)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}
