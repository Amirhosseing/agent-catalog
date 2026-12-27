package sign

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotateSingleSidecar(t *testing.T) {
	dir := t.TempDir()
	oldPriv, oldPub, oldID := genKey(t, dir, "old")
	newPriv, newPub, newID := genKey(t, dir, "new")
	otherPriv, _, _ := genKey(t, dir, "other")
	file := writeData(t, dir, "catalog-export.json", "{\"schema\":\"agent-catalog/v1\"}\n")
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	if _, err := SignFile(file, oldPriv, "", t0); err != nil {
		t.Fatal(err)
	}
	b, err := RotateFile(file, oldPriv, newPriv, t1)
	if err != nil {
		t.Fatalf("RotateFile: %v", err)
	}
	if b.Schema != BundleSchema || len(b.Signatures) != 1 || b.Signatures[0].KeyID != newID || b.Signatures[0].SignedAt != "2026-12-27T00:00:00Z" {
		t.Errorf("rotated bundle = %+v", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "catalog-export.json.sig")); !os.IsNotExist(err) {
		t.Errorf("old single .sig sidecar should be removed, stat err = %v", err)
	}
	if _, err := os.Stat(BundlePath(file)); err != nil {
		t.Errorf("bundle missing: %v", err)
	}
	// New key verifies; old key no longer does.
	if _, err := VerifyThresholdFile(file, []string{newPub}, "", 0); err != nil {
		t.Errorf("verify with new key: %v", err)
	}
	if _, err := VerifyThresholdFile(file, []string{oldPub}, "", 0); err == nil {
		t.Error("old key should no longer verify after rotation")
	}
	// Rotating again with the old key (not a signer anymore) is refused and
	// leaves the bundle unchanged.
	before, _ := os.ReadFile(BundlePath(file))
	if _, err := RotateFile(file, oldPriv, otherPriv, t1); err == nil || !strings.Contains(err.Error(), "no signature from old key") {
		t.Errorf("rotate with non-signing old key = %v", err)
	}
	if after, _ := os.ReadFile(BundlePath(file)); string(before) != string(after) {
		t.Error("refused rotation modified the bundle")
	}
	// Same key for old and new is refused.
	if _, err := RotateFile(file, newPriv, newPriv, t1); err == nil || !strings.Contains(err.Error(), "same key") {
		t.Errorf("same key rotation = %v", err)
	}
	// Missing arguments and keys.
	if _, err := RotateFile(file, "", newPriv, t1); err == nil {
		t.Error("empty old key should fail")
	}
	if _, err := RotateFile(file, oldPriv, filepath.Join(dir, "missing.pem"), t1); err == nil {
		t.Error("missing new key should fail")
	}
	unsig := writeData(t, dir, "unsigned.json", "x")
	if _, err := RotateFile(unsig, oldPriv, newPriv, t1); err == nil || !strings.Contains(err.Error(), "no existing signature sidecar") {
		t.Errorf("unsigned file rotation = %v", err)
	}
	// Wrong old key on a single sidecar is refused and the sidecar is untouched.
	single := writeData(t, dir, "single.json", "abc\n")
	if _, err := SignFile(single, oldPriv, "", t0); err != nil {
		t.Fatal(err)
	}
	sigBefore, _ := os.ReadFile(SignaturePath(single))
	if _, err := RotateFile(single, otherPriv, newPriv, t1); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("wrong old key = %v", err)
	}
	if sigAfter, _ := os.ReadFile(SignaturePath(single)); string(sigBefore) != string(sigAfter) {
		t.Error("refused rotation modified the single sidecar")
	}
	if _, err := os.Stat(BundlePath(single)); err == nil {
		t.Error("refused rotation wrote a bundle")
	}
	// Tampered file is refused.
	tampered := writeData(t, dir, "tampered.json", "abc \n")
	if err := os.WriteFile(SignaturePath(tampered), sigBefore, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateFile(tampered, oldPriv, newPriv, t1); err == nil || !strings.Contains(err.Error(), "sha256 does not match") {
		t.Errorf("tampered file rotation = %v", err)
	}
	_ = oldID
}

func TestRotateBundleCarriesOtherSigners(t *testing.T) {
	dir := t.TempDir()
	privA, pubA, idA := genKey(t, dir, "a")
	privB, pubB, idB := genKey(t, dir, "b")
	privC, pubC, idC := genKey(t, dir, "c")
	privD, _, _ := genKey(t, dir, "d")
	file := writeData(t, dir, "shared.json", "shared payload\n")
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	// 2-of-3 bundle signed by A and B.
	if _, err := SignFileBundle(file, []string{privA, privB}, "", t0); err != nil {
		t.Fatal(err)
	}
	// Rotate A -> C: B's signature is carried over, A's is replaced by C's.
	b, err := RotateFile(file, privA, privC, t1)
	if err != nil {
		t.Fatalf("RotateFile: %v", err)
	}
	if len(b.Signatures) != 2 {
		t.Fatalf("rotated bundle signatures = %+v", b.Signatures)
	}
	ids := map[string]bool{}
	for _, s := range b.Signatures {
		ids[s.KeyID] = true
	}
	if !ids[idB] || !ids[idC] || ids[idA] {
		t.Errorf("rotated key IDs = %v (want B and C)", ids)
	}
	// 2-of-3 with B and C passes; A is gone; B alone fails threshold 2.
	if res, err := VerifyThresholdFile(file, []string{pubA, pubB, pubC}, "", 2); err != nil || len(res.VerifiedKeyIDs) != 2 {
		t.Errorf("verify after rotation = %+v, %v", res, err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubA, pubC}, "", 2); err == nil || !strings.Contains(err.Error(), "1 of 2 required") {
		t.Errorf("A+C after rotation should fail: %v", err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubB}, "", 0); err != nil {
		t.Errorf("carried B signature should still verify: %v", err)
	}
	// Rotating with a key that never signed (D) is refused.
	if _, err := RotateFile(file, privD, privA, t1); err == nil || !strings.Contains(err.Error(), "no signature from old key") {
		t.Errorf("rotate with non-signer = %v", err)
	}
	// Replacing B with a key that is already present (C) does not duplicate C.
	b2, err := RotateFile(file, privB, privC, t1)
	if err != nil {
		t.Fatalf("rotate B -> C: %v", err)
	}
	if len(b2.Signatures) != 1 || b2.Signatures[0].KeyID != idC {
		t.Errorf("B -> C bundle = %+v", b2.Signatures)
	}
	// Rotating back C -> A restores A only.
	b3, err := RotateFile(file, privC, privA, t1)
	if err != nil || len(b3.Signatures) != 1 || b3.Signatures[0].KeyID != idA {
		t.Errorf("C -> A bundle = %+v, %v", b3, err)
	}
	if _, err := VerifyThresholdFile(file, []string{pubA}, "", 0); err != nil {
		t.Errorf("final verify with A: %v", err)
	}
	_ = privD
}

func TestRotateFilesIsAtomic(t *testing.T) {
	dir := t.TempDir()
	oldPriv, oldPub, _ := genKey(t, dir, "old")
	newPriv, newPub, _ := genKey(t, dir, "new")
	otherPriv, _, _ := genKey(t, dir, "other")
	f1 := writeData(t, dir, "one.json", "one\n")
	f2 := writeData(t, dir, "two.json", "two\n")
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	t1 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	if _, err := SignFile(f1, oldPriv, "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := SignFile(f2, otherPriv, "", t0); err != nil {
		t.Fatal(err)
	}
	// f2 was signed by another key: the whole rotation is refused before f1 is touched.
	if _, err := RotateFiles([]string{f1, f2}, oldPriv, newPriv, t1); err == nil {
		t.Fatal("RotateFiles should fail when one file does not verify with the old key")
	}
	if _, err := os.Stat(SignaturePath(f1)); err != nil {
		t.Errorf("f1 single sidecar should remain after refused rotation: %v", err)
	}
	if _, err := os.Stat(BundlePath(f1)); err == nil {
		t.Error("f1 bundle should not exist after refused rotation")
	}
	if _, err := VerifyThresholdFile(f1, []string{oldPub}, "", 0); err != nil {
		t.Errorf("f1 should still verify with old key: %v", err)
	}
	if _, err := RotateFiles(nil, oldPriv, newPriv, t1); err == nil {
		t.Error("RotateFiles with no files should fail")
	}
	// Now rotate both successfully.
	if _, err := SignFile(f2, oldPriv, "", t0); err != nil {
		t.Fatal(err)
	}
	out, err := RotateFiles([]string{f1, f2}, oldPriv, newPriv, t1)
	if err != nil || len(out) != 2 {
		t.Fatalf("RotateFiles = %d bundles, %v", len(out), err)
	}
	for _, f := range []string{f1, f2} {
		if _, err := VerifyThresholdFile(f, []string{newPub}, "", 0); err != nil {
			t.Errorf("%s should verify with new key: %v", f, err)
		}
		if _, err := os.Stat(SignaturePath(f)); !os.IsNotExist(err) {
			t.Errorf("%s single sidecar should be removed", f)
		}
	}
}
