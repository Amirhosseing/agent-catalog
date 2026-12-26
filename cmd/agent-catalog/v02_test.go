package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/sign"
)

type listResult struct {
	Agents     []map[string]any `json:"agents"`
	MCPServers []map[string]any `json:"mcp_servers"`
	Skills     []map[string]any `json:"skills"`
}

func listJSON(t *testing.T, catalogPath string, extra ...string) (int, listResult) {
	t.Helper()
	args := append([]string{"list", "--catalog", catalogPath, "--out", "json"}, extra...)
	code, out, _ := runCLI(t, args...)
	var res listResult
	if code == 0 {
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("decode list json: %v\n%s", err, out)
		}
	}
	return code, res
}

func TestAnnotateCLI(t *testing.T) {
	catalogPath, dir := setupCatalog(t)
	docsID := "mcp:https://mcp.example.test/mcp"

	code, out, errOut := runCLI(t, "annotate", "--catalog", catalogPath, docsID,
		"--owner", "platform-sec", "--expires", "2026-12-31", "--note", "reviewed", "--now", "2026-12-20T00:00:00Z")
	if code != 0 || !strings.Contains(out, "owner=platform-sec expires=2026-12-31 status=valid") {
		t.Fatalf("annotate code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, showOut, _ := runCLI(t, "show", "--catalog", catalogPath, docsID)
	if code != 0 || !strings.Contains(showOut, `"attestation"`) || !strings.Contains(showOut, `"expires": "2026-12-31"`) ||
		!strings.Contains(showOut, `"owner": "platform-sec"`) || !strings.Contains(showOut, `"updated_at": "2026-12-20T00:00:00Z"`) {
		t.Errorf("show after annotate: code=%d out=%s", code, showOut)
	}

	// Owner filter finds the annotated entry.
	code, res := listJSON(t, catalogPath, "--owner", "platform-sec")
	if code != 0 || len(res.MCPServers) != 1 || res.MCPServers[0]["id"] != docsID || len(res.Agents)+len(res.Skills) != 0 {
		t.Errorf("list owner filter: code=%d res=%+v", code, res)
	}
	// Expiry filters with fixed reference time.
	code, res = listJSON(t, catalogPath, "--expired", "--now", "2026-12-22T00:00:00Z")
	if code != 0 || len(res.Agents)+len(res.MCPServers)+len(res.Skills) != 0 {
		t.Errorf("expired before expiry date should be empty: %+v", res)
	}
	code, res = listJSON(t, catalogPath, "--expired", "--now", "2027-01-01T00:00:00Z")
	if code != 0 || len(res.MCPServers) != 1 || res.MCPServers[0]["id"] != docsID {
		t.Errorf("expired after expiry date: code=%d res=%+v", code, res)
	}
	code, res = listJSON(t, catalogPath, "--expiring-before", "2026-12-31", "--now", "2026-12-22T00:00:00Z")
	if code != 0 || len(res.MCPServers) != 1 {
		t.Errorf("expiring-before: code=%d res=%+v", code, res)
	}
	code, res = listJSON(t, catalogPath, "--expiring-before", "2026-12-30")
	if code != 0 || len(res.MCPServers) != 0 {
		t.Errorf("expiring-before earlier date: code=%d res=%+v", code, res)
	}
	// Text output carries the expiry marker once expired.
	code, out, _ = runCLI(t, "list", "--catalog", catalogPath, "--expired", "--now", "2027-01-01T00:00:00Z")
	if code != 0 || !strings.Contains(out, "owner=platform-sec") || !strings.Contains(out, "expires=2026-12-31") || !strings.Contains(out, "EXPIRED") {
		t.Errorf("list text annotation flags: code=%d\n%s", code, out)
	}
	// Stats text reports attestation counts.
	code, out, _ = runCLI(t, "stats", "--catalog", catalogPath)
	if code != 0 || !strings.Contains(out, "Attested entries: 1") {
		t.Errorf("stats attestation lines: code=%d\n%s", code, out)
	}

	// Annotate a skill with an already-past expiry.
	skillID := "skill:release-agent/deploy"
	code, out, errOut = runCLI(t, "annotate", "--catalog", catalogPath, skillID, "--expires", "2026-01-15", "--now", "2026-12-20T00:00:00Z")
	if code != 0 || !strings.Contains(out, "status=expired") {
		t.Errorf("annotate skill: code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, res = listJSON(t, catalogPath, "--expired", "--now", "2026-12-22T00:00:00Z")
	if code != 0 || len(res.Skills) != 1 || res.Skills[0]["id"] != skillID {
		t.Errorf("expired skills: code=%d res=%+v", code, res)
	}
	code, res = listJSON(t, catalogPath, "--kind", "skill", "--expired", "--now", "2026-12-22T00:00:00Z")
	if code != 0 || len(res.Skills) != 1 || len(res.MCPServers) != 0 {
		t.Errorf("expired skill kind: code=%d res=%+v", code, res)
	}

	// Clear expiry keeps owner; clear removes attestation but keeps owner.
	if code, _, errOut := runCLI(t, "annotate", "--catalog", catalogPath, docsID, "--clear-expiry", "--now", "2026-12-21T00:00:00Z"); code != 0 {
		t.Fatalf("clear-expiry code=%d stderr=%s", code, errOut)
	}
	_, showOut, _ = runCLI(t, "show", "--catalog", catalogPath, docsID)
	if strings.Contains(showOut, `"expires"`) || !strings.Contains(showOut, `"attestation"`) || !strings.Contains(showOut, `"owner": "platform-sec"`) {
		t.Errorf("after clear-expiry: %s", showOut)
	}
	if code, _, errOut := runCLI(t, "annotate", "--catalog", catalogPath, docsID, "--clear", "--now", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatalf("clear code=%d stderr=%s", code, errOut)
	}
	_, showOut, _ = runCLI(t, "show", "--catalog", catalogPath, docsID)
	if strings.Contains(showOut, `"attestation"`) || !strings.Contains(showOut, `"owner": "platform-sec"`) {
		t.Errorf("after clear: %s", showOut)
	}
	code, res = listJSON(t, catalogPath, "--owner", "platform-sec")
	if code != 0 || len(res.MCPServers) != 1 {
		t.Errorf("owner should remain after clearing attestation: %+v", res)
	}

	// Error paths leave the catalog file unchanged.
	before, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	badArgs := [][]string{
		{"annotate", "--catalog", catalogPath},
		{"annotate", "--catalog", catalogPath, docsID},
		{"annotate", "--catalog", catalogPath, "mcp:missing", "--owner", "x"},
		{"annotate", "--catalog", catalogPath, docsID, "mcp:missing", "--owner", "x"},
		{"annotate", "--catalog", catalogPath, docsID, "--expires", "2026-13-40"},
		{"annotate", "--catalog", catalogPath, docsID, "--now", "not-a-time", "--owner", "x"},
		{"annotate", "--catalog", catalogPath, docsID, "--clear", "--owner", "x"},
		{"annotate", "--catalog", catalogPath, docsID, "--clear-expiry", "--expires", "2027-01-01"},
		{"list", "--catalog", catalogPath, "--expiring-before", "bad-date"},
		{"list", "--catalog", catalogPath, "--now", "bad-time", "--expired"},
	}
	for _, args := range badArgs {
		if code, out, _ := runCLI(t, args...); code != 1 {
			t.Errorf("args %v: code=%d out=%s, want 1", args, code, out)
		}
	}
	after, _ := os.ReadFile(catalogPath)
	if string(before) != string(after) {
		t.Error("failed annotate/list modified the catalog file")
	}
	// Missing catalog fails.
	if code, _, _ := runCLI(t, "annotate", "--catalog", filepath.Join(dir, "missing.json"), docsID, "--owner", "x"); code != 1 {
		t.Error("annotate missing catalog should fail")
	}
}

func TestSigningCLI(t *testing.T) {
	catalogPath, dir := setupCatalog(t)
	priv := filepath.Join(dir, "keys", "private.pem")
	pub := filepath.Join(dir, "keys", "public.pem")

	code, out, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub)
	if code != 0 || !strings.Contains(out, "Key ID:") || !strings.Contains(out, priv) {
		t.Fatalf("keygen code=%d out=%s stderr=%s", code, out, errOut)
	}
	keyID := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Key ID: ") {
			keyID = strings.TrimSpace(strings.TrimPrefix(line, "Key ID: "))
		}
	}
	if len(keyID) != 16 {
		t.Errorf("key id = %q", keyID)
	}
	if code, _, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub); code != 1 || !strings.Contains(errOut, "refusing to overwrite") {
		t.Errorf("keygen overwrite code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI(t, "keygen", "extra"); code != 1 {
		t.Errorf("keygen positional code=%d", code)
	}

	// Signed export.
	exportPath := filepath.Join(dir, "export.json")
	code, _, errOut = runCLI(t, "export", "--catalog", catalogPath, "--out", "json", "--output", exportPath,
		"--sign-key", priv, "--signed-at", "2026-12-22T00:00:00Z")
	if code != 0 || !strings.Contains(errOut, "export signed") {
		t.Fatalf("export sign code=%d stderr=%s", code, errOut)
	}
	sigRaw, err := os.ReadFile(exportPath + ".sig")
	if err != nil {
		t.Fatalf("missing export signature: %v", err)
	}
	var sigDoc map[string]any
	if err := json.Unmarshal(sigRaw, &sigDoc); err != nil || sigDoc["schema"] != "agent-catalog.signature/v1" ||
		sigDoc["algorithm"] != "ed25519" || sigDoc["key_id"] != keyID || sigDoc["file"] != "export.json" ||
		sigDoc["signed_at"] != "2026-12-22T00:00:00Z" {
		t.Errorf("signature doc = %v (err=%v)", sigDoc, err)
	}

	code, out, errOut = runCLI(t, "verify", "--public-key", pub, exportPath)
	if code != 0 || !strings.Contains(out, "OK: signature verified") || !strings.Contains(out, "agent-catalog.signature/v1") || !strings.Contains(out, "2026-12-22T00:00:00Z") {
		t.Errorf("verify code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, _ = runCLI(t, "verify", "--public-key", pub, "--json", exportPath)
	var vj map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &vj) != nil || vj["schema"] != "agent-catalog.signature/v1" || vj["key_id"] != keyID || vj["file"] != "export.json" {
		t.Errorf("verify json code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pub, "--sig", exportPath+".sig", exportPath); code != 0 {
		t.Errorf("verify explicit --sig code=%d", code)
	}
	// Signed CSV export too.
	csvPath := filepath.Join(dir, "export.csv")
	if code, _, errOut := runCLI(t, "export", "--catalog", catalogPath, "--out", "csv", "--output", csvPath, "--sign-key", priv, "--signed-at", "2026-12-22T00:00:00Z"); code != 0 {
		t.Fatalf("csv export sign code=%d stderr=%s", code, errOut)
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", pub, csvPath); code != 0 || !strings.Contains(out, "OK") {
		t.Errorf("verify csv code=%d out=%s", code, out)
	}

	// Signing errors.
	if code, _, _ := runCLI(t, "export", "--catalog", catalogPath, "--sign-key", priv); code != 1 {
		t.Error("--sign-key without --output should fail")
	}
	if code, _, _ := runCLI(t, "export", "--catalog", catalogPath, "--output", "-", "--sign-key", priv); code != 1 {
		t.Error("--sign-key with stdout should fail")
	}
	badOut := filepath.Join(dir, "bad-export.json")
	if code, _, _ := runCLI(t, "export", "--catalog", catalogPath, "--output", badOut, "--sign-key", priv, "--signed-at", "nope"); code != 1 {
		t.Error("bad --signed-at should fail")
	}
	if _, err := os.Stat(badOut); err == nil {
		t.Error("bad --signed-at should not write output")
	}
	missingKeyOut := filepath.Join(dir, "missing-key-export.json")
	if code, _, _ := runCLI(t, "export", "--catalog", catalogPath, "--output", missingKeyOut, "--sign-key", filepath.Join(dir, "missing.pem")); code != 1 {
		t.Error("missing signing key should fail")
	}
	if _, err := os.Stat(missingKeyOut); err == nil {
		t.Error("failed signing should not leave an unsigned export behind")
	}

	// Standalone sign/verify with default and custom sidecar paths.
	dataPath := filepath.Join(dir, "data.json")
	if err := os.WriteFile(dataPath, []byte("{\"hello\":\"world\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, "sign", "--key", priv, "--now", "2026-12-22T01:02:03Z", dataPath)
	if code != 0 || !strings.Contains(out, "Signed "+dataPath) || !strings.Contains(out, keyID) {
		t.Fatalf("sign code=%d out=%s stderr=%s", code, out, errOut)
	}
	if _, err := os.Stat(dataPath + ".sig"); err != nil {
		t.Errorf("default .sig missing: %v", err)
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", pub, dataPath); code != 0 || !strings.Contains(out, "2026-12-22T01:02:03Z") {
		t.Errorf("verify standalone code=%d out=%s", code, out)
	}
	customSig := filepath.Join(dir, "data.custom.sig")
	if code, _, errOut := runCLI(t, "sign", "--key", priv, "-o", customSig, dataPath); code != 0 {
		t.Errorf("sign -o code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pub, "--sig", customSig, dataPath); code != 0 {
		t.Errorf("verify custom sig failed")
	}
	if code, _, _ := runCLI(t, "sign", "--key", priv); code != 1 {
		t.Error("sign without file should fail")
	}
	if code, _, _ := runCLI(t, "sign", "--key", priv, dataPath, dataPath); code != 1 {
		t.Error("sign with two files should fail")
	}
	if code, _, _ := runCLI(t, "sign", dataPath); code != 1 {
		t.Error("sign without --key should fail")
	}
	if code, _, _ := runCLI(t, "sign", "--key", priv, filepath.Join(dir, "missing.json")); code != 1 {
		t.Error("sign missing file should fail")
	}
	if code, _, _ := runCLI(t, "sign", "--key", priv, "--now", "bad", dataPath); code != 1 {
		t.Error("sign bad --now should fail")
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pub); code != 1 {
		t.Error("verify without file should fail")
	}
	if code, _, _ := runCLI(t, "verify", dataPath); code != 1 {
		t.Error("verify without --public-key should fail")
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pub, dataPath, dataPath); code != 1 {
		t.Error("verify with two files should fail")
	}

	// Wrong key, tampered content and missing sidecar fail verification.
	otherPriv := filepath.Join(dir, "other-private.pem")
	otherPub := filepath.Join(dir, "other-public.pem")
	if code, _, errOut := runCLI(t, "keygen", "--private", otherPriv, "--public", otherPub); code != 0 {
		t.Fatalf("second keygen code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", otherPub, dataPath); code != 1 || !strings.Contains(errOut, "key id") {
		t.Errorf("verify wrong key code=%d stderr=%s", code, errOut)
	}
	tampered := filepath.Join(dir, "tampered.json")
	if err := os.WriteFile(tampered, []byte("{\"hello\":\"world\"} \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dataPath + ".sig"); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(tampered+".sig", data, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", pub, tampered); code != 1 || !strings.Contains(errOut, "sha256 does not match") {
		t.Errorf("verify tampered code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pub, filepath.Join(dir, "missing.json")); code != 1 {
		t.Error("verify missing file should fail")
	}
	// Tampered signed export fails too.
	orig, _ := os.ReadFile(exportPath)
	if err := os.WriteFile(exportPath, append(orig, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", pub, exportPath); code != 1 || !strings.Contains(errOut, "sha256 does not match") {
		t.Errorf("verify tampered export code=%d stderr=%s", code, errOut)
	}
}

func writeSidecar(t *testing.T, path, schema string, priv ed25519.PrivateKey, signDigest bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	doc := map[string]any{
		"schema": schema, "algorithm": "ed25519", "signed_at": "2026-12-22T00:00:00Z",
		"file": filepath.Base(path), "sha256": digest,
	}
	if signDigest {
		doc["schema"] = "agent-identity-graph.signature/v1"
		delete(doc, "file")
		doc["snapshot_sha256"] = digest
		doc["key_id"] = "ed25519:" + sign.KeyID(pub)
		doc["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(digest)))
	} else {
		doc["key_id"] = sign.KeyID(pub)
		doc["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestImportVerifySignatureCLI(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")
	if code, _, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub); code != 0 {
		t.Fatalf("keygen code=%d stderr=%s", code, errOut)
	}
	privKey, err := sign.LoadPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	// 1. MCPMap artifact signed with the mcpmap.signature/v1 convention.
	inv := filepath.Join(dir, "inventory.json")
	copyFile(t, example("mcpmap-inventory.json"), inv)
	writeSidecar(t, inv, "mcpmap.signature/v1", privKey, false)
	if code, out, errOut := runCLI(t, "verify", "--public-key", pub, inv); code != 0 || !strings.Contains(out, "mcpmap.signature/v1") {
		t.Errorf("verify mcpmap artifact code=%d out=%s stderr=%s", code, out, errOut)
	}
	cat1 := filepath.Join(dir, "cat1.json")
	code, out, errOut := runCLI(t, "import", "--catalog", cat1, "--now", "2026-12-22T00:00:00Z",
		"--verify-key", pub, "--require-signature", inv)
	if code != 0 || !strings.Contains(out, "verified "+inv+": schema=mcpmap.signature/v1") || !strings.Contains(out, "kind=mcpmap") {
		t.Fatalf("import verified mcpmap code=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, _, _ := runCLI(t, "stats", "--catalog", cat1); code != 0 {
		t.Error("catalog after verified import should load")
	}

	// 2. Tampered signed artifact fails and does not create a catalog.
	tamperedInv := filepath.Join(dir, "tampered-inventory.json")
	copyFile(t, inv, tamperedInv)
	copyFile(t, inv+".sig", tamperedInv+".sig")
	if data, err := os.ReadFile(tamperedInv); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(tamperedInv, append(data, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	catBad := filepath.Join(dir, "cat-bad.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", catBad, "--verify-key", pub, tamperedInv); code != 1 || !strings.Contains(errOut, "sha256 does not match") {
		t.Errorf("import tampered code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(catBad); err == nil {
		t.Error("failed signature verification must not write a catalog")
	}

	// 3. Unsigned artifact: optional with warning, fatal with --require-signature.
	pre := filepath.Join(dir, "preflight.json")
	copyFile(t, example("agent-preflight-report.json"), pre)
	catWarn := filepath.Join(dir, "cat-warn.json")
	code, out, errOut = runCLI(t, "import", "--catalog", catWarn, "--verify-key", pub, pre)
	if code != 0 || !strings.Contains(errOut, "no detached signature") || !strings.Contains(out, "kind=agent-preflight") {
		t.Errorf("import unsigned optional code=%d out=%s stderr=%s", code, out, errOut)
	}
	catReq := filepath.Join(dir, "cat-req.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", catReq, "--verify-key", pub, "--require-signature", pre); code != 1 || !strings.Contains(errOut, "missing signature") {
		t.Errorf("import unsigned required code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(catReq); err == nil {
		t.Error("missing required signature must not write a catalog")
	}
	if code, _, errOut := runCLI(t, "import", "--catalog", catReq, "--require-signature", pre); code != 1 || !strings.Contains(errOut, "requires --verify-key") {
		t.Errorf("--require-signature alone code=%d stderr=%s", code, errOut)
	}

	// 4. AIG snapshot signed with the agent-identity-graph.signature/v1 convention.
	aig := filepath.Join(dir, "aig-snapshot.json")
	copyFile(t, example("aig-snapshot.json"), aig)
	writeSidecar(t, aig, "agent-identity-graph.signature/v1", privKey, true)
	if code, out, errOut := runCLI(t, "verify", "--public-key", pub, aig); code != 0 || !strings.Contains(out, "agent-identity-graph.signature/v1") || !strings.Contains(out, "ed25519:") {
		t.Errorf("verify AIG artifact code=%d out=%s stderr=%s", code, out, errOut)
	}
	catAIG := filepath.Join(dir, "cat-aig.json")
	code, out, errOut = runCLI(t, "import", "--catalog", catAIG, "--now", "2026-12-22T00:00:00Z", "--verify-key", pub, "--require-signature", aig)
	if code != 0 || !strings.Contains(out, "verified "+aig+": schema=agent-identity-graph.signature/v1") || !strings.Contains(out, "kind=aig") {
		t.Errorf("import verified AIG code=%d out=%s stderr=%s", code, out, errOut)
	}

	// 5. AgentIR case manifest signed with the agentir.signature/v1 convention.
	agentir := filepath.Join(dir, "manifest.json")
	manifest := `{
  "schema": "agentir.case/v1",
  "created_at": "2026-12-18T00:00:00Z",
  "tool": "agentir",
  "files": [
    {"id": "EV-0001", "original_path": "/home/dev/.claude/settings.json", "evidence_path": "home/.claude/settings.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": 10, "harness": "claude", "category": "settings", "collected_at": "2026-12-18T00:00:00Z"}
  ]
}`
	if err := os.WriteFile(agentir, []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSidecar(t, agentir, "agentir.signature/v1", privKey, false)
	catAIR := filepath.Join(dir, "cat-agentir.json")
	code, out, errOut = runCLI(t, "import", "--catalog", catAIR, "--now", "2026-12-22T00:00:00Z", "--verify-key", pub, "--require-signature", agentir)
	if code != 0 || !strings.Contains(out, "verified "+agentir+": schema=agentir.signature/v1") || !strings.Contains(out, "kind=agentir") || !strings.Contains(out, "agents +1") {
		t.Errorf("import verified AgentIR code=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, res := listJSON(t, catAIR, "--source", "agentir"); code != 0 || len(res.Agents) != 1 || res.Agents[0]["id"] != "agent:agentir/claude" {
		t.Errorf("agentir catalog list = %+v", res)
	}

	// 6. Multiple artifacts: one bad signature rejects the whole import before
	// writing anything, even if an earlier file was valid.
	catMulti := filepath.Join(dir, "cat-multi.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", catMulti, "--verify-key", pub, "--require-signature", inv, pre); code != 1 || !strings.Contains(errOut, "missing signature") {
		t.Errorf("multi import with unsigned file code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(catMulti); err == nil {
		t.Error("failed multi-file verification must not write a catalog")
	}
	// Wrong key fails.
	otherPriv := filepath.Join(dir, "other-priv.pem")
	otherPub := filepath.Join(dir, "other-pub.pem")
	if code, _, errOut := runCLI(t, "keygen", "--private", otherPriv, "--public", otherPub); code != 0 {
		t.Fatalf("second keygen code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "import", "--catalog", filepath.Join(dir, "cat-wrong.json"), "--verify-key", otherPub, inv); code != 1 || !strings.Contains(errOut, "key id") {
		t.Errorf("import wrong key code=%d stderr=%s", code, errOut)
	}
}

func TestServeValidationAndHelpers(t *testing.T) {
	catalogPath, dir := setupCatalog(t)
	t.Setenv("AGENT_CATALOG_TOKEN", "")
	bad := [][]string{
		{"serve", "--catalog", catalogPath, "--listen", "0.0.0.0:8090"},
		{"serve", "--catalog", catalogPath, "--listen", "192.0.2.10:8090"},
		{"serve", "--catalog", catalogPath, "--listen", ":8090"},
		{"serve", "--catalog", catalogPath, "--listen", "[::]:8090"},
		{"serve", "--catalog", catalogPath, "--listen", "not-an-address"},
		{"serve", "--catalog", catalogPath, "--listen", "127.0.0.1:"},
		{"serve", "--catalog", catalogPath, "--listen", "127.0.0.1:8090", "extra"},
		{"serve", "--catalog", catalogPath, "--listen", "127.0.0.1:8090", "--token-file", filepath.Join(dir, "missing.tok")},
		{"serve", "--catalog", filepath.Join(dir, "missing-catalog.json"), "--listen", "127.0.0.1:8090"},
	}
	for _, args := range bad {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("serve %v: code=%d, want 1", args, code)
		}
	}
	// Non-loopback with an env token gets past validation and fails only at listen
	// (use an unbindable address so the test never opens a public socket).
	t.Setenv("AGENT_CATALOG_TOKEN", "env-token")
	if code, _, errOut := runCLI(t, "serve", "--catalog", catalogPath, "--listen", "192.0.2.10:8090"); code != 1 || strings.Contains(errOut, "non-loopback") {
		t.Errorf("non-loopback with env token should fail at listen, got code=%d stderr=%s", code, errOut)
	}
	t.Setenv("AGENT_CATALOG_TOKEN", "")

	// Token file errors.
	emptyTok := filepath.Join(dir, "empty.tok")
	if err := os.WriteFile(emptyTok, []byte("  \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "serve", "--catalog", catalogPath, "--token-file", emptyTok); code != 1 || !strings.Contains(errOut, "empty") {
		t.Errorf("empty token file code=%d stderr=%s", code, errOut)
	}
	wsTok := filepath.Join(dir, "ws.tok")
	if err := os.WriteFile(wsTok, []byte("two words\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI(t, "serve", "--catalog", catalogPath, "--token-file", wsTok); code != 1 || !strings.Contains(errOut, "whitespace") {
		t.Errorf("whitespace token code=%d stderr=%s", code, errOut)
	}

	// Helpers.
	for _, h := range []string{"127.0.0.1", "localhost", "LOCALHOST", "::1", "127.0.0.2"} {
		if !isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = false", h)
		}
	}
	for _, h := range []string{"", "0.0.0.0", "192.0.2.10", "example.test", "::"} {
		if isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = true", h)
		}
	}
	if err := validateListen("127.0.0.1:8090", ""); err != nil {
		t.Errorf("loopback without token: %v", err)
	}
	if err := validateListen("[::1]:8090", ""); err != nil {
		t.Errorf("ipv6 loopback without token: %v", err)
	}
	if err := validateListen("localhost:8090", ""); err != nil {
		t.Errorf("localhost without token: %v", err)
	}
	if err := validateListen("0.0.0.0:8090", "tok"); err != nil {
		t.Errorf("non-loopback with token: %v", err)
	}
	if err := validateListen("0.0.0.0:8090", ""); err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Errorf("non-loopback without token error = %v", err)
	}
	tokFile := filepath.Join(dir, "token.tok")
	if err := os.WriteFile(tokFile, []byte("  file-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if tok, err := serveToken(tokFile); err != nil || tok != "file-token" {
		t.Errorf("serveToken file = %q, %v", tok, err)
	}
	t.Setenv("AGENT_CATALOG_TOKEN", " env-token ")
	if tok, err := serveToken(""); err != nil || tok != "env-token" {
		t.Errorf("serveToken env = %q, %v", tok, err)
	}
	if tok, err := serveToken(tokFile); err != nil || tok != "file-token" {
		t.Errorf("token file should take precedence over env: %q, %v", tok, err)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHTTP(t *testing.T, client *http.Client, url string, headers map[string]string, want int) *http.Response {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == want {
			return resp
		}
		if err == nil {
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
			resp.Body.Close()
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s did not return %d: %v", url, want, lastErr)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestServeCLIEndToEnd(t *testing.T) {
	catalogPath, dir := setupCatalog(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	old := notifyContext
	notifyContext = func(parent context.Context, signals ...os.Signal) (context.Context, context.CancelFunc) {
		return context.WithCancel(ctx)
	}
	defer func() { notifyContext = old }()

	var out, errBuf bytes.Buffer
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- run([]string{"serve", "--catalog", catalogPath, "--listen", addr}, &out, &errBuf)
	}()
	client := &http.Client{Timeout: 2 * time.Second}
	resp := waitForHTTP(t, client, "http://"+addr+"/healthz", nil, http.StatusOK)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"status": "ok"`) || !strings.Contains(string(body), `"read_only": true`) {
		t.Errorf("healthz body = %s", body)
	}
	resp, err := client.Get("http://" + addr + "/api/entries?text=docs")
	if err != nil {
		t.Fatalf("GET entries: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"total": 1`) || !strings.Contains(string(body), "mcp:https://mcp.example.test/mcp") {
		t.Errorf("entries response status=%d body=%s", resp.StatusCode, body)
	}
	resp, err = client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("GET index: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Agent Catalog") || !strings.Contains(string(body), "local-lint") || strings.Contains(string(body), "<script") {
		t.Errorf("index status=%d body prefix=%s", resp.StatusCode, string(body[:min(len(body), 200)]))
	}
	client.CloseIdleConnections()
	cancel()
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("serve exit code = %d stderr=%s", code, errBuf.String())
		}
	case <-time.After(15 * time.Second):
		// Graceful Shutdown itself may wait up to 5s for an in-flight request;
		// leave generous headroom for slow Windows CI runners.
		t.Fatal("serve did not stop after context cancellation")
	}
	if !strings.Contains(out.String(), "serving read-only catalog") || !strings.Contains(out.String(), "auth: none (loopback)") {
		t.Errorf("serve stdout = %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "server stopped") {
		t.Errorf("serve stderr = %q", errBuf.String())
	}

	// Serve with a token file on loopback: every request requires the bearer token.
	tokFile := filepath.Join(dir, "serve.tok")
	if err := os.WriteFile(tokFile, []byte("loopback-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	addr2 := freeAddr(t)
	ctx2, cancel2 := context.WithCancel(context.Background())
	notifyContext = func(parent context.Context, signals ...os.Signal) (context.Context, context.CancelFunc) {
		return context.WithCancel(ctx2)
	}
	var out2, err2 bytes.Buffer
	codeCh2 := make(chan int, 1)
	go func() {
		codeCh2 <- run([]string{"serve", "--catalog", catalogPath, "--listen", addr2, "--token-file", tokFile}, &out2, &err2)
	}()
	// Wait until the listener answers 401 (server is up, auth enforced).
	resp = waitForHTTP(t, client, "http://"+addr2+"/healthz", nil, http.StatusUnauthorized)
	resp.Body.Close()
	resp, err = client.Get("http://" + addr2 + "/api/stats")
	if err != nil {
		t.Fatalf("unauth stats: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated stats status = %d", resp.StatusCode)
	}
	resp = waitForHTTP(t, client, "http://"+addr2+"/api/stats", map[string]string{"Authorization": "Bearer loopback-token"}, http.StatusOK)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"mcp_servers": 2`) {
		t.Errorf("authenticated stats body = %s", body)
	}
	client.CloseIdleConnections()
	cancel2()
	select {
	case code := <-codeCh2:
		if code != 0 {
			t.Fatalf("token serve exit code = %d stderr=%s", code, err2.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("token serve did not stop")
	}
	if !strings.Contains(out2.String(), "auth: bearer token") {
		t.Errorf("token serve stdout = %q", out2.String())
	}
}
