// Package sign implements detached Ed25519 signing and verification for
// catalogs, exports and sibling source artifacts. It follows the detached
// sidecar convention shared by the Agent Security Stack tools: a JSON
// signature file at <file>.sig carrying the schema, key fingerprint, signed
// timestamp, file digest and base64 Ed25519 signature.
package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// SignatureSchema identifies detached Ed25519 signatures produced by agent-catalog.
	SignatureSchema = "agent-catalog.signature/v1"
	// Algorithm is the only signature algorithm supported.
	Algorithm = "ed25519"
	// SigSuffix is appended to a file path to form the default signature path.
	SigSuffix = ".sig"

	// Source artifact signature schemas understood by VerifyFile.
	SchemaMCPMap    = "mcpmap.signature/v1"
	SchemaAgentIR   = "agentir.signature/v1"
	SchemaAIG       = "agent-identity-graph.signature/v1"
	SchemaAIGExport = "aig.file-signature/v1"
)

// Signature is a detached Ed25519 signature over a file's raw bytes (or, for
// AIG snapshots, over the snapshot's SHA-256 digest string).
type Signature struct {
	Schema    string `json:"schema"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at,omitempty"`
	File      string `json:"file,omitempty"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
}

// wireSignature covers the union of fields used by all supported sidecars.
type wireSignature struct {
	Schema         string `json:"schema"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
	SignedAt       string `json:"signed_at"`
	File           string `json:"file"`
	SHA256         string `json:"sha256"`
	SnapshotSHA256 string `json:"snapshot_sha256"`
	Signature      string `json:"signature"`
}

// SignaturePath returns the default detached signature path (<file>.sig).
func SignaturePath(path string) string { return path + SigSuffix }

// KeyID returns a short fingerprint (16 hex chars) of an Ed25519 public key,
// matching the mcpmap/agentir key ID convention.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// aigKeyID returns the agent-identity-graph key ID form ("ed25519:<hex>").
func aigKeyID(pub ed25519.PublicKey) string { return "ed25519:" + KeyID(pub) }

// HashBytes returns the lowercase hex SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// GenerateKeypair writes a new Ed25519 key pair as PKCS#8/PKIX PEM files. It
// refuses to overwrite an existing private or public key file.
func GenerateKeypair(privPath, pubPath string) (string, error) {
	if strings.TrimSpace(privPath) == "" || strings.TrimSpace(pubPath) == "" {
		return "", fmt.Errorf("both private and public key paths are required")
	}
	for _, p := range []string{privPath, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("refusing to overwrite existing key file %s", p)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	if err := writeFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return "", err
	}
	if err := writeFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		return "", err
	}
	return KeyID(pub), nil
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, mode)
}

// LoadPrivateKey loads an Ed25519 PKCS#8 PEM private key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 private key", path)
	}
	return priv, nil
}

// LoadPublicKey loads an Ed25519 PKIX PEM public key.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block found", path)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 public key", path)
	}
	return pub, nil
}

// SignBytes creates a detached agent-catalog signature over data. name is
// recorded in the signature's file field (usually the base filename).
func SignBytes(name string, data []byte, privPath string, now time.Time) (Signature, error) {
	priv, err := LoadPrivateKey(privPath)
	if err != nil {
		return Signature{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pub := priv.Public().(ed25519.PublicKey)
	return Signature{
		Schema:    SignatureSchema,
		Algorithm: Algorithm,
		KeyID:     KeyID(pub),
		SignedAt:  now.UTC().Format(time.RFC3339),
		File:      filepath.Base(name),
		SHA256:    HashBytes(data),
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)),
	}, nil
}

// WriteSignature writes a detached signature JSON file.
func WriteSignature(sig Signature, path string) error {
	b, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), 0o644)
}

// SignFile signs the raw bytes of path and writes a detached signature file
// (default <path>.sig).
func SignFile(path, privPath, sigPath string, now time.Time) (Signature, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Signature{}, err
	}
	sig, err := SignBytes(filepath.Base(path), data, privPath, now)
	if err != nil {
		return Signature{}, err
	}
	if strings.TrimSpace(sigPath) == "" {
		sigPath = SignaturePath(path)
	}
	if err := WriteSignature(sig, sigPath); err != nil {
		return Signature{}, err
	}
	return sig, nil
}

// VerifyFile verifies a detached signature against the current file bytes and
// a pinned Ed25519 public key. It understands agent-catalog signatures as well
// as detached signatures produced by mcpmap, agentir and agent-identity-graph
// for source artifacts. sigPath defaults to <path>.sig. It fails closed on any
// schema, key, digest or cryptographic mismatch.
func VerifyFile(path, pubPath, sigPath string) (Signature, error) {
	if strings.TrimSpace(pubPath) == "" {
		return Signature{}, fmt.Errorf("public key path is required")
	}
	if strings.TrimSpace(sigPath) == "" {
		sigPath = SignaturePath(path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Signature{}, err
	}
	rawSig, err := os.ReadFile(sigPath)
	if err != nil {
		return Signature{}, fmt.Errorf("read signature: %w", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return Signature{}, err
	}
	return VerifyBytes(data, pub, rawSig)
}

// VerifyBytes verifies raw file data against a detached signature document and
// an already-loaded public key.
func VerifyBytes(data []byte, pub ed25519.PublicKey, rawSig []byte) (Signature, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Signature{}, fmt.Errorf("invalid Ed25519 public key length %d", len(pub))
	}
	var ws wireSignature
	if err := json.Unmarshal(rawSig, &ws); err != nil {
		return Signature{}, fmt.Errorf("parse signature: %w", err)
	}
	if ws.Algorithm != Algorithm {
		return Signature{}, fmt.Errorf("unsupported signature algorithm %q", ws.Algorithm)
	}
	digest := HashBytes(data)
	keyID := KeyID(pub)
	var signedMsg []byte
	sigDigest := ws.SHA256
	signedMsg = data
	switch ws.Schema {
	case SignatureSchema, SchemaMCPMap, SchemaAgentIR:
		if !strings.EqualFold(ws.SHA256, digest) {
			return Signature{}, fmt.Errorf("file sha256 does not match signed digest (file changed after signing)")
		}
	case SchemaAIG:
		sigDigest = ws.SnapshotSHA256
		if !strings.EqualFold(sigDigest, digest) {
			return Signature{}, fmt.Errorf("snapshot hash mismatch: file is %s, signature is for %s", digest, sigDigest)
		}
		signedMsg = []byte(digest)
		keyID = aigKeyID(pub)
	case SchemaAIGExport:
		if !strings.EqualFold(ws.SHA256, digest) {
			return Signature{}, fmt.Errorf("file sha256 does not match signed digest (file changed after signing)")
		}
		signedMsg = []byte("aig-file:" + digest)
		keyID = aigKeyID(pub)
	default:
		return Signature{}, fmt.Errorf("unsupported signature schema %q", ws.Schema)
	}
	if ws.KeyID != keyID {
		return Signature{}, fmt.Errorf("signature key id %q does not match public key %q", ws.KeyID, keyID)
	}
	raw, err := base64.StdEncoding.DecodeString(ws.Signature)
	if err != nil {
		return Signature{}, fmt.Errorf("decode signature: %w", err)
	}
	if len(raw) != ed25519.SignatureSize || !ed25519.Verify(pub, signedMsg, raw) {
		return Signature{}, fmt.Errorf("ed25519 signature verification failed")
	}
	return Signature{
		Schema:    ws.Schema,
		Algorithm: ws.Algorithm,
		KeyID:     ws.KeyID,
		SignedAt:  ws.SignedAt,
		File:      ws.File,
		SHA256:    strings.ToLower(sigDigest),
		Signature: ws.Signature,
	}, nil
}

// VerifySourceFile verifies the detached <path>.sig sidecar for an imported
// source artifact. When the sidecar is absent it returns (nil, false, nil)
// unless require is true, in which case it fails.
func VerifySourceFile(path, pubPath string, require bool) (*Signature, bool, error) {
	sigPath := SignaturePath(path)
	if _, err := os.Stat(sigPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if require {
				return nil, false, fmt.Errorf("missing signature %s (--require-signature)", sigPath)
			}
			return nil, false, nil
		}
		return nil, false, err
	}
	sig, err := VerifyFile(path, pubPath, sigPath)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", sigPath, err)
	}
	return &sig, true, nil
}
