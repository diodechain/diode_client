package rpc

import (
	"bufio"
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/diodechain/diode_client/crypto"
	"github.com/diodechain/diode_client/db"
	"github.com/diodechain/diode_client/util"
)

func TestNormalizePrivatePEM_piFixture(t *testing.T) {
	t.Parallel()

	pemBytes := mustDBPrivateKey(t, filepath.Join("..", "pi.db"))
	before := clientPubkeyFromPEM(t, pemBytes)

	normalized, err := crypto.NormalizePrivatePEM(pemBytes)
	if err != nil {
		t.Fatalf("NormalizePrivatePEM: %v", err)
	}
	if bytes.Equal(pemBytes, normalized) {
		t.Fatal("expected explicit-curve PEM to be rewritten")
	}

	block, _ := pem.Decode(normalized)
	if block == nil {
		t.Fatal("normalized pem is invalid")
	}
	if !crypto.PrivateDERUsesNamedCurve(block.Bytes) {
		t.Fatal("expected normalized PEM to use named-curve encoding")
	}
	if len(block.Bytes) > 150 {
		t.Fatalf("expected compact DER, got %d bytes", len(block.Bytes))
	}

	after := clientPubkeyFromPEM(t, normalized)
	if util.PubkeyToAddress(before) != util.PubkeyToAddress(after) {
		t.Fatalf("address changed during normalization: %x -> %x", util.PubkeyToAddress(before), util.PubkeyToAddress(after))
	}
}

func TestNormalizePrivatePEM_namedCurveUnchanged(t *testing.T) {
	t.Parallel()

	pemBytes := mustDBPrivateKey(t, filepath.Join("..", "wallet1.db"))
	normalized, err := crypto.NormalizePrivatePEM(pemBytes)
	if err != nil {
		t.Fatalf("NormalizePrivatePEM: %v", err)
	}
	if !bytes.Equal(pemBytes, normalized) {
		t.Fatal("expected named-curve PEM to remain unchanged")
	}
}

func TestNormalizePrivatePEM_shortScalar(t *testing.T) {
	t.Parallel()

	scalar32 := []byte{
		0x00, 0x26, 0xf4, 0x2f, 0x9a, 0x52, 0xfa, 0xed,
		0x4b, 0xd0, 0xd6, 0x7f, 0x0e, 0x76, 0x24, 0xfa,
		0x4f, 0x49, 0xf6, 0xfb, 0x77, 0x4b, 0xd7, 0x25,
		0xef, 0x36, 0x52, 0xdc, 0x94, 0xf5, 0x65, 0x7a,
	}
	der, err := asn1.Marshal(cryptoECPrivateKey{Version: 1, PrivateKey: scalar32[1:]})
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if ValidatePrivatePEM(pemBytes) {
		t.Fatal("expected strict validation to fail before normalization")
	}

	normalized, err := crypto.NormalizePrivatePEM(pemBytes)
	if err != nil {
		t.Fatalf("NormalizePrivatePEM: %v", err)
	}
	if !ValidatePrivatePEM(normalized) {
		t.Fatal("expected normalized PEM to validate")
	}
}

func TestEnsurePrivatePEM_normalizesExplicitCurve(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "test.db")
	orig := mustDBPrivateKey(t, filepath.Join("..", "pi.db"))
	database, err := db.OpenFile(dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Put("private", orig); err != nil {
		t.Fatal(err)
	}

	db.DB = database
	defer func() { db.DB = nil }()

	normalized := EnsurePrivatePEM()
	if bytes.Equal(orig, normalized) {
		t.Fatal("expected EnsurePrivatePEM to normalize explicit-curve key")
	}
	if !ValidatePrivatePEM(normalized) {
		t.Fatal("expected normalized key to validate")
	}

	stored, err := database.Get("private")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, normalized) {
		t.Fatal("expected normalized key to be persisted")
	}
}

type cryptoECPrivateKey struct {
	Version    int
	PrivateKey []byte
}

func mustDBPrivateKey(t *testing.T, dbPath string) []byte {
	t.Helper()
	if _, err := os.Stat(dbPath); err != nil {
		t.Skipf("%s unavailable: %v", dbPath, err)
	}
	database, err := db.OpenFile(dbPath, false)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	key, err := database.Get("private")
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	return key
}

func clientPubkeyFromPEM(t *testing.T, pemBytes []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("invalid pem")
	}
	priv, err := crypto.DerToECDSA(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := crypto.MarshalPubkey(&priv.PublicKey)
	if pub == nil {
		t.Fatal("invalid public key")
	}
	return pub
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestSSLReadWriteMessage(t *testing.T) {
	t.Parallel()

	payload := []byte("hello-diode-frame")
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)

	s := &SSL{reader: bufio.NewReader(&oneByteReader{data: frame})}
	msg, err := s.readMessage()
	if err != nil {
		t.Fatalf("readMessage split read failed: %v", err)
	}
	if !bytes.Equal(msg.Buffer, payload) {
		t.Fatalf("got payload %q, want %q", msg.Buffer, payload)
	}

	sZero := &SSL{reader: bufio.NewReader(&oneByteReader{data: []byte{0, 0}})}
	if _, err := sZero.readMessage(); err == nil {
		t.Fatal("expected error for 0-length frame")
	}

	if err := (&SSL{}).sendMessage(nil); err == nil {
		t.Fatal("expected error for empty sendMessage payload")
	}
	if err := (&SSL{}).sendMessage(make([]byte, 65536)); err == nil {
		t.Fatal("expected error for oversized sendMessage payload")
	}
}
