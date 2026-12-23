package commonssl

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	h, err := Hash("sha3-512", []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hex.EncodeToString(h), "b751850b1a57168a5693cd924b6b096e") {
		t.Fatalf("sha3-512: %x", h)
	}
	kp, err := Call("kem_keygen", "ml-kem-1024", nil)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := Call("kem_encaps", "ml-kem-1024", nil, kp[0])
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Call("kem_decaps", "ml-kem-1024", nil, kp[1], enc[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec[0].([]byte), enc[1].([]byte)) {
		t.Fatal("ml-kem-1024: shared secrets differ")
	}
	if _, err := Hash("no-such-algorithm", nil); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	if Version() != "0.0.3" {
		t.Fatal("version " + Version())
	}
	a, err := Algorithms()
	if err != nil || len(a) < 100 {
		t.Fatalf("algorithms: %d %v", len(a), err)
	}
	t.Logf("CommonSSL %s for Go ok: %d algorithms", Version(), len(a))
}
