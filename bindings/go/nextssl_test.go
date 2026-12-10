package nextssl

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	h, err := Hash("sha3-256", []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(h) != "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" {
		t.Fatalf("sha3-256: %x", h)
	}
	kp, err := Call("kem_keygen", "ml-kem-768", nil)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := Call("kem_encaps", "ml-kem-768", nil, kp[0])
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Call("kem_decaps", "ml-kem-768", nil, kp[1], enc[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec[0].([]byte), enc[1].([]byte)) {
		t.Fatal("ml-kem-768: shared secrets differ")
	}
	if _, err := Hash("no-such-algorithm", nil); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	a, err := Algorithms()
	if err != nil || len(a) < 100 {
		t.Fatalf("algorithms: %d %v", len(a), err)
	}
}
