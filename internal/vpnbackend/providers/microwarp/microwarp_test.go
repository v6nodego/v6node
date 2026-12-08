package microwarp

import "testing"

func TestMicroWARPValidate(t *testing.T) {
	sec, err := Validate("socks5://localhost:1080", "u1", "p1", "masque", "SG", "Singapore")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sec.SocksAddr != "127.0.0.1:1080" || sec.Protocol != "masque" {
		t.Fatalf("unexpected secret: %+v", sec)
	}
	if _, err := Validate("8.8.8.8:1080", "", "", "wg", "", ""); err == nil {
		t.Fatal("expected non-loopback address to be rejected")
	}
}
