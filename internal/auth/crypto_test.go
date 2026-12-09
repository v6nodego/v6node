package auth

import "testing"

func TestValidateProxyUsername(t *testing.T) {
	for _, ok := range []string{"u1", "proxy_60000", "khach-01.vip"} {
		if err := ValidateProxyUsername(ok); err != nil {
			t.Fatalf("expected valid username %q, got error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "has space", "user:pass", "user@host", "line\nbreak"} {
		if err := ValidateProxyUsername(bad); err == nil {
			t.Fatalf("expected invalid username %q to fail", bad)
		}
	}
}

func TestValidateProxyPassword(t *testing.T) {
	for _, ok := range []string{"Abcdef12", "Pass1234!", "Z9a8b7c6d5", "Strong#Pass99"} {
		if err := ValidateProxyPassword(ok); err != nil {
			t.Fatalf("expected valid password %q, got error: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"Ab12345",     // 7 chars (< 8)
		"abcdefgh1",   // missing uppercase
		"ABCDEFGH1",   // missing lowercase
		"Abcdefgh",    // missing digit
		"Abcd 1234",   // whitespace
		"Abcd1234\n",  // control char
	} {
		if err := ValidateProxyPassword(bad); err == nil {
			t.Fatalf("expected invalid password %q to fail", bad)
		}
	}
}

func TestRandomStrongPassword(t *testing.T) {
	for i := 0; i < 500; i++ {
		p, err := RandomStrongPassword(12)
		if err != nil {
			t.Fatalf("RandomStrongPassword failed: %v", err)
		}
		if len(p) != 12 {
			t.Fatalf("expected len 12, got %d (%q)", len(p), p)
		}
		if err := ValidateProxyPassword(p); err != nil {
			t.Fatalf("generated password %q failed validation: %v", p, err)
		}
	}
}
