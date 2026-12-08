package tunnel

import "testing"

func TestValidateHubURL(t *testing.T) {
	cases := []struct {
		url           string
		allowInsecure bool
		wantErr       bool
	}{
		{"https://api.example.com", false, false},
		{"wss://api.example.com", false, false},
		{"http://127.0.0.1:8038", false, false},
		{"http://localhost:8038", false, false},
		{"http://[::1]:8038", false, false},
		{"ws://127.0.0.1:8038", false, false},
		{"http://api.example.com", false, true},
		{"http://198.51.100.10:8038", false, true},
		{"ws://api.example.com", false, true},
		{"http://api.example.com", true, false},
		{"ws://api.example.com", true, false},
		{"ftp://api.example.com", true, true},
	}
	for _, tc := range cases {
		err := ValidateHubURL(tc.url, tc.allowInsecure)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateHubURL(%q, %v): expected error, got nil", tc.url, tc.allowInsecure)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateHubURL(%q, %v): unexpected error: %v", tc.url, tc.allowInsecure, err)
		}
	}
}
