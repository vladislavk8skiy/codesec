package httpguard

import (
	"net/http/httptest"
	"testing"
)

func TestAllowed(t *testing.T) {
	cases := []struct {
		method, site, origin string
		want                 bool
	}{
		{"GET", "cross-site", "https://evil.example", true},
		{"POST", "", "", true},
		{"POST", "same-origin", "http://127.0.0.1:8080", true},
		{"POST", "none", "", true},
		{"POST", "cross-site", "", false},
		{"POST", "same-site", "", false},
		{"POST", "", "https://evil.example", false},
		{"POST", "", "null", false},
		{"PUT", "", "http://127.0.0.1:8080", true},
		{"DELETE", "", "http://other:8080", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://127.0.0.1:8080/ui/scans", nil)
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := Allowed(r); got != c.want {
			t.Errorf("%s site=%q origin=%q: got %v, want %v", c.method, c.site, c.origin, got, c.want)
		}
	}
}
