package webui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerSPAFallbackRoutes(t *testing.T) {
	if _, err := fs.Stat(distFS, "dist/index.html"); err != nil {
		t.Skip("internal/webui/dist/index.html not built; run `cd web && npm run build` first")
	}
	h := Handler()
	routes := []string{
		"/",
		"/nodes/node_abc123",
		"/proxies",
		"/vpn",
		"/domains",
		"/settings",
		"/assets/",
	}
	for _, path := range routes {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: expected 200 OK, got %d", path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s: expected text/html content-type, got %q", path, ct)
		}
		if !strings.Contains(rec.Body.String(), `<div id="root"></div>`) {
			t.Fatalf("GET %s: expected SPA index.html body", path)
		}
	}
}
