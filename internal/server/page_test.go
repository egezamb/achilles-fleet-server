package server

import (
	"net/http"
	"regexp"
	"testing"
)

func TestPageIsServedWithAPolicy(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, nil)
	for path, contentType := range map[string]string{
		"/": "text/html; charset=utf-8", "/ui/app.js": "text/javascript; charset=utf-8", "/ui/style.css": "text/css; charset=utf-8",
	} {
		rec := do(t, h, "GET", path, "", "")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != contentType || rec.Body.Len() == 0 {
			t.Errorf("GET %s: %d, %q, %d bytes", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
		if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" {
			t.Errorf("GET %s: policy %q", path, csp)
		}
	}
	// The page is at / only, not at every path nothing else answers.
	if rec := do(t, h, "GET", "/nope", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope: %d, want 404", rec.Code)
	}
}

// The policy blocks inline code, so a page with some would load and do nothing.
func TestPageHasNoInlineCode(t *testing.T) {
	h := newServer(t, Config{ReadToken: readToken}, nil)
	html := do(t, h, "GET", "/", "", "").Body.String()
	if m := regexp.MustCompile(`(?i)<script>|<style|\son[a-z]+=|\sstyle=|https?://`).FindString(html); m != "" {
		t.Errorf("index.html has %q, which the policy blocks", m)
	}
	js := do(t, h, "GET", "/ui/app.js", "", "").Body.String()
	if m := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(`).FindString(js); m != "" {
		t.Errorf("app.js uses %q: what devices report must stay text", m)
	}
}

func TestNoPageWithoutTheReadAPI(t *testing.T) {
	h := newServer(t, Config{}, nil)
	for _, path := range []string{"/", "/ui/app.js", "/ui/style.css"} {
		if rec := do(t, h, "GET", path, "", ""); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s with the read API off: %d, want 404", path, rec.Code)
		}
	}
}
