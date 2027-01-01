package server

import (
	"embed"
	"net/http"
)

//go:embed web
var web embed.FS

// pagePolicy lets the page load its own script and style and call this server,
// and nothing else. App names come from the devices: one that turned into
// markup still could not run a script or send the token anywhere.
const pagePolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// page serves one file of the inventory page. The files hold no data and need
// no token; the page asks for the read token and sends it to the read API. With
// the read API off there is nothing to show, so there is no page either.
func (s *Server) page(name, contentType string) http.HandlerFunc {
	body, err := web.ReadFile("web/" + name)
	if err != nil {
		panic(err) // embedded at build time
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.ReadToken == "" {
			fail(w, http.StatusNotFound, "the read API is off; set a read token to enable it")
			return
		}
		h := w.Header()
		h.Set("Content-Type", contentType)
		h.Set("Content-Security-Policy", pagePolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		w.Write(body)
	}
}
