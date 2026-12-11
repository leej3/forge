package server

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.kenn.io/forge/internal/browserlogin"

	"go.kenn.io/forge/internal/config"
	"go.kenn.io/forge/internal/server/authapi"
)

var browserSignInPage = template.Must(template.New("sign-in").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in to Forge</title><style>
:root{color-scheme:light dark;font:100%/1.5 system-ui}main{max-width:24rem;margin:12vh auto;padding:1rem}
label,input,button{display:block;font:inherit}input{box-sizing:border-box;width:100%;margin:.25rem 0 1rem;padding:.5rem}
button{padding:.4rem 1rem}
</style></head><body><main><h1>Sign in to Forge</h1>
{{if .}}<p role="alert">Forge did not recognize that access token. Try again.</p>{{end}}
<form method="post"><label for="password">Forge access token</label>
<input type="password" id="password" name="password" autocomplete="current-password" required autofocus>
<button type="submit">Sign in</button></form></main></body></html>`))

// hubBrowserSignIn handles document navigation only on the enrolled hub's HTTPS
// origin. The form posts to the same document, including its query and fragment.
func (s *Server) hubBrowserSignIn(cfg *config.Config) func(http.ResponseWriter, *http.Request) bool {
	if !s.daemonRequests.RequireAPIAuth || cfg == nil || !cfg.Fleet.Enabled || cfg.Fleet.RoleOrDefault() != config.FleetRoleHub {
		return nil
	}
	origin, err := url.Parse(cfg.Fleet.BaseURL)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
		return nil
	}
	// Separate stores keep a local password grant distinct from any peer identity.
	s.passwordSessions = browserlogin.NewSessionStore(func() time.Time { return s.now() })
	public := "https://" + origin.Host
	return func(w http.ResponseWriter, r *http.Request) bool {
		if (r.Method != http.MethodGet && r.Method != http.MethodPost) ||
			!strings.Contains(r.Header.Get("Accept"), "text/html") || !strings.EqualFold(r.Host, origin.Host) {
			return false
		}
		// The personal hub terminates TLS at a loopback reverse proxy which
		// preserves Host and sets X-Forwarded-Proto on the backend request.
		if r.TLS == nil && !(authapi.IsLoopbackRemoteAddr(r.RemoteAddr) && r.Header.Get("X-Forwarded-Proto") == "https") {
			return false
		}
		if r.Method == http.MethodGet && (s.hasDaemonCredential(r) || s.hasValidBrowserSession(r) || s.daemonRequests.AcceptsTailscaleServeUser(r)) {
			return false
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		invalid := r.Method == http.MethodPost
		if invalid {
			if r.Header.Get("Origin") != public || len(r.Header.Values("Origin")) != 1 {
				http.Error(w, "sign-in requires the Forge origin", http.StatusForbidden)
				return true
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid sign-in form", http.StatusBadRequest)
				return true
			}
			if token := r.PostForm.Get("password"); token != "" && authapi.TokenEqual(token, s.daemonRequests.Token) {
				session, grant, err := s.passwordSessions.Issue("daemon")
				if err != nil {
					http.Error(w, "browser session unavailable", http.StatusInternalServerError)
					return true
				}
				setBrowserSessionCookie(w, session, grant.ExpiresAt, true)
				target := public + strings.TrimSuffix(s.basePath, "/") + r.URL.RequestURI()
				http.Redirect(w, r, target, http.StatusSeeOther)
				return true
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if invalid {
			w.WriteHeader(http.StatusUnauthorized)
		}
		_ = browserSignInPage.Execute(w, invalid)
		return true
	}
}
