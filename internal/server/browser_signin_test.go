package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"
	"go.kenn.io/forge/internal/browserlogin"
	"go.kenn.io/forge/internal/config"
	"go.kenn.io/forge/internal/server/authapi"
	"go.kenn.io/forge/internal/testutil/dbtest"
)

func TestHubBrowserSignIn(t *testing.T) {
	const host = "forge.example.test:8443"
	const origin = "https://" + host
	const pr = "/host/github.com/pulls/github/example/archive/3003?view=a%2Fb&tab=checks"
	const token = "test-hub-token"
	ui := fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<html><head></head><body>Test Forge app</body></html>")},
		"assets/app.js": &fstest.MapFile{Data: []byte("/* test frontend */")},
	}
	cfg := &config.Config{Fleet: config.Fleet{Enabled: true, Role: config.FleetRoleHub, BaseURL: origin}}
	srv := New(dbtest.Open(t), nil, ui, "/", cfg, ServerOptions{DaemonAccess: authapi.DaemonAccessOptions{Token: token, RequireAPIAuth: true}, HostCheck: authapi.HostCheckOptions{
		Bind: config.HostKey{Host: "127.0.0.1", Port: "8091"}, Allowed: []config.HostKey{{Host: "forge.example.test", Port: "8443"}},
	}})
	now := time.Now().UTC().Truncate(time.Second)
	srv.now = func() time.Time { return now }
	request := func(method, path, password string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(url.Values{"password": {password}}.Encode()))
		r.Host = host
		r.RemoteAddr = "127.0.0.1:45678"
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", origin)
		}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := request(http.MethodGet, path, "")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return serve(r)
	}
	initial := get(pr, nil)
	require.Equal(t, http.StatusOK, initial.Code)
	require.Contains(t, initial.Body.String(), `autocomplete="current-password"`)
	require.Equal(t, "no-store", initial.Header().Get("Cache-Control"))
	require.NotContains(t, initial.Body.String(), token)
	require.Equal(t, http.StatusUnauthorized, get("/api/v1/snapshot", nil).Code)
	require.Equal(t, http.StatusOK, get("/healthz", nil).Code)
	require.Equal(t, "/* test frontend */", get("/assets/app.js", nil).Body.String())

	denied := serve(request(http.MethodPost, pr, "wrong"))
	require.Equal(t, http.StatusUnauthorized, denied.Code)
	require.Contains(t, denied.Body.String(), "Try again")
	require.Empty(t, denied.Header().Get("Set-Cookie"))
	other := request(http.MethodPost, pr, token)
	other.Header.Set("Origin", "https://another.example.test")
	require.Equal(t, http.StatusForbidden, serve(other).Code)

	success := serve(request(http.MethodPost, pr, token))
	require.Equal(t, http.StatusSeeOther, success.Code)
	require.Equal(t, origin+pr, success.Header().Get("Location"))
	cookies := success.Result().Cookies()
	require.Len(t, cookies, 1)
	cookie := cookies[0]
	require.Equal(t, authapi.BrowserSessionCookieName, cookie.Name)
	require.NotEqual(t, token, cookie.Value)
	require.True(t, cookie.HttpOnly && cookie.Secure)
	require.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
	require.True(t, now.Add(browserlogin.SessionTTL).Equal(cookie.Expires))
	require.Contains(t, get(pr, cookie).Body.String(), "Test Forge app")
	require.Equal(t, http.StatusOK, get("/api/v1/snapshot", cookie).Code)
	now = now.Add(browserlogin.SessionTTL + time.Second)
	require.Contains(t, get(pr, cookie).Body.String(), "Sign in to Forge")
	require.Equal(t, http.StatusUnauthorized, get("/api/v1/snapshot", cookie).Code)
	require.Contains(t, get(pr, &http.Cookie{Name: authapi.AuthCookieName, Value: token}).Body.String(), "Test Forge app")

	renewed := serve(request(http.MethodPost, pr, token))
	require.Equal(t, http.StatusSeeOther, renewed.Code)
	require.NotEqual(t, cookie.Value, renewed.Result().Cookies()[0].Value)
	require.Equal(t, origin+pr, renewed.Header().Get("Location"))
}
