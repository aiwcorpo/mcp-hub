package login

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/crypto/bcrypt"

	"github.com/aiwcorpo/mcp-hub/internal/access"
	"github.com/aiwcorpo/mcp-hub/internal/config"
	"github.com/aiwcorpo/mcp-hub/internal/store/memory"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeProvider struct {
	srv      *httptest.Server
	signer   jose.Signer
	key      *rsa.PrivateKey
	mu       sync.Mutex
	codes    map[string]authz
	redirect string
}

type authz struct{ nonce, challenge string }

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("JWT"))
	f := &fakeProvider{signer: signer, key: key, codes: map[string]authz{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "end_session_endpoint": f.srv.URL + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := "code-" + q.Get("state")
		f.mu.Lock()
		f.codes[code] = authz{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
		f.mu.Unlock()
		if q.Get("code_challenge_method") != "S256" {
			http.Error(w, "PKCE required", 400)
			return
		}
		u, _ := url.Parse(q.Get("redirect_uri"))
		v := u.Query()
		v.Set("code", code)
		v.Set("state", q.Get("state"))
		u.RawQuery = v.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		a, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != a.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		id, _ := jwt.Signed(f.signer).Claims(jwt.Claims{
			Issuer: f.srv.URL, Subject: "u-42", Audience: jwt.Audience{"portal"},
			Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour)), IssuedAt: jwt.NewNumericDate(time.Now()),
		}).Claims(map[string]any{"nonce": a.nonce, "preferred_username": "hub-admin", "email": "hub-admin@corp.test", "groups": []string{"mcp-admin", "mcp-sample-write", "hr"}}).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": id})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

type app struct {
	srv    *httptest.Server
	mgr    *Manager
	client *http.Client
}

func newApp(t *testing.T, idp func(publicURL string) *access.IdP) *app {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	var provider *access.IdP
	if idp != nil {
		provider = idp(srv.URL)
	}
	mgr := New(memory.New(), provider, "mcp-", srv.URL, quiet)
	mux := http.NewServeMux()
	mgr.Register(mux)
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		p, s, err := mgr.Authenticate(r)
		if err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": p.Subject, "name": p.Username, "admin": p.IsAdmin(), "groups": p.Groups, "csrf": s.CSRFToken, "local": s.Local})
	})
	mux.HandleFunc("POST /mutate", func(w http.ResponseWriter, r *http.Request) {
		_, s, err := mgr.Authenticate(r)
		if err != nil || !mgr.CheckCSRF(r, s) {
			http.Error(w, "csrf", 403)
			return
		}
		w.WriteHeader(204)
	})
	srv.Config.Handler = mux

	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	return &app{srv: srv, mgr: mgr, client: c}
}

func (a *app) whoami(t *testing.T) (int, map[string]any) {
	t.Helper()
	resp, err := a.client.Get(a.srv.URL + "/whoami")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func oidcApp(t *testing.T) (*app, *fakeProvider) {
	f := newFakeProvider(t)
	a := newApp(t, func(public string) *access.IdP {
		return access.NewIdP(config.OIDC{Issuer: f.srv.URL, ClientID: "portal", ClientSecret: "s", Audience: "mcp-hub", GroupsClaim: "groups", GroupPrefix: "mcp-"}, public)
	})
	return a, f
}

func TestOIDCLoginFlow(t *testing.T) {
	a, _ := oidcApp(t)

	if code, _ := a.whoami(t); code != 401 {
		t.Fatalf("whoami before login = %d", code)
	}
	resp, err := a.client.Get(a.srv.URL + "/auth/login?next=/servers")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Request.URL.Path != "/servers" {
		t.Fatalf("landed on %s, want the requested page", resp.Request.URL)
	}

	code, who := a.whoami(t)
	if code != 200 || who["sub"] != "u-42" || who["name"] != "hub-admin" || who["admin"] != true {
		t.Fatalf("whoami = %d %v", code, who)
	}
	for _, g := range who["groups"].([]any) {
		if g == "hr" {
			t.Fatal("group without prefix reached the session")
		}
	}

	req, _ := http.NewRequest("POST", a.srv.URL+"/mutate", nil)
	r, _ := a.client.Do(req)
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("mutation without CSRF token = %d", r.StatusCode)
	}
	req, _ = http.NewRequest("POST", a.srv.URL+"/mutate", nil)
	req.Header.Set(CSRFHeader, who["csrf"].(string))
	r, _ = a.client.Do(req)
	r.Body.Close()
	if r.StatusCode != 204 {
		t.Fatalf("mutation with CSRF token = %d", r.StatusCode)
	}
	req, _ = http.NewRequest("POST", a.srv.URL+"/mutate", nil)
	req.Header.Set(CSRFHeader, who["csrf"].(string))
	req.Header.Set("Origin", "https://evil.test")
	r, _ = a.client.Do(req)
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("mutation from another origin = %d", r.StatusCode)
	}

	a.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, _ = http.NewRequest("POST", a.srv.URL+"/auth/logout", nil)
	req.Header.Set(CSRFHeader, who["csrf"].(string))
	r, err = a.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	loc := r.Header.Get("Location")
	if r.StatusCode != 303 || !strings.Contains(loc, "/logout?") || !strings.Contains(loc, "client_id=portal") {
		t.Fatalf("logout = %d %s", r.StatusCode, loc)
	}
	if code, _ := a.whoami(t); code != 401 {
		t.Fatalf("session survived logout: %d", code)
	}
}

func TestCallbackRefusesForgedState(t *testing.T) {
	a, _ := oidcApp(t)
	a.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	for name, target := range map[string]string{
		"no flow cookie": "/auth/callback?state=x&code=y",
		"empty":          "/auth/callback",
	} {
		resp, err := a.client.Get(a.srv.URL + target)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Errorf("%s: status %d, want 400", name, resp.StatusCode)
		}
	}

	resp, _ := a.client.Get(a.srv.URL + "/auth/login")
	resp.Body.Close()
	u, _ := url.Parse(a.srv.URL)
	var flowState string
	for _, c := range a.client.Jar.Cookies(u) {
		if c.Name == flowCookie {
			flowState = c.Value
		}
	}
	if flowState == "" {
		t.Fatal("login did not set the flow cookie")
	}
	resp, _ = a.client.Get(a.srv.URL + "/auth/callback?state=other&code=y")
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("state mismatch: status %d", resp.StatusCode)
	}
	if code, _ := a.whoami(t); code != 401 {
		t.Error("a session was created from a forged callback")
	}
}

func TestLocalLogin(t *testing.T) {
	a := newApp(t, nil)
	dir := t.TempDir()
	file := filepath.Join(dir, "pw")
	if err := os.WriteFile(file, []byte("s3cret-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBootstrapAdmin(context.Background(), a.mgr.Store, file, quiet); err != nil {
		t.Fatal(err)
	}
	a.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	post := func(user, pass string) *http.Response {
		resp, err := a.client.PostForm(a.srv.URL+"/auth/local", url.Values{"username": {user}, "password": {pass}, "next": {"/x"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if r := post("admin", "wrong"); r.StatusCode != 401 {
		t.Fatalf("wrong password = %d", r.StatusCode)
	}
	if r := post("nobody", "s3cret-pass"); r.StatusCode != 401 {
		t.Fatalf("unknown user = %d", r.StatusCode)
	}
	r := post("admin", "s3cret-pass")
	if r.StatusCode != 303 || r.Header.Get("Location") != "/x" {
		t.Fatalf("login = %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	code, who := a.whoami(t)
	if code != 200 || who["local"] != true || who["admin"] != true {
		t.Fatalf("whoami = %d %v", code, who)
	}

	if err := os.WriteFile(file, []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureBootstrapAdmin(context.Background(), a.mgr.Store, file, quiet); err != nil {
		t.Fatal(err)
	}
	if r := post("admin", "s3cret-pass"); r.StatusCode != 401 {
		t.Fatalf("old password after rotation = %d", r.StatusCode)
	}
	if r := post("admin", "rotated"); r.StatusCode != 303 {
		t.Fatalf("new password = %d", r.StatusCode)
	}
}

func TestLocalLoginRateLimitAndOrigin(t *testing.T) {
	a := newApp(t, nil)
	a.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	limited := false
	for i := 0; i < maxAttempts+2; i++ {
		resp, _ := a.client.PostForm(a.srv.URL+"/auth/local", url.Values{"username": {"admin"}, "password": {"x"}})
		resp.Body.Close()
		if resp.StatusCode == 429 {
			limited = true
		}
	}
	if !limited {
		t.Fatal("no rate limit after repeated failures")
	}

	b := newApp(t, nil)
	req, _ := http.NewRequest("POST", b.srv.URL+"/auth/local", strings.NewReader("username=admin&password=x"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.test")
	resp, _ := b.client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin login = %d", resp.StatusCode)
	}
}

func TestLocalLoginDisabledWithIdP(t *testing.T) {
	a, _ := oidcApp(t)
	resp, err := a.client.PostForm(a.srv.URL+"/auth/local", url.Values{"username": {"admin"}, "password": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("local login with an IdP configured = %d, want 404", resp.StatusCode)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "/",
		"/servers":            "/servers",
		"/a?b=c":              "/a?b=c",
		"//evil.test":         "/",
		"https://evil.test":   "/",
		"/\\evil.test":        "/",
		"javascript:alert(1)": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMissingPasswordFileKeepsLocalLoginClosed(t *testing.T) {
	st := memory.New()
	if err := EnsureBootstrapAdmin(context.Background(), st, "/nonexistent/pw", quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetLocalUserHash(context.Background(), BootstrapUser); err == nil {
		t.Fatal("a user was created without a password file")
	}
}

func TestPutFlowIsBounded(t *testing.T) {
	m := New(memory.New(), nil, "mcp-", "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	f := flow{expires: time.Now().Add(flowTTL)}
	for i := 0; i < maxFlows; i++ {
		if !m.putFlow(strconv.Itoa(i), f) {
			t.Fatalf("refused flow %d below the cap", i)
		}
	}
	if m.putFlow("one-too-many", f) {
		t.Fatal("flow accepted above the cap")
	}
	if _, ok := m.takeFlow("0"); !ok {
		t.Fatal("stored flow lost")
	}
	if !m.putFlow("fits-again", f) {
		t.Fatal("flow refused after a slot was freed")
	}
}

func TestLocalSessionDiesWhenIdPAppears(t *testing.T) {
	a := newApp(t, nil)
	if err := a.mgr.Store.SetLocalUser(context.Background(), BootstrapUser, mustHash(t, "pw")); err != nil {
		t.Fatal(err)
	}
	resp, err := a.client.PostForm(a.srv.URL+"/auth/local", url.Values{"username": {BootstrapUser}, "password": {"pw"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if status, _ := a.whoami(t); status != 200 {
		t.Fatalf("local session = %d", status)
	}
	a.mgr.IdP = access.NewIdP(config.OIDC{Issuer: "https://idp.invalid", ClientID: "portal", Audience: "mcp-hub"}, a.srv.URL)
	if status, _ := a.whoami(t); status != 401 {
		t.Fatalf("local session after IdP configured = %d, want 401", status)
	}
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}
