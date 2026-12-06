package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/packages"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

func get(t *testing.T, h http.Handler, path string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w, w.Body.String()
}

func mustContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("missing %q", s)
		}
	}
}

func mustNotContain(t *testing.T, body string, bad ...string) {
	t.Helper()
	for _, s := range bad {
		if strings.Contains(body, s) {
			t.Errorf("must not contain %q", s)
		}
	}
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// session loads a page and returns the token and cookie a browser would hold.
func session(t *testing.T, h http.Handler) (string, *http.Cookie) {
	t.Helper()
	w, body := get(t, h, "/connections")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no csrf field on /connections")
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookie {
			if c.SameSite != http.SameSiteStrictMode || !c.HttpOnly {
				t.Errorf("csrf cookie must be SameSite=Strict and HttpOnly: %+v", c)
			}
			return m[1], c
		}
	}
	t.Fatal("no csrf cookie")
	return "", nil
}

func postForm(h http.Handler, path string, form url.Values, c *http.Cookie, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c != nil {
		r.AddCookie(c)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPagesRender(t *testing.T) {
	b := newFake()
	h := Handler(b, Options{Version: "v0.2-test"})
	fs := b.rep.Findings

	t.Run("overview", func(t *testing.T) {
		w, body := get(t, h, "/")
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		mustContain(t, body, "* Critical:", "Cryptography risk", "Internet-facing", "Long-lived data", "Mission-critical", "Widely depended on",
			"Critical", "High", "By system type", "TLS", "IPsec", "SSH", "PKI", "Code signing", "Wi-Fi", "Identity", "Libraries",
			"Prefer hybrid post-quantum key exchange", "inferred: handles customer records", `class="chip inferred"`, "label criticality=high", "load balancer lb-example-1",
			"<polyline", "11 → 6", "example-org", "Last run failed", "Scanning", "Never run", "National Security Systems")
		// tier 2 section holds the inference-basis finding
		if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("weak CSP: %q", csp)
		}
	})

	t.Run("findings", func(t *testing.T) {
		_, body := get(t, h, "/findings")
		mustContain(t, body, "9 findings.", "Critical", "High", "Medium", "Post-quantum ready", "Replace now: weak even today", "Replace: a quantum computer breaks it", "Keep for now", "Manual review", "No action: quantum-safe", "What to do",
			`href="/policies#rule-rule-at-risk"`, "<th>What to do</th>", "<th>Why</th>", `name="system"`, `name="factor"`, `name="risk"`, `name="status"`, `name="source"`, `name="exposure"`, `name="q"`)
		for _, f := range fs {
			mustContain(t, body, "/findings/"+f.Asset.ID)
		}
	})

	t.Run("filters", func(t *testing.T) {
		cases := map[string]int{
			"system=ssh": 1, "factor=long-lived-data": 1, "risk=critical": 4, "risk=high": 2, "status=not-approved": 6, "status=pq-ready": 1,
			"source=gcp": 1, "exposure=internal": 3, "basis=inference": 3, "basis=guidance": 7, "q=STRONGSWAN": 1,
			"system=tls&status=at-risk": 1, "q=nothing-matches-this": 0,
		}
		for q, n := range cases {
			_, body := get(t, h, "/findings?"+q)
			got := strings.Count(body, `class="t-title"`)
			if got != n {
				t.Errorf("%s: %d rows, want %d", q, got, n)
			}
		}
		_, body := get(t, h, "/findings?system=ssh&q=git")
		mustContain(t, body, `<option value="ssh" selected>`, `value="git"`, "1 of 9 findings match.")
	})

	t.Run("finding detail", func(t *testing.T) {
		w, body := get(t, h, "/findings/"+fs[0].Asset.ID)
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		mustContain(t, body, "What was found", "Why it is ranked here", "Classification", "How to fix it", "Attributes",
			"X25519", "SHA256:3f9a0c1d", "nginx", "1.25.3", "Observed X25519", srcP1, "rule-at-risk",
			"256-bit elliptic curves are thought to be weakened", "This explanation is an inference", "Public analysis of the non-approved list",
			"Enable the hybrid group X25519MLKEM768", `href="https://example.com/docs/hybrid-key-exchange"`, `rel="noopener noreferrer"`, "NSA PP-26-4956 p.2",
			"inferred: handles customer records", "exposure_source", "Mission-critical")
		w, _ = get(t, h, "/findings/does-not-exist")
		if w.Code != 404 {
			t.Errorf("unknown finding: status %d", w.Code)
		}
	})

	t.Run("tls", func(t *testing.T) {
		_, body := get(t, h, "/tls")
		mustContain(t, body, "TLS 1.3 everywhere?", "PQ hybrid key exchange", "Weak groups present", "Mitigation plan", "2 of 4 endpoints accept TLS 1.3",
			"legacy-appliance.example.com:443", "P-256, ffdhe2048", "gcloud compute ssl-policies update example-modern", "How to validate", "openssl s_client",
			"ssl-policy example-modern", "On: CNSA 1.0 suites", "supported, not preferred", "Mitigation plan: cannot meet the TLS profile by configuration", "Example Appliance 4.2",
			"/findings/"+fs[0].Asset.ID, "state-ok", "state-warn", "state-bad")
	})

	t.Run("products", func(t *testing.T) {
		_, body := get(t, h, "/products")
		mustContain(t, body, "OpenSSH", "8.2p1", "strongSwan", "5.9.8", "nginx", "1.25.3", "1.27.0", "Cloud KMS", "not observed", "<th>What to do</th>", "2 findings have no product recorded")
	})

	t.Run("changes", func(t *testing.T) {
		_, body := get(t, h, "/changes")
		mustContain(t, body, "New", "Changed", "Gone", "quantum safety: Keep for now → Replace: a quantum computer breaks it", "risk: Medium → Critical", "ssh://old.example.com:22", "no longer observed")
		_, body = get(t, h, "/changes?kind=gone")
		mustNotContain(t, body, "first seen", "quantum safety: Keep for now")
		mustContain(t, body, "DSA-1024")
	})

	t.Run("connections", func(t *testing.T) {
		_, body := get(t, h, "/connections")
		mustContain(t, body, "example-org", "example-project", "Last run OK", "Last run failed", "Scanning", "Never run", "permission denied: cloudkms.cryptoKeys.list",
			`action="/connections/c1/check"`, `action="/connections/c1/scan"`, `action="/connections/c1/disconnect"`, "Confirm disconnect", "This cannot be undone",
			`action="/connections/new?kind=github"`, `type="password"`, `type="checkbox"`, "<textarea", "Create a fine-grained token",
			`data-copy="cmd-github-1"`, "gh api orgs/example-org/repos", `<a class="link" href="/connect/github/start">`,
			`action="/connections/import" enctype="multipart/form-data"`, `type="file"`, `href="/templates/import-wifi.csv"`, "Watch this file", "CycloneDX")
		if n, m := strings.Count(body, "<form"), strings.Count(body, `name="csrf"`); n != m {
			t.Errorf("%d forms but %d csrf fields", n, m)
		}
	})

	t.Run("api", func(t *testing.T) {
		w, body := get(t, h, "/api/report")
		var r report.Report
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		if w.Code != 200 || len(r.Findings) != 9 || len(r.TLS) != 4 {
			t.Errorf("status %d, %d findings, %d tls", w.Code, len(r.Findings), len(r.TLS))
		}
		mustNotContain(t, body, "hunter2", fakeToken)
	})

	t.Run("static", func(t *testing.T) {
		for p, ct := range map[string]string{"/static/app.css": "text/css", "/static/app.js": "javascript", "/static/theme.js": "javascript", "/static/fonts/Geist-Variable.woff2": "font/woff2", "/static/fonts/LICENSE.txt": "text/plain"} {
			w, _ := get(t, h, p)
			if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), ct) {
				t.Errorf("%s: %d %s", p, w.Code, w.Header().Get("Content-Type"))
			}
		}
		if w, _ := get(t, h, "/static/"); w.Code != 404 {
			t.Errorf("directory listing served: %d", w.Code)
		}
		if w, _ := get(t, h, "/nope"); w.Code != 404 {
			t.Errorf("unknown path: %d", w.Code)
		}
	})
}

// Every page must escape hostile text and never render a secret.
func TestEscapingAndSecrets(t *testing.T) {
	b := newFake()
	b.problems = []connector.Problem{{Detail: `<img src=x onerror=alert(1)> token ` + fakeToken, Fix: "grant roles/viewer"}}
	h := Handler(b, Options{})
	id := b.rep.Findings[0].Asset.ID
	pages := []string{"/", "/findings", "/findings/" + id, "/tls", "/products", "/changes", "/connections", "/api/report"}
	for _, p := range pages {
		_, body := get(t, h, p)
		mustNotContain(t, body, `<script>alert(`, "hunter2", fakeToken, "should-never-render", "PRIVATE KEY")
	}
	_, body := get(t, h, "/findings/"+id)
	mustContain(t, body, "&lt;script&gt;alert(", redacted)

	var out bytes.Buffer
	if err := WriteHTML(&out, b.rep, Options{}); err != nil {
		t.Fatal(err)
	}
	mustNotContain(t, out.String(), `<script>alert(`, "hunter2", fakeToken)
	mustContain(t, out.String(), "&lt;script&gt;alert(")

	// check results are escaped and redacted too
	tok, c := session(t, h)
	w := postForm(h, "/connections/c1/check", url.Values{"csrf": {tok}}, c, nil)
	mustContain(t, w.Body.String(), "Check found 1 problem", "&lt;img src=x", "grant roles/viewer")
	mustNotContain(t, w.Body.String(), "<img src=x", fakeToken)

	// the backend's report is not modified by rendering
	if b.rep.Findings[0].Asset.Attributes["client_secret"] != "hunter2-do-not-show" {
		t.Error("sanitize modified the backend's report")
	}
}

func TestCSRF(t *testing.T) {
	b := newFake()
	h := Handler(b, Options{})
	tok, c := session(t, h)
	good := url.Values{"csrf": {tok}}

	reject := map[string]*httptest.ResponseRecorder{
		"no token":                       postForm(h, "/connections/c1/scan", url.Values{}, c, nil),
		"wrong token":                    postForm(h, "/connections/c1/scan", url.Values{"csrf": {"x"}}, c, nil),
		"no cookie":                      postForm(h, "/connections/c1/scan", good, nil, nil),
		"wrong cookie":                   postForm(h, "/connections/c1/scan", good, &http.Cookie{Name: csrfCookie, Value: "x"}, nil),
		"cross origin":                   postForm(h, "/connections/c1/scan", good, c, map[string]string{"Origin": "https://evil.example.com"}),
		"cross site fetch":               postForm(h, "/connections/c1/scan", good, c, map[string]string{"Sec-Fetch-Site": "cross-site"}),
		"null origin, no fetch metadata": postForm(h, "/connections/c1/scan", good, c, map[string]string{"Origin": "null"}),
		"disconnect":                     postForm(h, "/connections/c1/disconnect", url.Values{"confirm": {"yes"}}, c, nil),
		"connect":                        postForm(h, "/connections/new?kind=github", url.Values{"org": {"example-org"}}, c, nil),
	}
	for name, w := range reject {
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", name, w.Code)
		}
	}
	// token in the query string does not count
	if w := postForm(h, "/connections/c1/scan?csrf="+tok, url.Values{}, c, nil); w.Code != http.StatusForbidden {
		t.Errorf("query token accepted: %d", w.Code)
	}
	if len(b.calls) != 0 {
		t.Fatalf("backend was called despite rejection: %v", b.calls)
	}
	// GET never changes state
	if w, _ := get(t, h, "/connections/c1/disconnect"); w.Code == 200 || len(b.calls) != 0 {
		t.Errorf("GET on an action: %d %v", w.Code, b.calls)
	}
	// a token from another process is refused
	if w := postForm(Handler(b, Options{}), "/connections/c1/scan", good, c, nil); w.Code != http.StatusForbidden {
		t.Errorf("token reused across handlers: %d", w.Code)
	}
}

func TestActions(t *testing.T) {
	b := newFake()
	h := Handler(b, Options{})
	tok, c := session(t, h)
	form := func(kv ...string) url.Values {
		v := url.Values{"csrf": {tok}}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	same := map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"} // httptest's default Host

	if w := postForm(h, "/connections/c1/scan", form(), c, same); w.Code != 303 || w.Header().Get("Location") != "/connections?ok=scan-queued" {
		t.Errorf("scan: %d %s", w.Code, w.Header().Get("Location"))
	}
	// What browsers send for a same-origin form POST under Referrer-Policy: no-referrer.
	browser := map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}
	if w := postForm(h, "/connections/c1/scan", form(), c, browser); w.Code != 303 {
		t.Errorf("same-origin form with Origin: null refused: %d", w.Code)
	}
	if w := postForm(h, "/connections/scan", form(), c, nil); w.Code != 303 {
		t.Errorf("scan all: %d", w.Code)
	}
	if w := postForm(h, "/connections/c1/check", form(), c, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Check passed") {
		t.Errorf("check: %d", w.Code)
	}
	if w := postForm(h, "/connections/missing/check", form(), c, nil); w.Code != 502 || !strings.Contains(w.Body.String(), "no such connection") {
		t.Errorf("check error: %d", w.Code)
	}
	// disconnect needs the confirmation field
	if w := postForm(h, "/connections/c1/disconnect", form(), c, nil); w.Code != 400 {
		t.Errorf("unconfirmed disconnect: %d", w.Code)
	}
	if w := postForm(h, "/connections/c1/disconnect", form("confirm", "yes"), c, nil); w.Code != 303 {
		t.Errorf("disconnect: %d", w.Code)
	}
	// connect: only the guide's fields reach the backend; the secret is never echoed
	w := postForm(h, "/connections/new?kind=github", form("org", " example-org ", "token", "s3cret-value", "include_archived", "true", "extra", "ignored"), c, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/connections?ok=connected#conn-new1" {
		t.Errorf("connect: %d %s", w.Code, w.Header().Get("Location"))
	}
	if got := b.lastForm; got["org"] != "example-org" || got["token"] != "s3cret-value" || got["include_archived"] != "true" || len(got) != 3 {
		t.Errorf("connect form: %v", got)
	}
	// no token: the App flow creates the credential and the connection, so
	// nothing is saved here
	w = postForm(h, "/connections/new?kind=github", form("org", " example-org ", "include_archived", "true"), c, nil)
	if loc := w.Header().Get("Location"); w.Code != 303 || loc != "/connect/github/start?include_archived=true&org=example-org" {
		t.Errorf("connect without token: %d %s", w.Code, loc)
	}
	// a token of only spaces counts as empty, as the backend trims it
	w = postForm(h, "/connections/new?kind=github", form("org", "example-org", "token", "  "), c, nil)
	if loc := w.Header().Get("Location"); w.Code != 303 || !strings.HasPrefix(loc, "/connect/github/start?") {
		t.Errorf("blank token: %d %s", w.Code, loc)
	}
	if w := postForm(h, "/connections/new?kind=github", form("token", "s3cret-value"), c, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "is required") {
		t.Errorf("missing required field: %d", w.Code)
	}
	if w := postForm(h, "/connections/new?kind=nope", form(), c, nil); w.Code != 400 {
		t.Errorf("unknown kind: %d", w.Code)
	}
	b.connectErr = errors.New("bad credentials for s3cret-value? no: token rejected")
	w = postForm(h, "/connections/new?kind=github", form("org", "example-org", "token", "s3cret-value"), c, nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Could not connect") {
		t.Errorf("connect error: %d", w.Code)
	}
	if strings.Contains(w.Body.String(), `value="s3cret-value"`) {
		t.Error("secret echoed into the form")
	}

	// edit: the form is prefilled without secrets; only sent fields change
	_, page := get(t, h, "/connections")
	mustContain(t, page, `action="/connections/c1/edit"`, `name="org" value="example-org"`, `placeholder="unchanged"`, `action="/connections/c3/edit"`, ">example.com</textarea>")
	mustNotContain(t, page, "should-never-render")
	b.connectErr = nil
	w = postForm(h, "/connections/c1/edit", form("org", " other-org ", "token", "", "extra", "ignored"), c, nil)
	if w.Code != 303 || w.Header().Get("Location") != "/connections?ok=updated#conn-c1" {
		t.Errorf("edit: %d %s", w.Code, w.Header().Get("Location"))
	}
	if got := b.lastForm; got["org"] != "other-org" || got["token"] != "" || got["include_archived"] != "false" || len(got) != 3 {
		t.Errorf("edit form: %v", got)
	}
	postForm(h, "/connections/c1/edit", form("include_archived", "true"), c, nil)
	if got := b.lastForm; got["include_archived"] != "true" || len(got) != 1 {
		t.Errorf("edit form, only a checkbox sent: %v", got)
	}
	if w := postForm(h, "/connections/missing/edit", form("org", "x"), c, nil); w.Code != 400 {
		t.Errorf("edit of an unknown connection: %d", w.Code)
	}
	b.connectErr = errors.New("org is required")
	if w := postForm(h, "/connections/c1/edit", form("org", ""), c, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "Could not save") {
		t.Errorf("edit error: %d", w.Code)
	}

	want := []string{"scan:c1", "scan:c1", "scan:", "check:c1", "check:missing", "disconnect:c1", "connect:github", "connect:github", "update:c1", "update:c1", "update:c1"}
	if strings.Join(b.calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls %v, want %v", b.calls, want)
	}

	_, body := get(t, h, "/connections?ok=disconnected")
	mustContain(t, body, "Disconnected.")
	_, body = get(t, h, "/connections?ok=<b>x</b>")
	mustNotContain(t, body, "<b>x</b>")
}

func upload(h http.Handler, tok string, c *http.Cookie, name, content string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if tok != "" {
		_ = mw.WriteField("csrf", tok)
	}
	fw, _ := mw.CreateFormFile("file", name)
	_, _ = fw.Write([]byte(content))
	mw.Close()
	r := httptest.NewRequest("POST", "/connections/import", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.AddCookie(c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestImport(t *testing.T) {
	b := newFake()
	h := Handler(b, Options{})
	tok, c := session(t, h)
	if w := upload(h, tok, c, "scanner.json", `{"bomFormat":"CycloneDX"}`); w.Code != 303 {
		t.Errorf("CycloneDX import: %d %s", w.Code, w.Body.String())
	}
	b.calls = nil
	if w := upload(h, "", c, "a.csv", "x"); w.Code != 403 {
		t.Errorf("import without token: %d", w.Code)
	}
	if w := upload(h, tok, c, "a.exe", "x"); w.Code != 400 {
		t.Errorf("wrong extension: %d", w.Code)
	}
	if w := upload(h, tok, c, `..\..\dir/appliances.CSV`, "location,algorithm\nvpn.example.com,RSA-2048\n"); w.Code != 303 {
		t.Errorf("import: %d %s", w.Code, w.Body.String())
	}
	if len(b.calls) != 1 || b.calls[0] != "import:appliances.CSV" || !strings.Contains(b.lastImport, "RSA-2048") {
		t.Errorf("calls %v", b.calls)
	}
	if w := upload(h, tok, c, "big.csv", strings.Repeat("x", maxBody+1024)); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized upload: %d", w.Code)
	}
}

func TestEmptyAndErrors(t *testing.T) {
	b := newFake()
	b.rep = nil
	b.connections = nil
	h := Handler(b, Options{})
	for _, p := range []string{"/", "/findings", "/tls", "/products", "/changes", "/connections"} {
		w, body := get(t, h, p)
		if w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
		if p != "/changes" && p != "/connections" {
			mustContain(t, body, "Nothing has run yet")
		}
	}
	if w, _ := get(t, h, "/api/report"); w.Code != 404 {
		t.Errorf("api with no run: %d", w.Code)
	}
	b.currentErr = errors.New("database is locked")
	if w, body := get(t, h, "/"); w.Code != 500 || !strings.Contains(body, "database is locked") {
		t.Errorf("backend error: %d", w.Code)
	}
}

var (
	attrRe = regexp.MustCompile(`(?i)<[^>]*?\b(?:src|href|action|poster|data|srcset)\s*=\s*"([^"]*)"[^>]*>`)
	cssURL = regexp.MustCompile(`url\(\s*["']?([^"')]+)`)
)

// report.html must load nothing from the network.
func TestWriteHTMLSelfContained(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, fixtureReport(), Options{Version: "v0.2-test"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	mustContain(t, out, "<!doctype html>", "Cryptography risk", "Critical", "By system type", "<h1 class=\"page-title\">Findings</h1>", "<h1 class=\"page-title\">Findings by Artifact</h1>",
		"Move to TLS 1.3", "legacy-appliance.example.com:443", "data:font/woff2;base64,", "data-client-filters", "<details class=\"acc\"", "How to fix it",
		"This explanation is an inference", ">inference</span>", ">guidance</span>", "strongSwan", "National Security Systems", "default-src 'none'")
	if n := strings.Count(out, "data-finding"); n < 9 {
		t.Errorf("%d findings rendered", n)
	}
	refs := 0
	for _, m := range attrRe.FindAllStringSubmatch(out, -1) {
		v := m[1]
		if strings.HasPrefix(v, "#") || v == "" {
			continue
		}
		if strings.Contains(m[0], `class="link ref"`) && strings.HasPrefix(v, "https://example.com/") {
			refs++
			continue
		}
		t.Errorf("external or non-fragment reference: %s", m[0])
	}
	if refs == 0 {
		t.Error("expected documentation reference links inside findings")
	}
	for _, m := range cssURL.FindAllStringSubmatch(out, -1) {
		if !strings.HasPrefix(m[1], "data:") {
			t.Errorf("css url is not inline: %.60s", m[1])
		}
	}
	for _, bad := range []string{"<link", "@import", "src=\"//", "fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "/static/"} {
		if strings.Contains(out, bad) {
			t.Errorf("report.html contains %q", bad)
		}
	}
	// outside reference links, no absolute URL appears in markup
	stripped := regexp.MustCompile(`<a class="link ref"[^>]*>[^<]*</a>`).ReplaceAllString(out, "")
	if m := regexp.MustCompile(`https?://[^\s"'<)]+`).FindAllString(stripped, -1); len(m) > 0 {
		t.Errorf("absolute URLs outside reference links: %v", m)
	}
	if err := WriteHTML(&buf, nil, Options{}); err == nil {
		t.Error("nil report must be an error")
	}
}

// The server's own assets must not reach out either.
func TestAssetsHaveNoExternalURLs(t *testing.T) {
	for _, f := range []string{"static/app.css", "static/app.js", "static/theme.js", "templates/base.html", "templates/ui.html"} {
		b, err := assets.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := regexp.MustCompile(`(https?:)?//[a-z0-9.-]+\.[a-z]{2,}`).FindString(string(b)); m != "" {
			t.Errorf("%s references %q", f, m)
		}
	}
	if _, err := assets.ReadFile("static/fonts/LICENSE.txt"); err != nil {
		t.Error("font licence must ship next to the fonts")
	}
}

func TestRedact(t *testing.T) {
	for _, s := range []string{fakeToken, "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "AKIAABCDEFGHIJKLMNOP", "Bearer abcdefghijklmnopqrstuvwxyz"} {
		if got := redact("x " + s + " y"); strings.Contains(got, s) {
			t.Errorf("not redacted: %q", got)
		}
	}
	if redactKV("client_secret", "v") != redacted || redactKV("api_token", "v") != redacted || redactKV("negotiated", "X25519") != "X25519" {
		t.Error("redactKV")
	}
	if got := redact("SHA256:3f9a0c1d5e7b ECDSA-P256 tls://a.example.com:443"); strings.Contains(got, redacted) {
		t.Errorf("over-redaction: %q", got)
	}
}

// TestServeFixture serves the fixture for screenshots:
// PQI_DASH_ADDR=127.0.0.1:8799 go test -run TestServeFixture -timeout 0 ./internal/dashboard
func TestServeFixture(t *testing.T) {
	addr := os.Getenv("PQI_DASH_ADDR")
	if addr == "" {
		t.Skip("set PQI_DASH_ADDR to serve the fixture")
	}
	if out := os.Getenv("PQI_DASH_REPORT"); out != "" {
		var buf bytes.Buffer
		if err := WriteHTML(&buf, fixtureReport(), Options{Version: "v0.2-dev"}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Handler(newFake(), Options{Version: "v0.2-dev"}), ReadHeaderTimeout: 5 * time.Second}
	t.Logf("serving on http://%s", addr)
	_ = srv.Serve(l)
}

func TestImportTemplateDownload(t *testing.T) {
	h := Handler(newFake(), Options{})
	w, body := get(t, h, "/templates/import-wifi.csv")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), `attachment; filename="import-wifi.csv"`) || !strings.Contains(body, "system_type") {
		t.Errorf("template: %d %q", w.Code, w.Header().Get("Content-Disposition"))
	}
	for _, p := range []string{"/templates/embed.go", "/templates/nope.csv", "/templates/..%2fgo.mod"} {
		if w, _ := get(t, h, p); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestWhoFixesIt(t *testing.T) {
	b := newFake()
	a := &b.rep.Findings[0].Asset
	if a.Attributes == nil {
		a.Attributes = map[string]string{}
	}
	a.Attributes["tls_managed_by"] = "Example Host"
	h := Handler(b, Options{})
	_, body := get(t, h, "/findings?fixed_by=provider")
	mustContain(t, body, "1 of 9 findings match.", "Example Host", `name="fixed_by"`)
	_, body = get(t, h, "/findings?fixed_by=you")
	mustContain(t, body, "8 of 9 findings match.")
	_, body = get(t, h, "/")
	mustContain(t, body, "you can fix", "provider</a>", "fixed_by=provider", "Provider: Example Host")
	_, body = get(t, h, "/findings/"+url.PathEscape(a.ID))
	mustContain(t, body, "Who fixes it", "You cannot change this yourself")
}

func TestFixedBy(t *testing.T) {
	cert := func(src asset.Source, typ string) asset.CryptoAsset {
		return asset.CryptoAsset{Source: src, Usage: asset.UsageCertificate, Attributes: map[string]string{"type": typ}}
	}
	for _, c := range []struct {
		name          string
		a             asset.CryptoAsset
		who, provider string
	}{
		{"google-managed certificate", cert(asset.SourceGCP, "MANAGED"), "provider", "Google Cloud"},
		{"self-managed certificate", cert(asset.SourceGCP, "SELF_MANAGED"), "you", ""},
		{"MANAGED from another source", cert(asset.SourceRepo, "MANAGED"), "you", ""},
		{"managed TLS platform", asset.CryptoAsset{Attributes: map[string]string{"tls_managed_by": "Example Host"}}, "provider", "Example Host"},
	} {
		if who, p := fixedBy(c.a); who != c.who || p != c.provider {
			t.Errorf("%s: got %s/%q, want %s/%q", c.name, who, p, c.who, c.provider)
		}
	}
}

func TestEditFieldsLock(t *testing.T) {
	g := []connector.SetupGuide{{Kind: "k", Fields: []connector.Field{
		{Name: "org", Label: "Org", LockedBy: "app_id", LockedNote: "Tied to the App."},
		{Name: "token", Label: "Token", Secret: true, LockedBy: "app_id", LockedNote: "The App is used."},
		{Name: "note", Label: "Note"},
		{Name: "api_key", Label: "Key"},
	}}}
	c := ConnectionStatus{Connection: connector.Connection{ID: "c", Kind: "k", Config: map[string]string{"org": "o", "note": "n", "api_key": "v"}}}
	byName := func(fs []editField) map[string]editField {
		m := map[string]editField{}
		for _, f := range fs {
			m[f.Name] = f
		}
		return m
	}
	f := byName(editFields(c, g))
	if f["org"].Locked || f["org"].Value != "o" || f["token"].Locked || f["token"].Value != "" || f["note"].Value != "n" || !f["api_key"].Locked || f["api_key"].Value != "" {
		t.Errorf("without app_id: %+v", f)
	}
	c.Config["app_id"] = "1"
	f = byName(editFields(c, g))
	if !f["org"].Locked || f["org"].Value != "o" || f["org"].Note != "Tied to the App." || !f["token"].Locked || f["note"].Locked {
		t.Errorf("with app_id: %+v", f)
	}
}

func TestPolicies(t *testing.T) {
	h := Handler(newFake(), Options{})
	w, body := get(t, h, "/policies")
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	mustContain(t, body, "It follows the", `id="rule-ecc-not-approved"`, "Replace: a quantum computer breaks it",
		">guidance</span>", ">inference</span>", "Filippo Valsorda", `href="https://media.defense.gov/`, "Other profiles", "cnsa-2.0", `href="/policies"`)
	mustNotContain(t, body, `href="/changes"`)
	_, body = get(t, h, "/findings?rule=rule-legacy")
	mustContain(t, body, "findings match.")
}

func TestGettingStarted(t *testing.T) {
	h := Handler(newFake(), Options{})
	w, body := get(t, h, "/start")
	if w.Code != 200 {
		t.Fatalf("status %d", w.Code)
	}
	mustContain(t, body, "Getting started", `href="/connections"`, `href="/findings?risk=critical&amp;fixed_by=you"`, "pq-inventory.yaml", `href="/start"`, "start-step done", "<details", "connected")
	b := newFake()
	b.rep, b.connections = nil, nil
	_, body = get(t, Handler(b, Options{}), "/")
	mustContain(t, body, `href="/start"`)
}

func TestSourceOrg(t *testing.T) {
	cases := map[string]string{
		"NSA PP-26-4956 p.2 https://x":                            "NSA advisory · US government",
		"NIST SP 800-131A Rev. 2":                                 "NIST · US government",
		"FIPS 186-5 removes DSA":                                  "NIST · US government",
		"RFC 8996 deprecates TLS 1.0 and 1.1; NSA PP-26-4956 p.2": "IETF RFC · standards body",
		"X-Wing hybrid KEM, IETF draft-connolly-cfrg-xwing-kem":   "IETF draft · standards body",
		"A vendor blog":                                           "Third party",
		"":                                                        "",
	}
	for in, want := range cases {
		if got := sourceOrg(in); got != want {
			t.Errorf("sourceOrg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestArtifactsMergeAndReadableLabels(t *testing.T) {
	vs := []findingView{
		{Product: "PyJWT", Version: "2.13.0", Location: "a/requirements.txt:1", Algorithm: packages.Label(packages.AlgClassicalOnly), Status: "stopgap"},
		{Product: "pyjwt", Version: "2.15.1", Location: "b/requirements.txt:1", Algorithm: packages.Label(packages.AlgClassicalOnly), Status: "stopgap"},
		{Product: "pyjwt", Version: "2.13.0", Location: "c/requirements.txt:1", Algorithm: packages.Label(packages.AlgClassicalOnly), Status: "at-risk"},
	}
	rows, without := buildProducts(vs)
	if len(rows) != 1 || without != 0 {
		t.Fatalf("want one merged row, got %d rows", len(rows))
	}
	r := rows[0]
	if r.Count != 3 || r.Version != "2.13.0, 2.15.1" || r.Worst != "at-risk" {
		t.Errorf("merged row = %+v", r)
	}
	if len(r.Algorithms) != 1 || r.Algorithms[0] != "No post-quantum support" {
		t.Errorf("algorithms = %v", r.Algorithms)
	}
	for _, alg := range []string{packages.AlgClassicalOnly, packages.AlgPQCapable, packages.AlgUnknown} {
		if packages.Label(alg) == alg {
			t.Errorf("%s has no readable label", alg)
		}
	}
}
