package dashboard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	importtemplates "github.com/mvdmanish4/pq-inventory/templates"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

//go:embed static templates
var assets embed.FS

const (
	csrfCookie  = "pqi_csrf"
	csrfField   = "csrf"
	maxBody     = 8 << 20 // uploads and forms
	maxFindings = 500     // rows rendered on /findings
	changeLimit = 500
)

// csp allows only what the binary itself serves: no inline script or style,
// no third-party origin, no framing.
const csp = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

var funcs = template.FuncMap{
	"plural":      plural,
	"factorLabel": factorLabel,
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[fmt.Sprint(kv[i])] = kv[i+1]
		}
		return m
	},
	"join":      strings.Join,
	"linkify":   linkify,
	"add":       func(a, b int) int { return a + b },
	"fieldID":   func(kind, name string) string { return "f-" + kind + "-" + name },
	"basename":  path.Base,
	"sourceOrg": sourceOrg,
}

// sourceOrg names who published the source a rule cites, so a reader can
// tell a government advisory from a standards body or a third party. The
// first source in the text decides.
func sourceOrg(src string) string {
	type org struct{ match, label string }
	orgs := []org{
		{"NSA ", "NSA advisory · US government"},
		{"NIST", "NIST · US government"},
		{"FIPS", "NIST · US government"},
		{"draft-", "IETF draft · standards body"},
		{"RFC", "IETF RFC · standards body"},
	}
	best, at := "", -1
	for _, o := range orgs {
		if i := strings.Index(src, o.match); i >= 0 && (at < 0 || i < at) {
			best, at = o.label, i
		}
	}
	if best == "" && strings.TrimSpace(src) != "" {
		return "Third party"
	}
	return best
}

// linkify escapes s and turns https:// URLs and local /connect/ paths into
// links, so setup steps can point at an interactive flow.
func linkify(s string) template.HTML {
	var b strings.Builder
	for i, w := range strings.Split(s, " ") {
		if i > 0 {
			b.WriteByte(' ')
		}
		core := strings.TrimRight(w, ".,;:)")
		tail := w[len(core):]
		switch {
		case strings.HasPrefix(core, "https://") && isHTTP(core):
			fmt.Fprintf(&b, `<a class="link" href="%s" target="_blank" rel="noopener noreferrer">%s</a>%s`, template.HTMLEscapeString(core), template.HTMLEscapeString(core), template.HTMLEscapeString(tail))
		case strings.HasPrefix(core, "/connect/") && !strings.Contains(core, "//") && !strings.ContainsAny(core, "\\\n\r"):
			fmt.Fprintf(&b, `<a class="link" href="%s">%s</a>%s`, template.HTMLEscapeString(core), template.HTMLEscapeString(core), template.HTMLEscapeString(tail))
		default:
			b.WriteString(template.HTMLEscapeString(w))
		}
	}
	return template.HTML(b.String())
}

func mustTemplates() map[string]*template.Template {
	base := template.Must(template.New("base").Funcs(funcs).ParseFS(assets, "templates/base.html", "templates/ui.html"))
	out := map[string]*template.Template{}
	for _, p := range []string{"overview", "findings", "finding", "products", "changes", "policies", "start", "connections", "tls", "error"} {
		t := template.Must(base.Clone())
		out[p] = template.Must(t.ParseFS(assets, "templates/"+p+".html"))
	}
	rep := template.Must(template.New("report").Funcs(funcs).ParseFS(assets, "templates/ui.html", "templates/report.html"))
	out["report"] = rep
	return out
}

var templates = mustTemplates()

func assetVersion() string {
	h := sha256.New()
	for _, f := range []string{"static/app.css", "static/app.js", "static/theme.js"} {
		b, _ := assets.ReadFile(f)
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

type server struct {
	b      Backend
	o      Options
	token  string
	assetV string
	static http.Handler
}

// Handler serves the dashboard. Everything is rendered on the server from
// embedded templates and assets; nothing is fetched from another origin.
func Handler(b Backend, o Options) http.Handler {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	sub, _ := fs.Sub(assets, "static")
	s := &server{b: b, o: o, token: base64.RawURLEncoding.EncodeToString(buf), assetV: assetVersion(),
		static: http.StripPrefix("/static/", http.FileServerFS(sub))}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.overview)
	mux.HandleFunc("GET /findings", s.findings)
	mux.HandleFunc("GET /findings/{id}", s.finding)
	mux.HandleFunc("GET /tls", s.tls)
	mux.HandleFunc("GET /products", s.products)
	mux.HandleFunc("GET /changes", s.changes)
	mux.HandleFunc("GET /policies", s.policies)
	mux.HandleFunc("GET /start", s.start)
	mux.HandleFunc("GET /connections", s.connections)
	mux.HandleFunc("GET /api/report", s.apiReport)
	mux.HandleFunc("GET /static/", s.serveStatic)
	mux.HandleFunc("GET /templates/{name}", s.importTemplate)
	mux.HandleFunc("POST /connections/new", s.post(s.connect))
	mux.HandleFunc("POST /connections/import", s.post(s.importFile))
	mux.HandleFunc("POST /connections/scan", s.post(s.scan))
	mux.HandleFunc("POST /connections/{id}/scan", s.post(s.scan))
	mux.HandleFunc("POST /connections/{id}/check", s.post(s.check))
	mux.HandleFunc("POST /connections/{id}/disconnect", s.post(s.disconnect))
	mux.HandleFunc("POST /connections/{id}/edit", s.post(s.update))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusNotFound, "Page not found", "There is nothing at this address.")
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		mux.ServeHTTP(w, r)
	})
}

func (s *server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/") || strings.HasSuffix(r.URL.Path, ".txt") && !strings.HasSuffix(r.URL.Path, "LICENSE.txt") {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("v") == s.assetV || strings.HasPrefix(r.URL.Path, "/static/fonts/") {
		w.Header().Set("Cache-Control", "public, max-age=604800")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	s.static.ServeHTTP(w, r)
}

// ---- rendering ----

type page struct {
	Title   string
	Nav     string
	AssetV  string
	Version string
	CSRF    string
	Count   int // findings, for the nav
	TLSN    int
	ConnN   int
	Flash   string
	Err     string
	D       any
}

func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	p.AssetV, p.Version, p.CSRF = s.assetV, s.o.Version, s.token
	var buf bytes.Buffer
	if err := templates[name].ExecuteTemplate(&buf, "base", p); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	if c, err := r.Cookie(csrfCookie); err != nil || c.Value != s.token {
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *server) fail(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	s.render(w, r, status, "error", page{Title: title, D: map[string]any{"Title": title, "Detail": redact(detail), "Status": status}})
}

// current loads the report, redacted. ok is false after an error page.
func (s *server) current(w http.ResponseWriter, r *http.Request) (*report.Report, bool) {
	rep, err := s.b.Current(r.Context())
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Could not load the inventory", err.Error())
		return nil, false
	}
	return sanitize(rep), true
}

func (s *server) base(title, nav string, rep *report.Report) page {
	p := page{Title: title, Nav: nav}
	if rep != nil {
		p.Count, p.TLSN = len(rep.Findings), len(rep.TLS)
	}
	return p
}

// ---- pages ----

func (s *server) overview(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	trend, _ := s.b.Trend(r.Context())
	conns, _ := s.b.Connections(r.Context())
	p := s.base("Overview", "overview", rep)
	p.D = buildOverview(rep, trend, conns)
	s.render(w, r, http.StatusOK, "overview", p)
}

type findingsData struct {
	Empty       bool
	Selects     []selectView
	Q           string
	Rows        []findingView
	Shown       int
	Matched     int
	Total       int
	Active      bool
	Truncated   bool
	ReasonNoted bool
}

func (s *server) findings(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	p := s.base("Findings", "findings", rep)
	d := findingsData{Empty: rep == nil}
	if rep != nil {
		all := viewsOf(rep.Findings)
		f := filterFrom(r.URL.Query())
		d.Selects, d.Q, d.Total, d.Active = selects(f, all), f.Q, len(all), f.active()
		for _, v := range all {
			if !f.match(v) {
				continue
			}
			d.Matched++
			if len(d.Rows) < maxFindings {
				d.Rows = append(d.Rows, v)
			}
		}
		d.Shown, d.Truncated = len(d.Rows), d.Matched > len(d.Rows)
	}
	p.D = d
	s.render(w, r, http.StatusOK, "findings", p)
}

func (s *server) finding(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if rep != nil {
		for _, f := range rep.Findings {
			if f.Asset.ID == id {
				v := viewOf(f)
				p := s.base(v.Title, "findings", rep)
				p.D = v
				s.render(w, r, http.StatusOK, "finding", p)
				return
			}
		}
	}
	s.fail(w, r, http.StatusNotFound, "Finding not found", "This finding is not in the latest run. It may have been fixed or removed: see Changes.")
}

func (s *server) tls(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	p := s.base("TLS 1.3 readiness", "tls", rep)
	p.D = map[string]any{"Empty": rep == nil, "T": buildTLS(rep)}
	s.render(w, r, http.StatusOK, "tls", p)
}

func (s *server) products(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	p := s.base("Findings by Artifact", "products", rep)
	d := map[string]any{"Empty": rep == nil}
	if rep != nil {
		rows, without := buildProducts(viewsOf(rep.Findings))
		d["Rows"], d["Without"] = rows, without
	}
	p.D = d
	s.render(w, r, http.StatusOK, "products", p)
}

// start is the getting-started checklist; steps tick off as they are done.
func (s *server) start(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	conns, _ := s.b.Connections(r.Context())
	d := map[string]any{"ConnN": len(conns), "HasConn": len(conns) > 0, "HasRun": rep != nil, "Findings": 0, "HasOwners": false}
	if rep != nil {
		d["Findings"] = len(rep.Findings)
		for _, f := range rep.Findings {
			if len(f.Asset.Tags) > 0 {
				d["HasOwners"] = true
				break
			}
		}
	}
	p := s.base("Getting started", "start", rep)
	p.D = d
	s.render(w, r, http.StatusOK, "start", p)
}

// policies lists the rules of the profile the latest run used, so every
// finding's verdict can be traced to its source.
func (s *server) policies(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	name := policy.DefaultProfile
	if rep != nil && rep.Profile.Name != "" {
		name = rep.Profile.Name
	}
	p := s.base("Policies", "policies", rep)
	prof, err := policy.Load(name)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Could not load the policy profile", err.Error())
		return
	}
	p.D = buildPolicies(prof, rep)
	s.render(w, r, http.StatusOK, "policies", p)
}

func (s *server) changes(w http.ResponseWriter, r *http.Request) {
	rep, ok := s.current(w, r)
	if !ok {
		return
	}
	cs, err := s.b.Changes(r.Context(), changeLimit)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Could not load changes", err.Error())
		return
	}
	cur := map[string]bool{}
	if rep != nil {
		for _, f := range rep.Findings {
			cur[f.Asset.ID] = true
		}
	}
	all, counts := buildChanges(cs, cur)
	kind := r.URL.Query().Get("kind")
	if kind != "new" && kind != "changed" && kind != "gone" {
		kind = ""
	}
	var rows []changeView
	for _, c := range all {
		if kind == "" || c.Kind == kind {
			rows = append(rows, c)
		}
	}
	p := s.base("Changes", "changes", rep)
	p.D = map[string]any{"Rows": rows, "Counts": counts, "All": len(all), "Kind": kind}
	s.render(w, r, http.StatusOK, "changes", p)
}

type connData struct {
	Conns  []connView
	Guides []connector.SetupGuide
}

var flashes = map[string]string{
	"connected":    "Connected. The first scan is queued.",
	"scan-queued":  "Scan queued. Results appear here when it finishes.",
	"disconnected": "Disconnected. The connection, its data and its secrets were removed.",
	"updated":      "Saved. A scan with the new settings is queued; until it finishes, what the old settings found stays listed.",
	"imported":     "Import stored and queued.",
}

func (s *server) connections(w http.ResponseWriter, r *http.Request) {
	s.connectionsPage(w, r, http.StatusOK, flashes[r.URL.Query().Get("ok")], "", "", nil)
}

func (s *server) connectionsPage(w http.ResponseWriter, r *http.Request, status int, flash, errText, checkedID string, problems []connector.Problem) {
	rep, _ := s.b.Current(r.Context())
	conns, err := s.b.Connections(r.Context())
	if err != nil && errText == "" {
		errText, status = "Could not load connections: "+err.Error(), http.StatusInternalServerError
	}
	guides := s.b.Guides()
	d := connData{Conns: connViews(conns, guides), Guides: guides}
	for i := range d.Conns {
		if checkedID != "" && d.Conns[i].ID == checkedID {
			d.Conns[i].Checked = true
			for _, pr := range problems {
				d.Conns[i].Problems = append(d.Conns[i].Problems, problemView{redact(pr.Detail), redact(pr.Fix)})
			}
		}
	}
	p := s.base("Connections", "connections", rep)
	p.ConnN, p.Flash, p.Err, p.D = len(conns), flash, redact(errText), d
	s.render(w, r, status, "connections", p)
}

func (s *server) apiReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.b.Current(r.Context())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case err != nil:
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": redact(err.Error())})
	case rep == nil:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "no run yet"})
	default:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sanitize(rep))
	}
}

// ---- POST actions ----

// post wraps a state-changing handler: same-origin only, bounded body, and a
// CSRF token that must match in both the hidden field and the cookie.
func (s *server) post(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			s.fail(w, r, http.StatusForbidden, "Request refused", "This request came from another site.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		var err error
		if ct == "multipart/form-data" {
			err = r.ParseMultipartForm(maxBody)
		} else {
			err = r.ParseForm()
		}
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				s.fail(w, r, http.StatusRequestEntityTooLarge, "Upload too large", "The limit is 8 MB.")
				return
			}
			s.fail(w, r, http.StatusBadRequest, "Bad request", "The form could not be read.")
			return
		}
		c, cerr := r.Cookie(csrfCookie)
		if cerr != nil || !eq(c.Value, s.token) || !eq(r.PostFormValue(csrfField), s.token) {
			s.fail(w, r, http.StatusForbidden, "Request refused", "The form token is missing or out of date. Go back, reload the page and try again.")
			return
		}
		next(w, r)
	}
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func sameOrigin(r *http.Request) bool {
	// Sec-Fetch-Site is set by the browser and cannot be forged by a page.
	// Trust it when present: the pages send Referrer-Policy: no-referrer,
	// under which browsers send "Origin: null" on same-origin form POSTs.
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Host != r.Host {
			return false
		}
	}
	return true
}

func seeOther(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *server) connect(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	var guide *connector.SetupGuide
	for _, g := range s.b.Guides() {
		if g.Kind == kind {
			g := g
			guide = &g
		}
	}
	if guide == nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Unknown connection kind.", "", nil)
		return
	}
	form := map[string]string{}
	for _, f := range guide.Fields {
		v := r.PostFormValue(f.Name)
		if f.Kind == "checkbox" {
			if v != "" {
				v = "true"
			} else {
				v = "false"
			}
		} else if !f.Secret {
			v = strings.TrimSpace(v)
		}
		if f.Required && v == "" {
			s.connectionsPage(w, r, http.StatusBadRequest, "", fmt.Sprintf("%s: %q is required.", guide.Title, f.Label), "", nil)
			return
		}
		form[f.Name] = v
	}
	if to, ok := startFlow(guide, form); ok {
		seeOther(w, r, to)
		return
	}
	c, err := s.b.Connect(r.Context(), kind, form)
	if err != nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Could not connect: "+err.Error(), "", nil)
		return
	}
	seeOther(w, r, "/connections?ok=connected#conn-"+url.PathEscape(c.ID))
}

// startFlow returns where to send a connect form that leaves every secret
// empty when its kind creates the credential through its own flow: the
// flow's path with the form's other fields as query parameters.
func startFlow(g *connector.SetupGuide, form map[string]string) (string, bool) {
	if g.StartFlow == "" {
		return "", false
	}
	q := url.Values{}
	for _, f := range g.Fields {
		v := form[f.Name]
		switch {
		case f.Secret && strings.TrimSpace(v) != "": // the backend trims it too
			return "", false
		case f.Secret, v == "", f.Kind == "checkbox" && v == "false":
		default:
			q.Set(f.Name, v)
		}
	}
	return g.StartFlow + "?" + q.Encode(), true
}

func (s *server) check(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	problems, err := s.b.Check(r.Context(), id)
	if err != nil {
		s.connectionsPage(w, r, http.StatusBadGateway, "", "Check failed: "+err.Error(), "", nil)
		return
	}
	s.connectionsPage(w, r, http.StatusOK, "", "", id, problems)
}

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	if err := s.b.ScanNow(r.Context(), r.PathValue("id")); err != nil {
		s.connectionsPage(w, r, http.StatusInternalServerError, "", "Could not queue the scan: "+err.Error(), "", nil)
		return
	}
	seeOther(w, r, "/connections?ok=scan-queued")
}

// update saves a connection's edit form. Only the fields the form sent
// change, so a field left out (a locked value) stays as it is; a checkbox
// is always sent as "true" or "false".
func (s *server) update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var kind string
	var cfg map[string]string
	conns, err := s.b.Connections(r.Context())
	if err == nil {
		for _, c := range conns {
			if c.ID == id {
				kind, cfg = c.Kind, c.Config
			}
		}
	}
	var guide *connector.SetupGuide
	for _, g := range s.b.Guides() {
		if g.Kind == kind {
			g := g
			guide = &g
		}
	}
	if guide == nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Unknown connection.", "", nil)
		return
	}
	form := map[string]string{}
	for _, f := range guide.Fields {
		_, sent := r.PostForm[f.Name]
		v := r.PostFormValue(f.Name)
		switch {
		case f.LockedBy != "" && cfg[f.LockedBy] != "":
		case f.Kind == "checkbox":
			form[f.Name] = "false"
			if v != "" {
				form[f.Name] = "true"
			}
		case !sent:
		case f.Secret:
			form[f.Name] = v
		default:
			form[f.Name] = strings.TrimSpace(v)
		}
	}
	if _, err := s.b.Update(r.Context(), id, form); err != nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Could not save: "+err.Error(), "", nil)
		return
	}
	seeOther(w, r, "/connections?ok=updated#conn-"+url.PathEscape(id))
}

func (s *server) disconnect(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("confirm") != "yes" {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Disconnect was not confirmed.", "", nil)
		return
	}
	if err := s.b.Disconnect(r.Context(), r.PathValue("id")); err != nil {
		s.connectionsPage(w, r, http.StatusInternalServerError, "", "Could not disconnect: "+err.Error(), "", nil)
		return
	}
	seeOther(w, r, "/connections?ok=disconnected")
}

func (s *server) importFile(w http.ResponseWriter, r *http.Request) {
	f, hdr, err := r.FormFile("file")
	if err != nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Choose a CSV, YAML or CycloneDX JSON file to import.", "", nil)
		return
	}
	defer f.Close()
	name := path.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	switch strings.ToLower(path.Ext(name)) {
	case ".yaml", ".yml", ".csv", ".json":
	default:
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Import files must be CSV, YAML or CycloneDX JSON (.csv, .yaml, .yml, .json).", "", nil)
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "The upload could not be read.", "", nil)
		return
	}
	if err := s.b.Import(r.Context(), name, data); err != nil {
		s.connectionsPage(w, r, http.StatusBadRequest, "", "Import failed: "+err.Error(), "", nil)
		return
	}
	seeOther(w, r, "/connections?ok=imported")
}

// importTemplate serves an import template as a download.
func (s *server) importTemplate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	data, err := fs.ReadFile(importtemplates.FS, name)
	if err != nil || strings.ContainsAny(name, "/\\") {
		s.fail(w, r, http.StatusNotFound, "Page not found", "There is no template with that name.")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(data)
}
