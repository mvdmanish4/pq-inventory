package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	_ "github.com/mvdmanish4/pq-inventory/internal/importer"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/secrets"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

// ---- a fake connector kind, scripted per test through Config["script"] ----

type script struct {
	mu      sync.Mutex
	collect func(ctx context.Context, c connector.Connection, d connector.Deps, targets []connector.Target) (connector.Result, error)
	calls   int
	targets [][]connector.Target // what SetTargets received, per run
	routes  int
}

var (
	scriptsMu sync.Mutex
	scripts   = map[string]*script{}
)

func newScript(t *testing.T, f func(ctx context.Context, c connector.Connection, d connector.Deps, targets []connector.Target) (connector.Result, error)) string {
	scriptsMu.Lock()
	defer scriptsMu.Unlock()
	scripts[t.Name()] = &script{collect: f}
	return t.Name()
}

func getScript(name string) *script {
	scriptsMu.Lock()
	defer scriptsMu.Unlock()
	return scripts[name]
}

type fake struct {
	c       connector.Connection
	d       connector.Deps
	targets []connector.Target
}

func (f *fake) Kind() string { return f.c.Kind }
func (f *fake) Check(context.Context) []connector.Problem {
	tok, _ := f.d.Secrets.Get(f.c.ID, "token")
	return []connector.Problem{{Detail: "token " + tok + " lacks a permission", Fix: "grant it"}}
}
func (f *fake) Collect(ctx context.Context) (connector.Result, error) {
	sc := getScript(f.c.Config["script"])
	sc.mu.Lock()
	sc.calls++
	sc.targets = append(sc.targets, f.targets)
	sc.mu.Unlock()
	return sc.collect(ctx, f.c, f.d, f.targets)
}

// fakeProbe also consumes targets, like the domains connector.
type fakeProbe struct{ fake }

func (f *fakeProbe) SetTargets(ts []connector.Target) { f.targets = ts }

func init() {
	guide := func(kind string) func() connector.SetupGuide {
		return func() connector.SetupGuide {
			return connector.SetupGuide{Kind: kind, Title: "Fake " + kind, Fields: []connector.Field{
				{Name: "script", Label: "Script", Required: true},
				{Name: "token", Label: "Token", Secret: true},
				{Name: "extra", Label: "Extra"},
				{Name: "account", Label: "Account", LockedBy: "flow_id", LockedNote: "Set by the flow."},
			}}
		}
	}
	newFake := func(c connector.Connection, d connector.Deps) (connector.Connector, error) {
		if getScript(c.Config["script"]) == nil {
			return nil, errors.New("no such script")
		}
		if c.Kind == "fakeprobe" {
			return &fakeProbe{fake{c: c, d: d}}, nil
		}
		return &fake{c: c, d: d}, nil
	}
	connector.Register(connector.Kind{Name: "fake", Guide: guide("fake"), New: newFake,
		Routes: func(mux *http.ServeMux, d connector.Deps, save func(connector.Connection) (connector.Connection, error), rescan func(string)) {
			mux.HandleFunc("GET /connect/fake/ping", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "pong "+d.BaseURL) })
			mux.HandleFunc("POST /connect/fake/create", func(w http.ResponseWriter, r *http.Request) {
				c, err := save(connector.Connection{Kind: "fake", Name: "via route", Config: map[string]string{"script": r.URL.Query().Get("script")}})
				if err != nil {
					http.Error(w, err.Error(), 500)
					return
				}
				rescan(c.ID)
				fmt.Fprint(w, c.ID)
			})
			mux.HandleFunc("POST /webhooks/fake", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hook") })
		}})
	connector.Register(connector.Kind{Name: "fakeprobe", Guide: guide("fakeprobe"), New: newFake})
}

func mkAsset(loc, alg string, bits int) asset.CryptoAsset {
	a := asset.CryptoAsset{Source: asset.SourceGCP, Location: loc, Usage: asset.UsageCertificate, Algorithm: alg, KeyBits: bits,
		Exposure: asset.ExposureInternet, Confidence: asset.ConfidenceHigh, Evidence: asset.Evidence{Observed: "seen"}}
	a.Finalize()
	return a
}

func openServer(t *testing.T) *Server {
	t.Helper()
	s := &Server{DataDir: filepath.Join(t.TempDir(), "data"), Version: "test", SecretsMode: secrets.FileOnly, Log: io.Discard}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var bg = context.Background()

func kinds(cs []dashboard.Change) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Kind+":"+c.Finding.Asset.Location+":"+c.Finding.Asset.Algorithm)
	}
	return strings.Join(out, " ")
}

// ---- tests ----

func TestRunCycle(t *testing.T) {
	s := openServer(t)
	round := 0
	name := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		round++
		switch round {
		case 1:
			return connector.Result{
				Assets: []asset.CryptoAsset{mkAsset("a.example.com:443", "RSA-2048", 2048), mkAsset("b.example.com:443", "ECDSA-P256", 256), mkAsset("c.example.com:443", "RSA-2048", 2048)},
				Notes:  []asset.Note{{Target: "kms", Probe: "gcp", Detail: "API disabled"}},
			}, nil
		case 2: // a re-keyed in place, c gone, d new
			return connector.Result{Assets: []asset.CryptoAsset{mkAsset("a.example.com:443", "ML-DSA-65", 0), mkAsset("b.example.com:443", "ECDSA-P256", 256), mkAsset("d.example.com:443", "RSA-4096", 4096)}}, nil
		}
		return connector.Result{}, errors.New("upstream said no")
	})

	if r, err := s.Current(bg); r != nil || err != nil {
		t.Fatalf("Current before any run = %v, %v", r, err)
	}
	c, err := s.Connect(bg, "fake", map[string]string{"script": name, "token": "tok-secret-value-123", "interval": "12h", "ignored": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if c.ID == "" || c.Name != name || c.Config["interval"] != "12h" || c.Config["token"] != "" || c.Config["ignored"] != "" {
		t.Errorf("connection = %+v", c)
	}
	if v, _ := s.secrets.Get(c.ID, "token"); v != "tok-secret-value-123" {
		t.Error("secret field was not stored through Secrets")
	}
	s.Wait()

	rep, err := s.Current(bg)
	if err != nil || rep == nil {
		t.Fatal(rep, err)
	}
	if len(rep.Findings) != 3 || rep.Summary.Assets != 3 || rep.Profile.Name != DefaultProfile || rep.Inputs["fake"] != "1" || len(rep.Notes) != 1 {
		t.Errorf("report: %d findings, summary %+v, inputs %v, notes %v", len(rep.Findings), rep.Summary, rep.Inputs, rep.Notes)
	}
	for _, f := range rep.Findings {
		if f.Rank == 0 || f.Classification.Status == "" {
			t.Errorf("finding not classified: %+v", f)
		}
		if f.Classification.Status != policy.StatusPQReady && f.Fix == nil {
			t.Errorf("no fix for %s", f.Asset.Algorithm)
		}
	}
	// The first snapshot is the baseline.
	if cs, _ := s.Changes(bg, 0); len(cs) != 0 {
		t.Errorf("changes after the first run = %s", kinds(cs))
	}
	st, _ := s.Connections(bg)
	if len(st) != 1 || !st[0].LastRunOK || st[0].Assets != 3 || st[0].Notes != 1 || st[0].LastRunAt == nil || st[0].Running || st[0].NextRunAt == nil {
		t.Fatalf("status = %+v", st)
	}
	if d := st[0].NextRunAt.Sub(*st[0].LastRunAt); d < 11*time.Hour || d > 13*time.Hour {
		t.Errorf("next run in %s, want ~12h", d)
	}

	// Second run: what changed.
	if err := s.ScanNow(bg, c.ID); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	cs, _ := s.Changes(bg, 0)
	want := "new:d.example.com:443:RSA-4096 changed:a.example.com:443:ML-DSA-65 gone:c.example.com:443:RSA-2048"
	if kinds(cs) != want {
		t.Errorf("changes = %s\n      want %s", kinds(cs), want)
	}
	for _, ch := range cs {
		if ch.Kind == "changed" && (ch.Before == nil || ch.Before.Asset.Algorithm != "RSA-2048") {
			t.Errorf("changed entry has no before: %+v", ch)
		}
		if ch.At.IsZero() {
			t.Error("change without a time")
		}
	}
	if one, _ := s.Changes(bg, 1); len(one) != 1 {
		t.Errorf("limit 1 returned %d", len(one))
	}
	trend, _ := s.Trend(bg)
	if len(trend) != 2 || !trend[0].At.Before(trend[1].At.Add(time.Nanosecond)) {
		t.Fatalf("trend = %+v", trend)
	}
	if trend[1].ByStatus[policy.StatusPQReady] != 1 || trend[0].ByStatus[policy.StatusPQReady] != 0 {
		t.Errorf("trend by status = %+v", trend)
	}
	if trend[0].Flagged == 0 {
		t.Errorf("internet-facing RSA-2048 should be flagged: %+v", trend[0])
	}

	// Third run fails: the previous result stays, the error shows.
	s.ScanNow(bg, "")
	s.Wait()
	rep, _ = s.Current(bg)
	st, _ = s.Connections(bg)
	if len(rep.Findings) != 3 || st[0].LastRunOK || st[0].LastError != "upstream said no" || st[0].Assets != 3 {
		t.Errorf("after a failed run: %d findings, status %+v", len(rep.Findings), st[0])
	}
	noted := false
	for _, n := range rep.Notes {
		noted = noted || strings.Contains(n.Detail, "upstream said no")
	}
	if !noted {
		t.Errorf("failed run is not in the report notes: %v", rep.Notes)
	}
	if d := st[0].NextRunAt.Sub(*st[0].LastRunAt); d > RetryAfter+time.Minute {
		t.Errorf("retry after a failure in %s, want <= %s", d, RetryAfter)
	}

	// Disconnect purges.
	if err := s.Disconnect(bg, c.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Connections(bg); len(st) != 0 {
		t.Errorf("connections after disconnect = %+v", st)
	}
	rep, _ = s.Current(bg)
	if rep == nil || len(rep.Findings) != 0 {
		t.Errorf("report after disconnect = %+v", rep)
	}
	if _, err := s.secrets.Get(c.ID, "token"); !errors.Is(err, secrets.ErrNotFound) {
		t.Error("secret survived disconnect")
	}
	if cs, _ := s.Changes(bg, 0); len(cs) != 0 {
		t.Errorf("changes after disconnect = %s", kinds(cs))
	}
	if tr, _ := s.Trend(bg); len(tr) != 4 {
		t.Errorf("trend points after disconnect = %d, want 4 (history of counts is kept)", len(tr))
	}
	if err := s.Disconnect(bg, "nope"); err == nil {
		t.Error("disconnecting an unknown id should fail")
	}
	s.Close()
	raw := dumpDataDir(t, s.DataDir)
	for _, gone := range []string{"a.example.com", "d.example.com", "tok-secret-value-123", "upstream said no", "API disabled"} {
		if strings.Contains(raw, gone) {
			t.Errorf("%q still in the data directory after disconnect", gone)
		}
	}
}

// dumpDataDir returns every byte under the data directory plus every
// value of every table, as one string to search.
func dumpDataDir(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			data, _ := os.ReadFile(p)
			b.Write(data)
		}
		return nil
	})
	db, err := sql.Open("sqlite", filepath.Join(dir, store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, table := range []string{"connections", "runs", "run_assets", "run_notes", "snapshots"} {
		rows, err := db.Query("SELECT * FROM " + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			rows.Scan(ptrs...)
			for _, v := range vals {
				fmt.Fprintf(&b, "%v\n", v)
			}
		}
		rows.Close()
	}
	return b.String()
}

// A connector that leaks its own token and a private key into every field
// it can: nothing of either may reach the database, a snapshot, the
// dashboard API or the log.
func TestNoSecretsInDatabaseOrSnapshots(t *testing.T) {
	var logBuf bytes.Buffer
	s := &Server{DataDir: filepath.Join(t.TempDir(), "data"), SecretsMode: secrets.FileOnly, Log: &logBuf}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	appKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(other)}))
	const token = "ghs_ThisIsTheInstallationToken0123456789"
	keyLines := strings.Split(strings.TrimSpace(appKey), "\n")
	otherLines := strings.Split(strings.TrimSpace(otherPEM), "\n")
	forbidden := []string{token, keyLines[1], keyLines[5], otherLines[1], otherLines[5]}

	fail := false
	name := newScript(t, func(_ context.Context, c connector.Connection, d connector.Deps, _ []connector.Target) (connector.Result, error) {
		tok, _ := d.Secrets.Get(c.ID, "token")
		pk, _ := d.Secrets.Get(c.ID, "private_key")
		// A connector may also store a secret itself (a refreshed token).
		d.Secrets.Set(c.ID, "private_key", appKey)
		if fail {
			return connector.Result{Notes: []asset.Note{{Detail: "401 for Bearer " + tok}}},
				fmt.Errorf("GET https://api.example.test/x?access_token=%s: 401; key line %s", tok, keyLines[1])
		}
		a := mkAsset("leaky.example.com:443 "+tok, "RSA-2048", 2048)
		a.Evidence.Observed = "Authorization: Bearer " + tok + "\n" + otherPEM
		a.Product = "agent/" + tok
		a.Attributes = map[string]string{"header": tok, "key": pk + appKey, "escaped": strings.ReplaceAll(appKey, "\n", `\n`), "json": `{"private_key": "` + keyLines[1] + `"}`}
		a.TagSources = map[string]string{"critical": "label " + tok}
		a.Finalize()
		return connector.Result{
			Assets:  []asset.CryptoAsset{a},
			Notes:   []asset.Note{{Target: tok, Probe: "x", Detail: "tried with " + tok + " and\n" + otherPEM}},
			Targets: []connector.Target{{Host: "t.example.com", Probe: "tls", URL: "https://t.example.com/?token=" + tok, Source: "s"}},
		}, nil
	})
	c, err := s.Connect(bg, "fake", map[string]string{"script": name, "token": token})
	if err != nil {
		t.Fatal(err)
	}
	s.Wait() // run 1 stores the private key through Secrets
	s.ScanNow(bg, c.ID)
	s.Wait() // run 2 leaks both
	fail = true
	s.ScanNow(bg, c.ID)
	s.Wait() // run 3 leaks through the error

	rep, _ := s.Current(bg)
	if rep == nil || len(rep.Findings) != 1 {
		t.Fatalf("report = %+v", rep)
	}
	if !strings.Contains(rep.Findings[0].Asset.Evidence.Observed, "[REDACTED") {
		t.Errorf("evidence was not redacted: %q", rep.Findings[0].Asset.Evidence.Observed)
	}
	problems, _ := s.Check(bg, c.ID)
	st, _ := s.Connections(bg)
	if st[0].LastError == "" {
		t.Fatal("the failing run did not record an error")
	}
	api := fmt.Sprintf("%+v %+v %+v", rep, problems, st)
	chg, _ := s.Changes(bg, 0)
	api += fmt.Sprintf("%+v", chg)

	// The secrets file legitimately holds the values; everything else in
	// the data directory must not.
	s.Close()
	var disk strings.Builder
	filepath.Walk(s.DataDir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Base(p) != secrets.ValueFile {
			data, _ := os.ReadFile(p)
			disk.Write(data)
		}
		return nil
	})
	if disk.Len() < 1000 {
		t.Fatalf("read only %d bytes of the data directory", disk.Len())
	}
	os.Rename(filepath.Join(s.DataDir, secrets.ValueFile), filepath.Join(t.TempDir(), "moved"))
	tables := dumpDataDir(t, s.DataDir)
	for _, f := range forbidden {
		for where, hay := range map[string]string{"database file bytes": disk.String(), "table values": tables, "dashboard API": api, "log": logBuf.String()} {
			if strings.Contains(hay, f) {
				t.Errorf("secret %q... found in %s", f[:12], where)
			}
		}
	}
	if !strings.Contains(tables, "leaky.example.com") {
		t.Error("sanity: the asset itself should be stored")
	}
}

func TestConnectValidationAndRollback(t *testing.T) {
	s := openServer(t)
	name := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{}, nil
	})
	if _, err := s.Connect(bg, "nope", nil); err == nil {
		t.Error("unknown kind accepted")
	}
	if _, err := s.Connect(bg, "fake", map[string]string{"token": "abcdefgh"}); err == nil || !strings.Contains(err.Error(), "Script is required") {
		t.Errorf("missing required field: %v", err)
	}
	if _, err := s.Connect(bg, "fake", map[string]string{"script": name, "interval": "soon"}); err == nil {
		t.Error("bad interval accepted")
	}
	// New fails: nothing is saved, the secret is rolled back.
	if _, err := s.Connect(bg, "fake", map[string]string{"script": "missing", "token": "abcdefgh"}); err == nil {
		t.Error("connector that cannot be built was saved")
	}
	if cs, _ := s.Connections(bg); len(cs) != 0 {
		t.Errorf("connections = %+v", cs)
	}
	if data, _ := os.ReadFile(filepath.Join(s.DataDir, secrets.ValueFile)); strings.Contains(string(data), "abcdefgh") {
		t.Error("secret of a failed connect was kept")
	}
	if _, err := s.Connect(bg, "fake", map[string]string{"script": name, "name": "Mine"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Connect(bg, "fake", map[string]string{"script": name, "interval": "1d"}); err == nil || !strings.Contains(err.Error(), "already connected") {
		t.Errorf("duplicate connection: %v", err)
	}
	s.Wait()
	cs, _ := s.Connections(bg)
	if len(cs) != 1 || cs[0].Name != "Mine" {
		t.Errorf("connections = %+v", cs)
	}
	if got := len(s.Guides()); got < 3 { // fake, fakeprobe, import
		t.Errorf("guides = %d", got)
	}
	if err := s.ScanNow(bg, "nope"); err == nil {
		t.Error("ScanNow on an unknown id should fail")
	}
	if _, err := s.Check(bg, "nope"); err == nil {
		t.Error("Check on an unknown id should fail")
	}
}

func TestUpdateConnection(t *testing.T) {
	s := openServer(t)
	noop := func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{}, nil
	}
	a := newScript(t, noop)
	scriptsMu.Lock()
	scripts[a+"/b"], scripts[a+"/c"] = &script{collect: noop}, &script{collect: noop}
	scriptsMu.Unlock()

	c, err := s.Connect(bg, "fake", map[string]string{"script": a, "token": "tok-old-value-123", "extra": "x"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Connect(bg, "fake", map[string]string{"script": a + "/c"})
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	// Required field emptied, a duplicate of another connection, and a
	// config the connector refuses: each leaves everything as it was.
	for name, form := range map[string]map[string]string{
		"required":  {"script": " "},
		"duplicate": {"script": a + "/c", "extra": ""},
		"refused":   {"script": "missing", "token": "tok-new-value-456"},
	} {
		if _, err := s.Update(bg, c.ID, form); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "tok-new-value-456") {
			t.Errorf("%s: error echoes the secret: %v", name, err)
		}
	}
	if v, _ := s.secrets.Get(c.ID, "token"); v != "tok-old-value-123" {
		t.Errorf("refused update changed the secret: %q", v)
	}

	// Config a setup flow stored, outside the guide's fields, must survive.
	c.Config["app_id"] = "42"
	if _, err := s.store.SaveConnection(bg, c); err != nil {
		t.Fatal(err)
	}

	// Change the required field and clear extra; leave the token empty.
	got, err := s.Update(bg, c.ID, map[string]string{"script": a + "/b", "extra": "", "token": ""})
	if err != nil {
		t.Fatal(err)
	}
	s.Wait()
	stored, _ := s.store.GetConnection(bg, c.ID)
	if got.ID != c.ID || stored.Config["script"] != a+"/b" || stored.Config["app_id"] != "42" || stored.Name != a+"/b" {
		t.Errorf("stored %+v", stored)
	}
	if _, ok := stored.Config["extra"]; ok {
		t.Error("cleared field kept")
	}
	if v, _ := s.secrets.Get(c.ID, "token"); v != "tok-old-value-123" {
		t.Errorf("empty secret replaced the stored one: %q", v)
	}
	if getScript(a+"/b").calls != 1 {
		t.Errorf("no rescan with the new settings (%d runs)", getScript(a+"/b").calls)
	}
	// A new secret replaces the old; a field not sent stays.
	if _, err := s.Update(bg, c.ID, map[string]string{"token": "tok-new-value-456"}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if v, _ := s.secrets.Get(c.ID, "token"); v != "tok-new-value-456" {
		t.Errorf("secret %q", v)
	}
	if stored, _ := s.store.GetConnection(bg, c.ID); stored.Config["script"] != a+"/b" {
		t.Errorf("field not sent changed: %+v", stored.Config)
	}
	if cs, _ := s.Connections(bg); len(cs) != 2 {
		t.Errorf("connections = %d, want 2 (updated in place)", len(cs))
	}
	if _, err := s.Update(bg, "nope", nil); err == nil {
		t.Error("update of an unknown id")
	}
	_ = other

	// A field a setup flow tied the connection to cannot change.
	c.Config["account"], c.Config["flow_id"] = "acct-a", "7"
	if _, err := s.store.SaveConnection(bg, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(bg, c.ID, map[string]string{"account": "acct-b"}); err == nil || !strings.Contains(err.Error(), "Set by the flow.") {
		t.Errorf("locked field changed: %v", err)
	}
	if _, err := s.Update(bg, c.ID, map[string]string{"account": "acct-a", "extra": "y"}); err != nil {
		t.Errorf("unchanged locked field refused: %v", err)
	}
	s.Wait()

	// The stored copy of an uploaded import cannot be pointed elsewhere:
	// a later upload of the same name would overwrite that file.
	if err := s.Import(bg, "inventory.csv", []byte("system_type,name,location,usage,algorithm,key_bits\nwifi,radius,radius.example.com:1812,certificate,RSA,2048\n")); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	var up connector.Connection
	all, _ := s.store.ListConnections(bg)
	for _, x := range all {
		if x.Config["upload"] != "" {
			up = x
		}
	}
	mine := filepath.Join(t.TempDir(), "mine.csv")
	if _, err := s.Update(bg, up.ID, map[string]string{"path": mine}); err == nil {
		t.Error("path of an uploaded import changed")
	}
}

func TestTargetsReachConsumersAndTriggerThem(t *testing.T) {
	s := openServer(t)
	src := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{Targets: []connector.Target{
			{Host: "lb.example.com", Probe: "tls", Source: "load balancer", Exposure: asset.ExposureInternet},
			{Host: "LB.example.com", Probe: "tls", Source: "dns zone"},
			{Host: "vpn.example.com", Probe: "ike", Source: "vpn gateway"},
		}}, nil
	})
	scriptsMu.Lock()
	scripts[t.Name()+"/probe"] = &script{collect: func(_ context.Context, _ connector.Connection, _ connector.Deps, ts []connector.Target) (connector.Result, error) {
		var out []asset.CryptoAsset
		for _, tg := range ts {
			out = append(out, mkAsset(tg.Host+":443", "RSA-2048", 2048))
		}
		return connector.Result{Assets: out, Targets: []connector.Target{{Host: "own.example.com", Probe: "tls", Source: "crt.sh"}}}, nil
	}}
	scriptsMu.Unlock()

	if _, err := s.Connect(bg, "fakeprobe", map[string]string{"script": t.Name() + "/probe"}); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	if _, err := s.Connect(bg, "fake", map[string]string{"script": src}); err != nil {
		t.Fatal(err)
	}
	s.Wait() // the source's new targets rerun the probe connection

	probe := getScript(t.Name() + "/probe")
	if probe.calls != 2 {
		t.Fatalf("probe connector ran %d times, want 2 (once at connect, once when targets appeared)", probe.calls)
	}
	if len(probe.targets[0]) != 0 {
		t.Errorf("first run got targets %v", probe.targets[0])
	}
	got := probe.targets[1]
	if len(got) != 2 || got[0].Host != "lb.example.com" || got[0].Exposure != asset.ExposureInternet || got[1].Probe != "ike" {
		t.Errorf("targets = %+v, want lb (deduplicated) and vpn, without the consumer's own", got)
	}
	if getScript(src).calls != 1 {
		t.Errorf("source ran %d times: a non-consumer must not be rerun", getScript(src).calls)
	}
	rep, _ := s.Current(bg)
	if len(rep.Findings) != 2 {
		t.Errorf("findings = %d", len(rep.Findings))
	}
}

func TestOneRunAtATimePerConnectionAndGlobalLimit(t *testing.T) {
	s := openServer(t)
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	perConn, maxPerConn := map[string]int{}, 0
	release := make(chan struct{})
	name := newScript(t, func(_ context.Context, c connector.Connection, _ connector.Deps, _ []connector.Target) (connector.Result, error) {
		mu.Lock()
		inFlight++
		perConn[c.ID]++
		maxInFlight, maxPerConn = max(maxInFlight, inFlight), max(maxPerConn, perConn[c.ID])
		mu.Unlock()
		<-release
		mu.Lock()
		inFlight--
		perConn[c.ID]--
		mu.Unlock()
		return connector.Result{}, nil
	})
	for i := 0; i < 5; i++ {
		if _, err := s.Connect(bg, "fake", map[string]string{"script": name, "extra": fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		s.ScanNow(bg, "") // while running: at most one more run each
	}
	time.Sleep(150 * time.Millisecond)
	st, _ := s.Connections(bg)
	running := 0
	for _, c := range st {
		if c.Running {
			running++
		}
	}
	if running != 5 {
		t.Errorf("%d connections marked running or queued, want 5", running)
	}
	close(release)
	s.Wait()
	if maxInFlight != MaxConcurrentRuns {
		t.Errorf("max concurrent runs = %d, want %d", maxInFlight, MaxConcurrentRuns)
	}
	if maxPerConn != 1 {
		t.Errorf("a connection had %d runs at once", maxPerConn)
	}
	if calls := getScript(name).calls; calls != 10 {
		t.Errorf("runs = %d, want 10 (5 first runs + 1 coalesced rerun each)", calls)
	}
}

func TestOwnersFileIsApplied(t *testing.T) {
	s := openServer(t)
	name := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{Assets: []asset.CryptoAsset{mkAsset("pay.example.com:443", "RSA-2048", 2048)}}, nil
	})
	os.WriteFile(filepath.Join(s.DataDir, OwnersFile), []byte("owners:\n  - match: pay.example.com\n    owner: payments\n    tags: [critical]\n"), 0o600)
	c, _ := s.Connect(bg, "fake", map[string]string{"script": name})
	s.Wait()
	rep, _ := s.Current(bg)
	if a := rep.Findings[0].Asset; a.Owner != "payments" || len(a.Tags) != 1 {
		t.Errorf("owners rule not applied: %+v", a)
	}
	// A broken file is reported, not fatal.
	os.WriteFile(filepath.Join(s.DataDir, OwnersFile), []byte("owners: [\n"), 0o600)
	s.ScanNow(bg, c.ID)
	s.Wait()
	rep, _ = s.Current(bg)
	if len(rep.Findings) != 1 || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0].Detail, "owners file") {
		t.Errorf("broken owners file: findings %d notes %v", len(rep.Findings), rep.Notes)
	}
}

func TestImport(t *testing.T) {
	s := openServer(t)
	csv := "system_type,name,algorithm,key_bits\nwifi,office RADIUS,RSA,2048\nipsec,tunnel,DH group 14,2048\n"
	if err := s.Import(bg, `C:\Users\me\My Systems!.csv`, []byte(csv)); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	st, _ := s.Connections(bg)
	if len(st) != 1 || st[0].Kind != "import" || st[0].Name != "My_Systems_.csv" || st[0].Assets != 2 || !st[0].LastRunOK {
		t.Fatalf("status = %+v", st)
	}
	if st[0].NextRunAt != nil {
		t.Errorf("an unchanged import has no next run, got %v", st[0].NextRunAt)
	}
	path := st[0].Config["path"]
	if filepath.Dir(path) != filepath.Join(s.DataDir, "imports") {
		t.Errorf("upload stored at %s", path)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		di, _ := os.Stat(filepath.Dir(path))
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Errorf("upload modes: file %o dir %o", fi.Mode().Perm(), di.Mode().Perm())
		}
	}
	rep, _ := s.Current(bg)
	if len(rep.Findings) != 2 || rep.Findings[0].Asset.Source != asset.SourceImport {
		t.Errorf("findings = %+v", rep.Findings)
	}

	// Uploading the same name again replaces it.
	if err := s.Import(bg, "My Systems!.csv", []byte(csv+"hsm,root,ML-DSA-87,\n")); err != nil {
		t.Fatal(err)
	}
	s.Wait()
	st, _ = s.Connections(bg)
	if len(st) != 1 || st[0].Assets != 3 {
		t.Errorf("after re-upload: %+v", st)
	}

	// Editing the file on disk makes it due.
	c, _ := s.store.GetConnection(bg, st[0].ID)
	last, _, _ := s.store.LastRun(bg, c.ID)
	os.Chtimes(path, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	if at, ok := nextRun(c, last, true, time.Now()); !ok || at.After(time.Now()) {
		t.Error("a changed import file should be due")
	}

	// Refusals store nothing.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err := s.Import(bg, "keys.csv", []byte("name,algorithm,notes\nx,RSA-2048,\""+keyPEM+"\"\n")); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Errorf("file with a private key: %v", err)
	}
	if err := s.Import(bg, "bad.csv", []byte("name,colour\nx,red\n")); err == nil {
		t.Error("unknown column accepted")
	}
	if err := s.Import(bg, "empty.yaml", []byte("- name: x\n")); err == nil || !strings.Contains(err.Error(), "no usable rows") {
		t.Errorf("file without usable rows: %v", err)
	}
	if err := s.Import(bg, "noext", []byte("- name: y\n  algorithm: Ed25519\n")); err != nil {
		t.Errorf("yaml without an extension: %v", err)
	}
	s.Wait()
	entries, _ := os.ReadDir(filepath.Join(s.DataDir, "imports"))
	if len(entries) != 2 {
		t.Errorf("imports dir has %d files, want 2", len(entries))
	}
	if strings.Contains(dumpDataDir(t, s.DataDir), strings.Split(keyPEM, "\n")[1]) {
		t.Error("private key from a refused upload is on disk")
	}

	if err := s.Disconnect(bg, st[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("uploaded file survived disconnect")
	}
}

func TestIntervals(t *testing.T) {
	for in, want := range map[string]time.Duration{"6h": 6 * time.Hour, "1d": 24 * time.Hour, "7D": 7 * 24 * time.Hour, "90m": 90 * time.Minute,
		"10s": MinInterval, "manual": 0, "off": 0} {
		if got, err := ParseInterval(in); err != nil || got != want {
			t.Errorf("ParseInterval(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "soon", "-1h", "0d", "d"} {
		if _, err := ParseInterval(in); err == nil {
			t.Errorf("ParseInterval(%q) accepted", in)
		}
	}
	conn := func(kind, iv string) connector.Connection {
		return connector.Connection{Kind: kind, Config: map[string]string{"interval": iv}}
	}
	for kind, want := range map[string]time.Duration{"github": 6 * time.Hour, "gcp": 6 * time.Hour, "domains": 24 * time.Hour, "import": 0, "aws": 6 * time.Hour} {
		if got := intervalFor(conn(kind, "")); got != want {
			t.Errorf("default interval for %s = %v, want %v", kind, got, want)
		}
	}
	if intervalFor(conn("domains", "2h")) != 2*time.Hour || intervalFor(conn("domains", "garbage")) != 24*time.Hour {
		t.Error("configured interval not honoured")
	}

	now := time.Now()
	fin := now.Add(-time.Hour)
	if at, ok := nextRun(conn("github", ""), store.Run{}, false, now); !ok || !at.Equal(now) {
		t.Error("a connection that never ran is due now")
	}
	okRun := store.Run{StartedAt: now.Add(-time.Hour), FinishedAt: &fin, OK: true}
	if at, ok := nextRun(conn("github", ""), okRun, true, now); !ok || !at.Equal(okRun.StartedAt.Add(6*time.Hour)) {
		t.Errorf("next = %v", at)
	}
	failed := okRun
	failed.OK = false
	if at, _ := nextRun(conn("github", ""), failed, true, now); !at.Equal(failed.StartedAt.Add(RetryAfter)) {
		t.Errorf("retry at %v", at)
	}
	if _, ok := nextRun(conn("github", "manual"), okRun, true, now); ok {
		t.Error("manual connections have no next run")
	}
}

func TestSchedulerRunsDueConnections(t *testing.T) {
	s := openServer(t)
	name := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{}, nil
	})
	// Saved without a run, as after a restart with a new connection.
	c, _ := s.store.SaveConnection(bg, connector.Connection{Kind: "fake", Name: "x", Config: map[string]string{"script": name}})
	s.queueDue()
	s.Wait()
	if getScript(name).calls != 1 {
		t.Fatalf("due connection ran %d times", getScript(name).calls)
	}
	s.queueDue() // just ran: not due
	s.Wait()
	if getScript(name).calls != 1 {
		t.Error("a connection that just ran was run again")
	}
	// Make the last run old: due again.
	db, _ := sql.Open("sqlite", filepath.Join(s.DataDir, store.FileName))
	db.Exec(`UPDATE runs SET started_at = started_at - ? WHERE conn_id = ?`, (7 * time.Hour).Milliseconds(), c.ID)
	db.Close()
	s.queueDue()
	s.Wait()
	if getScript(name).calls != 2 {
		t.Errorf("after 7h: %d runs, want 2", getScript(name).calls)
	}
}

func TestAddressPolicy(t *testing.T) {
	for _, a := range []string{"127.0.0.1:8765", "localhost:0", "[::1]:8765"} {
		if err := checkAddr(a, false); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	for _, a := range []string{":8765", "0.0.0.0:8765", "192.0.2.10:8765", "[::]:8765", "example.com:80"} {
		if err := checkAddr(a, false); err == nil {
			t.Errorf("%s accepted without --allow-remote", a)
		}
		if err := checkAddr(a, true); err != nil {
			t.Errorf("%s refused with --allow-remote: %v", a, err)
		}
	}
	if err := checkAddr("nonsense", true); err == nil {
		t.Error("malformed address accepted")
	}
	s := &Server{DataDir: t.TempDir(), Addr: "0.0.0.0:0", Log: io.Discard, SecretsMode: secrets.FileOnly}
	if err := s.Run(bg); err == nil || !strings.Contains(err.Error(), "--allow-remote") {
		t.Errorf("Run on 0.0.0.0 = %v", err)
	}
}

func startHTTP(t *testing.T, s *Server) (url string, stop func() error) {
	t.Helper()
	ready := make(chan string, 1)
	s.OnReady = func(u string) { ready <- u }
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case url = <-ready:
	case err := <-done:
		t.Fatalf("Run: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("server did not start")
	}
	return url, func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("server did not stop")
		}
	}
}

func TestHTTPServer(t *testing.T) {
	name := newScript(t, func(context.Context, connector.Connection, connector.Deps, []connector.Target) (connector.Result, error) {
		return connector.Result{Assets: []asset.CryptoAsset{mkAsset("h.example.com:443", "RSA-2048", 2048)}}, nil
	})
	var gotBackend dashboard.Backend
	s := &Server{DataDir: filepath.Join(t.TempDir(), "data"), Addr: "127.0.0.1:0", Version: "v-test", Log: io.Discard, SecretsMode: secrets.FileOnly,
		Tick: 20 * time.Millisecond,
		Dashboard: func(b dashboard.Backend, o dashboard.Options) http.Handler {
			gotBackend = b
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "dashboard "+o.Version+" "+r.Method) })
		}}
	url, stop := startHTTP(t, s)
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("url = %s", url)
	}
	do := func(method, path string, hdr map[string]string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, url+path, nil)
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if code, body := do("GET", "/", nil); code != 200 || body != "dashboard v-test GET" {
		t.Errorf("GET / = %d %q", code, body)
	}
	if gotBackend != dashboard.Backend(s) {
		t.Error("the dashboard did not get the server as its backend")
	}
	if code, body := do("GET", "/connect/fake/ping", nil); code != 200 || body != "pong "+url {
		t.Errorf("connector route = %d %q", code, body)
	}
	// DNS rebinding: another site's name pointing at 127.0.0.1.
	if code, _ := do("GET", "/", map[string]string{"Host": "attacker.example.com"}); code != http.StatusMisdirectedRequest {
		t.Errorf("foreign Host header = %d, want 421", code)
	}
	// Cross-site form post from a page in the browser.
	if code, _ := do("POST", "/connect/fake/create?script="+name, map[string]string{"Origin": "https://attacker.example.com", "Sec-Fetch-Site": "cross-site"}); code != http.StatusForbidden {
		t.Errorf("cross-site POST = %d, want 403", code)
	}
	if cs, _ := s.Connections(bg); len(cs) != 0 {
		t.Fatal("a cross-site POST created a connection")
	}
	// Webhooks are exempt from the cross-origin check (they sign their
	// payloads) but not from the Host guard on a loopback listener.
	if code, body := do("POST", "/webhooks/fake", map[string]string{"Origin": "https://hooks.example.com", "Sec-Fetch-Site": "cross-site"}); code != 200 || body != "hook" {
		t.Errorf("webhook = %d %q", code, body)
	}
	for _, path := range []string{"/webhooks/fake", "/connect/fake/ping"} {
		method := map[string]string{"/webhooks/fake": "POST", "/connect/fake/ping": "GET"}[path]
		for _, host := range []string{"tunnel.example.com", "127.0.0.1:1", "localhost", "attacker.example.com:" + strings.TrimPrefix(url, "http://127.0.0.1:")} {
			if code, _ := do(method, path, map[string]string{"Host": host}); code != http.StatusMisdirectedRequest {
				t.Errorf("%s with Host %s = %d, want 421", path, host, code)
			}
		}
	}
	if code, _ := do("GET", "/connect/fake/ping", map[string]string{"Host": "localhost:" + strings.TrimPrefix(url, "http://127.0.0.1:")}); code != 200 {
		t.Errorf("Host localhost:<port> = %d", code)
	}
	// Paths under /connect/ and /webhooks/ never fall through to the dashboard.
	if code, body := do("GET", "/connect/nothing", nil); code != 404 || strings.Contains(body, "dashboard") {
		t.Errorf("unknown connector route = %d %q", code, body)
	}
	// Same-origin setup route: save + rescan work, the scheduler picks up.
	code, id := do("POST", "/connect/fake/create?script="+name, map[string]string{"Origin": url})
	if code != 200 || id == "" {
		t.Fatalf("create via route = %d %q", code, id)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if rep, _ := s.Current(bg); rep != nil && len(rep.Findings) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no snapshot after a connection was created through a route")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{s.DataDir: 0o700, filepath.Join(s.DataDir, store.FileName): 0o600} {
			st, err := os.Stat(p)
			if err != nil || st.Mode().Perm() != want {
				t.Errorf("%s mode = %v, want %o (%v)", p, st.Mode().Perm(), want, err)
			}
		}
	}
	if err := stop(); err != nil {
		t.Errorf("shutdown: %v", err)
	}
	if _, err := http.Get(url + "/"); err == nil {
		t.Error("server still answers after shutdown")
	}

	// Restart on the same data: state is still there, nothing reruns early.
	calls := getScript(name).calls
	s2 := &Server{DataDir: s.DataDir, Addr: "127.0.0.1:0", Log: io.Discard, SecretsMode: secrets.FileOnly, Tick: 20 * time.Millisecond}
	url2, stop2 := startHTTP(t, s2)
	rep, _ := s2.Current(bg)
	if rep == nil || len(rep.Findings) != 1 {
		t.Errorf("after restart: %+v", rep)
	}
	resp, err := http.Get(url2 + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Errorf("placeholder dashboard: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := stop2(); err != nil {
		t.Error(err)
	}
	if getScript(name).calls != calls {
		t.Errorf("restart reran a connection that was not due (%d -> %d)", calls, getScript(name).calls)
	}
}

func TestShutdownCancelsARunningCollection(t *testing.T) {
	started := make(chan struct{})
	name := newScript(t, func(ctx context.Context, _ connector.Connection, _ connector.Deps, _ []connector.Target) (connector.Result, error) {
		close(started)
		<-ctx.Done()
		return connector.Result{}, ctx.Err()
	})
	s := &Server{DataDir: t.TempDir(), Log: io.Discard, SecretsMode: secrets.FileOnly}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	c, err := s.Connect(bg, "fake", map[string]string{"script": name})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return while a collection was running")
	}
	// Reopen: the interrupted run is closed as failed, so it is retried.
	s2 := &Server{DataDir: s.DataDir, Log: io.Discard, SecretsMode: secrets.FileOnly}
	if err := s2.Open(); err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	last, ok, _ := s2.store.LastRun(bg, c.ID)
	if !ok || last.OK || last.FinishedAt == nil || !strings.Contains(last.Error, "interrupted") {
		t.Errorf("interrupted run = %+v", last)
	}
}
