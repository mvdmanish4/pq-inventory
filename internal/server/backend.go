package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/dashboard"
	"github.com/mvdmanish4/pq-inventory/internal/importer"
	"github.com/mvdmanish4/pq-inventory/internal/report"
	"github.com/mvdmanish4/pq-inventory/internal/store"
)

var _ dashboard.Backend = (*Server)(nil)

// importsDir holds uploaded import files inside the data directory.
const importsDir = "imports"

// Current returns the latest snapshot's report, or nil before the first.
func (s *Server) Current(ctx context.Context) (*report.Report, error) {
	sn, ok, err := s.store.LatestSnapshot(ctx)
	if err != nil || !ok {
		return nil, err
	}
	var r report.Report
	if err := json.Unmarshal(sn.Report, &r); err != nil {
		return nil, fmt.Errorf("stored snapshot: %w", err)
	}
	if r.Tool == "" { // purged
		return nil, nil
	}
	return &r, nil
}

// Changes returns the most recent differences between consecutive
// snapshots, newest first. limit <= 0 means 100.
func (s *Server) Changes(ctx context.Context, limit int) ([]dashboard.Change, error) {
	if limit <= 0 {
		limit = 100
	}
	snaps, err := s.store.Snapshots(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := []dashboard.Change{}
	for _, sn := range snaps {
		if len(sn.Changes) <= 2 { // "[]"
			continue
		}
		var cs []dashboard.Change
		if err := json.Unmarshal(sn.Changes, &cs); err != nil {
			return nil, fmt.Errorf("stored changes: %w", err)
		}
		for _, c := range cs {
			if out = append(out, c); len(out) == limit {
				return out, nil
			}
		}
	}
	return out, nil
}

// Trend returns one point per snapshot, oldest first.
func (s *Server) Trend(ctx context.Context) ([]dashboard.TrendPoint, error) {
	snaps, err := s.store.Snapshots(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := make([]dashboard.TrendPoint, 0, len(snaps))
	for i := len(snaps) - 1; i >= 0; i-- {
		var sum snapshotSummary
		if err := json.Unmarshal(snaps[i].Summary, &sum); err != nil {
			continue
		}
		out = append(out, dashboard.TrendPoint{At: snaps[i].At, ByStatus: sum.ByStatus, Flagged: sum.Flagged})
	}
	return out, nil
}

// Connections lists every connection with its last finished run.
func (s *Server) Connections(ctx context.Context) ([]dashboard.ConnectionStatus, error) {
	conns, err := s.store.ListConnections(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]dashboard.ConnectionStatus, 0, len(conns))
	for _, c := range conns {
		st := dashboard.ConnectionStatus{Connection: c, Running: s.isRunning(c.ID)}
		runs, err := s.store.Runs(ctx, c.ID, 2)
		if err != nil {
			return nil, err
		}
		for _, r := range runs {
			if r.FinishedAt != nil {
				st.LastRunAt, st.LastRunOK, st.LastError, st.Notes = r.FinishedAt, r.OK, r.Error, r.Notes
				break
			}
		}
		if l, ok, err := s.store.LatestAssets(ctx, c.ID); err != nil {
			return nil, err
		} else if ok {
			st.Assets = len(l.Assets)
		}
		var last store.Run
		if len(runs) > 0 {
			last = runs[0]
		}
		if at, ok := nextRun(c, last, len(runs) > 0, now); ok && !st.Running {
			if at.Before(now) {
				at = now
			}
			st.NextRunAt = &at
		}
		out = append(out, st)
	}
	return out, nil
}

// Guides returns the setup guide of every registered connector kind.
func (s *Server) Guides() []connector.SetupGuide {
	var out []connector.SetupGuide
	for _, k := range connector.Kinds() {
		if k.Guide != nil {
			out = append(out, k.Guide())
		}
	}
	return out
}

// Connect creates a connection from submitted form fields. Fields the
// kind's guide marks secret go to the secrets store; the rest, plus the
// optional "name" and "interval", go to Config. The connector is built
// once to validate the settings, then the first run is queued.
func (s *Server) Connect(ctx context.Context, kind string, form map[string]string) (connector.Connection, error) {
	var c connector.Connection
	k, ok := connector.Lookup(kind)
	if !ok || k.New == nil {
		return c, fmt.Errorf("unknown connection kind %q", kind)
	}
	var guide connector.SetupGuide
	if k.Guide != nil {
		guide = k.Guide()
	}
	c = connector.Connection{ID: store.NewID(), Kind: kind, Config: map[string]string{}}
	secretVals := map[string]string{}
	for _, f := range guide.Fields {
		v := strings.TrimSpace(form[f.Name])
		if v == "" {
			if f.Required {
				label := f.Label
				if label == "" {
					label = f.Name
				}
				return c, fmt.Errorf("%s is required", label)
			}
			continue
		}
		if f.Secret {
			secretVals[f.Name] = v
			continue
		}
		c.Config[f.Name] = v
		if c.Name == "" && f.Required {
			c.Name = v
		}
	}
	if v := strings.TrimSpace(form["interval"]); v != "" {
		if _, err := ParseInterval(v); err != nil {
			return c, err
		}
		c.Config["interval"] = v
	}
	if v := strings.TrimSpace(form["name"]); v != "" {
		c.Name = v
	}
	if c.Name == "" {
		c.Name = guide.Title
	}
	if c.Name == "" {
		c.Name = kind
	}
	if len(c.Name) > 200 {
		c.Name = c.Name[:200]
	}

	existing, err := s.store.ListConnections(ctx)
	if err != nil {
		return c, err
	}
	for _, e := range existing {
		if e.Kind == kind && reflect.DeepEqual(withoutInterval(e.Config), withoutInterval(c.Config)) {
			return c, fmt.Errorf("%q is already connected with the same settings", e.Name)
		}
	}

	fail := func(err error) (connector.Connection, error) {
		s.secrets.DeleteAll(c.ID)
		// The message may echo a submitted secret; remove the values.
		var red redactor
		for _, v := range secretVals {
			red.add(v)
		}
		return connector.Connection{}, red.err(err)
	}
	for name, v := range secretVals {
		if err := s.secrets.Set(c.ID, name, v); err != nil {
			return fail(err)
		}
	}
	if _, err := k.New(c, s.deps()); err != nil {
		return fail(err)
	}
	if c, err = s.store.SaveConnection(ctx, c); err != nil {
		return fail(err)
	}
	s.logf("connected %s %s", c.Kind, c.Name)
	s.queue(c.ID)
	return c, nil
}

// Update changes a connection's settings in place, so it keeps its id, its
// run history and its stored secrets. Only the fields of its kind's guide
// that are present in form change: a non-secret field set to "" is cleared
// (refused if required), and a secret field left empty keeps the stored
// secret. Configuration the guide does not list, such as what a setup flow
// stored, is kept. A rescan is queued.
func (s *Server) Update(ctx context.Context, connID string, form map[string]string) (connector.Connection, error) {
	c, err := s.store.GetConnection(ctx, connID)
	if err != nil {
		return c, notFound(err, connID)
	}
	k, ok := connector.Lookup(c.Kind)
	if !ok || k.New == nil {
		return c, fmt.Errorf("unknown connection kind %q", c.Kind)
	}
	var guide connector.SetupGuide
	if k.Guide != nil {
		guide = k.Guide()
	}
	next := c
	next.Config = map[string]string{}
	for key, v := range c.Config {
		next.Config[key] = v
	}
	secretVals := map[string]string{}
	for _, f := range guide.Fields {
		raw, present := form[f.Name]
		v := strings.TrimSpace(raw)
		if present && f.LockedBy != "" && c.Config[f.LockedBy] != "" && (f.Secret && v != "" || !f.Secret && v != c.Config[f.Name]) {
			return c, fmt.Errorf("%s cannot be changed here. %s", f.Label, f.LockedNote)
		}
		switch {
		case !present:
		case f.Secret:
			if v != "" {
				secretVals[f.Name] = v
			}
		case v == "" && f.Required:
			label := f.Label
			if label == "" {
				label = f.Name
			}
			return c, fmt.Errorf("%s is required", label)
		case v == "":
			delete(next.Config, f.Name)
		default:
			// A name taken from this field at connect time follows it.
			if f.Required && c.Name == c.Config[f.Name] {
				next.Name = v
			}
			next.Config[f.Name] = v
		}
	}
	if v := strings.TrimSpace(form["interval"]); v != "" {
		if _, err := ParseInterval(v); err != nil {
			return c, err
		}
		next.Config["interval"] = v
	}
	if v := strings.TrimSpace(form["name"]); v != "" {
		next.Name = v
	}
	if len(next.Name) > 200 {
		next.Name = next.Name[:200]
	}

	existing, err := s.store.ListConnections(ctx)
	if err != nil {
		return c, err
	}
	for _, e := range existing {
		if e.ID != c.ID && e.Kind == c.Kind && reflect.DeepEqual(withoutInterval(e.Config), withoutInterval(next.Config)) {
			return c, fmt.Errorf("%q is already connected with the same settings", e.Name)
		}
	}
	var red redactor
	for _, v := range secretVals {
		red.add(v)
	}
	// Validate before anything is written, so a refused change leaves the
	// connection and its secrets as they were.
	if _, err := k.New(next, s.deps()); err != nil {
		return c, red.err(err)
	}
	for name, v := range secretVals {
		if err := s.secrets.Set(c.ID, name, v); err != nil {
			return c, red.err(err)
		}
	}
	if next, err = s.store.SaveConnection(ctx, next); err != nil {
		return c, err
	}
	s.logf("updated %s %s", next.Kind, next.Name)
	s.queue(next.ID)
	return next, nil
}

func withoutInterval(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if k != "interval" {
			out[k] = v
		}
	}
	return out
}

// Check runs the connection's read-only readiness check.
func (s *Server) Check(ctx context.Context, connID string) ([]connector.Problem, error) {
	c, err := s.store.GetConnection(ctx, connID)
	if err != nil {
		return nil, notFound(err, connID)
	}
	red := s.redactorFor(connID)
	conn, err := s.build(c)
	if err != nil {
		return []connector.Problem{{Detail: red.str(err.Error())}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var problems []connector.Problem
	func() {
		defer func() {
			if p := recover(); p != nil {
				problems = []connector.Problem{{Detail: fmt.Sprintf("the %s connector crashed during the check: %v", c.Kind, p)}}
			}
		}()
		problems = conn.Check(ctx)
	}()
	return red.problems(problems), nil
}

func notFound(err error, connID string) error {
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("no connection with id %q", connID)
	}
	return err
}

// ScanNow queues a run of one connection, or of all when connID is "".
func (s *Server) ScanNow(ctx context.Context, connID string) error {
	if connID != "" {
		if _, err := s.store.GetConnection(ctx, connID); err != nil {
			return notFound(err, connID)
		}
		s.queue(connID)
		return nil
	}
	conns, err := s.store.ListConnections(ctx)
	if err != nil {
		return err
	}
	for _, c := range conns {
		s.queue(c.ID)
	}
	return nil
}

// Disconnect removes the connection, every run, asset and note stored for
// it, its secrets and its uploaded import file. Stored snapshots are
// merged across connections and cannot be split by connection afterwards,
// so their report bodies and change lists are emptied too (times and
// counts stay for the trend line), and a fresh snapshot without the
// connection becomes the new baseline. After Disconnect returns, nothing
// the connection found remains in the database.
func (s *Server) Disconnect(ctx context.Context, connID string) error {
	c, err := s.store.GetConnection(ctx, connID)
	if err != nil {
		return notFound(err, connID)
	}
	if err := s.store.DeleteConnection(ctx, connID); err != nil {
		return err
	}
	var firstErr error
	if err := s.secrets.DeleteAll(connID); err != nil {
		firstErr = err
	}
	if p := c.Config["path"]; c.Kind == importer.KindName && c.Config["upload"] != "" && filepath.Dir(p) == filepath.Join(s.DataDir, importsDir) {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	if err := s.store.PurgeReports(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.snapshot(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	s.logf("disconnected %s %s", c.Kind, c.Name)
	return firstErr
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Import stores an uploaded CSV, YAML or CycloneDX JSON file as an import connection and
// runs it. Uploading a file with the same name again replaces the earlier
// upload. A file that contains a private key is refused and not stored.
func (s *Server) Import(ctx context.Context, filename string, data []byte) error {
	if strings.Contains(string(data), "PRIVATE KEY") {
		return errors.New("the file contains a private key. Nothing was stored. Remove the private key (only certificates are needed) and upload again")
	}
	name := strings.Trim(unsafeName.ReplaceAllString(filepath.Base(strings.ReplaceAll(filename, `\`, "/")), "_"), "._")
	if name == "" {
		name = "import"
	}
	if len(name) > 80 {
		name = name[len(name)-80:]
	}
	if importer.Format(name) == "" {
		// Keep the extension meaningful so the file is parsed the same way
		// every time.
		if importer.IsCBOM(data) {
			name += ".json"
		} else if assets, _, err := importer.Parse(name+".csv", data); err == nil && len(assets) > 0 {
			name += ".csv"
		} else {
			name += ".yaml"
		}
	}
	assets, notes, err := importer.Parse(name, data)
	if err != nil {
		return err
	}
	if len(assets) == 0 {
		if len(notes) > 0 {
			return fmt.Errorf("no usable rows: %s", notes[0].Detail)
		}
		return errors.New("no usable rows")
	}

	dir := filepath.Join(s.DataDir, importsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	conns, err := s.store.ListConnections(ctx)
	if err != nil {
		return err
	}
	c := connector.Connection{ID: store.NewID(), Kind: importer.KindName, Name: name}
	for _, e := range conns {
		if e.Kind == importer.KindName && e.Config["upload"] == name {
			c = e
		}
	}
	if c.Config == nil {
		c.Config = map[string]string{"upload": name, "path": filepath.Join(dir, c.ID+"-"+name)}
	}
	tmp, err := os.CreateTemp(dir, "upload-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), c.Config["path"]); err != nil {
		return err
	}
	if c, err = s.store.SaveConnection(ctx, c); err != nil {
		return err
	}
	s.logf("imported %s (%d systems)", name, len(assets))
	s.queue(c.ID)
	return nil
}
