// Package connector is the contract between pq-inventory's sources (GitHub,
// GCP, domains, imports, later AWS and Vercel) and the local server that
// schedules them, stores what they find and serves the dashboard.
//
// Every connector is read-only against the system it reads. It never writes
// private key material or secrets into what it returns.
package connector

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
)

// Connection is one configured source, as stored by the server.
type Connection struct {
	ID   string `json:"id"`   // stable random id
	Kind string `json:"kind"` // "github", "gcp", "domains", "import", ...
	Name string `json:"name"` // what the user sees: org, project, "Domains"
	// Config holds non-secret settings (org, project or folder id, apex
	// domains, CIDR ranges, schedule). Secrets live in Secrets, never here.
	Config map[string]string `json:"config"`
}

// Secrets stores per-connection secrets (a GitHub App private key, a token)
// outside the database: the OS keychain when there is one, else a 0600 file.
type Secrets interface {
	Get(connID, name string) (string, error)
	Set(connID, name, value string) error
	Delete(connID, name string) error
}

// Problem is one thing Check found missing, with the fix.
type Problem struct {
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Target is a host a connector proves the user owns (a DNS record in their
// zone, a load balancer IP, a certificate SAN under a confirmed apex). The
// server hands targets to the domains connector's probes.
type Target struct {
	Host     string         `json:"host"`           // hostname or IP
	Port     string         `json:"port,omitempty"` // empty = the probe's default
	Probe    string         `json:"probe"`          // "tls", "ssh", "ike", "saml", "jwks"
	SNI      string         `json:"sni,omitempty"`  // server name when Host is an IP
	URL      string         `json:"url,omitempty"`  // for saml/jwks metadata URLs
	Exposure asset.Exposure `json:"exposure,omitempty"`
	// Source says how the target was found ("cloud dns zone example.com",
	// "load balancer fr-1", "certificate SAN", "crt.sh").
	Source string `json:"source"`
}

// Result is what one collection run returns.
type Result struct {
	Assets  []asset.CryptoAsset `json:"assets"`
	Notes   []asset.Note        `json:"notes"`
	Targets []Target            `json:"targets,omitempty"`
}

// Connector is one configured source.
type Connector interface {
	Kind() string
	// Check makes read-only calls and reports what is missing. Empty = ready.
	Check(ctx context.Context) []Problem
	// Collect reads the source. Partial results with notes are normal; an
	// error means nothing usable was read.
	Collect(ctx context.Context) (Result, error)
}

// TargetConsumer is implemented by connectors that probe targets found by
// other connectors (the domains connector). The server calls SetTargets
// with every other connector's targets before Collect.
type TargetConsumer interface {
	SetTargets(ts []Target)
}

// SetupGuide is what the Connections page shows for a kind.
type SetupGuide struct {
	Kind    string      `json:"kind"`
	Title   string      `json:"title"`
	Summary string      `json:"summary"`
	Fields  []Field     `json:"fields"` // what the user types to create a connection
	Steps   []SetupStep `json:"steps"`
	// StartFlow, when set, is a path on this server that creates the
	// credential and the connection itself (the GitHub App manifest flow).
	// The connect form redirects there when every secret field is left
	// empty, passing the non-secret fields as query parameters; the flow
	// reads the ones it knows (GitHub: org) and ignores the rest.
	StartFlow string `json:"start_flow,omitempty"`
}

// Field is one input on the connect form.
type Field struct {
	Name        string `json:"name"` // key in Connection.Config
	Label       string `json:"label"`
	Placeholder string `json:"placeholder,omitempty"`
	Help        string `json:"help,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Secret      bool   `json:"secret,omitempty"` // stored through Secrets, not Config
	Kind        string `json:"kind,omitempty"`   // "text" (default), "textarea", "checkbox"
	// LockedBy names a Config key a setup flow stores. While a connection
	// has it, the field cannot be edited: the flow's result is tied to the
	// field's value (an uploaded file's path, a GitHub App's organization).
	// LockedNote tells the user why and what to do instead.
	LockedBy   string `json:"locked_by,omitempty"`
	LockedNote string `json:"locked_note,omitempty"`
}

// SetupStep is one numbered step, optionally with a command or script to
// copy.
type SetupStep struct {
	Title   string `json:"title"`
	Body    string `json:"body"`
	Command string `json:"command,omitempty"`
}

// Deps is what the server gives a factory.
type Deps struct {
	Secrets Secrets
	// BaseURL is where the dashboard is served, e.g. http://127.0.0.1:8765,
	// used for redirect URLs (GitHub App manifest flow).
	BaseURL string
	// HTTP is a client for outbound calls. Nil means a default client.
	HTTP *http.Client
}

// Kind registers a connector type.
type Kind struct {
	Name  string
	Guide func() SetupGuide
	New   func(c Connection, d Deps) (Connector, error)
	// Routes, when set, adds HTTP handlers under /connect/<name>/ for
	// interactive setup (the GitHub App manifest flow) and optional
	// webhooks under /webhooks/<name>. The handler gets the store's
	// connection save function so setup can create a connection.
	Routes func(mux *http.ServeMux, d Deps, save func(Connection) (Connection, error), rescan func(connID string))
}

var (
	mu    sync.RWMutex
	kinds = map[string]Kind{}
)

// Register adds a kind. Call it from an init function.
func Register(k Kind) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := kinds[k.Name]; dup {
		panic(fmt.Sprintf("connector: kind %q registered twice", k.Name))
	}
	kinds[k.Name] = k
}

// Lookup returns a registered kind.
func Lookup(name string) (Kind, bool) {
	mu.RLock()
	defer mu.RUnlock()
	k, ok := kinds[name]
	return k, ok
}

// Kinds returns all registered kinds, sorted by name.
func Kinds() []Kind {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Kind, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
