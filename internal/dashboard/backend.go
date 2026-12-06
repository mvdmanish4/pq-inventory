// Package dashboard serves the localhost dashboard and writes the static
// report.html. It reads everything through Backend, which the server
// implements, so it can be built and tested against a fake.
package dashboard

import (
	"context"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// ConnectionStatus is a connection plus its last run.
type ConnectionStatus struct {
	connector.Connection
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
	LastRunOK bool       `json:"last_run_ok"`
	LastError string     `json:"last_error,omitempty"`
	Assets    int        `json:"assets"`
	Notes     int        `json:"notes"`
	Running   bool       `json:"running"`
	NextRunAt *time.Time `json:"next_run_at,omitempty"`
}

// Change is one difference between two consecutive snapshots.
type Change struct {
	At      time.Time       `json:"at"`
	Kind    string          `json:"kind"` // "new", "changed", "gone"
	Finding policy.Finding  `json:"finding"`
	Before  *policy.Finding `json:"before,omitempty"` // for "changed"
}

// TrendPoint counts findings at one snapshot.
type TrendPoint struct {
	At       time.Time             `json:"at"`
	ByStatus map[policy.Status]int `json:"by_status"`
	Flagged  int                   `json:"flagged"`
}

// Backend is what the dashboard needs from the server.
type Backend interface {
	// Current is the latest merged snapshot across all connections, already
	// classified, ranked and with fixes attached. Nil report = no run yet.
	Current(ctx context.Context) (*report.Report, error)
	Changes(ctx context.Context, limit int) ([]Change, error)
	Trend(ctx context.Context) ([]TrendPoint, error)
	Connections(ctx context.Context) ([]ConnectionStatus, error)
	Guides() []connector.SetupGuide
	// Connect creates a connection of kind from the submitted form fields
	// (secret fields are stored through Secrets, not in Config).
	Connect(ctx context.Context, kind string, form map[string]string) (connector.Connection, error)
	// Update changes a connection's settings in place (same id, history and
	// secrets). Only the fields present in form change; an empty secret
	// keeps the stored one.
	Update(ctx context.Context, connID string, form map[string]string) (connector.Connection, error)
	Check(ctx context.Context, connID string) ([]connector.Problem, error)
	// ScanNow queues a run; "" means every connection.
	ScanNow(ctx context.Context, connID string) error
	// Disconnect removes the connection, its data and its secrets.
	Disconnect(ctx context.Context, connID string) error
	// Import stores an uploaded import file (YAML or CSV) as an import
	// connection and runs it.
	Import(ctx context.Context, filename string, data []byte) error
}

// Options configure Handler.
type Options struct {
	Version string
}
