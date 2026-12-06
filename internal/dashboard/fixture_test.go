package dashboard

import (
	"context"
	"errors"
	"github.com/mvdmanish4/pq-inventory/internal/importer"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

var t0 = time.Date(2026, 12, 3, 9, 30, 0, 0, time.UTC)

const (
	srcP1     = "NSA PP-26-4956 p.1 (not approved in CNSA 2.0 or CNSA 1.0)"
	xssLoc    = `tls://shop.example.com:443/<script>alert("x")</script>`
	fakeToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
)

type fx struct {
	loc, alg string
	bits     int
	src      asset.Source
	usage    asset.Usage
	exp      asset.Exposure
	status   policy.Status
	basis    policy.Basis
	system   string
	product  string
	tags     map[string]string // tag -> source
	attrs    map[string]string
	fixTitle string
	inferWhy bool
}

func mk(x fx) policy.Finding {
	a := asset.CryptoAsset{Source: x.src, Location: x.loc, Usage: x.usage, Algorithm: x.alg, KeyBits: x.bits, Exposure: x.exp,
		Confidence: asset.ConfidenceHigh, Product: x.product, Attributes: map[string]string{"system_type": x.system},
		Evidence:    asset.Evidence{Observed: "Observed " + x.alg + " at " + x.loc, ObservedAt: t0},
		Fingerprint: "SHA256:3f9a0c1d5e7b2a4486c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2"}
	for k, v := range x.attrs {
		a.Attributes[k] = v
	}
	for _, t := range []string{asset.TagLongLivedData, asset.TagCritical, asset.TagWidelyDependedOn} {
		if s, ok := x.tags[t]; ok {
			a.AddTag(t, s)
		}
	}
	a.Finalize()
	c := policy.Classification{Status: x.status, Basis: x.basis, RuleID: "rule-" + string(x.status), Source: srcP1}
	if x.status == policy.StatusUnknown {
		c = policy.Classification{Status: policy.StatusUnknown, Note: "No rule in this profile matches the algorithm. Needs manual review."}
	}
	if x.inferWhy {
		c.Rationale = "256-bit elliptic curves are thought to be weakened by a classical attack."
		c.RationaleBasis = policy.BasisInference
		c.RationaleSource = "Public analysis of the non-approved list; the advisory gives no reason"
	}
	fs := policy.FactorsOf(a)
	tier := policy.TierOf(c.Status, fs)
	score := policy.Score(c, a)
	f := policy.Finding{Tier: tier, Flagged: tier == 1, Factors: fs, Score: score, Severity: policy.SeverityFor(score), Classification: c, Asset: a}
	if x.fixTitle != "" {
		f.Fix = &policy.Fix{RecipeID: "fixture", Action: "tls-config", Title: x.fixTitle,
			Steps:      []string{"Enable the hybrid group X25519MLKEM768 and prefer it.", "Remove P-256 and X25519 once clients are measured.", "Run the scan again to confirm."},
			References: []string{"https://example.com/docs/hybrid-key-exchange", "NSA PP-26-4956 p.2"}}
	}
	return f
}

func fixtureFindings() []policy.Finding {
	in := asset.ExposureInternet
	xs := []fx{
		{loc: xssLoc, alg: "X25519", src: asset.SourceExternal, usage: asset.UsageKeyExchange, exp: in, status: policy.StatusAtRisk, basis: policy.BasisGuidance, system: asset.SystemTLS,
			product: "nginx/1.25.3", tags: map[string]string{asset.TagLongLivedData: "inferred: handles customer records", asset.TagCritical: "label criticality=high"},
			attrs:    map[string]string{"role": "negotiated", "exposure_source": "load balancer lb-example-1", "client_secret": "hunter2-do-not-show", "note": "seen with " + fakeToken},
			fixTitle: "Prefer hybrid post-quantum key exchange on shop.example.com", inferWhy: true},
		{loc: "ssh://git.example.com:22", alg: "RSA-1024", bits: 1024, src: asset.SourceExternal, usage: asset.UsageHostKey, exp: in, status: policy.StatusLegacy, basis: policy.BasisGuidance, system: asset.SystemSSH,
			product: "OpenSSH_8.2p1", tags: map[string]string{asset.TagWidelyDependedOn: "config"}, fixTitle: "Replace the 1024-bit RSA host key"},
		{loc: "ike://vpn.example.com:500", alg: "DH-1024", bits: 1024, src: asset.SourceExternal, usage: asset.UsageKeyExchange, exp: in, status: policy.StatusLegacy, basis: policy.BasisGuidance, system: asset.SystemIPsec,
			product: "strongSwan", attrs: map[string]string{"product_version": "5.9.8"}, fixTitle: "Remove DH group 2 from the IKE proposal"},
		{loc: "gcp://example-project/kms/keyRings/app/cryptoKeys/tokens", alg: "ECDSA-P256", src: asset.SourceGCP, usage: asset.UsageTokenSigning, exp: asset.ExposureInternal, status: policy.StatusAtRisk, basis: policy.BasisGuidance, system: asset.SystemIdentity,
			product: "Cloud KMS", tags: map[string]string{asset.TagWidelyDependedOn: "inferred: token issuer"}, inferWhy: true, fixTitle: "Plan the move of token signing off P-256"},
		{loc: "github://example-org/api/.github/workflows/release.yml", alg: "Ed25519", src: asset.SourceGitHub, usage: asset.UsageCodeSigning, exp: asset.ExposureInternal, status: policy.StatusAtRisk, basis: policy.BasisInference, system: asset.SystemCodeSigning},
		{loc: "wifi://office-example/eap-tls", alg: "ECDH-P256", src: asset.SourceImport, usage: asset.UsageKeyExchange, exp: asset.ExposureInternal, status: policy.StatusAtRisk, basis: policy.BasisGuidance, system: asset.SystemWiFi, product: "Example AP 7.1"},
		{loc: "tls://shop.example.com:443/cert/root", alg: "RSA-4096", bits: 4096, src: asset.SourceExternal, usage: asset.UsageCertificate, exp: in, status: policy.StatusStopgap, basis: policy.BasisGuidance, system: asset.SystemPKI},
		{loc: "repo://example-org/api/go.mod", alg: "liboqs", src: asset.SourceRepo, usage: asset.UsageLibrary, exp: asset.ExposureUnknown, status: policy.StatusUnknown, system: asset.SystemLibrary, product: "Go 1.21"},
		{loc: "tls://pq.example.com:443", alg: "X25519MLKEM768", src: asset.SourceExternal, usage: asset.UsageKeyExchange, exp: in, status: policy.StatusPQReady, basis: policy.BasisGuidance, system: asset.SystemTLS, product: "nginx/1.27.0",
			attrs: map[string]string{"role": "negotiated"}},
	}
	out := make([]policy.Finding, len(xs))
	for i, x := range xs {
		out[i] = mk(x)
	}
	// rank the way policy.Evaluate does: by tier
	for t, n := 1, 0; t <= 5; t++ {
		for i := range out {
			if out[i].Tier == t {
				n++
				out[i].Rank = n
			}
		}
	}
	sorted := make([]policy.Finding, 0, len(out))
	for r := 1; r <= len(out); r++ {
		for _, f := range out {
			if f.Rank == r {
				sorted = append(sorted, f)
			}
		}
	}
	return sorted
}

func fixtureReport() *report.Report {
	fs := fixtureFindings()
	r := &report.Report{Tool: "pq-inventory", Version: "test", GeneratedAt: t0, Duration: "3.2s",
		Profile:       report.ProfileInfo{Name: "interim-2026-12", Version: 1, Title: "Interim"},
		Applicability: report.Applicability, Inputs: map[string]string{"domains": "shop.example.com"}, Findings: fs}
	r.Summary = report.Summary{Assets: len(fs), ByStatus: map[string]int{}, BySeverity: map[string]int{}, TLSEndpoints: 2, TLSPQNegotiated: 1}
	for _, f := range fs {
		r.Summary.ByStatus[string(f.Classification.Status)]++
	}
	yes := true
	r.TLS = []report.TLSEndpoint{
		{Endpoint: "legacy-appliance.example.com:443", Source: "external", Kind: "server", Exposure: "internet", Product: "Example Appliance 4.2", TLS12: true, Legacy: true, PQ: "no",
			WeakGroups: []string{"P-256", "ffdhe2048"}, Verdict: report.VerdictMitigationPlan, VerdictText: "The product cannot enable TLS 1.3 or CNSA 1.0 suites.",
			Steps: []string{"Ask the vendor for a TLS 1.3 date.", "Put the appliance behind a TLS 1.3 proxy."}, Validate: "Run the scan again and check TLS 1.3 is accepted."},
		{Endpoint: "shop.example.com:443", Source: "gcp", Kind: "load balancer", Exposure: "internet", Product: "nginx/1.25.3", TLS13: true, TLS12: true, PQ: "supported, not preferred",
			WeakGroups: []string{"P-256"}, Policy: "ssl-policy example-modern (MODERN, min TLS 1.2)", Verdict: report.VerdictUpgrade, VerdictText: "TLS 1.3 is on but classical groups are preferred.",
			Steps: []string{"gcloud compute ssl-policies update example-modern --profile RESTRICTED --min-tls-version 1.3", "Prefer X25519MLKEM768."}, Validate: "openssl s_client -connect shop.example.com:443 -groups X25519MLKEM768",
			Findings: []string{fs[0].Asset.ID}},
		{Endpoint: "mail.example.com:443", Source: "external", Kind: "server", Exposure: "internal", TLS12: true, PQ: "no", CNSA1TLS12: &yes, Verdict: report.VerdictTLS12CNSA,
			VerdictText: "TLS 1.2 with CNSA 1.0 suites only.", Validate: "Check the suite list."},
		{Endpoint: "pq.example.com:443", Source: "external", Kind: "server", Exposure: "internet", Product: "nginx/1.27.0", TLS13: true, PQ: "negotiated", Verdict: report.VerdictReady,
			VerdictText: "TLS 1.3 with hybrid key exchange.", Validate: "Nothing to do."},
	}
	return r
}

type fakeBackend struct {
	mu          sync.Mutex
	rep         *report.Report
	calls       []string
	lastForm    map[string]string
	lastImport  string
	connectErr  error
	currentErr  error
	problems    []connector.Problem
	connections []ConnectionStatus
}

func newFake() *fakeBackend {
	last, next := t0.Add(-time.Hour), t0.Add(23*time.Hour)
	return &fakeBackend{rep: fixtureReport(), connections: []ConnectionStatus{
		{Connection: connector.Connection{ID: "c1", Kind: "github", Name: "example-org", Config: map[string]string{"org": "example-org", "api_token": "should-never-render"}}, LastRunAt: &last, LastRunOK: true, Assets: 14, Notes: 2, NextRunAt: &next},
		{Connection: connector.Connection{ID: "c2", Kind: "gcp", Name: "example-project", Config: map[string]string{"project": "example-project"}}, LastRunAt: &last, LastError: "permission denied: cloudkms.cryptoKeys.list (token " + fakeToken + ")", Assets: 0},
		{Connection: connector.Connection{ID: "c3", Kind: "domains", Name: "Domains", Config: map[string]string{"domains": "example.com"}}, Running: true},
		{Connection: connector.Connection{ID: "c4", Kind: "import", Name: "appliances.csv"}},
	}}
}

func (f *fakeBackend) call(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }

func (f *fakeBackend) Current(context.Context) (*report.Report, error) { return f.rep, f.currentErr }

func (f *fakeBackend) Changes(context.Context, int) ([]Change, error) {
	fs := fixtureFindings()
	before := fs[0]
	before.Classification.Status = policy.StatusStopgap
	before.Tier = 3
	gone := mk(fx{loc: "ssh://old.example.com:22", alg: "DSA-1024", bits: 1024, src: asset.SourceExternal, usage: asset.UsageHostKey, exp: asset.ExposureInternet, status: policy.StatusLegacy, basis: policy.BasisGuidance, system: asset.SystemSSH})
	return []Change{
		{At: t0, Kind: "new", Finding: fs[1]},
		{At: t0, Kind: "changed", Finding: fs[0], Before: &before},
		{At: t0.Add(-24 * time.Hour), Kind: "gone", Finding: gone},
	}, nil
}

func (f *fakeBackend) Trend(context.Context) ([]TrendPoint, error) {
	var out []TrendPoint
	for i, n := range []int{11, 11, 9, 10, 8, 6} {
		out = append(out, TrendPoint{At: t0.Add(time.Duration(i-5) * 24 * time.Hour), ByStatus: map[policy.Status]int{policy.StatusAtRisk: n - 2, policy.StatusLegacy: 2, policy.StatusStopgap: 1}, Flagged: n / 2})
	}
	return out, nil
}

func (f *fakeBackend) Connections(context.Context) ([]ConnectionStatus, error) {
	return f.connections, nil
}

func (f *fakeBackend) Guides() []connector.SetupGuide {
	return []connector.SetupGuide{
		{Kind: "github", Title: "GitHub", Summary: "Deploy keys, signing keys and workflow signing steps, read-only.", StartFlow: "/connect/github/start",
			Fields: []connector.Field{
				{Name: "org", Label: "Organization", Placeholder: "example-org", Required: true},
				{Name: "token", Label: "Read-only token", Secret: true, Help: "Stored in the keychain."},
				{Name: "include_archived", Label: "Include archived repositories", Kind: "checkbox"},
			},
			Steps: []connector.SetupStep{
				{Title: "Create a fine-grained token", Body: "Read-only access to metadata and administration. Or start the app flow at /connect/github/start."},
				{Title: "Check it", Body: "The token must list deploy keys.", Command: "gh api orgs/example-org/repos --jq '.[].name' | head"},
			}},
		{Kind: "domains", Title: "Domains", Summary: "TLS, SSH and JWKS probes of hosts you own.",
			Fields: []connector.Field{{Name: "domains", Label: "Domains", Kind: "textarea", Placeholder: "example.com", Required: true}}},
		importer.Guide(),
	}
}

func (f *fakeBackend) Connect(_ context.Context, kind string, form map[string]string) (connector.Connection, error) {
	f.call("connect:" + kind)
	f.lastForm = form
	if f.connectErr != nil {
		return connector.Connection{}, f.connectErr
	}
	return connector.Connection{ID: "new1", Kind: kind}, nil
}

func (f *fakeBackend) Update(_ context.Context, id string, form map[string]string) (connector.Connection, error) {
	f.call("update:" + id)
	f.lastForm = form
	if f.connectErr != nil {
		return connector.Connection{}, f.connectErr
	}
	return connector.Connection{ID: id}, nil
}

func (f *fakeBackend) Check(_ context.Context, id string) ([]connector.Problem, error) {
	f.call("check:" + id)
	if id == "missing" {
		return nil, errors.New("no such connection")
	}
	return f.problems, nil
}

func (f *fakeBackend) ScanNow(_ context.Context, id string) error { f.call("scan:" + id); return nil }

func (f *fakeBackend) Disconnect(_ context.Context, id string) error {
	f.call("disconnect:" + id)
	return nil
}

func (f *fakeBackend) Import(_ context.Context, name string, data []byte) error {
	f.call("import:" + name)
	f.lastImport = string(data)
	return nil
}
