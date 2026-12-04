package gcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// Roles the reader needs. RequiredRoles are enough for the inventory:
// Cloud Asset Inventory returns the resource metadata of every asset type
// with cloudasset.assets.listResource alone, and every Cloud Asset
// Inventory call also needs serviceusage.services.use on the quota project
// (Cloud Asset Inventory "Roles and permissions", checked 2026-12).
// DetailRoles are used only when Cloud Asset Inventory omits a certificate's
// PEM, to read that one certificate from its own API.
var (
	RequiredRoles = []string{"roles/cloudasset.viewer"}
	QuotaRole     = "roles/serviceusage.serviceUsageConsumer"
	DetailRoles   = []string{"roles/compute.viewer", "roles/certificatemanager.viewer"}
	// ImpersonationRole is granted to the person or machine that runs
	// pq-inventory, on the reader service account only.
	ImpersonationRole = "roles/iam.serviceAccountTokenCreator"
)

// detailPermissions are the permissions behind DetailRoles.
var detailPermissions = []Permission{
	{"compute.sslCertificates.get", "roles/compute.viewer", "load balancer certificate PEM when Cloud Asset Inventory omits it"},
	{"certificatemanager.certs.get", "roles/certificatemanager.viewer", "Certificate Manager certificate PEM when Cloud Asset Inventory omits it"},
}

const caiPermission = "cloudasset.assets.listResource"

// CheckScope makes read-only calls and reports what is missing: which
// identity is used, whether a token can be minted for the reader, whether
// the Cloud Asset API is enabled on the quota project, whether the reader
// may list assets at the scope, and the optional detail roles. It returns
// the identity it would read with.
func CheckScope(ctx context.Context, o ScopeOptions) (Identity, []connector.Problem) {
	s, err := o.prepare(ctx)
	if err != nil {
		fix := ""
		if strings.Contains(err.Error(), ADCFix) {
			fix = ADCFix
		}
		return Identity{}, []connector.Problem{{Detail: err.Error(), Fix: fix}}
	}
	id := s.sess.identity
	var out []connector.Problem
	if id.KeyFile {
		out = append(out, connector.Problem{Detail: "Optional: " + KeyFileNote})
	}
	if s.sess.imp != nil {
		if _, err := s.sess.imp.Token(); err != nil {
			d, fix := impersonationFix(err, id.Reader)
			return id, append(out, connector.Problem{Detail: d, Fix: fix})
		}
	}
	// The real call: one asset name, no content.
	var page struct{}
	if err := s.listPage(ctx, []string{typeProject}, 1, "", "", &page); err != nil {
		d, fix := describeCAI(err, s.scope, o.QuotaProject)
		return id, append(out, connector.Problem{Detail: d, Fix: fix})
	}
	// testIamPermissions reads the caller's own permissions. It needs the
	// Resource Manager API on the quota project and does not accept every
	// permission at every level, so a failure here is not a problem: the
	// call above already proved the listing works.
	want := []string{caiPermission}
	for _, p := range detailPermissions {
		want = append(want, p.Name)
	}
	u := s.ep.ResourceManager + "/v3/" + s.scope + ":testIamPermissions"
	if strings.HasPrefix(s.scope, "projects/") {
		u = s.ep.ResourceManager + "/v1/projects/" + url.PathEscape(strings.TrimPrefix(s.scope, "projects/")) + ":testIamPermissions"
	}
	var resp struct {
		Permissions []string `json:"permissions"`
	}
	if err := s.do(ctx, http.MethodPost, u, map[string]any{"permissions": want}, &resp); err != nil {
		return id, out
	}
	for _, p := range detailPermissions {
		if !slices.Contains(resp.Permissions, p.Name) {
			out = append(out, connector.Problem{
				Detail: fmt.Sprintf("Optional: the reader lacks %s (%s)", p.Name, p.Use),
				Fix:    fmt.Sprintf("grant %s on %s to %s", p.Role, s.scope, id.Reader),
			})
		}
	}
	return id, out
}

// conn is the "gcp" connector: one scope read through Cloud Asset Inventory.
type conn struct {
	opt ScopeOptions
}

func (c *conn) Kind() string { return "gcp" }

func (c *conn) Check(ctx context.Context) []connector.Problem {
	_, p := CheckScope(ctx, c.opt)
	return p
}

func (c *conn) Collect(ctx context.Context) (connector.Result, error) {
	return ScanScope(ctx, c.opt)
}

// Identity reports which identity the connection reads with.
func (c *conn) Identity(ctx context.Context) (Identity, error) {
	s, err := c.opt.prepare(ctx)
	if err != nil {
		return Identity{}, err
	}
	return s.sess.identity, nil
}

func newConnector(cn connector.Connection, d connector.Deps) (connector.Connector, error) {
	scope := strings.TrimSpace(cn.Config["scope"])
	if scope == "" {
		scope = strings.TrimSpace(cn.Config["project"])
	}
	if scope == "" {
		return nil, errors.New("gcp: scope is required (projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER)")
	}
	norm, project, err := ParseScope(scope)
	if err != nil {
		return nil, err
	}
	reader := strings.TrimSpace(cn.Config["reader"])
	if reader != "" && !strings.HasSuffix(reader, ".gserviceaccount.com") {
		return nil, fmt.Errorf("gcp: reader %q is not a service account email", reader)
	}
	quota := strings.TrimSpace(cn.Config["quota_project"])
	if quota != "" && !projectIDRe.MatchString(quota) {
		return nil, fmt.Errorf("gcp: quota project %q is not a project ID", quota)
	}
	if cn.Config["direct"] == "true" {
		switch {
		case project == "":
			return nil, errors.New("gcp: your own credentials can read one project only; give the scope as projects/PROJECT_ID, or use a reader for a folder or organization")
		case reader != "" || quota != "":
			return nil, errors.New("gcp: with your own credentials, leave the reader and quota project empty")
		}
		return &directConn{opt: Options{Project: project}}, nil
	}
	return &conn{opt: ScopeOptions{Scope: norm, Reader: reader, QuotaProject: quota, Plain: d.HTTP}}, nil
}

// directConn reads one project with this machine's own Application Default
// Credentials, through each product's API: the same reads as
// pq-inventory scan --gcp. It is for when no reader service account can be
// created. Every request is still a read.
type directConn struct {
	opt Options
}

func (c *directConn) Kind() string { return "gcp" }

// Check reports missing credentials and the permissions Scan uses that the
// caller lacks. A missing permission leaves out one product, so it does not
// stop the scan.
func (c *directConn) Check(ctx context.Context) []connector.Problem {
	var out []connector.Problem
	for _, p := range Check(ctx, c.opt) {
		if strings.HasPrefix(p, "missing ") {
			p = "Optional: " + p
		}
		out = append(out, connector.Problem{Detail: p})
	}
	return out
}

func (c *directConn) Collect(ctx context.Context) (connector.Result, error) {
	as, notes, err := Scan(ctx, c.opt)
	return connector.Result{Assets: as, Notes: notes}, err
}

// SetupScriptURL is where the setup script lives in the public repository.
const SetupScriptURL = "https://raw.githubusercontent.com/mvdmanish4/pq-inventory/main/scripts/gcp-setup.sh"

// Guide is what the Connections page shows for Google Cloud.
func Guide() connector.SetupGuide {
	return connector.SetupGuide{
		Kind:  "gcp",
		Title: "Google Cloud",
		Summary: "Reads a project, folder or organization through Cloud Asset Inventory as a dedicated read-only service account, " + ReaderName + ". " +
			"One grant at a folder or organization covers every project under it. No service account key is created: pq-inventory mints a one-hour read-only token for the reader each time it scans.",
		Fields: []connector.Field{
			{Name: "scope", Label: "Scope", Placeholder: "projects/example-project", Required: true,
				Help: "projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER. A bare project ID also works."},
			{Name: "reader", Label: "Reader service account", Placeholder: DefaultReader("example-project"),
				Help: "Optional for a project scope (defaults to " + ReaderName + "@PROJECT.iam.gserviceaccount.com). Required for a folder or organization."},
			{Name: "quota_project", Label: "Quota project", Placeholder: "example-project",
				Help: "Optional. The project whose Cloud Asset API quota is used. Leave empty to use the reader's own project."},
			{Name: "direct", Label: "Read with my own credentials instead of a reader", Kind: "checkbox",
				Help: "For one project when you cannot create the reader service account. pq-inventory then reads with this machine's Application Default Credentials, " +
					"through each product's API, like pq-inventory scan --gcp. Every request is still a read, but the token carries all of your own permissions. " +
					"Your Viewer role is enough. Leave the reader and quota project empty."},
		},
		Steps: []connector.SetupStep{
			{Title: "Sign in on the machine that runs pq-inventory",
				Body:    "pq-inventory uses Application Default Credentials only to mint tokens for the reader. On a Compute Engine VM or Cloud Run service with the reader attached, skip this step.",
				Command: "gcloud auth application-default login"},
			{Title: "Download the setup script and read it",
				Body:    "About 80 lines of gcloud. It creates the reader, grants read-only roles and prints the commands that undo everything. It creates no keys and grants no write role.",
				Command: "curl -fsSLO " + SetupScriptURL + " && less gcp-setup.sh"},
			{Title: "Run it for your scope",
				Body: "Give the scope, and for a folder or organization the project that should hold the reader. It grants the reader " + strings.Join(RequiredRoles, ", ") +
					" at the scope, " + QuotaRole + " on the reader's project, and the optional detail roles " + strings.Join(DetailRoles, ", ") +
					" (set DETAIL_ROLES= to skip them). It grants you " + ImpersonationRole + " on the reader only.",
				Command: "bash gcp-setup.sh projects/example-project\n# or: bash gcp-setup.sh organizations/123456789012 example-project"},
			{Title: "Or run the same steps by hand",
				Body: "The commands the script runs, for a project scope.",
				Command: strings.Join([]string{
					"P=example-project; SA=" + ReaderName + "@$P.iam.gserviceaccount.com",
					"gcloud services enable cloudasset.googleapis.com iamcredentials.googleapis.com --project $P",
					"gcloud iam service-accounts create " + ReaderName + " --project $P --display-name 'pq-inventory read-only'",
					"gcloud projects add-iam-policy-binding $P --member serviceAccount:$SA --role roles/cloudasset.viewer --condition=None",
					"gcloud projects add-iam-policy-binding $P --member serviceAccount:$SA --role " + QuotaRole + " --condition=None",
					"gcloud iam service-accounts add-iam-policy-binding $SA --project $P --member user:$(gcloud config get-value account) --role " + ImpersonationRole,
				}, "\n")},
			{Title: "If you cannot create the reader",
				Body: "For a single project, tick \"Read with my own credentials\" above and leave the reader and quota project empty. " +
					"The scan reads KMS keys, load balancer SSL policies and certificates, Certificate Manager and service account key metadata with your own login. " +
					"Check connection lists any of " + strings.Join(Roles, ", ") + " you lack; each only leaves its product out.",
				Command: "gcloud auth application-default login"},
			{Title: "Enter the scope above and choose Check connection",
				Body: "The check says which identity is used, mints a token, lists one asset and names anything missing with the command that fixes it. New IAM grants can take a minute or two to apply."},
		},
	}
}

func init() {
	connector.Register(connector.Kind{Name: "gcp", Guide: Guide, New: newConnector})
}
