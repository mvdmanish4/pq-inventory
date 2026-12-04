package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

const (
	testReader = "pq-inventory-reader@example-project.iam.gserviceaccount.com"
	// Markers for values that must never reach output.
	secretPSK      = "SECRET-PSK-VALUE"
	secretPassword = "SECRET-ROOT-PASSWORD"
	secretKey      = "SECRET-CLIENT-KEY"
)

// fakeCAI serves Cloud Asset Inventory, IAM Credentials, Resource Manager
// and the two detail APIs.
type fakeCAI struct {
	t   *testing.T
	fx  fixtures
	srv *httptest.Server
	mu  sync.Mutex

	requests    []string // "METHOD path"
	mints       int
	strictScope bool   // reject the read-only OAuth scope
	caiError    string // "disabled", "denied", "quota"
	mintDenied  bool
	badType     string // asset type that makes a combined request fail
	granted     []string
	wantQuota   string
}

func newFakeCAI(t *testing.T) *fakeCAI {
	f := &fakeCAI{t: t, fx: newFixtures(t), granted: []string{caiPermission, "compute.sslCertificates.get", "certificatemanager.certs.get"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCAI) endpoints() Endpoints {
	return Endpoints{CloudAsset: f.srv.URL + "/cai", IAMCredentials: f.srv.URL + "/iamcred", ResourceManager: f.srv.URL + "/crm",
		Compute: f.srv.URL + "/compute", CertificateManager: f.srv.URL + "/certmgr", KMS: f.srv.URL + "/kms", IAM: f.srv.URL + "/iam"}
}

// options returns scan options that impersonate the reader from a fake user
// credential.
func (f *fakeCAI) options(scope string) ScopeOptions {
	return ScopeOptions{Scope: scope, Reader: testReader, Endpoints: f.endpoints(), Plain: f.srv.Client(),
		base: &base{src: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "base-token"}), kind: "authorized_user", email: "dev@example.com"}}
}

func (f *fakeCAI) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.requests {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

func res(typ, name string, data map[string]any) map[string]any {
	return map[string]any{"name": name, "assetType": typ, "ancestors": []string{"projects/123456", "folders/99", "organizations/456"},
		"resource": map[string]any{"version": "v1", "data": data, "location": "global"}}
}

func (f *fakeCAI) assets() []map[string]any {
	const pr = "projects/example-project"
	comp := "//compute.googleapis.com/" + pr
	link := "https://www.googleapis.com/compute/v1/" + pr
	ring := pr + "/locations/global/keyRings/ring-a/cryptoKeys/"
	ca := base64.StdEncoding.EncodeToString([]byte(f.fx.certPEM))
	return []map[string]any{
		res(typeProject, "//cloudresourcemanager.googleapis.com/projects/123456", map[string]any{
			"projectId": "example-project", "projectNumber": "123456", "labels": map[string]string{"team": "platform", "criticality": "high"}}),

		// Cloud KMS
		res(typeKMSKey, "//cloudkms.googleapis.com/"+ring+"signer", map[string]any{"name": ring + "signer", "purpose": "ASYMMETRIC_SIGN",
			"versionTemplate": map[string]string{"algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"}, "labels": map[string]string{"owner": "payments"}}),
		res(typeKMSVersion, "//cloudkms.googleapis.com/"+ring+"signer/cryptoKeyVersions/1", map[string]any{"name": ring + "signer/cryptoKeyVersions/1",
			"state": "ENABLED", "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"}),
		res(typeKMSVersion, "//cloudkms.googleapis.com/"+ring+"signer/cryptoKeyVersions/2", map[string]any{"name": ring + "signer/cryptoKeyVersions/2",
			"state": "DESTROYED", "algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}),
		res(typeKMSKey, "//cloudkms.googleapis.com/"+ring+"sym", map[string]any{"name": ring + "sym", "purpose": "ENCRYPT_DECRYPT",
			"versionTemplate": map[string]string{"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}),
		res(typeKMSKey, "//cloudkms.googleapis.com/"+ring+"ca-key", map[string]any{"name": ring + "ca-key", "purpose": "ASYMMETRIC_SIGN",
			"versionTemplate": map[string]string{"algorithm": "RSA_SIGN_PKCS1_4096_SHA256"}}),
		res(typeKMSVersion, "//cloudkms.googleapis.com/"+ring+"ca-key/cryptoKeyVersions/1", map[string]any{"name": ring + "ca-key/cryptoKeyVersions/1",
			"state": "ENABLED", "algorithm": "RSA_SIGN_PKCS1_4096_SHA256", "protectionLevel": "SOFTWARE"}),

		// Service account keys. privateKeyData never comes back from Google;
		// the fixture has it to prove it is dropped.
		res(typeSAKey, "//iam.googleapis.com/"+pr+"/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/aaa111", map[string]any{
			"name": pr + "/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/aaa111", "keyAlgorithm": "KEY_ALG_RSA_2048",
			"keyOrigin": "GOOGLE_PROVIDED", "keyType": "USER_MANAGED", "validAfterTime": "2026-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z",
			"privateKeyData": f.fx.privateB64}),
		res(typeSAKey, "//iam.googleapis.com/"+pr+"/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/sys222", map[string]any{
			"name": pr + "/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/sys222", "keyAlgorithm": "KEY_ALG_RSA_2048", "keyType": "SYSTEM_MANAGED"}),

		// Load balancers
		res(typeSSLPolicy, comp+"/global/sslPolicies/legacy-policy", map[string]any{"name": "legacy-policy", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0"}),
		res(typeSSLPolicy, comp+"/global/sslPolicies/cnsa-policy", map[string]any{"name": "cnsa-policy", "profile": "CUSTOM", "minTlsVersion": "TLS_1_2",
			"customFeatures": CNSA1TLS12Features, "postQuantumKeyExchange": "ENABLED"}),
		res(typeSSLPolicy, comp+"/global/sslPolicies/tls13-policy", map[string]any{"name": "tls13-policy", "profile": "RESTRICTED", "minTlsVersion": "TLS_1_3",
			"postQuantumKeyExchange": "DEFERRED"}),
		res(typeSSLPolicy, comp+"/global/sslPolicies/unused-policy", map[string]any{"name": "unused-policy", "profile": "MODERN", "minTlsVersion": "TLS_1_1"}),
		// certificate carries a private key block and privateKey: both must be ignored.
		res(typeSSLCert, comp+"/global/sslCertificates/web-cert", map[string]any{"name": "web-cert", "type": "SELF_MANAGED",
			"certificate": f.fx.certPEM + f.fx.keyPEM, "privateKey": f.fx.keyPEM, "subjectAlternativeNames": []string{"www.example.com", "*.example.com"}}),
		// Two certificates without PEM: the Compute detail API is disabled and must be asked once.
		res(typeSSLCert, comp+"/global/sslCertificates/nopem-1", map[string]any{"name": "nopem-1", "type": "SELF_MANAGED"}),
		res(typeSSLCert, comp+"/global/sslCertificates/nopem-2", map[string]any{"name": "nopem-2", "type": "SELF_MANAGED"}),
		res(typeHTTPSProxy, comp+"/global/targetHttpsProxies/lb-web", map[string]any{"name": "lb-web",
			"sslPolicy": link + "/global/sslPolicies/legacy-policy", "sslCertificates": []string{link + "/global/sslCertificates/web-cert"}}),
		res(typeHTTPSProxy, comp+"/global/targetHttpsProxies/lb-default", map[string]any{"name": "lb-default",
			"certificateMap": "//certificatemanager.googleapis.com/" + pr + "/locations/global/certificateMaps/map-a"}),
		res(typeHTTPSProxy, comp+"/regions/us-east1/targetHttpsProxies/lb-internal", map[string]any{"name": "lb-internal",
			"region": link + "/regions/us-east1", "sslPolicy": link + "/global/sslPolicies/cnsa-policy"}),
		res(typeSSLProxy, comp+"/global/targetSslProxies/lb-ssl", map[string]any{"name": "lb-ssl", "sslPolicy": link + "/global/sslPolicies/tls13-policy"}),
		res(typeGlobalFwd, comp+"/global/forwardingRules/fr-web", map[string]any{"name": "fr-web", "IPAddress": "203.0.113.10", "IPProtocol": "TCP",
			"portRange": "443-443", "loadBalancingScheme": "EXTERNAL_MANAGED", "target": link + "/global/targetHttpsProxies/lb-web"}),
		res(typeGlobalFwd, comp+"/global/forwardingRules/fr-default", map[string]any{"name": "fr-default", "IPAddress": "203.0.113.11",
			"portRange": "443-443", "loadBalancingScheme": "EXTERNAL", "target": link + "/global/targetHttpsProxies/lb-default"}),
		res(typeFwd, comp+"/regions/us-east1/forwardingRules/fr-internal", map[string]any{"name": "fr-internal", "IPAddress": "10.1.2.3",
			"portRange": "8443-8443", "loadBalancingScheme": "INTERNAL_MANAGED", "target": link + "/regions/us-east1/targetHttpsProxies/lb-internal"}),
		res(typeGlobalFwd, comp+"/global/forwardingRules/fr-ssl", map[string]any{"name": "fr-ssl", "IPAddress": "203.0.113.12",
			"portRange": "443-443", "loadBalancingScheme": "EXTERNAL", "target": link + "/global/targetSslProxies/lb-ssl"}),

		// Certificate Manager: PEM missing, read through the detail API.
		res(typeCMCert, "//certificatemanager.googleapis.com/"+pr+"/locations/global/certificates/cm-cert", map[string]any{
			"name": pr + "/locations/global/certificates/cm-cert", "managed": map[string]any{"state": "ACTIVE"}, "labels": map[string]string{"owner": "edge"}}),
		res(typeCMMapEntry, "//certificatemanager.googleapis.com/"+pr+"/locations/global/certificateMaps/map-a/certificateMapEntries/e1", map[string]any{
			"hostname": "api.example.com", "certificates": []string{pr + "/locations/global/certificates/cm-cert"}}),

		// VPN. sharedSecret must be dropped.
		res(typeVPNGateway, comp+"/regions/us-east1/vpnGateways/ha-gw", map[string]any{"name": "ha-gw",
			"vpnInterfaces": []map[string]any{{"id": 0, "ipAddress": "203.0.113.50"}}}),
		res(typeExtVPN, comp+"/global/externalVpnGateways/onprem", map[string]any{"name": "onprem",
			"interfaces": []map[string]any{{"id": 0, "ipAddress": "198.51.100.7"}}}),
		res(typeVPNTunnel, comp+"/regions/us-east1/vpnTunnels/tun-ha", map[string]any{"name": "tun-ha", "ikeVersion": 2, "peerIp": "198.51.100.7",
			"vpnGateway": link + "/regions/us-east1/vpnGateways/ha-gw", "peerExternalGateway": link + "/global/externalVpnGateways/onprem",
			"sharedSecret": secretPSK, "sharedSecretHash": "hash-" + secretPSK, "status": "ESTABLISHED"}),
		res(typeVPNTunnel, comp+"/regions/us-east1/vpnTunnels/tun-old", map[string]any{"name": "tun-old", "ikeVersion": 1, "peerIp": "198.51.100.8",
			"targetVpnGateway": link + "/regions/us-east1/targetVpnGateways/classic-gw", "sharedSecret": secretPSK}),
		res(typeFwd, comp+"/regions/us-east1/forwardingRules/vpn-esp", map[string]any{"name": "vpn-esp", "IPAddress": "203.0.113.60", "IPProtocol": "ESP",
			"loadBalancingScheme": "EXTERNAL", "target": link + "/regions/us-east1/targetVpnGateways/classic-gw"}),

		// Private CA: one with a keySpec algorithm, one on a KMS key.
		res(typeCA, "//privateca.googleapis.com/"+pr+"/locations/us-east1/caPools/pool/certificateAuthorities/root-ca", map[string]any{
			"type": "SELF_SIGNED", "tier": "ENTERPRISE", "state": "ENABLED", "keySpec": map[string]string{"algorithm": "RSA_PKCS1_2048_SHA256"},
			"pemCaCertificates": []string{f.fx.certPEM}}),
		res(typeCA, "//privateca.googleapis.com/"+pr+"/locations/us-east1/caPools/pool/certificateAuthorities/kms-ca", map[string]any{
			"type": "SUBORDINATE", "state": "ENABLED", "keySpec": map[string]string{"cloudKmsKeyVersion": ring + "ca-key/cryptoKeyVersions/1"}}),

		// Binary Authorization
		res(typeAttestor, "//binaryauthorization.googleapis.com/"+pr+"/attestors/prod", map[string]any{"name": pr + "/attestors/prod",
			"userOwnedGrafeasNote": map[string]any{"noteReference": pr + "/notes/prod", "publicKeys": []map[string]any{
				{"id": "key-1", "pkixPublicKey": map[string]string{"publicKeyPem": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", "signatureAlgorithm": "ECDSA_P256_SHA256"}},
				{"id": "pgp-1", "asciiArmoredPgpPublicKey": "-----BEGIN PGP PUBLIC KEY BLOCK-----"},
			}}}),

		// Workload identity federation
		res(typeWIFProvider, "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/ci/providers/oidc", map[string]any{
			"state": "ACTIVE", "oidc": map[string]any{"issuerUri": "https://issuer.example.com"}}),
		res(typeWIFProvider, "//iam.googleapis.com/projects/123456/locations/global/workloadIdentityPools/ci/providers/aws", map[string]any{
			"state": "ACTIVE", "aws": map[string]any{"accountId": "000000000000"}}),

		// Cloud SQL. rootPassword must be dropped.
		res(typeSQL, "//cloudsql.googleapis.com/"+pr+"/instances/db-main", map[string]any{"name": "db-main", "databaseVersion": "POSTGRES_15",
			"rootPassword": secretPassword, "serverCaCert": map[string]string{"cert": f.fx.certPEM},
			"ipAddresses": []map[string]string{{"type": "PRIMARY", "ipAddress": "203.0.113.70"}},
			"settings": map[string]any{"userLabels": map[string]string{"data-retention": "7y"},
				"ipConfiguration": map[string]any{"ipv4Enabled": true, "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "authorizedNetworks": []map[string]string{{"value": "0.0.0.0/0"}}}}}),

		// GKE. masterAuth.clientKey and password must be dropped.
		res(typeGKE, "//container.googleapis.com/"+pr+"/locations/us-east1/clusters/prod", map[string]any{"name": "prod", "currentMasterVersion": "1.33.5-gke.1000",
			"endpoint": "203.0.113.80", "masterAuth": map[string]string{"clusterCaCertificate": ca, "clientKey": secretKey, "password": secretPassword},
			"resourceLabels": map[string]string{"owner": "k8s-team"}}),
		res(typeGKE, "//container.googleapis.com/"+pr+"/locations/us-east1/clusters/private", map[string]any{"name": "private", "currentMasterVersion": "1.33.5-gke.1000",
			"endpoint": "10.0.0.2", "privateClusterConfig": map[string]any{"enablePrivateEndpoint": true}}),

		// Cloud Run
		res(typeRunService, "//run.googleapis.com/"+pr+"/locations/us-east1/services/api", map[string]any{
			"metadata": map[string]any{"name": "api", "annotations": map[string]string{"run.googleapis.com/ingress": "all"}},
			"status":   map[string]string{"url": "https://api-abc123-ue.a.run.app"}}),
		res(typeRunDomainMap, "//run.googleapis.com/"+pr+"/locations/us-east1/domainmappings/shop.example.com", map[string]any{
			"metadata": map[string]string{"name": "shop.example.com"}}),

		// Cloud DNS
		res(typeDNSZone, "//dns.googleapis.com/"+pr+"/managedZones/987654", map[string]any{"name": "example-zone", "id": "987654", "dnsName": "example.com.",
			"visibility": "public", "dnssecConfig": map[string]any{"state": "on", "defaultKeySpecs": []map[string]any{
				{"keyType": "keySigning", "algorithm": "rsasha256", "keyLength": 2048}, {"keyType": "zoneSigning", "algorithm": "rsasha256", "keyLength": 1024}}}}),
		res(typeDNSZone, "//dns.googleapis.com/"+pr+"/managedZones/111", map[string]any{"name": "corp-zone", "id": "111", "dnsName": "corp.example.com.", "visibility": "private"}),
		res(typeDNSRecord, "//dns.googleapis.com/"+pr+"/managedZones/987654/rrsets/www.example.com./A", map[string]any{"name": "www.example.com.", "type": "A", "rrdatas": []string{"203.0.113.10"}}),
		res(typeDNSRecord, "//dns.googleapis.com/"+pr+"/managedZones/987654/rrsets/example.com./TXT", map[string]any{"name": "example.com.", "type": "TXT"}),
		res(typeDNSRecord, "//dns.googleapis.com/"+pr+"/managedZones/111/rrsets/git.corp.example.com./CNAME", map[string]any{"name": "git.corp.example.com.", "type": "CNAME"}),
	}
}

func (f *fakeCAI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	f.mu.Unlock()
	send := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	auth := r.Header.Get("Authorization")
	p := r.URL.Path
	q := r.URL.Query()
	switch {
	case strings.HasPrefix(p, "/iamcred/"):
		if r.Method != http.MethodPost || p != "/iamcred/v1/projects/-/serviceAccounts/"+testReader+":generateAccessToken" {
			f.t.Errorf("unexpected IAM Credentials request %s %s", r.Method, p)
		}
		if auth != "Bearer base-token" {
			f.t.Errorf("generateAccessToken called with %q, want the base credential", auth)
		}
		if f.mintDenied {
			googleError(w, 403, "PERMISSION_DENIED", "IAM_PERMISSION_DENIED", "", "Permission 'iam.serviceAccounts.getAccessToken' denied")
			return
		}
		var body struct {
			Scope    []string `json:"scope"`
			Lifetime string   `json:"lifetime"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		if len(body.Scope) != 1 || body.Lifetime != "3600s" {
			f.t.Errorf("generateAccessToken body %+v", body)
		}
		f.mu.Lock()
		f.mints++
		f.mu.Unlock()
		tok := "reader-token-ro"
		if body.Scope[0] == ScopeFull {
			tok = "reader-token-full"
		}
		send(map[string]string{"accessToken": tok, "expireTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		return
	}
	if !strings.HasPrefix(auth, "Bearer reader-token-") {
		f.t.Errorf("%s %s called with %q, want a reader token", r.Method, p, auth)
	}
	if got := r.Header.Get("X-Goog-User-Project"); got != f.wantQuota {
		f.t.Errorf("%s: X-Goog-User-Project %q, want %q", p, got, f.wantQuota)
	}
	switch {
	case strings.HasPrefix(p, "/cai/v1/") && strings.HasSuffix(p, "/assets"):
		if r.Method != http.MethodGet {
			f.t.Errorf("assets.list must be GET, got %s", r.Method)
		}
		if f.strictScope && auth == "Bearer reader-token-ro" {
			googleError(w, 403, "PERMISSION_DENIED", "ACCESS_TOKEN_SCOPE_INSUFFICIENT", "cloudasset.googleapis.com", "Request had insufficient authentication scopes.")
			return
		}
		switch f.caiError {
		case "disabled":
			googleError(w, 403, "PERMISSION_DENIED", "SERVICE_DISABLED", "cloudasset.googleapis.com", "Cloud Asset API has not been used in project 123 before or it is disabled.")
			return
		case "denied":
			googleError(w, 403, "PERMISSION_DENIED", "IAM_PERMISSION_DENIED", "", "Permission denied on resource")
			return
		}
		types := q["assetTypes"]
		if f.badType != "" && len(types) > 1 {
			googleError(w, 400, "INVALID_ARGUMENT", "", "", "asset type not supported")
			return
		}
		if f.badType != "" && types[0] == f.badType {
			googleError(w, 400, "INVALID_ARGUMENT", "", "", "asset type not supported")
			return
		}
		if q.Get("contentType") == "" { // the Check probe
			send(map[string]any{"assets": []map[string]string{{"name": "//cloudresourcemanager.googleapis.com/projects/123456"}}})
			return
		}
		if q.Get("contentType") != "RESOURCE" || q.Get("pageSize") != "1000" {
			f.t.Errorf("assets.list query %q", r.URL.RawQuery)
		}
		var match []map[string]any
		for _, a := range f.assets() {
			for _, t := range types {
				if a["assetType"] == t {
					match = append(match, a)
				}
			}
		}
		// Two pages.
		half := len(match) / 2
		if q.Get("pageToken") == "" && half > 0 {
			send(map[string]any{"assets": match[:half], "nextPageToken": "page-2"})
		} else {
			send(map[string]any{"assets": match[half:]})
		}
	case strings.HasPrefix(p, "/compute/compute/v1/"):
		googleError(w, 403, "PERMISSION_DENIED", "SERVICE_DISABLED", "compute.googleapis.com", "Compute Engine API has not been used in project 123 before or it is disabled.")
	case p == "/certmgr/v1/projects/example-project/locations/global/certificates/cm-cert":
		send(map[string]any{"name": "projects/example-project/locations/global/certificates/cm-cert", "pemCertificate": f.fx.certPEM})
	case strings.HasPrefix(p, "/crm/") && strings.HasSuffix(p, ":testIamPermissions"):
		send(map[string]any{"permissions": f.granted})
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func scanCAI(t *testing.T, f *fakeCAI, o ScopeOptions) connector.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r, err := ScanScope(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if testing.Verbose() {
		for _, a := range r.Assets {
			t.Logf("%s | %s | %s | %s | %s", a.Location, a.Usage, a.Algorithm, a.Exposure, asset.SystemType(a))
		}
		for _, n := range r.Notes {
			t.Logf("note %s: %s", n.Probe, n.Detail)
		}
		for _, x := range r.Targets {
			t.Logf("target %+v", x)
		}
	}
	return r
}

func bySuffix(as []asset.CryptoAsset, suffix string) *asset.CryptoAsset {
	for i := range as {
		if strings.HasSuffix(as[i].Location, suffix) {
			return &as[i]
		}
	}
	return nil
}

func findTarget(ts []connector.Target, host, probe, sni string) *connector.Target {
	for i := range ts {
		if ts[i].Host == host && ts[i].Probe == probe && ts[i].SNI == sni {
			return &ts[i]
		}
	}
	return nil
}

func TestCAIScan(t *testing.T) {
	f := newFakeCAI(t)
	r := scanCAI(t, f, f.options("organizations/456"))
	as := r.Assets

	// Every asset: source, product, exposure with a stated reason.
	for _, a := range as {
		if a.Source != asset.SourceGCP || a.ID == "" || a.Product == "" {
			t.Errorf("%s: source %q id %q product %q", a.Location, a.Source, a.ID, a.Product)
		}
		if a.Attributes["exposure_source"] == "" {
			t.Errorf("%s: no exposure_source", a.Location)
		}
		if a.Attributes["project"] != "example-project" {
			t.Errorf("%s: project %q", a.Location, a.Attributes["project"])
		}
	}

	type want struct {
		suffix, alg, system string
		exp                 asset.Exposure
	}
	for _, w := range []want{
		{"cryptoKeys/signer", "ECDSA-P256", asset.SystemOther, asset.ExposureInternal},
		{"cryptoKeys/ca-key", "RSA-4096", asset.SystemOther, asset.ExposureInternal},
		{"keys/aaa111", "RSA-2048", asset.SystemIdentity, asset.ExposureUnknown},
		{"targetHttpsProxies/lb-web", "TLS-1.0", asset.SystemTLS, asset.ExposureInternet},
		{"targetHttpsProxies/lb-default", "TLS-1.0", asset.SystemTLS, asset.ExposureInternet},
		{"targetHttpsProxies/lb-internal", "TLS-1.2", asset.SystemTLS, asset.ExposureInternal},
		{"targetSslProxies/lb-ssl", "TLS-1.3", asset.SystemTLS, asset.ExposureInternet},
		{"sslPolicies/unused-policy", "TLS-1.1", asset.SystemTLS, asset.ExposureUnknown},
		{"sslCertificates/web-cert", "ECDSA-P256", asset.SystemTLS, asset.ExposureInternet},
		{"sslCertificates/nopem-1", "unknown", asset.SystemTLS, asset.ExposureUnknown},
		{"certificates/cm-cert", "ECDSA-P256", asset.SystemTLS, asset.ExposureInternet},
		{"vpnTunnels/tun-ha", "unknown", asset.SystemIPsec, asset.ExposureInternet},
		{"vpnTunnels/tun-old", "DH-1024", asset.SystemIPsec, asset.ExposureInternet},
		{"certificateAuthorities/root-ca", "RSA-2048", asset.SystemPKI, asset.ExposureInternal},
		{"certificateAuthorities/kms-ca", "RSA-4096", asset.SystemPKI, asset.ExposureInternal},
		{"attestors/prod#key-1", "ECDSA-P256", asset.SystemCodeSigning, asset.ExposureInternal},
		{"attestors/prod#key-2", "unknown", asset.SystemCodeSigning, asset.ExposureInternal},
		{"providers/oidc", "unknown", asset.SystemIdentity, asset.ExposureInternet},
		{"providers/aws", "unknown", asset.SystemIdentity, asset.ExposureInternet},
		{"instances/db-main", "ECDSA-P256", asset.SystemTLS, asset.ExposureInternet},
		{"clusters/prod", "ECDSA-P256", asset.SystemTLS, asset.ExposureInternet},
		{"clusters/private", "unknown", asset.SystemTLS, asset.ExposureInternal},
		{"managedZones/987654#dnssec-keysigning", "RSA-2048", asset.SystemOther, asset.ExposureInternet},
		{"managedZones/987654#dnssec-zonesigning", "RSA-1024", asset.SystemOther, asset.ExposureInternet},
	} {
		a := bySuffix(as, w.suffix)
		if a == nil {
			t.Errorf("no asset %s", w.suffix)
			continue
		}
		if a.Algorithm != w.alg || a.Exposure != w.exp || asset.SystemType(*a) != w.system {
			t.Errorf("%s: got %s/%s/%s, want %s/%s/%s", w.suffix, a.Algorithm, a.Exposure, asset.SystemType(*a), w.alg, w.exp, w.system)
		}
	}
	if bySuffix(as, "cryptoKeys/sym") != nil || bySuffix(as, "keys/sys222") != nil {
		t.Error("symmetric KMS key or system-managed service account key reported")
	}
	if !hasNote(r.Notes, "iam-service-account-keys", "1 Google-managed") {
		t.Error("no count note for system-managed keys")
	}

	// KMS: only the enabled version counts; protection level kept.
	if a := bySuffix(as, "cryptoKeys/signer"); a != nil {
		if a.Attributes["protection_level"] != "HSM" || a.Attributes["purpose"] != "ASYMMETRIC_SIGN" || a.Attributes["enabled_versions"] != "1" {
			t.Errorf("signer attributes %v", a.Attributes)
		}
	}
	// Service account key metadata.
	if a := bySuffix(as, "keys/aaa111"); a != nil {
		at := a.Attributes
		if at["key_origin"] != "GOOGLE_PROVIDED" || at["key_type"] != "USER_MANAGED" || at["valid_after"] == "" || at["service_account"] != "app@example-project.iam.gserviceaccount.com" {
			t.Errorf("service account key attributes %v", at)
		}
	}

	// Labels: project labels give owner and tags with sources; resource
	// labels win for the owner.
	if a := bySuffix(as, "vpnTunnels/tun-ha"); a.Owner != "platform" || a.TagSources[asset.TagCritical] != "label criticality=high" {
		t.Errorf("project labels: owner %q tags %v sources %v", a.Owner, a.Tags, a.TagSources)
	}
	if a := bySuffix(as, "cryptoKeys/signer"); a.Owner != "payments" || !hasTag(a.Tags, asset.TagCritical) {
		t.Errorf("resource label owner: %q %v", a.Owner, a.Tags)
	}
	if a := bySuffix(as, "clusters/prod"); a.Owner != "k8s-team" {
		t.Errorf("GKE resourceLabels owner %q", a.Owner)
	}
	if a := bySuffix(as, "instances/db-main"); a.TagSources[asset.TagLongLivedData] != "label data-retention=7y" {
		t.Errorf("Cloud SQL userLabels: %v", a.TagSources)
	}
	if a := bySuffix(as, "certificateAuthorities/root-ca"); a.TagSources[asset.TagWidelyDependedOn] != "inferred: private CA you run" {
		t.Errorf("private CA tag sources %v", a.TagSources)
	}

	// Product versions.
	if a := bySuffix(as, "instances/db-main"); a.Attributes["product_version"] != "POSTGRES_15" || a.Attributes["ssl_mode"] != "ALLOW_UNENCRYPTED_AND_ENCRYPTED" || a.Product != "Google Cloud SQL for PostgreSQL" {
		t.Errorf("Cloud SQL: %s %v", a.Product, a.Attributes)
	}
	if a := bySuffix(as, "clusters/prod"); a.Attributes["product_version"] != "1.33.5-gke.1000" {
		t.Errorf("GKE version %v", a.Attributes)
	}

	// VPN attributes and the cited document.
	if a := bySuffix(as, "vpnTunnels/tun-ha"); a.Attributes["ike_version"] != "2" || a.Attributes["peer_ips"] != "198.51.100.7" || a.Attributes["gateway_ips"] != "203.0.113.50" || a.Attributes["cipher_doc"] != VPNCipherDoc {
		t.Errorf("HA tunnel attributes %v", a.Attributes)
	}
	if a := bySuffix(as, "vpnTunnels/tun-old"); a.Attributes["ike_version"] != "1" || a.Attributes["gateway_ips"] != "203.0.113.60" || a.Attributes["vpn_type"] != "Classic VPN" {
		t.Errorf("classic tunnel attributes %v", a.Attributes)
	}
	if !hasNote(r.Notes, "vpn", VPNCipherDoc, "documented defaults") {
		t.Error("no note citing Cloud VPN's documented ciphers")
	}
	if a := bySuffix(as, "providers/oidc"); a.Attributes["provider_type"] != "oidc" || a.Attributes["algorithm_note"] == "" || a.Attributes["issuer"] != "https://issuer.example.com" {
		t.Errorf("OIDC provider %v", a.Attributes)
	}

	// Targets.
	for _, w := range []struct {
		host, probe, sni, source string
		exp                      asset.Exposure
	}{
		{"203.0.113.10", "tls", "www.example.com", "load balancer fr-web", asset.ExposureInternet},
		{"203.0.113.11", "tls", "api.example.com", "load balancer fr-default", asset.ExposureInternet},
		{"10.1.2.3", "tls", "", "load balancer fr-internal", asset.ExposureInternal},
		{"203.0.113.12", "tls", "", "load balancer fr-ssl", asset.ExposureInternet},
		{"198.51.100.7", "ike", "", "vpn tunnel tun-ha", asset.ExposureInternet},
		{"203.0.113.50", "ike", "", "vpn tunnel tun-ha", asset.ExposureInternet},
		{"198.51.100.8", "ike", "", "vpn tunnel tun-old", asset.ExposureInternet},
		{"203.0.113.80", "tls", "", "gke cluster prod", asset.ExposureInternet},
		{"api-abc123-ue.a.run.app", "tls", "", "cloud run service api", asset.ExposureInternet},
		{"shop.example.com", "tls", "", "cloud run domain mapping shop.example.com", asset.ExposureInternet},
		{"www.example.com", "tls", "", "cloud dns zone example-zone", asset.ExposureInternet},
		{"git.corp.example.com", "tls", "", "cloud dns zone corp-zone", asset.ExposureInternal},
	} {
		x := findTarget(r.Targets, w.host, w.probe, w.sni)
		if x == nil {
			t.Errorf("no target %s %s sni=%q", w.host, w.probe, w.sni)
			continue
		}
		if x.Exposure != w.exp || x.Source != w.source {
			t.Errorf("target %s: exposure %q source %q, want %q %q", w.host, x.Exposure, x.Source, w.exp, w.source)
		}
	}
	for _, x := range r.Targets {
		if strings.Contains(x.Host, "*") || strings.Contains(x.SNI, "*") || x.Host == "example.com" || x.Host == "10.0.0.2" {
			t.Errorf("unexpected target %+v", x)
		}
	}
	if x := findTarget(r.Targets, "10.1.2.3", "tls", ""); x != nil && x.Port != "8443" {
		t.Errorf("internal LB port %q", x.Port)
	}

	// Detail reads: Certificate Manager PEM fetched; Compute disabled, asked
	// once and noted once although two certificates lack a PEM.
	if n := f.count("GET /compute/"); n != 1 {
		t.Errorf("Compute detail API asked %d times, want 1", n)
	}
	disabled := 0
	for _, n := range r.Notes {
		if strings.Contains(n.Detail, "compute.googleapis.com is not enabled") {
			disabled++
		}
	}
	if disabled != 1 {
		t.Errorf("API-disabled note written %d times, want once", disabled)
	}

	// One token minted for the whole scan, with the base credential.
	if f.mints != 1 {
		t.Errorf("minted %d tokens, want 1 (cached until expiry)", f.mints)
	}
	if !hasNote(r.Notes, "credentials", testReader, "short-lived token", "dev@example.com") {
		t.Errorf("no identity note: %v", r.Notes)
	}
	// Read-only: only GETs, apart from minting the token.
	f.mu.Lock()
	for _, q := range f.requests {
		if !strings.HasPrefix(q, "GET ") && !strings.Contains(q, ":generateAccessToken") {
			t.Errorf("non-GET request %s", q)
		}
	}
	f.mu.Unlock()
}

func TestCAINoSecretsInOutput(t *testing.T) {
	f := newFakeCAI(t)
	r := scanCAI(t, f, f.options("projects/example-project"))
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	keyBody := strings.Split(strings.TrimSpace(f.fx.keyPEM), "\n")[1]
	for name, secret := range map[string]string{
		"private key PEM body": keyBody, "PRIVATE KEY marker": "PRIVATE KEY", "privateKeyData": f.fx.privateB64,
		"VPN shared secret": secretPSK, "Cloud SQL root password": secretPassword, "GKE client key": secretKey,
		"base token": "base-token", "reader token": "reader-token",
	} {
		if strings.Contains(s, secret) {
			t.Errorf("%s reached the output", name)
		}
	}
	for _, k := range []string{"privateKey", "sharedSecret", "rootPassword", "clientKey", "password\""} {
		if strings.Contains(s, k) {
			t.Errorf("output contains field %q", k)
		}
	}
}

func TestEndpointSummary(t *testing.T) {
	f := newFakeCAI(t)
	r := scanCAI(t, f, f.options("projects/example-project"))
	get := func(name string) map[string]string {
		a := bySuffix(r.Assets, name)
		if a == nil {
			t.Fatalf("no summary for %s", name)
		}
		if a.Usage != asset.UsageProtocol || a.Attributes["role"] != "endpoint-summary" || a.Attributes["kind"] != "load balancer" {
			t.Errorf("%s: usage %s attrs %v", name, a.Usage, a.Attributes)
		}
		return a.Attributes
	}
	web := get("targetHttpsProxies/lb-web")
	for k, v := range map[string]string{"ssl_policy": "legacy-policy", "ssl_profile": "COMPATIBLE", "min_tls_version": "TLS_1_0", "tls13_supported": "true",
		"tls12_supported": "true", "tls11_or_lower_supported": "true", "cnsa1_tls12_compliant": "false", "pq_supported": "true",
		"forwarding_rule_ips": "203.0.113.10", "hostnames": "*.example.com,www.example.com,www.example.test", "system_type": "tls"} {
		if web[k] != v {
			t.Errorf("lb-web %s = %q, want %q", k, web[k], v)
		}
	}
	if n := len(strings.Split(web["tls12_cipher_suites"], ",")); n != 15 || !strings.Contains(web["tls12_cipher_suites"], "TLS_RSA_WITH_3DES_EDE_CBC_SHA") {
		t.Errorf("COMPATIBLE profile: %d suites: %s", n, web["tls12_cipher_suites"])
	}
	if web["endpoint"] != "" {
		t.Errorf("lb-web has two hostnames; endpoint should be unset, got %q", web["endpoint"])
	}
	def := get("targetHttpsProxies/lb-default")
	if def["ssl_policy"] != "default" || def["ssl_profile"] != "COMPATIBLE" || def["min_tls_version"] != "TLS_1_0" || def["endpoint"] != "api.example.com:443" || def["hostnames"] != "api.example.com" {
		t.Errorf("lb-default %v", def)
	}
	in := get("targetHttpsProxies/lb-internal")
	if in["ssl_profile"] != "CUSTOM" || in["cnsa1_tls12_compliant"] != "true" || in["tls11_or_lower_supported"] != "false" ||
		in["custom_features"] != strings.Join(CNSA1TLS12Features, ",") || in["tls12_cipher_suites"] != in["custom_features"] || in["endpoint"] != "10.1.2.3:8443" {
		t.Errorf("lb-internal %v", in)
	}
	ssl := get("targetSslProxies/lb-ssl")
	if ssl["min_tls_version"] != "TLS_1_3" || ssl["tls12_supported"] != "false" || ssl["cnsa1_tls12_compliant"] != "n/a" || ssl["tls12_cipher_suites"] != "" ||
		ssl["pq_supported"] != "false" || ssl["post_quantum_key_exchange"] != "DEFERRED" || strings.Contains(ssl["groups_accepted"], "MLKEM") {
		t.Errorf("lb-ssl %v", ssl)
	}
	if !hasNote(r.Notes, "compute-ssl-policies", "tls13-policy", "DEFERRED") {
		t.Error("no note for DEFERRED post-quantum key exchange")
	}
	if !strings.Contains(web["groups_accepted"], "X25519MLKEM768") {
		t.Errorf("lb-web groups %q", web["groups_accepted"])
	}
}

func TestProfileFeatures(t *testing.T) {
	for p, n := range map[string]int{"COMPATIBLE": 15, "MODERN": 10, "RESTRICTED": 6, "FIPS_202205": 4, "": 15} {
		if got := len(ProfileFeatures(p, nil)); got != n {
			t.Errorf("%s: %d features, want %d", p, got, n)
		}
	}
	for _, c := range []struct {
		min      string
		features []string
		want     string
	}{
		{"TLS_1_2", CNSA1TLS12Features, "true"},
		{"TLS_1_2", CNSA1TLS12Features[:1], "true"},
		{"TLS_1_2", ProfileFeatures("RESTRICTED", nil), "false"},
		{"TLS_1_0", CNSA1TLS12Features, "false"},
		{"TLS_1_3", nil, "n/a"},
		{"TLS_1_2", nil, "false"},
	} {
		if got := cnsa1TLS12(c.min, c.features); got != c.want {
			t.Errorf("cnsa1TLS12(%s, %d features) = %s, want %s", c.min, len(c.features), got, c.want)
		}
	}
}

func TestCAIScopeWidenedOnce(t *testing.T) {
	f := newFakeCAI(t)
	f.strictScope = true
	r := scanCAI(t, f, f.options("folders/99"))
	if len(r.Assets) == 0 {
		t.Fatal("no assets after widening the scope")
	}
	if f.mints != 2 {
		t.Errorf("minted %d tokens, want 2 (read-only, then cloud-platform)", f.mints)
	}
	n := 0
	for _, x := range r.Notes {
		if strings.Contains(x.Detail, "rejected the cloud-platform.read-only") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("scope note written %d times", n)
	}
}

func TestCAIErrorsBecomeOneNote(t *testing.T) {
	for mode, want := range map[string]string{
		"disabled": "gcloud services enable cloudasset.googleapis.com",
		"denied":   "roles/cloudasset.viewer",
	} {
		f := newFakeCAI(t)
		f.caiError = mode
		r := scanCAI(t, f, f.options("projects/example-project"))
		if len(r.Assets) != 0 || len(r.Targets) != 0 {
			t.Errorf("%s: assets without access", mode)
		}
		n := 0
		for _, x := range r.Notes {
			if x.Probe == "cloud-asset-inventory" {
				n++
				if !strings.Contains(x.Detail, want) {
					t.Errorf("%s: note %q lacks %q", mode, x.Detail, want)
				}
			}
		}
		if n != 1 {
			t.Errorf("%s: %d notes, want exactly one", mode, n)
		}
		if got := f.count("GET /cai/"); got != 1 {
			t.Errorf("%s: Cloud Asset API asked %d times, want 1", mode, got)
		}
	}
}

func TestCAIUnsupportedTypeFallsBackPerType(t *testing.T) {
	f := newFakeCAI(t)
	f.badType = typeRunDomainMap
	r := scanCAI(t, f, f.options("projects/example-project"))
	if bySuffix(r.Assets, "cryptoKeys/signer") == nil {
		t.Error("other asset types lost when one is unsupported")
	}
	if !hasNote(r.Notes, "cloud-asset-inventory", typeRunDomainMap, "not supported") {
		t.Error("no note naming the unsupported type")
	}
	if findTarget(r.Targets, "shop.example.com", "tls", "") != nil {
		t.Error("target from the unsupported type")
	}
}

func TestImpersonationDenied(t *testing.T) {
	f := newFakeCAI(t)
	f.mintDenied = true
	r := scanCAI(t, f, f.options("projects/example-project"))
	if len(r.Assets) != 0 || !hasNote(r.Notes, "credentials", "roles/iam.serviceAccountTokenCreator", testReader) {
		t.Errorf("notes %v", r.Notes)
	}
	_, probs := CheckScope(context.Background(), f.options("projects/example-project"))
	if len(probs) != 1 || !strings.Contains(probs[0].Fix, "roles/iam.serviceAccountTokenCreator") {
		t.Errorf("problems %v", probs)
	}
}

func TestAttachedReaderIsUsedDirectly(t *testing.T) {
	f := newFakeCAI(t)
	o := f.options("projects/example-project")
	o.Reader = "" // default reader for the project
	o.base = &base{src: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "reader-token-attached"}), kind: "metadata", email: testReader}
	r := scanCAI(t, f, o)
	if f.mints != 0 || f.count("POST /iamcred/") != 0 {
		t.Error("impersonation used although the attached account is the reader")
	}
	if len(r.Assets) == 0 || !hasNote(r.Notes, "credentials", "attached to this machine") {
		t.Errorf("notes %v", r.Notes)
	}
}

func TestKeyFileNoteAndQuotaProject(t *testing.T) {
	f := newFakeCAI(t)
	f.wantQuota = "example-quota"
	o := f.options("projects/example-project")
	o.QuotaProject = "example-quota"
	o.base = &base{src: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "base-token"}), kind: "service_account", email: "ci@example-project.iam.gserviceaccount.com"}
	r := scanCAI(t, f, o)
	if len(r.Assets) == 0 {
		t.Fatal("scan with a key file base credential found nothing")
	}
	if !hasNote(r.Notes, "credentials", "RSA-2048", "key file") {
		t.Error("no note recommending removal of the key file")
	}
	id, probs := CheckScope(context.Background(), o)
	if !id.KeyFile || id.Mode != "impersonated" || len(probs) != 1 || !strings.HasPrefix(probs[0].Detail, "Optional:") {
		t.Errorf("identity %+v problems %v", id, probs)
	}
}

func TestCheckScope(t *testing.T) {
	ctx := context.Background()
	f := newFakeCAI(t)
	id, probs := CheckScope(ctx, f.options("organizations/456"))
	if len(probs) != 0 {
		t.Errorf("all granted, got %v", probs)
	}
	if id.Reader != testReader || id.Mode != "impersonated" || !strings.Contains(id.String(), "dev@example.com") {
		t.Errorf("identity %+v", id)
	}
	if f.count("POST /crm/v3/organizations/456:testIamPermissions") != 1 {
		t.Errorf("testIamPermissions not called at the scope: %v", f.requests)
	}

	f = newFakeCAI(t)
	f.caiError = "disabled"
	_, probs = CheckScope(ctx, f.options("projects/example-project"))
	if len(probs) != 1 || !strings.Contains(probs[0].Detail, "not enabled") || !strings.Contains(probs[0].Fix, "gcloud services enable cloudasset.googleapis.com") {
		t.Errorf("API disabled: %v", probs)
	}

	f = newFakeCAI(t)
	f.caiError = "denied"
	_, probs = CheckScope(ctx, f.options("folders/99"))
	if len(probs) != 1 || !strings.Contains(probs[0].Detail, caiPermission) || !strings.Contains(probs[0].Fix, "roles/cloudasset.viewer on folders/99") {
		t.Errorf("permission denied: %v", probs)
	}

	// Detail roles missing: optional problems naming each role.
	f = newFakeCAI(t)
	f.granted = []string{caiPermission}
	_, probs = CheckScope(ctx, f.options("projects/example-project"))
	if len(probs) != 2 || !strings.Contains(probs[0].Fix, "roles/compute.viewer") || !strings.Contains(probs[1].Fix, "roles/certificatemanager.viewer") {
		t.Errorf("detail roles: %v", probs)
	}
	for _, p := range probs {
		if !strings.HasPrefix(p.Detail, "Optional:") {
			t.Errorf("detail role problem not marked optional: %q", p.Detail)
		}
	}
	if f.count("POST /crm/v1/projects/example-project:testIamPermissions") != 1 {
		t.Errorf("project testIamPermissions path: %v", f.requests)
	}
}

func TestParseScope(t *testing.T) {
	for in, want := range map[string]string{
		"example-project": "projects/example-project", "projects/example-project": "projects/example-project",
		"projects/123456": "projects/123456", "folders/123": "folders/123", "organizations/456/": "organizations/456",
	} {
		got, _, err := ParseScope(in)
		if err != nil || got != want {
			t.Errorf("ParseScope(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "folders/abc", "organizations/example.com", "projects/a b", "projects/x/../y", "things/1", "Example"} {
		if _, _, err := ParseScope(bad); err == nil {
			t.Errorf("ParseScope(%q) accepted", bad)
		}
	}
	if _, p, _ := ParseScope("example-project"); p != "example-project" {
		t.Errorf("project %q", p)
	}
}

func TestConnectorRegistered(t *testing.T) {
	k, ok := connector.Lookup("gcp")
	if !ok {
		t.Fatal("kind gcp not registered")
	}
	g := k.Guide()
	var names []string
	for _, fl := range g.Fields {
		names = append(names, fl.Name)
		if fl.Secret {
			t.Errorf("field %s is secret; the GCP connector stores no secret", fl.Name)
		}
	}
	if strings.Join(names, ",") != "scope,reader,quota_project,direct" || !g.Fields[0].Required {
		t.Errorf("fields %v", names)
	}
	all := ""
	for _, s := range g.Steps {
		all += s.Command + "\n"
	}
	for _, want := range []string{"gcp-setup.sh", "roles/cloudasset.viewer", "roles/iam.serviceAccountTokenCreator", "cloudasset.googleapis.com"} {
		if !strings.Contains(all, want) {
			t.Errorf("guide commands lack %q", want)
		}
	}
	if strings.Contains(all, "keys create") {
		t.Error("guide creates a service account key")
	}
	if _, err := k.New(connector.Connection{Kind: "gcp", Config: map[string]string{"scope": "folders/x"}}, connector.Deps{}); err == nil {
		t.Error("bad scope accepted")
	}
	if _, err := k.New(connector.Connection{Kind: "gcp", Config: map[string]string{}}, connector.Deps{}); err == nil {
		t.Error("missing scope accepted")
	}
	for _, cfg := range []map[string]string{
		{"scope": "organizations/456", "direct": "true"},
		{"scope": "example-project", "reader": testReader, "direct": "true"},
		{"scope": "example-project", "quota_project": "example-quota", "direct": "true"},
	} {
		if _, err := k.New(connector.Connection{Kind: "gcp", Config: cfg}, connector.Deps{}); err == nil {
			t.Errorf("own credentials accepted with %v", cfg)
		}
	}

	// End to end through the connector interface.
	f := newFakeCAI(t)
	c, err := k.New(connector.Connection{Kind: "gcp", Config: map[string]string{"scope": "example-project"}}, connector.Deps{HTTP: f.srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	cc := c.(*conn)
	if cc.opt.Scope != "projects/example-project" {
		t.Errorf("scope %q", cc.opt.Scope)
	}
	o := f.options("example-project")
	o.Reader = "" // default reader for the project
	cc.opt.Endpoints, cc.opt.base = o.Endpoints, o.base
	if c.Kind() != "gcp" {
		t.Error("kind")
	}
	if p := c.Check(context.Background()); len(p) != 0 {
		t.Errorf("check: %v", p)
	}
	r, err := c.Collect(context.Background())
	if err != nil || len(r.Assets) == 0 || len(r.Targets) == 0 {
		t.Errorf("collect: %d assets %d targets %v", len(r.Assets), len(r.Targets), err)
	}
}

func TestCAIRecipes(t *testing.T) {
	b, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	prof, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeCAI(t)
	r := scanCAI(t, f, f.options("projects/example-project"))
	want := map[string]string{
		"targetHttpsProxies/lb-web":      "gcp-lb-policy",
		"targetHttpsProxies/lb-default":  "gcp-lb-default-policy",
		"targetHttpsProxies/lb-internal": "gcp-lb-cnsa-tls12",
		"targetSslProxies/lb-ssl":        "gcp-lb-tls13-only",
		"sslPolicies/unused-policy":      "gcp-ssl-policy-tls",
		"vpnTunnels/tun-ha":              "gcp-vpn-tunnel",
		"vpnTunnels/tun-old":             "gcp-vpn-ikev1",
		"certificateAuthorities/root-ca": "gcp-private-ca",
		"attestors/prod#key-1":           "gcp-attestor-key",
		"providers/oidc":                 "gcp-workload-identity-provider",
		"instances/db-main":              "gcp-sql-server-ca",
		"clusters/prod":                  "gcp-gke-cluster-ca",
		"#dnssec-zonesigning":            "gcp-dnssec",
		"keys/aaa111":                    "gcp-service-account-key",
		"cryptoKeys/signer":              "gcp-kms-signing-key",
		"sslCertificates/web-cert":       "gcp-self-managed-certificate",
		"certificates/cm-cert":           "gcp-managed-certificate",
	}
	for suffix, recipe := range want {
		a := bySuffix(r.Assets, suffix)
		if a == nil {
			t.Errorf("no asset %s", suffix)
			continue
		}
		fx := b.For(policy.Finding{Asset: *a, Classification: prof.Classify(*a)})
		if fx.RecipeID != recipe {
			t.Errorf("%s: recipe %s, want %s", suffix, fx.RecipeID, recipe)
		}
		for _, s := range append(fx.Steps, fx.Title) {
			if strings.Contains(s, "{") {
				t.Errorf("%s: unfilled placeholder in %q", fx.RecipeID, s)
			}
		}
	}
	// The load balancer fix names the exact commands.
	a := bySuffix(r.Assets, "targetHttpsProxies/lb-web")
	fx := b.For(policy.Finding{Asset: *a, Classification: prof.Classify(*a)})
	steps := strings.Join(fx.Steps, "\n")
	for _, s := range []string{"gcloud compute ssl-policies update legacy-policy --profile CUSTOM --min-tls-version 1.2",
		"--custom-features TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"gcloud compute target-https-proxies update lb-web --ssl-policy", "run the scan again"} {
		if !strings.Contains(steps, s) {
			t.Errorf("lb fix lacks %q:\n%s", s, steps)
		}
	}
}

func TestScanScopeWithoutCredentials(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("PATH", t.TempDir()) // no gcloud
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	t.Setenv("NO_GCE_CHECK", "True")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := ScanScope(ctx, ScopeOptions{Scope: "projects/example-project"})
	if err != nil || len(r.Assets) != 0 || len(r.Notes) != 1 || !strings.Contains(r.Notes[0].Detail, ADCFix) {
		t.Errorf("scan without credentials: %+v %v", r, err)
	}
	if _, p := CheckScope(ctx, ScopeOptions{Scope: "projects/example-project"}); len(p) != 1 || p[0].Fix != ADCFix {
		t.Errorf("check without credentials: %v", p)
	}
	if _, err := ScanScope(ctx, ScopeOptions{Scope: "folders/x"}); err == nil {
		t.Error("bad scope accepted")
	}
}
