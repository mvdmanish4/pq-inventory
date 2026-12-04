package gcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/fix"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
)

const project = "example-project"

// fixtures holds generated test material.
type fixtures struct {
	certPEM    string // public certificate
	keyPEM     string // private key that must never appear in output
	spki       []byte
	privateB64 string // fake privateKeyData value
}

func newFixtures(t *testing.T) fixtures {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "www.example.test"},
		DNSNames:     []string{"www.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return fixtures{
		certPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		spki:       cert.RawSubjectPublicKeyInfo,
		privateB64: "ewogICJ0eXBlIjogInNlcnZpY2VfYWNjb3VudCIsICJwcml2YXRlX2tleSI6ICJGQUtFIgp9",
	}
}

func googleError(w http.ResponseWriter, code int, status, reason, service, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	details := []map[string]any{}
	if reason != "" {
		md := map[string]string{}
		if service != "" {
			md["service"] = service
		}
		details = append(details, map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "metadata": md})
	}
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": msg, "status": status, "details": details}})
}

// fakeGCP serves the APIs the collector calls, under one prefix per API.
type fakeGCP struct {
	t        *testing.T
	fx       fixtures
	mu       sync.Mutex
	requests []*http.Request
	srv      *httptest.Server
	// certManagerDisabled makes Certificate Manager answer SERVICE_DISABLED.
	certManagerDisabled bool
}

func (f *fakeGCP) endpoints() Endpoints {
	return Endpoints{
		KMS: f.srv.URL + "/kms", Compute: f.srv.URL + "/compute", IAM: f.srv.URL + "/iam",
		CertificateManager: f.srv.URL + "/certmgr", ResourceManager: f.srv.URL + "/crm",
	}
}

func newFake(t *testing.T) *fakeGCP {
	f := &fakeGCP{t: t, fx: newFixtures(t), certManagerDisabled: true}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGCP) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	f.mu.Unlock()
	if r.Method != http.MethodGet {
		http.Error(w, "only GET", http.StatusMethodNotAllowed)
		return
	}
	p := r.URL.Path
	q := r.URL.Query()
	send := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	pr := "projects/" + project
	link := "https://compute.googleapis.com/compute/v1/" + pr
	switch p {
	// Cloud KMS
	case "/kms/v1/" + pr + "/locations":
		if q.Get("pageToken") == "" {
			send(map[string]any{"locations": []map[string]string{{"name": pr + "/locations/global", "locationId": "global"}}, "nextPageToken": "page-2"})
		} else if q.Get("pageToken") == "page-2" {
			send(map[string]any{"locations": []map[string]string{{"name": pr + "/locations/us-east1", "locationId": "us-east1"}}})
		} else {
			http.Error(w, "bad token", 400)
		}
	case "/kms/v1/" + pr + "/locations/global/keyRings":
		send(map[string]any{"keyRings": []map[string]string{{"name": pr + "/locations/global/keyRings/ring-a"}}})
	case "/kms/v1/" + pr + "/locations/us-east1/keyRings":
		send(map[string]any{})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys":
		ring := pr + "/locations/global/keyRings/ring-a/cryptoKeys/"
		send(map[string]any{"cryptoKeys": []map[string]any{
			{"name": ring + "signer", "purpose": "ASYMMETRIC_SIGN", "rotationPeriod": "7776000s",
				"versionTemplate": map[string]string{"algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"}},
			{"name": ring + "decrypter", "purpose": "ASYMMETRIC_DECRYPT",
				"versionTemplate": map[string]string{"algorithm": "RSA_DECRYPT_OAEP_4096_SHA256", "protectionLevel": "SOFTWARE"}},
			{"name": ring + "sym", "purpose": "ENCRYPT_DECRYPT",
				"versionTemplate": map[string]string{"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}},
			{"name": ring + "kem", "purpose": "KEY_ENCAPSULATION",
				"versionTemplate": map[string]string{"algorithm": "ML_KEM_768"}},
			{"name": ring + "mystery", "purpose": "ASYMMETRIC_SIGN",
				"versionTemplate": map[string]string{"algorithm": "FUTURE_SIGN_ALG"}},
		}})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys/signer/cryptoKeyVersions":
		if q.Get("filter") != "state=ENABLED" {
			f.t.Errorf("versions requested without state filter: %q", r.URL.RawQuery)
		}
		v := pr + "/locations/global/keyRings/ring-a/cryptoKeys/signer/cryptoKeyVersions/"
		send(map[string]any{"cryptoKeyVersions": []map[string]string{
			{"name": v + "1", "state": "ENABLED", "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"},
			{"name": v + "2", "state": "ENABLED", "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "HSM"},
			{"name": v + "3", "state": "ENABLED", "algorithm": "RSA_SIGN_PKCS1_2048_SHA256", "protectionLevel": "HSM"},
		}})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys/decrypter/cryptoKeyVersions":
		send(map[string]any{"cryptoKeyVersions": []map[string]string{
			{"name": "v1", "state": "ENABLED", "algorithm": "RSA_DECRYPT_OAEP_4096_SHA256", "protectionLevel": "SOFTWARE"}}})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys/kem/cryptoKeyVersions":
		send(map[string]any{"cryptoKeyVersions": []map[string]string{
			{"name": "v1", "state": "ENABLED", "algorithm": "ML_KEM_768", "protectionLevel": "SOFTWARE"}}})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys/mystery/cryptoKeyVersions":
		send(map[string]any{})
	case "/kms/v1/" + pr + "/locations/global/keyRings/ring-a/cryptoKeys/sym/cryptoKeyVersions":
		f.t.Errorf("symmetric key versions should not be listed")
		send(map[string]any{})

	// Compute
	case "/compute/compute/v1/" + pr + "/aggregated/targetHttpsProxies":
		send(map[string]any{"items": map[string]any{
			"global": map[string]any{"targetHttpsProxies": []map[string]any{
				{"name": "lb-web", "selfLink": link + "/global/targetHttpsProxies/lb-web",
					"sslPolicy":       link + "/global/sslPolicies/legacy-policy",
					"sslCertificates": []string{link + "/global/sslCertificates/web-cert"}},
				{"name": "lb-default", "selfLink": link + "/global/targetHttpsProxies/lb-default"},
			}},
			"regions/us-east1": map[string]any{"warning": map[string]string{"code": "NO_RESULTS_ON_PAGE"}},
		}})
	case "/compute/compute/v1/" + pr + "/global/targetSslProxies":
		googleError(w, 403, "PERMISSION_DENIED", "IAM_PERMISSION_DENIED", "",
			"Required 'compute.targetSslProxies.list' permission for 'projects/"+project+"'")
	case "/compute/compute/v1/" + pr + "/aggregated/sslPolicies":
		if q.Get("pageToken") == "" {
			send(map[string]any{"nextPageToken": "sp-2", "items": map[string]any{
				"global": map[string]any{"sslPolicies": []map[string]any{
					{"name": "legacy-policy", "selfLink": link + "/global/sslPolicies/legacy-policy", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0"},
					{"name": "modern-policy", "selfLink": link + "/global/sslPolicies/modern-policy", "profile": "MODERN", "minTlsVersion": "TLS_1_3", "postQuantumKeyExchange": "DEFERRED"},
				}}}})
		} else {
			send(map[string]any{"items": map[string]any{
				"regions/us-east1": map[string]any{"sslPolicies": []map[string]any{
					{"name": "restricted-12", "selfLink": link + "/regions/us-east1/sslPolicies/restricted-12", "profile": "RESTRICTED", "minTlsVersion": "TLS_1_2",
						"region": link + "/regions/us-east1"},
				}}}})
		}
	case "/compute/compute/v1/" + pr + "/aggregated/sslCertificates":
		send(map[string]any{"items": map[string]any{
			"global": map[string]any{"sslCertificates": []map[string]any{
				// A private key block in the certificate field must be skipped,
				// never parsed or echoed.
				{"name": "web-cert", "selfLink": link + "/global/sslCertificates/web-cert", "type": "SELF_MANAGED",
					"certificate": f.fx.certPEM + f.fx.keyPEM},
				{"name": "pending-cert", "selfLink": link + "/global/sslCertificates/pending-cert", "type": "MANAGED",
					"managed": map[string]any{"domains": []string{"www.example.test"}, "status": "PROVISIONING"}},
			}}}})

	// Certificate Manager
	case "/certmgr/v1/" + pr + "/locations/-/certificates":
		if f.certManagerDisabled {
			googleError(w, 403, "PERMISSION_DENIED", "SERVICE_DISABLED", "certificatemanager.googleapis.com",
				"Certificate Manager API has not been used in project 123 before or it is disabled.")
			return
		}
		send(map[string]any{"certificates": []map[string]any{
			{"name": pr + "/locations/global/certificates/cm-cert", "pemCertificate": f.fx.certPEM,
				"managed": map[string]any{"state": "ACTIVE"}, "usedBy": []map[string]string{{"name": pr + "/locations/global/certificateMaps/m/certificateMapEntries/e"}}},
		}})

	// IAM
	case "/iam/v1/" + pr + "/serviceAccounts":
		if q.Get("pageToken") == "" {
			send(map[string]any{"accounts": []map[string]string{{"name": pr + "/serviceAccounts/app@example-project.iam.gserviceaccount.com", "email": "app@example-project.iam.gserviceaccount.com"}},
				"nextPageToken": "sa-2"})
		} else {
			send(map[string]any{"accounts": []map[string]string{{"name": pr + "/serviceAccounts/ci@example-project.iam.gserviceaccount.com", "email": "ci@example-project.iam.gserviceaccount.com"}}})
		}
	case "/iam/v1/" + pr + "/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys":
		k := pr + "/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/"
		send(map[string]any{"keys": []map[string]any{
			// privateKeyData is never returned by list; the fixture includes it
			// anyway to prove the collector drops it.
			{"name": k + "aaa111", "keyAlgorithm": "KEY_ALG_RSA_2048", "keyOrigin": "GOOGLE_PROVIDED", "keyType": "USER_MANAGED",
				"validAfterTime": "2026-01-01T00:00:00Z", "validBeforeTime": "9999-12-31T23:59:59Z", "privateKeyData": f.fx.privateB64},
			{"name": k + "sys222", "keyAlgorithm": "KEY_ALG_RSA_2048", "keyType": "SYSTEM_MANAGED"},
		}})
	case "/iam/v1/" + pr + "/serviceAccounts/ci@example-project.iam.gserviceaccount.com/keys":
		k := pr + "/serviceAccounts/ci@example-project.iam.gserviceaccount.com/keys/"
		send(map[string]any{"keys": []map[string]any{
			{"name": k + "bbb333", "keyAlgorithm": "KEY_ALG_RSA_1024", "keyOrigin": "USER_PROVIDED", "keyType": "USER_MANAGED", "disabled": true},
		}})
	case "/crm/v1/" + pr:
		send(map[string]any{"projectId": "example-project", "labels": map[string]string{"team": "platform", "criticality": "high", "data-retention": "7y"}})
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	}
}

func scan(t *testing.T, f *fakeGCP) ([]asset.CryptoAsset, []asset.Note) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	as, notes, err := Scan(ctx, Options{Project: project, HTTP: f.srv.Client(), Endpoints: f.endpoints()})
	if err != nil {
		t.Fatal(err)
	}
	return as, notes
}

func byLoc(as []asset.CryptoAsset, loc, alg string) *asset.CryptoAsset {
	for i := range as {
		if as[i].Location == loc && (alg == "" || as[i].Algorithm == alg) {
			return &as[i]
		}
	}
	return nil
}

func hasNote(notes []asset.Note, probe string, parts ...string) bool {
	for _, n := range notes {
		if n.Probe != probe {
			continue
		}
		ok := true
		for _, p := range parts {
			if !strings.Contains(n.Detail, p) {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func TestScan(t *testing.T) {
	f := newFake(t)
	as, notes := scan(t, f)
	if testing.Verbose() {
		for _, a := range as {
			t.Logf("%s %s %s %s %v", a.Location, a.Usage, a.Algorithm, a.Exposure, a.Attributes)
		}
		for _, n := range notes {
			t.Logf("note %s: %s", n.Probe, n.Detail)
		}
	}
	for _, a := range as {
		if a.Source != asset.SourceGCP || a.ID == "" {
			t.Errorf("asset not finalized as gcp: %+v", a)
		}
	}

	t.Run("kms", func(t *testing.T) {
		ring := "projects/" + project + "/locations/global/keyRings/ring-a/cryptoKeys/"
		p256 := byLoc(as, ring+"signer", asset.ECDSAP256)
		if p256 == nil || p256.Usage != asset.UsageSignature || p256.Attributes["enabled_versions"] != "2" ||
			p256.Attributes["protection_level"] != "HSM" || p256.Attributes["rotation_period"] != "7776000s" ||
			p256.Attributes["purpose"] != "ASYMMETRIC_SIGN" || p256.Exposure != asset.ExposureInternal {
			t.Errorf("signer P-256: %+v", p256)
		}
		if a := byLoc(as, ring+"signer", "RSA-2048"); a == nil || a.KeyBits != 2048 {
			t.Errorf("signer RSA-2048 version missing: %+v", a)
		}
		if a := byLoc(as, ring+"decrypter", "RSA-4096"); a == nil || a.Usage != asset.UsageKeyWrap {
			t.Errorf("decrypter: %+v", a)
		}
		if a := byLoc(as, ring+"kem", "ML-KEM-768"); a == nil || a.Usage != asset.UsageKeyExchange {
			t.Errorf("kem: %+v", a)
		}
		if a := byLoc(as, ring+"sym", ""); a != nil {
			t.Errorf("symmetric key reported: %+v", a)
		}
		if a := byLoc(as, ring+"mystery", "unknown"); a == nil || a.Attributes["state"] != "NO_ENABLED_VERSION" {
			t.Errorf("unknown algorithm key: %+v", a)
		}
		if !hasNote(notes, "kms", "FUTURE_SIGN_ALG") {
			t.Errorf("no note for unknown KMS algorithm: %+v", notes)
		}
	})

	t.Run("ssl policies", func(t *testing.T) {
		legacy := byLoc(as, "gcp:"+project+"/sslPolicies/legacy-policy", "")
		if legacy == nil || legacy.Algorithm != "TLS-1.0" || legacy.Usage != asset.UsageProtocol ||
			legacy.Attributes["used_by"] != "targetHttpsProxies/lb-web" || legacy.Attributes["profile"] != "COMPATIBLE" ||
			legacy.Exposure != asset.ExposureInternet {
			t.Errorf("legacy policy: %+v", legacy)
		}
		if a := byLoc(as, "gcp:"+project+"/sslPolicies/modern-policy", ""); a != nil {
			t.Errorf("TLS 1.3 policy should give no protocol finding: %+v", a)
		}
		r := byLoc(as, "gcp:"+project+"/regions/us-east1/sslPolicies/restricted-12", "")
		if r == nil || r.Algorithm != "TLS-1.2" || r.Attributes["min_tls_version"] != "TLS_1_2" {
			t.Errorf("paginated regional policy: %+v", r)
		}
		if r != nil && r.Attributes["used_by"] == "none" {
			t.Errorf("proxy list was incomplete; used_by must not claim none")
		}
		d := byLoc(as, "gcp:"+project+"/targetHttpsProxies/lb-default (default SSL policy)", "")
		if d == nil || d.Algorithm != "TLS-1.0" || d.Attributes["min_tls_version"] != "TLS_1_0" || d.Attributes["profile"] != "COMPATIBLE" {
			t.Errorf("default-policy proxy: %+v", d)
		}
		if !hasNote(notes, "compute-ssl-policies", "modern-policy", "DEFERRED") {
			t.Errorf("no DEFERRED note")
		}
		if !hasNote(notes, "compute-ssl-policies", "--domains") {
			t.Errorf("no --domains note")
		}
		if !hasNote(notes, "compute-proxies", "compute.targetSslProxies.list", "roles/compute.viewer") {
			t.Errorf("permission-denied note missing: %+v", notes)
		}
		for _, a := range as {
			if a.Usage == asset.UsageKeyExchange && strings.HasPrefix(a.Location, "gcp:") {
				t.Errorf("invented key-exchange finding: %+v", a)
			}
		}
	})

	t.Run("certificates", func(t *testing.T) {
		c := byLoc(as, "gcp:"+project+"/sslCertificates/web-cert", "")
		if c == nil {
			t.Fatal("self-managed certificate missing")
		}
		if c.Algorithm != asset.ECDSAP256 || c.Usage != asset.UsageCertificate || c.Fingerprint != asset.Fingerprint(f.fx.spki) ||
			c.Attributes["not_after"] != "2027-03-01" || c.Exposure != asset.ExposureInternet ||
			c.Attributes["used_by"] != "targetHttpsProxies/lb-web" || c.Attributes["type"] != "SELF_MANAGED" {
			t.Errorf("certificate: %+v", c)
		}
		if !hasNote(notes, "compute-ssl-certificates", "pending-cert") {
			t.Errorf("no note for certificate without PEM")
		}
	})

	t.Run("service disabled is a note", func(t *testing.T) {
		if !hasNote(notes, "certificate-manager", "certificatemanager.googleapis.com", "not enabled", "gcloud services enable") {
			t.Errorf("SERVICE_DISABLED note missing: %+v", notes)
		}
	})

	t.Run("service account keys", func(t *testing.T) {
		app := "projects/" + project + "/serviceAccounts/app@example-project.iam.gserviceaccount.com/keys/aaa111"
		a := byLoc(as, app, "")
		if a == nil || a.Algorithm != "RSA-2048" || a.Usage != asset.UsageSignature || a.Attributes["key_id"] != "aaa111" ||
			a.Attributes["service_account"] != "app@example-project.iam.gserviceaccount.com" ||
			a.Attributes["valid_after"] != "2026-01-01T00:00:00Z" || a.Attributes["key_origin"] != "GOOGLE_PROVIDED" {
			t.Errorf("app key: %+v", a)
		}
		ci := byLoc(as, "projects/"+project+"/serviceAccounts/ci@example-project.iam.gserviceaccount.com/keys/bbb333", "")
		if ci == nil || ci.Algorithm != "RSA-1024" || ci.Attributes["disabled"] != "true" {
			t.Errorf("ci key (second page): %+v", ci)
		}
		for _, x := range as {
			if strings.HasSuffix(x.Location, "sys222") {
				t.Errorf("system-managed key reported as asset")
			}
		}
		if !hasNote(notes, "iam-service-account-keys", "1 Google-managed") {
			t.Errorf("system-managed count note missing")
		}
	})

	t.Run("pagination", func(t *testing.T) {
		var tokens []string
		for _, r := range f.requests {
			if tok := r.URL.Query().Get("pageToken"); tok != "" {
				tokens = append(tokens, tok)
			}
		}
		for _, want := range []string{"page-2", "sp-2", "sa-2"} {
			if !slices.Contains(tokens, want) {
				t.Errorf("page token %s never requested (got %v)", want, tokens)
			}
		}
	})

	t.Run("read-only", func(t *testing.T) {
		for _, r := range f.requests {
			if r.Method != http.MethodGet {
				t.Errorf("non-GET request %s %s", r.Method, r.URL)
			}
			if strings.Contains(strings.ToLower(r.URL.String()), "private") {
				t.Errorf("request mentions private key: %s", r.URL)
			}
		}
	})

	t.Run("no private key material in output", func(t *testing.T) {
		out, err := json.Marshal(struct {
			A []asset.CryptoAsset
			N []asset.Note
		}{as, notes})
		if err != nil {
			t.Fatal(err)
		}
		s := string(out)
		keyLine := strings.Split(f.fx.keyPEM, "\n")[1]
		for _, bad := range []string{"privateKeyData", "privateKey", "PRIVATE KEY", keyLine, f.fx.privateB64} {
			if strings.Contains(s, bad) {
				t.Errorf("output contains %q", bad)
			}
		}
	})
}

func TestCertificateManager(t *testing.T) {
	f := newFake(t)
	f.certManagerDisabled = false
	as, _ := scan(t, f)
	a := byLoc(as, "projects/"+project+"/locations/global/certificates/cm-cert", "")
	if a == nil || a.Algorithm != asset.ECDSAP256 || a.Attributes["type"] != "MANAGED" || a.Exposure != asset.ExposureInternet {
		t.Errorf("certificate manager cert: %+v", a)
	}
}

func TestMapKMSAlgorithm(t *testing.T) {
	cases := []struct {
		raw   string
		name  string
		bits  int
		skip  bool
		known bool
	}{
		{"RSA_SIGN_PKCS1_2048_SHA256", "RSA-2048", 2048, false, true},
		{"RSA_SIGN_PSS_3072_SHA256", "RSA-3072", 3072, false, true},
		{"RSA_SIGN_RAW_PKCS1_4096", "RSA-4096", 4096, false, true},
		{"RSA_DECRYPT_OAEP_4096_SHA256", "RSA-4096", 4096, false, true},
		{"RSA_DECRYPT_OAEP_2048_SHA1", "RSA-2048", 2048, false, true},
		{"EC_SIGN_P256_SHA256", "ECDSA-P256", 256, false, true},
		{"EC_SIGN_P384_SHA384", "ECDSA-P384", 384, false, true},
		{"EC_SIGN_SECP256K1_SHA256", "ECDSA-secp256k1", 256, false, true},
		{"EC_SIGN_ED25519", "Ed25519", 256, false, true},
		{"PQ_SIGN_ML_DSA_44", "ML-DSA-44", 0, false, true},
		{"PQ_SIGN_ML_DSA_65", "ML-DSA-65", 0, false, true},
		{"PQ_SIGN_ML_DSA_87", "ML-DSA-87", 0, false, true},
		{"PQ_SIGN_ML_DSA_65_EXTERNAL_MU", "ML-DSA-65", 0, false, true},
		{"PQ_SIGN_SLH_DSA_SHA2_128S", "SLH-DSA", 0, false, true},
		{"PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256", "SLH-DSA", 0, false, true},
		{"PQ_SIGN_SLH_DSA_SHAKE_256F", "SLH-DSA", 0, false, false},
		{"ML_KEM_768", "ML-KEM-768", 0, false, true},
		{"ML_KEM_1024", "ML-KEM-1024", 0, false, true},
		{"KEM_ECDH_P256", "ECDH-P256", 256, false, true},
		{"KEM_ECDH_P384", "ECDH-P384", 384, false, true},
		{"KEM_XWING", "X-Wing", 0, false, true},
		{"GOOGLE_SYMMETRIC_ENCRYPTION", "", 0, true, true},
		{"EXTERNAL_SYMMETRIC_ENCRYPTION", "", 0, true, true},
		{"AES_256_GCM", "", 0, true, true},
		{"HMAC_SHA256", "", 0, true, true},
		{"SOMETHING_NEW", "unknown", 0, false, false},
	}
	for _, c := range cases {
		name, bits, skip, known := MapKMSAlgorithm(c.raw)
		if name != c.name || bits != c.bits || skip != c.skip || known != c.known {
			t.Errorf("%s: got %q %d skip=%v known=%v, want %q %d skip=%v known=%v", c.raw, name, bits, skip, known, c.name, c.bits, c.skip, c.known)
		}
	}
	// Every table entry must be a name the policy engine knows a family for,
	// except X-Wing, which no profile lists yet.
	for raw, a := range kmsAlgorithms {
		if asset.Family(a.Name) == "unknown" && a.Name != "X-Wing" {
			t.Errorf("%s maps to %q with no known family", raw, a.Name)
		}
	}
}

func TestCheck(t *testing.T) {
	var gotBody map[string][]string
	var method, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &gotBody)
		granted := []string{}
		for _, p := range gotBody["permissions"] {
			if !strings.HasPrefix(p, "cloudkms.") && p != "iam.serviceAccountKeys.list" {
				granted = append(granted, p)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"permissions": granted})
	}))
	defer srv.Close()
	problems := Check(context.Background(), Options{Project: project, HTTP: srv.Client(), Endpoints: Endpoints{ResourceManager: srv.URL}})
	if method != http.MethodPost || path != "/v1/projects/"+project+":testIamPermissions" {
		t.Errorf("request %s %s", method, path)
	}
	if len(gotBody["permissions"]) != len(Permissions) {
		t.Errorf("asked for %d permissions, want %d", len(gotBody["permissions"]), len(Permissions))
	}
	if len(problems) != 5 {
		t.Fatalf("want 5 missing permissions, got %v", problems)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"cloudkms.locations.list", "cloudkms.cryptoKeyVersions.list", "roles/cloudkms.viewer", "iam.serviceAccountKeys.list", "roles/iam.securityReviewer"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems do not mention %s: %v", want, problems)
		}
	}
}

func TestDirectConnector(t *testing.T) {
	k, _ := connector.Lookup("gcp")
	c, err := k.New(connector.Connection{Kind: "gcp", Config: map[string]string{"scope": "projects/" + project, "direct": "true"}}, connector.Deps{})
	if err != nil {
		t.Fatal(err)
	}
	dc, ok := c.(*directConn)
	if !ok || dc.opt.Project != project || c.Kind() != "gcp" {
		t.Fatalf("connector %#v", c)
	}
	f := newFake(t)
	dc.opt.HTTP, dc.opt.Endpoints = f.srv.Client(), f.endpoints()
	r, err := c.Collect(context.Background())
	want, _ := scan(t, f)
	if err != nil || len(r.Assets) == 0 || len(r.Assets) != len(want) {
		t.Errorf("collect: %d assets, want %d (%v)", len(r.Assets), len(want), err)
	}
	// Missing permissions are optional: each leaves one product out.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"permissions": []string{"compute.sslPolicies.list"}})
	}))
	defer srv.Close()
	dc.opt.HTTP, dc.opt.Endpoints = srv.Client(), Endpoints{ResourceManager: srv.URL}
	probs := c.Check(context.Background())
	if len(probs) != len(Permissions)-1 {
		t.Fatalf("problems %v", probs)
	}
	for _, p := range probs {
		if !strings.HasPrefix(p.Detail, "Optional: missing ") {
			t.Errorf("problem %q", p.Detail)
		}
	}
}

func TestCheckAllGranted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(w, r.Body) // grant everything asked
	}))
	defer srv.Close()
	if p := Check(context.Background(), Options{Project: project, HTTP: srv.Client(), Endpoints: Endpoints{ResourceManager: srv.URL}}); len(p) != 0 {
		t.Errorf("want no problems, got %v", p)
	}
}

func TestCheckAPIDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		googleError(w, 403, "PERMISSION_DENIED", "SERVICE_DISABLED", "cloudresourcemanager.googleapis.com", "API disabled")
	}))
	defer srv.Close()
	p := Check(context.Background(), Options{Project: project, HTTP: srv.Client(), Endpoints: Endpoints{ResourceManager: srv.URL}})
	if len(p) != 1 || !strings.Contains(p[0], "cloudresourcemanager.googleapis.com") {
		t.Errorf("got %v", p)
	}
}

func TestMissingADC(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", t.TempDir()+"/missing.json")
	t.Setenv("CLOUDSDK_CONFIG", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	// No metadata server either: make sure we do not wait on one.
	t.Setenv("GCE_METADATA_HOST", "127.0.0.1:1")
	t.Setenv("NO_GCE_CHECK", "True")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := Check(ctx, Options{Project: project})
	if len(p) != 1 || !strings.Contains(p[0], ADCFix) {
		t.Errorf("got %v", p)
	}
	as, notes, err := Scan(ctx, Options{Project: project})
	if err != nil || len(as) != 0 || len(notes) != 1 || !strings.Contains(notes[0].Detail, ADCFix) {
		t.Errorf("scan without ADC: %v %v %v", as, notes, err)
	}
}

func TestRecipes(t *testing.T) {
	b, err := fix.Load()
	if err != nil {
		t.Fatal(err)
	}
	prof, err := policy.Load("interim-2026-12")
	if err != nil {
		t.Fatal(err)
	}
	f := newFake(t)
	as, _ := scan(t, f)
	want := map[string]string{
		"signer|ECDSA-P256":            "gcp-kms-signing-key",
		"signer|RSA-2048":              "gcp-kms-signing-key",
		"decrypter|RSA-4096":           "gcp-kms-decrypt-key",
		"kem|ML-KEM-768":               "no-action",
		"legacy-policy|TLS-1.0":        "gcp-ssl-policy-tls",
		"restricted-12|TLS-1.2":        "gcp-ssl-policy-tls",
		"(default SSL policy)|TLS-1.0": "gcp-default-ssl-policy",
		"web-cert|ECDSA-P256":          "gcp-self-managed-certificate",
		"aaa111|RSA-2048":              "gcp-service-account-key",
		"bbb333|RSA-1024":              "gcp-service-account-key",
	}
	seen := map[string]bool{}
	for _, a := range as {
		fx := b.For(policy.Finding{Asset: a, Classification: prof.Classify(a)})
		for k, recipe := range want {
			loc, alg, _ := strings.Cut(k, "|")
			if strings.HasSuffix(a.Location, loc) && a.Algorithm == alg {
				seen[k] = true
				if fx.RecipeID != recipe {
					t.Errorf("%s %s: recipe %s, want %s", a.Location, a.Algorithm, fx.RecipeID, recipe)
				}
			}
		}
		for _, s := range append(fx.Steps, fx.Title) {
			if strings.Contains(s, "{") {
				t.Errorf("%s: unfilled placeholder in %q", fx.RecipeID, s)
			}
		}
	}
	for k := range want {
		if !seen[k] {
			t.Errorf("no asset for %s", k)
		}
	}
	// Managed certificate recipe.
	m := asset.CryptoAsset{Source: asset.SourceGCP, Location: "projects/p/locations/global/certificates/c", Usage: asset.UsageCertificate,
		Algorithm: "RSA-2048", Attributes: map[string]string{"type": "MANAGED", "not_after": "2027-01-01"}}
	m.Finalize()
	if fx := b.For(policy.Finding{Asset: m, Classification: prof.Classify(m)}); fx.RecipeID != "gcp-managed-certificate" || fx.Action != fix.ActionCannotFixYet {
		t.Errorf("managed certificate: %s/%s", fx.RecipeID, fx.Action)
	}
}

func TestProjectLabelsGiveOwnerAndTags(t *testing.T) {
	f := newFake(t)
	as, _ := scan(t, f)
	if len(as) == 0 {
		t.Fatal("no assets")
	}
	for _, a := range as {
		if a.Owner == "" {
			t.Errorf("%s: no owner from project labels", a.Location)
		}
		if !hasTag(a.Tags, asset.TagCritical) || !hasTag(a.Tags, asset.TagLongLivedData) {
			t.Errorf("%s: tags %v, want critical and long-lived-data", a.Location, a.Tags)
		}
		if a.Product == "" {
			t.Errorf("%s: no product", a.Location)
		}
	}
}

func hasTag(tags []string, t string) bool {
	for _, x := range tags {
		if x == t {
			return true
		}
	}
	return false
}

func TestLongRetention(t *testing.T) {
	for v, want := range map[string]bool{"7y": true, "10-years": true, "permanent": true, "90d": false, "18m": true, "6m": false, "": false} {
		if got := longRetention(v); got != want {
			t.Errorf("longRetention(%q) = %v", v, got)
		}
	}
}
