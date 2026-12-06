// Package importer is the "import" connector: systems pq-inventory cannot
// read by itself (Wi-Fi, IPsec and VPN appliances, HSMs, network gear),
// declared by the user in a CSV or YAML file.
//
// Each row names a system and the public-key algorithm it uses, or carries
// the system's certificate in PEM form, from which the algorithm, key size
// and public-key fingerprint are derived. The PEM itself is never stored.
// A cell that contains a private key is rejected and never echoed.
//
// Imported assets have Source "import" and Confidence medium: they are what
// the user declared, not what pq-inventory observed.
package importer

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
)

// KindName is the connector kind.
const KindName = "import"

// MaxFileSize bounds an import file.
const MaxFileSize = 10 << 20

// Columns are the accepted CSV headers and YAML keys.
var Columns = []string{"system_type", "name", "product", "version", "location", "usage", "algorithm", "key_bits", "exposure", "tags", "notes", "certificate_pem"}

// SystemTypes are the accepted system_type values.
var SystemTypes = []string{"wifi", "ipsec", "appliance", "hsm", "vpn", "other"}

// defaultUsage is used when a row has no usage and no certificate.
var defaultUsage = map[string]asset.Usage{
	"wifi":      asset.UsageCertificate, // the RADIUS server and client certificates of EAP-TLS
	"ipsec":     asset.UsageKeyExchange,
	"vpn":       asset.UsageKeyExchange,
	"appliance": asset.UsageCertificate,
	"hsm":       asset.UsageSignature,
	"other":     asset.UsageSignature,
}

var usages = map[asset.Usage]bool{
	asset.UsageKeyExchange: true, asset.UsageSignature: true, asset.UsageCertificate: true, asset.UsageKeyWrap: true,
	asset.UsageHostKey: true, asset.UsageTokenSigning: true, asset.UsageCodeSigning: true, asset.UsageProtocol: true,
	asset.UsageLibrary: true,
}

func init() {
	connector.Register(connector.Kind{Name: KindName, Guide: Guide, New: New})
}

// Guide describes the import connector for the Connections page.
func Guide() connector.SetupGuide {
	return connector.SetupGuide{
		Kind:    KindName,
		Title:   "Import a file",
		Summary: "Wi-Fi, VPN, appliances, HSMs and anything a connector cannot read: a CSV template you fill in, or a CycloneDX CBOM from another tool. Read on this machine only.",
		Fields: []connector.Field{
			{Name: "path", Label: "File path", Placeholder: "/path/to/inventory.csv", Required: true,
				Help:     "A CSV, YAML or CycloneDX JSON file on this machine. It is read again whenever it changes.",
				LockedBy: "upload", LockedNote: "This is the stored copy of an uploaded file. Upload a file with the same name to replace it."},
		},
		Steps: []connector.SetupStep{
			{Title: "Download a template, or use a CBOM you already have", Body: "Fill in the Wi-Fi or appliances template, one row per system and algorithm. Or export a CycloneDX CBOM (JSON) from another scanner or vendor tool."},
			{Title: "Upload it", Body: "Give the algorithm and key size, or paste the system's certificate (PEM, public part only). Never include a private key: a file that contains one is refused."},
		},
	}
}

// Connector reads one import file.
type Connector struct {
	Path string
}

// New builds the connector from Config["path"].
func New(c connector.Connection, _ connector.Deps) (connector.Connector, error) {
	p := strings.TrimSpace(c.Config["path"])
	if p == "" {
		return nil, errors.New("import: no file path")
	}
	return &Connector{Path: p}, nil
}

// Kind returns "import".
func (c *Connector) Kind() string { return KindName }

func (c *Connector) read() ([]byte, error) {
	st, err := os.Stat(c.Path)
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("import: %s is a directory", c.Path)
	}
	if st.Size() > MaxFileSize {
		return nil, fmt.Errorf("import: %s is larger than %d MB", c.Path, MaxFileSize>>20)
	}
	data, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	return data, nil
}

// Check reports whether the file can be read and parsed.
func (c *Connector) Check(context.Context) []connector.Problem {
	data, err := c.read()
	if err != nil {
		return []connector.Problem{{Detail: err.Error(), Fix: "Check the path and that the user running pq-inventory can read the file."}}
	}
	if _, _, err := Parse(c.Path, data); err != nil {
		return []connector.Problem{{Detail: err.Error(), Fix: "Compare the file with the templates on the Connections page, or check that it is a CycloneDX JSON document."}}
	}
	return nil
}

// Collect parses the file.
func (c *Connector) Collect(context.Context) (connector.Result, error) {
	data, err := c.read()
	if err != nil {
		return connector.Result{}, err
	}
	assets, notes, err := Parse(c.Path, data)
	return connector.Result{Assets: assets, Notes: notes}, err
}

// row is one declared system, with its position for messages.
type row struct {
	n      int // 1-based data row
	fields map[string]string
}

// Format returns "csv", "yaml" or "cbom" (CycloneDX JSON) for a file name, or "" when the extension
// says neither.
func Format(filename string) string {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".csv":
		return "csv"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "cbom"
	}
	return ""
}

// Parse reads an import file. The format comes from the file extension
// (.csv, .yaml, .yml); with any other name the content is sniffed. Rows
// that cannot be used become notes; an error means the file as a whole is
// unusable. Neither notes nor errors ever quote a certificate_pem cell.
func Parse(filename string, data []byte) ([]asset.CryptoAsset, []asset.Note, error) {
	if len(data) > MaxFileSize {
		return nil, nil, fmt.Errorf("import: file is larger than %d MB", MaxFileSize>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	base := filepath.Base(filename)
	format := Format(filename)
	if format == "" {
		format = sniff(data)
	}
	if format == "cbom" || IsCBOM(data) {
		assets, notes, err := parseCBOM(base, data)
		if err != nil {
			return nil, nil, fmt.Errorf("import: %s: %w", base, err)
		}
		return assets, notes, nil
	}
	var rows []row
	var err error
	if format == "yaml" {
		rows, err = parseYAML(data)
	} else {
		rows, err = parseCSV(data)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("import: %s: %w", base, err)
	}
	now := time.Now().UTC()
	var assets []asset.CryptoAsset
	var notes []asset.Note
	seen := map[string]int{}
	for _, r := range rows {
		a, err := r.asset(base, now)
		if err != nil {
			notes = append(notes, asset.Note{Target: base, Probe: KindName, Detail: fmt.Sprintf("row %d skipped: %v", r.n, err)})
			continue
		}
		if first, dup := seen[a.ID]; dup {
			notes = append(notes, asset.Note{Target: base, Probe: KindName, Detail: fmt.Sprintf("row %d skipped: same system, usage and algorithm as row %d", r.n, first)})
			continue
		}
		seen[a.ID] = r.n
		assets = append(assets, a)
	}
	if len(rows) == 0 {
		notes = append(notes, asset.Note{Target: base, Probe: KindName, Detail: "the file has no rows"})
	}
	return assets, notes, nil
}

// sniff guesses the format of a file without a known extension: a first
// non-comment line that names known columns separated by commas is CSV.
func sniff(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, ",") && !strings.Contains(line, ":") {
			return "csv"
		}
		return "yaml"
	}
	return "csv"
}

func knownColumn(name string) bool {
	for _, c := range Columns {
		if c == name {
			return true
		}
	}
	return false
}

func normHeader(h string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(h)), " ", "_"), "-", "_")
}

func parseCSV(data []byte) ([]row, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.Comment = '#'
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	r.LazyQuotes = false
	header, err := r.Read()
	if err == io.EOF {
		return nil, errors.New("the file is empty")
	}
	if err != nil {
		return nil, csvErr(err)
	}
	cols := make([]string, len(header))
	hasName := false
	for i, h := range header {
		cols[i] = normHeader(h)
		if cols[i] == "" {
			continue
		}
		if !knownColumn(cols[i]) {
			return nil, fmt.Errorf("unknown column %q (columns: %s)", strings.TrimSpace(h), strings.Join(Columns, ", "))
		}
		if cols[i] == "name" {
			hasName = true
		}
	}
	if !hasName {
		return nil, fmt.Errorf("the first line must be the header row and include a %q column", "name")
	}
	var rows []row
	for n := 1; ; n++ {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, csvErr(err)
		}
		f := map[string]string{}
		empty := true
		for i, v := range rec {
			if i >= len(cols) || cols[i] == "" {
				continue
			}
			v = strings.TrimSpace(v)
			if v != "" {
				empty = false
			}
			f[cols[i]] = v
		}
		if empty {
			continue
		}
		rows = append(rows, row{n: n, fields: f})
	}
	return rows, nil
}

// csvErr keeps the position of a CSV error and drops anything else, so a
// malformed certificate cell cannot end up in a message.
func csvErr(err error) error {
	var pe *csv.ParseError
	if errors.As(err, &pe) {
		return fmt.Errorf("CSV error on line %d: %v", pe.Line, pe.Err)
	}
	return errors.New("the file is not valid CSV")
}

func parseYAML(data []byte) ([]row, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		// yaml errors quote file content; report the kind of failure only.
		return nil, errors.New("the file is not valid YAML")
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	root := doc.Content[0]
	// Either a list of systems, or a mapping with a "systems" list.
	if root.Kind == yaml.MappingNode {
		var list *yaml.Node
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "systems" {
				list = root.Content[i+1]
			}
		}
		if list == nil {
			return nil, errors.New(`expected a list of systems, or a "systems:" key holding one`)
		}
		root = list
	}
	if root.Kind != yaml.SequenceNode {
		return nil, errors.New(`expected a list of systems, or a "systems:" key holding one`)
	}
	var rows []row
	for i, item := range root.Content {
		if item.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("system %d is not a mapping of fields", i+1)
		}
		f := map[string]string{}
		for j := 0; j+1 < len(item.Content); j += 2 {
			key, val := normHeader(item.Content[j].Value), item.Content[j+1]
			if !knownColumn(key) {
				return nil, fmt.Errorf("system %d: unknown field %q (fields: %s)", i+1, item.Content[j].Value, strings.Join(Columns, ", "))
			}
			switch val.Kind {
			case yaml.ScalarNode:
				if val.Tag != "!!null" {
					f[key] = strings.TrimSpace(val.Value)
				}
			case yaml.SequenceNode: // tags: [critical, long-lived-data]
				var parts []string
				for _, v := range val.Content {
					if v.Kind != yaml.ScalarNode {
						return nil, fmt.Errorf("system %d: field %q must be text or a list of text", i+1, key)
					}
					parts = append(parts, strings.TrimSpace(v.Value))
				}
				f[key] = strings.Join(parts, ",")
			default:
				return nil, fmt.Errorf("system %d: field %q must be text", i+1, key)
			}
		}
		rows = append(rows, row{n: i + 1, fields: f})
	}
	return rows, nil
}

// certFacts is what is kept from a certificate. Everything is public.
type certFacts struct {
	alg, fingerprint, subject, issuer, sigAlg string
	bits                                      int
	notAfter                                  time.Time
	more                                      int // further certificates in the cell
}

// parseCert reads the first certificate in a PEM cell. Errors never quote
// the cell.
func parseCert(cell string) (certFacts, error) {
	var cf certFacts
	rest := []byte(cell)
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if found {
			cf.more++
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return cf, errors.New("certificate_pem holds a certificate that cannot be parsed")
		}
		found = true
		cf.alg, cf.bits = asset.FromPublicKey(cert.PublicKey)
		if cf.alg == "unknown" {
			cf.alg = asset.Normalize(cert.PublicKeyAlgorithm.String(), 0)
		}
		cf.fingerprint = asset.Fingerprint(cert.RawSubjectPublicKeyInfo)
		cf.subject, cf.issuer = cert.Subject.String(), cert.Issuer.String()
		cf.sigAlg = cert.SignatureAlgorithm.String()
		cf.notAfter = cert.NotAfter.UTC()
	}
	if !found {
		return cf, errors.New("certificate_pem has no PEM block of type CERTIFICATE")
	}
	return cf, nil
}

var errPrivateKey = errors.New("the row contains a private key; it was ignored and nothing from it was stored. Remove the private key from the file: only the certificate is needed")

// short bounds a cell value quoted in a message.
func short(s string) string {
	s = oneLine(s)
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func (r row) asset(file string, now time.Time) (asset.CryptoAsset, error) {
	f := r.fields
	var a asset.CryptoAsset
	for _, v := range f {
		// Whatever column it is in (a shifted row can put it anywhere).
		if strings.Contains(v, "PRIVATE KEY") {
			return a, errPrivateKey
		}
	}
	name := oneLine(f["name"])
	if name == "" {
		return a, errors.New("name is empty")
	}
	st := strings.ToLower(f["system_type"])
	if st == "" {
		st = "other"
	}
	if st == "wi-fi" || st == "wlan" {
		st = "wifi"
	}
	if _, ok := defaultUsage[st]; !ok {
		return a, fmt.Errorf("unknown system_type %q (use %s)", short(st), strings.Join(SystemTypes, ", "))
	}

	bits := 0
	if v := f["key_bits"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 65536 {
			return a, fmt.Errorf("key_bits %q is not a key size in bits", short(v))
		}
		bits = n
	}

	var cf *certFacts
	if cell := f["certificate_pem"]; cell != "" {
		c, err := parseCert(cell)
		if err != nil {
			return a, err
		}
		cf = &c
	}
	rawAlg := oneLine(f["algorithm"])
	alg := asset.Normalize(rawAlg, bits)
	if cf != nil {
		alg, bits = cf.alg, cf.bits
	}
	if alg == "" {
		return a, errors.New("give an algorithm, or a certificate in certificate_pem")
	}

	usage := asset.Usage(strings.ToLower(f["usage"]))
	if usage == "" {
		usage = defaultUsage[st]
		if cf != nil {
			usage = asset.UsageCertificate
		}
	}
	if !usages[usage] {
		var all []string
		for u := range usages {
			all = append(all, string(u))
		}
		sort.Strings(all)
		return a, fmt.Errorf("unknown usage %q (use %s)", short(string(usage)), strings.Join(all, ", "))
	}

	exposure := asset.Exposure(strings.ToLower(f["exposure"]))
	switch exposure {
	case "":
		exposure = asset.ExposureUnknown
	case asset.ExposureInternet, asset.ExposureInternal, asset.ExposureUnknown:
	default:
		return a, fmt.Errorf("unknown exposure %q (use internet, internal, unknown)", short(string(exposure)))
	}

	location := oneLine(f["location"])
	if location == "" {
		location = "import://" + st + "/" + name
	}

	product, version := oneLine(f["product"]), oneLine(f["version"])
	pv := strings.TrimSpace(product + " " + version)

	a = asset.CryptoAsset{
		Source: asset.SourceImport, Location: location, Usage: usage, Algorithm: alg, KeyBits: bits,
		Exposure: exposure, Confidence: asset.ConfidenceMedium, Product: pv,
		Evidence:   asset.Evidence{Observed: fmt.Sprintf("declared in %s, row %d", file, r.n), ObservedAt: now},
		Attributes: map[string]string{"system_type": st, "name": name, "declared": "true"},
	}
	if pv != "" {
		a.Attributes["product_version"] = pv
	}
	if n := oneLine(f["notes"]); n != "" {
		a.Attributes["notes"] = n
	}
	if cf != nil {
		a.Fingerprint = cf.fingerprint
		a.Evidence.Observed = fmt.Sprintf("certificate in %s, row %d: subject %s", file, r.n, cf.subject)
		a.Attributes["subject"] = cf.subject
		a.Attributes["issuer"] = cf.issuer
		a.Attributes["signature_algorithm"] = cf.sigAlg
		a.Attributes["not_after"] = cf.notAfter.Format(time.RFC3339)
		if cf.more > 0 {
			a.Attributes["chain_certificates_ignored"] = strconv.Itoa(cf.more)
		}
		if rawAlg != "" && asset.Normalize(rawAlg, bits) != cf.alg {
			a.Attributes["declared_algorithm"] = rawAlg
		}
	}
	for _, t := range strings.FieldsFunc(f["tags"], func(c rune) bool { return c == ',' || c == ';' || c == ' ' }) {
		t = strings.ToLower(t)
		switch t {
		case asset.TagCritical, asset.TagLongLivedData, asset.TagWidelyDependedOn:
			a.AddTag(t, "import file")
		default:
			return a, fmt.Errorf("unknown tag %q (use critical, long-lived-data, widely-depended-on)", short(t))
		}
	}
	a.Finalize()
	return a, nil
}
