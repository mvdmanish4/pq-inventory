package dashboard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mvdmanish4/pq-inventory/internal/asset"
	"github.com/mvdmanish4/pq-inventory/internal/connector"
	"github.com/mvdmanish4/pq-inventory/internal/packages"
	"github.com/mvdmanish4/pq-inventory/internal/policy"
	"github.com/mvdmanish4/pq-inventory/internal/report"
)

// ---- redaction: the last line of defence before anything is rendered ----

var secretValue = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`"private_key"\s*:\s*"[^"]*"`),
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{30,}\b`),
	regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-.]{20,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_\-.=]{16,}`),
}

var secretKey = regexp.MustCompile(`(?i)(secret|password|passwd|private[_-]?key|api[_-]?key|token|credential)s?$`)

const redacted = "[REDACTED]"

func redact(s string) string {
	for _, re := range secretValue {
		s = re.ReplaceAllString(s, redacted)
	}
	return s
}

// redactKV hides the value when the key name says it is a secret.
func redactKV(k, v string) string {
	if secretKey.MatchString(k) && v != "" {
		return redacted
	}
	return redact(v)
}

// sanitize returns a copy of the report with every free-text field redacted.
// The backend's report is never modified.
func sanitize(r *report.Report) *report.Report {
	if r == nil {
		return nil
	}
	out := *r
	out.Inputs = map[string]string{}
	for k, v := range r.Inputs {
		out.Inputs[k] = redactKV(k, v)
	}
	out.Findings = make([]policy.Finding, len(r.Findings))
	for i, f := range r.Findings {
		f.Asset = sanitizeAsset(f.Asset)
		out.Findings[i] = f
	}
	out.Notes = append(out.Notes[:0:0], r.Notes...)
	for i := range out.Notes {
		out.Notes[i].Detail = redact(out.Notes[i].Detail)
	}
	out.TLS = append(out.TLS[:0:0], r.TLS...)
	for i := range out.TLS {
		t := &out.TLS[i]
		t.Endpoint, t.Policy, t.VerdictText, t.Validate = redact(t.Endpoint), redact(t.Policy), redact(t.VerdictText), redact(t.Validate)
		steps := make([]string, len(t.Steps))
		for j, s := range t.Steps {
			steps[j] = redact(s)
		}
		t.Steps = steps
	}
	return &out
}

func sanitizeAsset(a asset.CryptoAsset) asset.CryptoAsset {
	a.Location = redact(a.Location)
	a.Evidence.Observed = redact(a.Evidence.Observed)
	a.Product = redact(a.Product)
	a.Path = redact(a.Path)
	if a.Attributes != nil {
		m := make(map[string]string, len(a.Attributes))
		for k, v := range a.Attributes {
			m[k] = redactKV(k, v)
		}
		a.Attributes = m
	}
	if a.TagSources != nil {
		m := make(map[string]string, len(a.TagSources))
		for k, v := range a.TagSources {
			m[k] = redact(v)
		}
		a.TagSources = m
	}
	return a
}

func sanitizeFinding(f policy.Finding) policy.Finding {
	f.Asset = sanitizeAsset(f.Asset)
	for i := range f.Factors {
		f.Factors[i].Source = redact(f.Factors[i].Source)
	}
	return f
}

// ---- vocabulary ----

type opt struct {
	Value, Label string
	Selected     bool
}

var systems = []opt{
	{Value: asset.SystemTLS, Label: "TLS"},
	{Value: asset.SystemIPsec, Label: "IPsec"},
	{Value: asset.SystemSSH, Label: "SSH"},
	{Value: asset.SystemPKI, Label: "PKI"},
	{Value: asset.SystemCodeSigning, Label: "Code signing"},
	{Value: asset.SystemWiFi, Label: "Wi-Fi"},
	{Value: asset.SystemIdentity, Label: "Identity"},
	{Value: asset.SystemLibrary, Label: "Libraries"},
}

var factorDefs = []struct{ Name, Label, Note string }{
	{policy.FactorInternetFacing, "Internet-facing", "reachable from the internet"},
	{policy.FactorLongLivedData, "Long-lived data", "protects data that must stay secret for years"},
	{policy.FactorMissionCritical, "Mission-critical", "the organization cannot run without it"},
	{policy.FactorWidelyDependedOn, "Widely depended on", "many systems trust or call it"},
}

var statusOrder = []policy.Status{policy.StatusLegacy, policy.StatusAtRisk, policy.StatusStopgap, policy.StatusUnknown, policy.StatusPQReady}

func systemLabel(s string) string {
	for _, o := range systems {
		if o.Value == s {
			return o.Label
		}
	}
	if s == "" || s == asset.SystemOther {
		return "Other"
	}
	return s
}

func factorLabel(n string) string {
	for _, f := range factorDefs {
		if f.Name == n {
			return f.Label
		}
	}
	return n
}

func statusLabel(s policy.Status) string { return s.Label() }

// statusOpts lists the status filter. "Replace now or later" is offered
// only when a link (from the overview) already selects it.
func statusOpts(cur string) []opt {
	var o []opt
	if cur == "not-approved" {
		o = append(o, opt{Value: "not-approved", Label: "Replace (now or later)"})
	}
	for _, st := range []policy.Status{policy.StatusLegacy, policy.StatusAtRisk, policy.StatusStopgap, policy.StatusUnknown, policy.StatusPQReady} {
		o = append(o, opt{Value: string(st), Label: statusLabel(st)})
	}
	return o
}

// statusState maps a status onto the design system's state dots.
func statusState(s policy.Status) string {
	switch s {
	case policy.StatusLegacy:
		return "bad"
	case policy.StatusAtRisk:
		return "warn"
	case policy.StatusStopgap:
		return "mid"
	case policy.StatusPQReady:
		return "ok"
	}
	return "off"
}

// Risk is how the dashboard shows a finding's tier. Tiers 3 (stopgap) and
// 4 (unknown) share the Medium level.
var risks = []struct{ Value, Label, Note, Sev string }{
	{"critical", "Critical", "must change, and exposed to the internet or business-critical", "critical"},
	{"high", "High", "must change, lower urgency", "high"},
	{"medium", "Medium", "stopgap or no rule: allowed for now, or manual review", "medium"},
	{"ready", "Post-quantum ready", "already safe, nothing to do", "ok"},
}

// ruleTitles maps rule IDs to titles across the built-in profiles, the
// default profile winning where IDs repeat.
var ruleTitles = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	names := append([]string{policy.DefaultProfile}, policy.BuiltinNames()...)
	for _, n := range names {
		if p, err := policy.Load(n); err == nil {
			for _, r := range p.Rules {
				if _, ok := out[r.ID]; !ok && r.Title != "" {
					out[r.ID] = r.Title
				}
			}
		}
	}
	return out
})

// fixedBy says whether the owner can change the cryptography themselves or
// a provider controls it: TLS terminated by a managed platform, Google-managed
// certificates, and certificate authorities' intermediate and root
// certificates.
func fixedBy(a asset.CryptoAsset) (string, string) {
	if p := a.Attributes["tls_managed_by"]; p != "" {
		return "provider", p
	}
	// Google picks the key type of a managed certificate; the same match as
	// the gcp-managed-certificate recipe, whose action is cannot-fix-yet.
	if a.Usage == asset.UsageCertificate && a.Source == asset.SourceGCP && a.Attributes["type"] == "MANAGED" {
		return "provider", "Google Cloud"
	}
	if a.Usage == asset.UsageCertificate && a.Source == asset.SourceExternal {
		switch a.Attributes["chain_position"] {
		case "intermediate", "root":
			return "provider", "Certificate authority"
		}
	}
	return "you", ""
}

func riskOf(t int) string {
	switch t {
	case 1:
		return "critical"
	case 2:
		return "high"
	case 3, 4:
		return "medium"
	}
	return "ready"
}

func tierName(t int) string {
	r := riskOf(t)
	for _, x := range risks {
		if x.Value == r {
			return x.Label
		}
	}
	return r
}

// tierSev maps a tier onto the severity badge (colour and bars).
func tierSev(t int) string {
	switch t {
	case 1:
		return "critical"
	case 2:
		return "high"
	case 3:
		return "medium"
	case 4:
		return "medium"
	}
	return "ok"
}

func notApproved(s policy.Status) bool { return s == policy.StatusLegacy || s == policy.StatusAtRisk }

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func fmtTimePtr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return fmtTime(*t)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---- finding view ----

type kv struct{ K, V string }

type refView struct {
	Text string
	URL  string // set only for http(s) links
}

type fixView struct {
	Title, Action string
	Steps         []string
	Refs          []refView
}

type findingView struct {
	ID, URL        string
	Rank, Tier     int
	Risk           string
	FixedBy        string // "you" or "provider"
	Provider       string // who controls the fix when FixedBy is "provider"
	TierName       string
	TierSev        string
	Title          string
	Algorithm      string
	Size           string
	Location       string
	Usage          string
	Source         string
	Exposure       string
	Confidence     string
	System         string
	SystemLabel    string
	Status         string
	StatusLabel    string
	StatusState    string
	Basis          string // "guidance", "inference" or "" (no rule matched)
	ReasonInferred bool   // status rests on guidance, the explanation on inference
	AnyInference   bool
	Severity       string
	Score          int
	Factors        []policy.Factor
	FactorNames    string // space separated, for client-side filters
	Product        string
	Version        string
	Owner          string
	Tags           []string
	Fingerprint    string
	Observed       string
	ObservedAt     string
	PathLine       string
	C              policy.Classification
	Fix            *fixView
	Attrs          []kv
	Text           string // lower-case search text
}

var versionTail = regexp.MustCompile(`^(.*?)[\s_/@-]v?(\d[\w.+~-]*)$`)

// productVersion splits "OpenSSH_9.6p1" or "nginx/1.25.3" into name and
// version. The attribute product_version wins when a collector set it.
func productVersion(a asset.CryptoAsset) (string, string) {
	p := strings.TrimSpace(a.Product)
	if v := a.Attributes["product_version"]; v != "" {
		return p, v
	}
	if m := versionTail.FindStringSubmatch(p); m != nil && m[1] != "" {
		return m[1], m[2]
	}
	return p, ""
}

func isHTTP(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func viewOf(f policy.Finding) findingView {
	f = sanitizeFinding(f)
	a, c := f.Asset, f.Classification
	v := findingView{
		ID: a.ID, URL: "/findings/" + url.PathEscape(a.ID),
		Rank: f.Rank, Tier: f.Tier, Risk: riskOf(f.Tier), TierName: tierName(f.Tier), TierSev: tierSev(f.Tier),
		Algorithm: packages.Label(a.Algorithm), Location: a.Location, Usage: string(a.Usage), Source: string(a.Source),
		Exposure: string(a.Exposure), Confidence: string(a.Confidence),
		System: asset.SystemType(a), Status: string(c.Status), StatusLabel: statusLabel(c.Status), StatusState: statusState(c.Status),
		Basis: string(c.Basis), Severity: string(f.Severity), Score: f.Score, Factors: f.Factors,
		Owner: a.Owner, Tags: a.Tags, Fingerprint: a.Fingerprint, Observed: a.Evidence.Observed,
		ObservedAt: fmtTime(a.Evidence.ObservedAt), C: c,
	}
	v.SystemLabel = systemLabel(v.System)
	v.FixedBy, v.Provider = fixedBy(a)
	if v.C.RuleID != "" && v.C.RuleTitle == "" {
		v.C.RuleTitle = ruleTitles()[v.C.RuleID] // snapshots stored before rules had titles
	}
	v.ReasonInferred = c.Basis == policy.BasisGuidance && c.Rationale != "" && c.RationaleBasis == policy.BasisInference
	v.AnyInference = c.Basis == policy.BasisInference || c.RationaleBasis == policy.BasisInference
	if a.KeyBits > 0 {
		v.Size = fmt.Sprintf("%d bits", a.KeyBits)
	}
	if a.Path != "" {
		v.PathLine = a.Path
		if a.Line > 0 {
			v.PathLine = fmt.Sprintf("%s:%d", a.Path, a.Line)
		}
	}
	v.Product, v.Version = productVersion(a)
	v.Title = packages.Label(a.Algorithm)
	if v.Title == "" {
		v.Title = "Unidentified algorithm"
	}
	if a.Usage != "" {
		v.Title += " used for " + strings.ReplaceAll(string(a.Usage), "-", " ")
	}
	if f.Fix != nil {
		fx := &fixView{Title: f.Fix.Title, Action: f.Fix.Action, Steps: f.Fix.Steps}
		for _, r := range f.Fix.References {
			rv := refView{Text: r}
			if isHTTP(r) {
				rv.URL = r
			}
			fx.Refs = append(fx.Refs, rv)
		}
		v.Fix = fx
		if fx.Title != "" {
			v.Title = fx.Title
		}
	}
	keys := make([]string, 0, len(a.Attributes))
	for k := range a.Attributes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v.Attrs = append(v.Attrs, kv{k, a.Attributes[k]})
	}
	var names []string
	for _, fc := range f.Factors {
		names = append(names, fc.Name)
	}
	v.FactorNames = strings.Join(names, " ")
	v.Text = strings.ToLower(strings.Join([]string{v.Title, a.Algorithm, a.Location, a.Product, a.Owner, a.Fingerprint, v.SystemLabel, a.Path, strings.Join(a.Tags, " ")}, " "))
	return v
}

func viewsOf(fs []policy.Finding) []findingView {
	out := make([]findingView, len(fs))
	for i, f := range fs {
		out[i] = viewOf(f)
	}
	return out
}

// ---- filters ----

type filter struct {
	System, Factor, Risk, FixedBy, Status, Source, Exposure, Basis, Rule, Q string
}

func filterFrom(q url.Values) filter {
	g := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	return filter{System: g("system"), Factor: g("factor"), Risk: g("risk"), FixedBy: g("fixed_by"), Rule: g("rule"), Status: g("status"),
		Source: g("source"), Exposure: g("exposure"), Basis: g("basis"), Q: g("q")}
}

func (f filter) active() bool { return f != filter{} }

func (f filter) match(v findingView) bool {
	if f.System != "" && v.System != f.System {
		return false
	}
	if f.Factor != "" && !strings.Contains(" "+v.FactorNames+" ", " "+f.Factor+" ") {
		return false
	}
	if f.Risk != "" && v.Risk != f.Risk {
		return false
	}
	if f.FixedBy != "" && v.FixedBy != f.FixedBy {
		return false
	}
	if f.Rule != "" && v.C.RuleID != f.Rule {
		return false
	}
	switch f.Status {
	case "":
	case "not-approved":
		if !notApproved(policy.Status(v.Status)) {
			return false
		}
	default:
		if v.Status != f.Status {
			return false
		}
	}
	if f.Source != "" && v.Source != f.Source {
		return false
	}
	if f.Exposure != "" && v.Exposure != f.Exposure {
		return false
	}
	switch f.Basis {
	case "guidance":
		if v.Basis != "guidance" {
			return false
		}
	case "inference":
		if !v.AnyInference {
			return false
		}
	}
	if f.Q != "" && !strings.Contains(v.Text, strings.ToLower(f.Q)) {
		return false
	}
	return true
}

type selectView struct {
	Name, Label string
	Options     []opt
}

func sel(name, label, cur string, opts []opt) selectView {
	out := selectView{Name: name, Label: label, Options: []opt{{Value: "", Label: "All", Selected: cur == ""}}}
	for _, o := range opts {
		o.Selected = o.Value == cur
		out.Options = append(out.Options, o)
	}
	return out
}

func selects(f filter, all []findingView) []selectView {
	var factors, levels, sources []opt
	for _, d := range factorDefs {
		factors = append(factors, opt{Value: d.Name, Label: d.Label})
	}
	for _, r := range risks {
		levels = append(levels, opt{Value: r.Value, Label: r.Label})
	}
	seen := map[string]bool{}
	for _, v := range all {
		if v.Source != "" && !seen[v.Source] {
			seen[v.Source] = true
			sources = append(sources, opt{Value: v.Source, Label: v.Source})
		}
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Value < sources[j].Value })
	sys := append([]opt{}, systems...)
	sys = append(sys, opt{Value: asset.SystemOther, Label: "Other"})
	return []selectView{
		sel("system", "System", f.System, sys),
		sel("factor", "Factor", f.Factor, factors),
		sel("risk", "Risk", f.Risk, levels),
		sel("fixed_by", "Who fixes it", f.FixedBy, []opt{{Value: "you", Label: "You"}, {Value: "provider", Label: "Provider"}}),
		sel("status", "What to do", f.Status, statusOpts(f.Status)),
		sel("source", "Source", f.Source, sources),
		sel("exposure", "Exposure", f.Exposure, []opt{{Value: "internet", Label: "Internet"}, {Value: "internal", Label: "Internal"}, {Value: "unknown", Label: "Unknown"}}),
	}
}

// ---- overview ----

type tile struct {
	Label, Note, URL string
	Value            int
	You, Provider    int
	Inferred         int
	Sev              string
}

type seg struct {
	Class string
	X, W  float64
}

type systemCell struct {
	Label, URL, Note string
	Total            int
	Segs             []seg
}

type sparkView struct {
	OK                bool
	Line, Flag        string
	First, Last, Runs int
	FlagLast          int
	From, To          string
}

type overviewView struct {
	Empty        bool
	Verdict      string
	Generated    string
	Profile      report.ProfileInfo
	Applic       string
	Tiers        []tile
	Factors      []tile
	Systems      []systemCell
	Other        int
	Critical     []findingView
	CriticalMore int
	High         []findingView
	HighMore     int
	Spark        sparkView
	Conns        []connView
	NotesCount   int
}

const overviewRows = 8

func buildOverview(r *report.Report, trend []TrendPoint, conns []ConnectionStatus) overviewView {
	o := overviewView{Conns: connViews(conns, nil), Spark: spark(trend)}
	if r == nil {
		o.Empty = true
		return o
	}
	vs := viewsOf(r.Findings)
	o.Verdict, o.Generated, o.Profile, o.Applic, o.NotesCount = r.Verdict(), fmtTime(r.GeneratedAt), r.Profile, r.Applicability, len(r.Notes)

	tierCount := map[int]int{}
	riskYou, riskProv := map[string]int{}, map[string]int{}
	fCount, fInf := map[string]int{}, map[string]int{}
	sysCount := map[string]map[string]int{}
	for _, v := range vs {
		tierCount[v.Tier]++
		if v.FixedBy == "provider" {
			riskProv[v.Risk]++
		} else {
			riskYou[v.Risk]++
		}
		st := policy.Status(v.Status)
		if notApproved(st) {
			for _, fc := range v.Factors {
				fCount[fc.Name]++
				if fc.Inferred {
					fInf[fc.Name]++
				}
			}
		}
		if sysCount[v.System] == nil {
			sysCount[v.System] = map[string]int{}
		}
		sysCount[v.System][v.Risk]++
		switch {
		case v.Tier == 1 && len(o.Critical) < overviewRows:
			o.Critical = append(o.Critical, v)
		case v.Tier == 2 && len(o.High) < overviewRows:
			o.High = append(o.High, v)
		}
	}
	o.CriticalMore, o.HighMore = tierCount[1]-len(o.Critical), tierCount[2]-len(o.High)
	byRisk := map[string]int{}
	for t, n := range tierCount {
		byRisk[riskOf(t)] += n
	}
	for _, r := range risks {
		note := r.Note
		if r.Value == "medium" {
			note = fmt.Sprintf("%d fine for now, %d for manual review", tierCount[3], tierCount[4])
		}
		o.Tiers = append(o.Tiers, tile{Label: r.Label, Note: note, Value: byRisk[r.Value], Sev: r.Sev, URL: "/findings?risk=" + r.Value,
			You: riskYou[r.Value], Provider: riskProv[r.Value]})
	}
	// Priority factors that have findings. Internet-facing always shows; the
	// others appear once labels, topics or pq-inventory.yaml set them.
	for _, d := range factorDefs {
		if d.Name != policy.FactorInternetFacing && fCount[d.Name] == 0 {
			continue
		}
		o.Factors = append(o.Factors, tile{Label: d.Label, Note: d.Note, Value: fCount[d.Name], Inferred: fInf[d.Name],
			URL: "/findings?status=not-approved&factor=" + url.QueryEscape(d.Name)})
	}
	known := map[string]bool{}
	for _, s := range systems {
		known[s.Value] = true
		o.Systems = append(o.Systems, systemCellOf(s.Label, s.Value, sysCount[s.Value]))
	}
	for k, m := range sysCount {
		if !known[k] {
			for _, n := range m {
				o.Other += n
			}
		}
	}
	return o
}

func systemCellOf(label, value string, by map[string]int) systemCell {
	c := systemCell{Label: label, URL: "/findings?system=" + url.QueryEscape(value)}
	for _, n := range by {
		c.Total += n
	}
	if c.Total == 0 {
		c.Note = "none found"
		return c
	}
	var parts []string
	x := 0.0
	for _, r := range risks {
		n := by[r.Value]
		if n == 0 {
			continue
		}
		w := 100 * float64(n) / float64(c.Total)
		c.Segs = append(c.Segs, seg{Class: "r-" + r.Value, X: x, W: w})
		x += w
		parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(r.Label)))
	}
	c.Note = strings.Join(parts, " · ")
	return c
}

// spark draws not-approved and flagged counts over the stored runs.
func spark(tr []TrendPoint) sparkView {
	if len(tr) < 2 {
		return sparkView{Runs: len(tr)}
	}
	bad := make([]int, len(tr))
	flag := make([]int, len(tr))
	max := 1
	for i, p := range tr {
		bad[i] = p.ByStatus[policy.StatusAtRisk] + p.ByStatus[policy.StatusLegacy]
		flag[i] = p.Flagged
		if bad[i] > max {
			max = bad[i]
		}
		if flag[i] > max {
			max = flag[i]
		}
	}
	const w, h, pad = 300.0, 60.0, 4.0
	pts := func(v []int) string {
		var b strings.Builder
		for i, n := range v {
			x := w * float64(i) / float64(len(v)-1)
			y := h - pad - (h-2*pad)*float64(n)/float64(max)
			fmt.Fprintf(&b, "%.1f,%.1f ", x, y)
		}
		return strings.TrimSpace(b.String())
	}
	return sparkView{OK: true, Line: pts(bad), Flag: pts(flag), First: bad[0], Last: bad[len(bad)-1], FlagLast: flag[len(flag)-1],
		Runs: len(tr), From: tr[0].At.UTC().Format("2006-01-02"), To: tr[len(tr)-1].At.UTC().Format("2006-01-02")}
}

// ---- products ----

type productRow struct {
	Product, Version string
	Locations        []string
	More             int
	Count            int
	Algorithms       []string
	Worst            string
	WorstLabel       string
	WorstState       string
	URL              string
}

var statusRank = map[policy.Status]int{policy.StatusLegacy: 0, policy.StatusAtRisk: 1, policy.StatusUnknown: 2, policy.StatusStopgap: 3, policy.StatusPQReady: 4}

func buildProducts(vs []findingView) (rows []productRow, without int) {
	type agg struct {
		row   productRow
		locs  map[string]bool
		algs  map[string]bool
		vers  map[string]bool
		worst policy.Status
	}
	m := map[string]*agg{}
	var order []string
	for _, v := range vs {
		if v.Product == "" {
			without++
			continue
		}
		// One row per artifact: names differing only in case, and
		// different versions of the same artifact, share a row.
		k := strings.ToLower(v.Product)
		a := m[k]
		if a == nil {
			a = &agg{row: productRow{Product: v.Product, URL: "/findings?q=" + url.QueryEscape(v.Product)}, locs: map[string]bool{}, algs: map[string]bool{}, vers: map[string]bool{}, worst: policy.StatusPQReady}
			m[k] = a
			order = append(order, k)
		}
		a.row.Count++
		if v.Version != "" {
			a.vers[v.Version] = true
		}
		if !a.locs[v.Location] {
			a.locs[v.Location] = true
			if len(a.row.Locations) < 3 {
				a.row.Locations = append(a.row.Locations, v.Location)
			} else {
				a.row.More++
			}
		}
		if v.Algorithm != "" && !a.algs[v.Algorithm] {
			a.algs[v.Algorithm] = true
			a.row.Algorithms = append(a.row.Algorithms, v.Algorithm)
		}
		if statusRank[policy.Status(v.Status)] < statusRank[a.worst] {
			a.worst = policy.Status(v.Status)
		}
	}
	for _, k := range order {
		a := m[k]
		sort.Strings(a.row.Algorithms)
		var vers []string
		for ver := range a.vers {
			vers = append(vers, ver)
		}
		sort.Strings(vers)
		a.row.Version = strings.Join(vers, ", ")
		a.row.Worst, a.row.WorstLabel, a.row.WorstState = string(a.worst), statusLabel(a.worst), statusState(a.worst)
		rows = append(rows, a.row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := statusRank[policy.Status(rows[i].Worst)], statusRank[policy.Status(rows[j].Worst)]
		if ri != rj {
			return ri < rj
		}
		if rows[i].Product != rows[j].Product {
			return strings.ToLower(rows[i].Product) < strings.ToLower(rows[j].Product)
		}
		return rows[i].Version < rows[j].Version
	})
	return rows, without
}

// ---- changes ----

type changeView struct {
	At, Kind, KindLabel, State string
	F                          findingView
	Linked                     bool
	Diff                       []string
}

func buildChanges(cs []Change, current map[string]bool) (out []changeView, counts map[string]int) {
	counts = map[string]int{}
	for _, c := range cs {
		v := changeView{At: fmtTime(c.At), Kind: c.Kind, F: viewOf(c.Finding)}
		switch c.Kind {
		case "new":
			v.KindLabel, v.State = "New", "open"
		case "gone":
			v.KindLabel, v.State = "Gone", "off"
		default:
			v.Kind, v.KindLabel, v.State = "changed", "Changed", "pending"
		}
		v.Linked = v.Kind != "gone" && current[c.Finding.Asset.ID]
		if c.Before != nil {
			b := viewOf(*c.Before)
			add := func(what, from, to string) {
				if from != to {
					v.Diff = append(v.Diff, fmt.Sprintf("%s: %s → %s", what, orDash(from), orDash(to)))
				}
			}
			add("quantum safety", b.StatusLabel, v.F.StatusLabel)
			add("risk", b.TierName, v.F.TierName)
			add("algorithm", b.Algorithm, v.F.Algorithm)
			add("size", b.Size, v.F.Size)
			add("exposure", b.Exposure, v.F.Exposure)
			add("product", strings.TrimSpace(b.Product+" "+b.Version), strings.TrimSpace(v.F.Product+" "+v.F.Version))
			add("factors", b.FactorNames, v.F.FactorNames)
		}
		counts[v.Kind]++
		out = append(out, v)
	}
	return out, counts
}

func orDash(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ---- connections ----

type connView struct {
	ID, Kind, Name     string
	State, StateText   string
	LastRun, NextRun   string
	LastError          string
	Assets, Notes      int
	Running            bool
	Config             []kv
	Problems           []problemView
	Checked            bool
	CheckPath, ScanURL string
	DisconnectPath     string
	EditPath           string
	Edit               []editField // the kind's fields, prefilled; none when the kind has no form
}

// editField is one input of a connection's edit form. Secret fields are
// never prefilled: left empty they keep the stored secret. Locked fields
// are shown, not sent, so they stay as they are: a value a setup flow tied
// the connection to (Field.LockedBy), or one that would be redacted.
type editField struct {
	connector.Field
	ID, Value string
	Locked    bool
	Note      string // why a locked field cannot be edited
}

type problemView struct{ Detail, Fix string }

func editFields(c ConnectionStatus, guides []connector.SetupGuide) []editField {
	var out []editField
	for _, g := range guides {
		if g.Kind != c.Kind {
			continue
		}
		for _, f := range g.Fields {
			e := editField{Field: f, ID: "e-" + c.ID + "-" + f.Name}
			v := c.Config[f.Name]
			switch {
			case f.LockedBy != "" && c.Config[f.LockedBy] != "":
				e.Locked, e.Note = true, f.LockedNote
				if !f.Secret && redactKV(f.Name, v) == v {
					e.Value = v
				}
			case f.Secret:
			case redactKV(f.Name, v) == v:
				e.Value = v
			default:
				e.Locked, e.Note = true, "Hidden here because it looks like a secret; it stays as it is."
			}
			out = append(out, e)
		}
	}
	return out
}

func connViews(cs []ConnectionStatus, guides []connector.SetupGuide) []connView {
	out := make([]connView, 0, len(cs))
	for _, c := range cs {
		base := "/connections/" + url.PathEscape(c.ID)
		v := connView{ID: c.ID, Kind: c.Kind, Name: c.Name, LastRun: fmtTimePtr(c.LastRunAt), NextRun: fmtTimePtr(c.NextRunAt),
			LastError: redact(c.LastError), Assets: c.Assets, Notes: c.Notes, Running: c.Running,
			CheckPath: base + "/check", ScanURL: base + "/scan", DisconnectPath: base + "/disconnect",
			EditPath: base + "/edit", Edit: editFields(c, guides)}
		if v.Name == "" {
			v.Name = c.Kind
		}
		switch {
		case c.Running:
			v.State, v.StateText = "run", "Scanning"
		case c.LastRunAt == nil:
			v.State, v.StateText = "off", "Never run"
		case c.LastRunOK:
			v.State, v.StateText = "ok", "Last run OK"
		default:
			v.State, v.StateText = "bad", "Last run failed"
		}
		keys := make([]string, 0, len(c.Config))
		for k := range c.Config {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if c.Config[k] != "" {
				v.Config = append(v.Config, kv{k, redactKV(k, c.Config[k])})
			}
		}
		out = append(out, v)
	}
	return out
}

// ---- TLS 1.3 readiness (NSA PP-26-4956 action 2) ----

type tlsRow struct {
	N int
	report.TLSEndpoint
	State, VerdictLabel   string
	V13State, V13Text     string
	V12State, V12Text     string
	LegacyState, LegacyTx string
	PQState               string
	FindingURLs           []kv
}

type tlsView struct {
	Rows       []tlsRow
	Mitigation []tlsRow
	Total      int
	TLS13      int
	PQ         int
	PQPartial  int
	Weak       int
	Legacy     int
	Plan       int
	AllTLS13   bool
}

func buildTLS(r *report.Report) tlsView {
	var t tlsView
	if r == nil {
		return t
	}
	have := map[string]bool{}
	for _, f := range r.Findings {
		have[f.Asset.ID] = true
	}
	for i, e := range r.TLS {
		row := tlsRow{N: i + 1, TLSEndpoint: e}
		switch e.Verdict {
		case report.VerdictReady:
			row.State, row.VerdictLabel = "ok", "Ready"
		case report.VerdictUpgrade:
			row.State, row.VerdictLabel = "warn", "Upgrade"
		case report.VerdictTLS12CNSA:
			row.State, row.VerdictLabel = "mid", "TLS 1.2 per CNSA 1.0"
		case report.VerdictMitigationPlan:
			row.State, row.VerdictLabel = "bad", "Mitigation plan"
		default:
			row.State, row.VerdictLabel = "off", orDash(e.Verdict)
		}
		row.V13State, row.V13Text = "bad", "No"
		if e.TLS13 {
			row.V13State, row.V13Text = "ok", "Yes"
			t.TLS13++
		}
		switch {
		case !e.TLS12:
			row.V12State, row.V12Text = "off", "Off"
		case e.CNSA1TLS12 != nil && *e.CNSA1TLS12:
			row.V12State, row.V12Text = "ok", "On: CNSA 1.0 suites"
		case e.CNSA1TLS12 != nil:
			row.V12State, row.V12Text = "warn", "On: non-CNSA suites"
		default:
			row.V12State, row.V12Text = "pending", "On: suites not measured"
		}
		row.LegacyState, row.LegacyTx = "ok", "Off"
		if e.Legacy {
			row.LegacyState, row.LegacyTx = "bad", "Accepted"
			t.Legacy++
		}
		switch e.PQ {
		case "negotiated":
			row.PQState = "ok"
			t.PQ++
		case "no", "":
			row.PQState = "bad"
		default:
			row.PQState = "warn"
			t.PQPartial++
		}
		if len(e.WeakGroups) > 0 {
			t.Weak++
		}
		for _, id := range e.Findings {
			if have[id] {
				row.FindingURLs = append(row.FindingURLs, kv{id, "/findings/" + url.PathEscape(id)})
			}
		}
		if e.Verdict == report.VerdictMitigationPlan {
			t.Plan++
			t.Mitigation = append(t.Mitigation, row)
		}
		t.Rows = append(t.Rows, row)
	}
	t.Total = len(t.Rows)
	t.AllTLS13 = t.Total > 0 && t.TLS13 == t.Total
	return t
}

// ---- policies ----

type ruleView struct {
	ID, Title, Matches              string
	StatusLabel, StatusState, Basis string
	Source, Note                    string
	Rationale, RationaleBasis       string
	RationaleSource                 string
	Count                           int
}

type policiesView struct {
	Name, Title, Description string
	BasedOn, BasedOnURL      string
	Version                  int
	Rules                    []ruleView
	Others                   []policy.Profile
	Unmatched                int
}

func describeMatch(m policy.Match) string {
	var parts []string
	if len(m.Algorithm) > 0 {
		algs := make([]string, len(m.Algorithm))
		for i, a := range m.Algorithm {
			algs[i] = packages.Label(a)
		}
		parts = append(parts, strings.Join(algs, ", "))
	}
	if len(m.Family) > 0 {
		parts = append(parts, "any "+strings.Join(m.Family, " or ")+" algorithm")
	}
	switch {
	case m.MinBits > 0 && m.MaxBits > 0:
		parts = append(parts, fmt.Sprintf("%d to %d bits", m.MinBits, m.MaxBits))
	case m.MinBits > 0:
		parts = append(parts, fmt.Sprintf("%d bits or more", m.MinBits))
	case m.MaxBits > 0:
		parts = append(parts, fmt.Sprintf("up to %d bits", m.MaxBits))
	}
	if len(m.Usage) > 0 {
		parts = append(parts, "used for "+strings.ReplaceAll(strings.Join(m.Usage, ", "), "-", " "))
	}
	if len(parts) == 0 {
		return "anything"
	}
	return strings.Join(parts, "; ")
}

func buildPolicies(p *policy.Profile, r *report.Report) policiesView {
	v := policiesView{Name: p.Name, Title: p.Title, Description: p.Description, BasedOn: p.BasedOn, BasedOnURL: p.BasedOnURL, Version: p.Version}
	count := map[string]int{}
	if r != nil {
		for _, f := range r.Findings {
			if f.Classification.RuleID == "" {
				v.Unmatched++
			}
			count[f.Classification.RuleID]++
		}
	}
	for _, ru := range p.Rules {
		v.Rules = append(v.Rules, ruleView{ID: ru.ID, Title: ru.Title, Matches: describeMatch(ru.Match),
			StatusLabel: statusLabel(ru.Status), StatusState: statusState(ru.Status), Basis: string(ru.Basis),
			Source: ru.Source, Note: strings.TrimSpace(ru.Note), Rationale: strings.TrimSpace(ru.Rationale),
			RationaleBasis: string(ru.RationaleBasis), RationaleSource: ru.RationaleSource, Count: count[ru.ID]})
	}
	for _, n := range policy.BuiltinNames() {
		if n == p.Name {
			continue
		}
		if o, err := policy.Load(n); err == nil {
			o.Rules = nil
			v.Others = append(v.Others, *o)
		}
	}
	return v
}
