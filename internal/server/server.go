// Package server implements the read-only catalog HTTP server: JSON endpoints
// for stats, entries and one entry, plus a single embedded offline HTML page
// with server-side search. It never mutates the catalog and serves no external
// resources (no CDN, no scripts, no images).
package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

// HTTP server timeouts and limits used by NewHTTPServer.
const (
	ReadHeaderTimeout = 5 * time.Second
	ReadTimeout       = 10 * time.Second
	WriteTimeout      = 30 * time.Second
	IdleTimeout       = 60 * time.Second
	MaxHeaderBytes    = 1 << 20
)

// MaxLimit is the largest page size accepted by /api/entries.
const MaxLimit = 10000

const contentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Handler is the read-only catalog HTTP handler.
type Handler struct {
	cat     *catalog.Catalog
	version string
	token   string
	now     func() time.Time
}

// NewHandler returns a read-only HTTP handler for a snapshot of c. When token
// is non-empty every request must carry "Authorization: Bearer <token>".
func NewHandler(c *catalog.Catalog, version, token string) http.Handler {
	snap := catalog.New()
	if c != nil {
		if b, err := catalog.Marshal(c); err == nil {
			if loaded, lerr := catalog.LoadBytes(b); lerr == nil {
				snap = loaded
			}
		}
	}
	snap.Normalize()
	return &Handler{cat: snap, version: version, token: token, now: time.Now}
}

// NewHTTPServer builds an http.Server with conservative timeouts for addr.
func NewHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		WriteTimeout:      WriteTimeout,
		IdleTimeout:       IdleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
	}
}

func (s *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("Cache-Control", "no-store")

	if !s.authorized(r) {
		h.Set("WWW-Authenticate", `Bearer realm="agent-catalog"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: bearer token required"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "read-only server: only GET and HEAD are allowed"})
		return
	}
	path := r.URL.Path
	switch {
	case path == "/healthz":
		s.handleHealthz(w)
	case path == "/api/stats":
		s.handleStats(w)
	case path == "/api/entries":
		s.handleEntries(w, r)
	case strings.HasPrefix(path, "/api/entries/"):
		s.handleEntry(w, strings.TrimPrefix(path, "/api/entries/"))
	case path == "/" || path == "/index.html":
		s.handleIndex(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (s *Handler) authorized(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	parts := strings.SplitN(strings.TrimSpace(r.Header.Get("Authorization")), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(parts[1])), []byte(s.token)) == 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (s *Handler) handleHealthz(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"service":   "agent-catalog",
		"version":   s.version,
		"schema":    s.cat.Schema,
		"entries":   len(s.cat.Agents) + len(s.cat.MCPServers) + len(s.cat.Skills),
		"read_only": true,
	})
}

func (s *Handler) handleStats(w http.ResponseWriter) {
	sum := s.cat.Summary()
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":      s.cat.Schema,
		"sources":     len(s.cat.Sources),
		"summary":     sum,
		"agents":      len(s.cat.Agents),
		"mcp_servers": len(s.cat.MCPServers),
		"skills":      len(s.cat.Skills),
		"updated_at":  s.cat.UpdatedAt,
		"read_only":   true,
	})
}

type queryEcho struct {
	Kind          string `json:"kind,omitempty"`
	Text          string `json:"text,omitempty"`
	Source        string `json:"source,omitempty"`
	Owner         string `json:"owner,omitempty"`
	Environment   string `json:"environment,omitempty"`
	State         string `json:"state,omitempty"`
	Tag           string `json:"tag,omitempty"`
	Severity      string `json:"severity,omitempty"`
	Exposed       bool   `json:"exposed"`
	Expired       bool   `json:"expired"`
	ExpiresBefore string `json:"expiring_before,omitempty"`
	Limit         int    `json:"limit"`
	Now           string `json:"now,omitempty"`
}

type counts struct {
	Agents     int `json:"agents"`
	MCPServers int `json:"mcp_servers"`
	Skills     int `json:"skills"`
	Total      int `json:"total"`
}

type entriesResponse struct {
	Schema     string              `json:"schema"`
	Query      queryEcho           `json:"query"`
	Counts     counts              `json:"counts"`
	Agents     []catalog.Agent     `json:"agents"`
	MCPServers []catalog.MCPServer `json:"mcp_servers"`
	Skills     []catalog.Skill     `json:"skills"`
}

// parseEntriesQuery builds a catalog.Query from URL query parameters. It
// returns a user-facing error for malformed values.
func parseEntriesQuery(values map[string][]string, defaultNow time.Time) (catalog.Query, queryEcho, error) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if vs, ok := values[k]; ok && len(vs) > 0 && strings.TrimSpace(vs[0]) != "" {
				return strings.TrimSpace(vs[0])
			}
		}
		return ""
	}
	q := catalog.Query{
		Kind:          get("kind"),
		Text:          get("text", "q"),
		Source:        get("source"),
		Owner:         get("owner"),
		Environment:   get("environment"),
		State:         get("state"),
		Tag:           get("tag"),
		Severity:      get("severity"),
		ExpiresBefore: get("expiring_before", "expiring-before"),
		Limit:         1000,
	}
	parseBool := func(name string) (bool, error) {
		v := get(name)
		if v == "" {
			return false, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("invalid %s %q (want true or false)", name, v)
		}
		return b, nil
	}
	var err error
	if q.Exposed, err = parseBool("exposed"); err != nil {
		return q, queryEcho{}, err
	}
	if q.Expired, err = parseBool("expired"); err != nil {
		return q, queryEcho{}, err
	}
	if v := get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxLimit {
			return q, queryEcho{}, fmt.Errorf("invalid limit %q (want 1..%d)", v, MaxLimit)
		}
		q.Limit = n
	}
	if q.ExpiresBefore != "" {
		if err := catalog.ValidateDate(q.ExpiresBefore); err != nil {
			return q, queryEcho{}, fmt.Errorf("invalid expiring_before: %w", err)
		}
	}
	now := defaultNow.UTC()
	if v := get("now"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return q, queryEcho{}, fmt.Errorf("invalid now %q (want RFC3339)", v)
		}
		now = t.UTC()
	}
	if q.Expired || q.ExpiresBefore != "" {
		q.Now = now
	}
	echo := queryEcho{
		Kind: q.Kind, Text: q.Text, Source: q.Source, Owner: q.Owner, Environment: q.Environment,
		State: q.State, Tag: q.Tag, Severity: q.Severity, Exposed: q.Exposed, Expired: q.Expired,
		ExpiresBefore: q.ExpiresBefore, Limit: q.Limit,
	}
	if !q.Now.IsZero() {
		echo.Now = q.Now.Format(time.RFC3339)
	}
	return q, echo, nil
}

func (s *Handler) handleEntries(w http.ResponseWriter, r *http.Request) {
	q, echo, err := parseEntriesQuery(r.URL.Query(), s.now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res := s.cat.Search(q)
	resp := entriesResponse{
		Schema:     s.cat.Schema,
		Query:      echo,
		Agents:     res.Agents,
		MCPServers: res.MCPServers,
		Skills:     res.Skills,
	}
	if resp.Agents == nil {
		resp.Agents = []catalog.Agent{}
	}
	if resp.MCPServers == nil {
		resp.MCPServers = []catalog.MCPServer{}
	}
	if resp.Skills == nil {
		resp.Skills = []catalog.Skill{}
	}
	resp.Counts = counts{
		Agents: len(resp.Agents), MCPServers: len(resp.MCPServers), Skills: len(resp.Skills),
		Total: len(resp.Agents) + len(resp.MCPServers) + len(resp.Skills),
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Handler) handleEntry(w http.ResponseWriter, id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "entry id is required"})
		return
	}
	for _, a := range s.cat.Agents {
		if a.ID == id {
			writeJSON(w, http.StatusOK, a)
			return
		}
	}
	for _, m := range s.cat.MCPServers {
		if m.ID == id {
			writeJSON(w, http.StatusOK, m)
			return
		}
	}
	for _, k := range s.cat.Skills {
		if k.ID == id {
			writeJSON(w, http.StatusOK, k)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "entry not found", "id": id})
}

type pageEntry struct {
	Kind    string
	ID      string
	Name    string
	Owner   string
	Source  string
	Exposed bool
	Expires string
	Status  string
	Details string
}

type pageData struct {
	Version        string
	UpdatedAt      string
	Q              string
	Kind           string
	Owner          string
	Exposed        bool
	Expired        bool
	ExpiringBefore string
	Error          string
	Summary        catalog.Summary
	Total          int
	Entries        []pageEntry
	Now            string
}

func details(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " · ")
}

func (s *Handler) buildPageData(r *http.Request) pageData {
	now := s.now().UTC()
	q, echo, qerr := parseEntriesQuery(r.URL.Query(), now)
	data := pageData{
		Version: s.version, UpdatedAt: s.cat.UpdatedAt,
		Q: echo.Text, Kind: echo.Kind, Owner: echo.Owner, Exposed: echo.Exposed,
		Expired: echo.Expired, ExpiringBefore: echo.ExpiresBefore, Now: now.Format(time.RFC3339),
	}
	data.Summary = s.cat.Summary()
	if qerr != nil {
		data.Error = qerr.Error()
		return data
	}
	res := s.cat.Search(q)
	for _, a := range res.Agents {
		pe := pageEntry{Kind: "agent", ID: a.ID, Name: a.Name, Owner: a.Owner, Source: a.Source, Exposed: a.InternetExposed}
		pe.Expires, pe.Status = expiryFields(a.Attestation, now)
		pe.Details = details(a.Kind, a.Harness, a.URL, fmt.Sprintf("mcp=%d", len(a.MCPServers)), fmt.Sprintf("skills=%d", len(a.Skills)), fmt.Sprintf("findings=%d", len(a.Findings)))
		data.Entries = append(data.Entries, pe)
	}
	for _, m := range res.MCPServers {
		pe := pageEntry{Kind: "mcp", ID: m.ID, Name: m.Name, Owner: m.Owner, Source: m.Source, Exposed: m.InternetExposed}
		pe.Expires, pe.Status = expiryFields(m.Attestation, now)
		pe.Details = details(m.Transport, m.State, m.Auth, m.URL, fmt.Sprintf("tools=%d", len(m.Tools)), fmt.Sprintf("findings=%d", len(m.Findings)))
		data.Entries = append(data.Entries, pe)
	}
	for _, k := range res.Skills {
		owner := k.Owner
		if owner == "" {
			owner = k.AgentName
		}
		pe := pageEntry{Kind: "skill", ID: k.ID, Name: k.Name, Owner: owner, Source: k.Source}
		pe.Expires, pe.Status = expiryFields(k.Attestation, now)
		pe.Details = details(k.Kind, k.AgentName, "tags="+strings.Join(k.Tags, ","))
		data.Entries = append(data.Entries, pe)
	}
	data.Total = len(data.Entries)
	return data
}

func expiryFields(att *catalog.Attestation, now time.Time) (expires, status string) {
	status = catalog.ExpiryStatus(att, now)
	if att != nil {
		expires = att.Expires
	}
	return expires, status
}

func (s *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	data := s.buildPageData(r)
	var buf bytes.Buffer
	if err := pageTemplate.Execute(&buf, data); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "render failed"})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

var pageTemplate = template.Must(template.New("index").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Catalog</title>
<style>
:root { color-scheme: light dark; }
body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 1.5rem; line-height: 1.45; }
main { max-width: 1200px; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; }
h1 small { font-weight: normal; opacity: .65; font-size: .9rem; }
.meta { opacity: .75; font-size: .875rem; }
form { display: flex; flex-wrap: wrap; gap: .75rem 1rem; align-items: end; padding: .9rem; border: 1px solid #8884; border-radius: .5rem; margin: 1rem 0; }
label { display: flex; flex-direction: column; font-size: .8rem; gap: .25rem; }
label.inline { flex-direction: row; align-items: center; gap: .35rem; font-size: .875rem; }
input, select, button { font: inherit; padding: .3rem .45rem; }
button { cursor: pointer; }
.error { color: #b00020; font-weight: 600; }
table { width: 100%; border-collapse: collapse; font-size: .875rem; }
th, td { text-align: left; padding: .45rem .5rem; border-bottom: 1px solid #8884; vertical-align: top; word-break: break-word; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .82rem; }
a { color: inherit; }
</style>
</head>
<body>
<main>
<h1>Agent Catalog <small>v{{.Version}}</small></h1>
<p class="meta">Read-only offline catalog · updated {{if .UpdatedAt}}{{.UpdatedAt}}{{else}}never{{end}} · agents {{.Summary.Agents}} · MCP servers {{.Summary.MCPServers}} · skills {{.Summary.Skills}} · exposed {{.Summary.InternetExposed}} · attested {{.Summary.Attested}} · expired {{.Summary.Expired}} · now {{.Now}}</p>
<form method="get" action="/">
<label>Search <input type="search" name="q" value="{{.Q}}" placeholder="id, name, owner, tool…"></label>
<label>Kind <select name="kind">
<option value="" {{if eq .Kind ""}}selected{{end}}>all</option>
<option value="agent" {{if eq .Kind "agent"}}selected{{end}}>agent</option>
<option value="mcp" {{if eq .Kind "mcp"}}selected{{end}}>mcp</option>
<option value="skill" {{if eq .Kind "skill"}}selected{{end}}>skill</option>
</select></label>
<label>Owner <input type="text" name="owner" value="{{.Owner}}"></label>
<label>Expiring before <input type="date" name="expiring_before" value="{{.ExpiringBefore}}"></label>
<label class="inline"><input type="checkbox" name="exposed" value="true" {{if .Exposed}}checked{{end}}> exposed</label>
<label class="inline"><input type="checkbox" name="expired" value="true" {{if .Expired}}checked{{end}}> expired</label>
<button type="submit">Filter</button>
<a href="/">Reset</a>
</form>
{{if .Error}}<p class="error">Invalid filter: {{.Error}}</p>{{end}}
<p class="meta">{{.Total}} matching entries</p>
<table>
<thead><tr><th>Kind</th><th>ID</th><th>Name</th><th>Owner</th><th>Source</th><th>Exposed</th><th>Attestation</th><th>Details</th></tr></thead>
<tbody>
{{range .Entries}}
<tr>
<td>{{.Kind}}</td>
<td><code><a href="/api/entries/{{.ID}}">{{.ID}}</a></code></td>
<td>{{.Name}}</td>
<td>{{if .Owner}}{{.Owner}}{{else}}-{{end}}</td>
<td>{{if .Source}}{{.Source}}{{else}}-{{end}}</td>
<td>{{if .Exposed}}exposed{{else}}-{{end}}</td>
<td>{{if .Expires}}{{.Expires}} ({{.Status}}){{else}}-{{end}}</td>
<td>{{.Details}}</td>
</tr>
{{else}}
<tr><td colspan="8">No matching entries.</td></tr>
{{end}}
</tbody>
</table>
<p class="meta">Machine-readable API: <a href="/healthz">/healthz</a> · <a href="/api/stats">/api/stats</a> · <a href="/api/entries">/api/entries</a></p>
</main>
</body>
</html>
`))
