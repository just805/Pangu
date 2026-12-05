// Package cyberspace provides a provider-neutral client and result model for
// network-space search engines. It deliberately has no database dependency:
// server/agent adapters persist and import the returned records.
package cyberspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	ProviderFOFA     = "fofa"
	ProviderHunter   = "hunter"
	ProviderQuake    = "quake"
	ProviderZoomEye  = "zoomeye"
	ProviderShodan   = "shodan"
	DefaultPageSize  = 20
	MaxPageSize      = 100
	MaxRawJSONBytes  = 256 << 10
	MaxResultRows    = 500
	MaxImportRows    = 200
	DefaultTimeoutMS = 20000
	MaxTimeoutMS     = 60000
)

// Providers is the canonical display/order list. Do not derive order from a map.
var Providers = []string{ProviderFOFA, ProviderHunter, ProviderQuake, ProviderZoomEye, ProviderShodan}

func ValidProvider(name string) bool {
	for _, p := range Providers {
		if strings.EqualFold(strings.TrimSpace(name), p) {
			return true
		}
	}
	return false
}

// Config is the persisted provider configuration. Email is only used by FOFA,
// but keeping it optional for every provider simplifies the settings contract.
type Config struct {
	Enabled bool   `json:"enabled"`
	Email   string `json:"email,omitempty"`
	APIKey  string `json:"api_key,omitempty"`
	APIBase string `json:"api_base,omitempty"`
	Proxy   string `json:"proxy,omitempty"`
}

// SearchRequest is shared by all providers. Page is one-based.
type SearchRequest struct {
	Query    string
	Page     int
	PageSize int
}

func (r SearchRequest) Normalized() SearchRequest {
	r.Query = strings.TrimSpace(r.Query)
	if r.Page < 1 {
		r.Page = 1
	}
	if r.PageSize <= 0 {
		r.PageSize = DefaultPageSize
	}
	if r.PageSize > MaxPageSize {
		r.PageSize = MaxPageSize
	}
	return r
}

func (r SearchRequest) Validate() error {
	r = r.Normalized()
	if r.Query == "" {
		return fmt.Errorf("查询语句不能为空")
	}
	if len([]rune(r.Query)) > 4096 {
		return fmt.Errorf("查询语句过长（最多 4096 字符）")
	}
	return nil
}

// Result is the normalized row shown by the UI and consumed by asset import.
// Identity is source-independent (same host/ip/port/service across providers);
// RowKey additionally includes the provider so rows from different sources in
// one batch remain individually selectable.
type Result struct {
	RowKey        string         `json:"row_key"`
	Identity      string         `json:"identity"`
	Provider      string         `json:"provider"`
	ProviderID    string         `json:"provider_id,omitempty"`
	Host          string         `json:"host,omitempty"`
	Domain        string         `json:"domain,omitempty"`
	RootDomain    string         `json:"root_domain,omitempty"`
	IP            string         `json:"ip,omitempty"`
	Port          int            `json:"port,omitempty"`
	Protocol      string         `json:"protocol,omitempty"`
	URL           string         `json:"url,omitempty"`
	Title         string         `json:"title,omitempty"`
	Technologies  []string       `json:"technologies,omitempty"`
	StatusCode    int            `json:"status_code,omitempty"`
	ContentLength int64          `json:"content_length,omitempty"`
	Country       string         `json:"country,omitempty"`
	Region        string         `json:"region,omitempty"`
	City          string         `json:"city,omitempty"`
	ICP           string         `json:"icp,omitempty"`
	UpdatedAt     string         `json:"updated_at,omitempty"`
	Raw           map[string]any `json:"raw,omitempty"`
}

// ProviderResponse is one page from one source.
type ProviderResponse struct {
	Total    int64    `json:"total"`
	HasMore  bool     `json:"has_more"`
	Quota    string   `json:"quota,omitempty"`
	Page     int      `json:"page"`
	PageSize int      `json:"page_size"`
	Results  []Result `json:"results"`
}

// ProviderError is safe to show in API responses: no request URL or API key.
type ProviderError struct {
	Provider string `json:"provider"`
	Kind     string `json:"kind"` // auth|rate_limit|quota|timeout|network|invalid_response|bad_request|disabled
	Message  string `json:"message"`
}

func (e *ProviderError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func providerError(provider, kind, format string, args ...any) *ProviderError {
	msg := fmt.Sprintf(format, args...)
	msg = strings.TrimSpace(msg)
	if len([]rune(msg)) > 360 {
		msg = string([]rune(msg)[:360]) + "…"
	}
	return &ProviderError{Provider: provider, Kind: kind, Message: msg}
}

// Status is persisted per source in a search batch.
type Status struct {
	Provider  string `json:"provider"`
	OK        bool   `json:"ok"`
	Total     int64  `json:"total,omitempty"`
	HasMore   bool   `json:"has_more,omitempty"`
	Count     int    `json:"count"`
	LatencyMS int64  `json:"latency_ms"`
	Quota     string `json:"quota,omitempty"`
	ErrorKind string `json:"error_kind,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Client is implemented by every provider.
type Client interface {
	Name() string
	Search(ctx context.Context, req SearchRequest) (ProviderResponse, error)
	Test(ctx context.Context) (string, error)
}

// Finalize fills derived fields and stable keys. Raw is retained separately by
// the persistence layer; callers may omit it for Agent output.
func (r *Result) Finalize(provider string) {
	r.Provider = strings.ToLower(strings.TrimSpace(provider))
	r.Host = normalizeHost(r.Host)
	r.Domain = normalizeHost(r.Domain)
	if r.Host == "" {
		r.Host = r.Domain
	}
	if r.Domain == "" && r.Host != "" && net.ParseIP(r.Host) == nil {
		r.Domain = r.Host
	}
	r.IP = strings.TrimSpace(r.IP)
	r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
	if r.URL == "" && r.Host != "" && (r.Protocol == "http" || r.Protocol == "https") {
		host := r.Host
		if r.Port > 0 && !((r.Protocol == "http" && r.Port == 80) || (r.Protocol == "https" && r.Port == 443)) {
			host = net.JoinHostPort(host, strconv.Itoa(r.Port))
		}
		r.URL = r.Protocol + "://" + host
	}
	r.Technologies = compactUnique(r.Technologies)
	identityHost := r.Host
	if identityHost == "" {
		identityHost = r.IP
	}
	identity := strings.ToLower(identityHost)
	if r.Port > 0 {
		identity += "|" + strconv.Itoa(r.Port)
	}
	if r.Protocol != "" {
		identity += "|" + r.Protocol
	}
	if identity == "" && r.URL != "" {
		identity = r.URL
	}
	sum := sha256.Sum256([]byte(identity))
	r.Identity = hex.EncodeToString(sum[:16])
	rowSum := sha256.Sum256([]byte(r.Provider + "|" + identity))
	r.RowKey = hex.EncodeToString(rowSum[:16])
}

func compactUnique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		raw = u.Hostname()
	} else {
		raw = strings.TrimPrefix(raw, "http://")
		raw = strings.TrimPrefix(raw, "https://")
		if i := strings.IndexAny(raw, "/?#"); i >= 0 {
			raw = raw[:i]
		}
		if h, _, err := net.SplitHostPort(raw); err == nil {
			raw = h
		}
	}
	return strings.TrimSuffix(strings.ToLower(raw), ".")
}

// DiffField is one changed comparable field.
type DiffField struct {
	Field string `json:"field"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// Diff is the set difference between two successful same-query snapshots.
type Diff struct {
	Added   []Result        `json:"added"`
	Removed []Result        `json:"removed"`
	Changed []ChangedResult `json:"changed"`
}

type ChangedResult struct {
	Identity string      `json:"identity"`
	Before   Result      `json:"before"`
	After    Result      `json:"after"`
	Fields   []DiffField `json:"fields"`
}

// Compare compares results by source-independent identity. The caller must
// only pass complete, comparable snapshots (same provider/query/page semantics).
func Compare(before, after []Result) Diff {
	oldMap := make(map[string]Result, len(before))
	newMap := make(map[string]Result, len(after))
	for _, r := range before {
		oldMap[r.Identity] = r
	}
	for _, r := range after {
		newMap[r.Identity] = r
	}
	d := Diff{}
	for key, n := range newMap {
		o, ok := oldMap[key]
		if !ok {
			d.Added = append(d.Added, n)
			continue
		}
		fields := changedFields(o, n)
		if len(fields) > 0 {
			d.Changed = append(d.Changed, ChangedResult{Identity: key, Before: o, After: n, Fields: fields})
		}
	}
	for key, o := range oldMap {
		if _, ok := newMap[key]; !ok {
			d.Removed = append(d.Removed, o)
		}
	}
	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].Identity < d.Added[j].Identity })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].Identity < d.Removed[j].Identity })
	sort.Slice(d.Changed, func(i, j int) bool { return d.Changed[i].Identity < d.Changed[j].Identity })
	return d
}

func changedFields(a, b Result) []DiffField {
	checks := []struct {
		field string
		a, b  string
	}{
		{"title", a.Title, b.Title},
		{"status_code", strconv.Itoa(a.StatusCode), strconv.Itoa(b.StatusCode)},
		{"ip", a.IP, b.IP},
		{"port", strconv.Itoa(a.Port), strconv.Itoa(b.Port)},
		{"protocol", a.Protocol, b.Protocol},
		{"technologies", strings.Join(a.Technologies, ","), strings.Join(b.Technologies, ",")},
		{"icp", a.ICP, b.ICP},
	}
	var out []DiffField
	for _, c := range checks {
		if strings.TrimSpace(c.a) != strings.TrimSpace(c.b) {
			out = append(out, DiffField{Field: c.field, From: c.a, To: c.b})
		}
	}
	return out
}
