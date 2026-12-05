package cyberspace

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

const shodanDefaultBase = "https://api.shodan.io"

type shodanClient struct{ *baseProvider }

func newShodan(cfg Config) (Client, error) {
	b, err := newBase(ProviderShodan, cfg)
	if err != nil {
		return nil, err
	}
	return &shodanClient{b}, nil
}

func (c *shodanClient) Search(ctx context.Context, req SearchRequest) (ProviderResponse, error) {
	if err := c.requireKey(); err != nil {
		return ProviderResponse{}, err
	}
	req = req.Normalized()
	// Shodan pages are fixed at 100 matches. A requested offset/size can straddle
	// two vendor pages (e.g. page=4,size=30 starts at 90), so fetch every page
	// intersecting the requested window and assemble a continuous result set.
	start := (req.Page - 1) * req.PageSize
	end := start + req.PageSize
	firstVendorPage := start/100 + 1
	lastVendorPage := (end-1)/100 + 1
	matches := make([]map[string]any, 0, req.PageSize)
	var total int64
	for vendorPage := firstVendorPage; vendorPage <= lastVendorPage; vendorPage++ {
		u, _ := url.Parse(c.endpoint(shodanDefaultBase, "/shodan/host/search"))
		q := u.Query()
		q.Set("key", c.cfg.APIKey)
		q.Set("query", req.Query)
		q.Set("page", strconv.Itoa(vendorPage))
		u.RawQuery = q.Encode()
		var raw struct {
			Total   int64            `json:"total"`
			Matches []map[string]any `json:"matches"`
			Error   string           `json:"error"`
		}
		if err := doJSONWithSecrets(ctx, c.client, http.MethodGet, u.String(), nil, nil, &raw, []string{c.cfg.APIKey}); err != nil {
			return ProviderResponse{}, providerErr(c.name, err)
		}
		if raw.Error != "" {
			return ProviderResponse{}, providerError(c.name, "bad_request", "%s", sanitizeProviderMessage(raw.Error, c.cfg))
		}
		total = raw.Total
		pageStart := (vendorPage - 1) * 100
		from := max(start-pageStart, 0)
		to := min(end-pageStart, len(raw.Matches))
		if from < to {
			matches = append(matches, raw.Matches[from:to]...)
		}
		if len(raw.Matches) < 100 || int64(vendorPage*100) >= total {
			break
		}
	}
	resp := ProviderResponse{Total: total, Page: req.Page, PageSize: req.PageSize}
	resp.HasMore = total > int64(req.Page*req.PageSize)
	for _, m := range matches {
		httpSvc := asMap(m["http"])
		location := asMap(m["location"])
		hostnames := stringsAt(m, "hostnames", "domains")
		host := stringAt(m, "ip_str")
		if len(hostnames) > 0 {
			host = hostnames[0]
		}
		r := Result{
			ProviderID:    stringAt(m, "ip_str") + ":" + strconv.Itoa(intAt(m, "port")),
			Host:          host,
			Domain:        firstNonEmpty(hostnames),
			IP:            stringAt(m, "ip_str"),
			Port:          intAt(m, "port"),
			Protocol:      stringAt(m, "transport"),
			Title:         stringAt(httpSvc, "title"),
			Technologies:  stringsAt(m, "product", "http.server"),
			StatusCode:    intAt(httpSvc, "status"),
			ContentLength: int64At(httpSvc, "content_length"),
			Country:       stringAt(location, "country_name"),
			Region:        stringAt(location, "region_code"),
			City:          stringAt(location, "city"),
			UpdatedAt:     stringAt(m, "timestamp"),
			Raw:           safeRaw(m),
		}
		r.Finalize(c.name)
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func firstNonEmpty(values []string) string {
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func (c *shodanClient) Test(ctx context.Context) (string, error) {
	return testSearch(ctx, c)
}
