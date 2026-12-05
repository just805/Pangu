package cyberspace

import (
	"context"
	"net/http"
)

const quakeDefaultBase = "https://quake.360.net"

type quakeClient struct{ *baseProvider }

func newQuake(cfg Config) (Client, error) {
	b, err := newBase(ProviderQuake, cfg)
	if err != nil {
		return nil, err
	}
	return &quakeClient{b}, nil
}

func (c *quakeClient) Search(ctx context.Context, req SearchRequest) (ProviderResponse, error) {
	if err := c.requireKey(); err != nil {
		return ProviderResponse{}, err
	}
	req = req.Normalized()
	body := map[string]any{
		"query":        req.Query,
		"start":        (req.Page - 1) * req.PageSize,
		"size":         req.PageSize,
		"latest":       true,
		"ignore_cache": false,
	}
	var raw struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Meta    struct {
			Total int64 `json:"total"`
		} `json:"meta"`
		Data []map[string]any `json:"data"`
	}
	headers := map[string]string{"X-QuakeToken": c.cfg.APIKey}
	if err := doJSONWithSecrets(ctx, c.client, http.MethodPost, c.endpoint(quakeDefaultBase, "/api/v3/search/quake_service"), headers, body, &raw, []string{c.cfg.APIKey}); err != nil {
		return ProviderResponse{}, providerErr(c.name, err)
	}
	if raw.Code != 0 && raw.Code != 200 {
		kind := "bad_request"
		if raw.Code == 401 || raw.Code == 403 {
			kind = "auth"
		}
		return ProviderResponse{}, providerError(c.name, kind, "Quake code=%d: %s", raw.Code, sanitizeProviderMessage(raw.Message, c.cfg))
	}
	resp := ProviderResponse{Total: raw.Meta.Total, Page: req.Page, PageSize: req.PageSize}
	resp.HasMore = raw.Meta.Total > int64(req.Page*req.PageSize)
	for _, m := range raw.Data {
		service := asMap(m["service"])
		httpSvc := asMap(service["http"])
		location := asMap(m["location"])
		components := stringsAt(service, "components", "component")
		if len(components) == 0 {
			components = stringsAt(httpSvc, "server", "title")
		}
		r := Result{
			ProviderID:    stringAt(m, "id"),
			Host:          stringAt(m, "domain", "service.http.host", "ip"),
			Domain:        stringAt(m, "domain", "service.http.host"),
			IP:            stringAt(m, "ip"),
			Port:          intAt(m, "port", "service.port"),
			Protocol:      stringAt(m, "transport", "service.name"),
			URL:           stringAt(m, "service.http.url"),
			Title:         stringAt(m, "service.http.title"),
			Technologies:  components,
			StatusCode:    intAt(m, "service.http.status_code"),
			ContentLength: int64At(m, "service.http.content_length"),
			Country:       stringAt(location, "country_cn", "country_en"),
			Region:        stringAt(location, "province_cn", "province_en"),
			City:          stringAt(location, "city_cn", "city_en"),
			ICP:           stringAt(m, "icp"),
			UpdatedAt:     stringAt(m, "time", "updated_at"),
			Raw:           safeRaw(m),
		}
		if r.URL == "" && r.IP != "" && r.Port > 0 {
			r.URL = stringAt(httpSvc, "url")
		}
		r.Finalize(c.name)
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func (c *quakeClient) Test(ctx context.Context) (string, error) {
	return testSearch(ctx, c)
}
