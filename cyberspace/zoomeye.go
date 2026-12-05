package cyberspace

import (
	"context"
	"net/http"
)

const zoomeyeDefaultBase = "https://api.zoomeye.ai"

type zoomeyeClient struct{ *baseProvider }

func newZoomEye(cfg Config) (Client, error) {
	b, err := newBase(ProviderZoomEye, cfg)
	if err != nil {
		return nil, err
	}
	return &zoomeyeClient{b}, nil
}

func (c *zoomeyeClient) Search(ctx context.Context, req SearchRequest) (ProviderResponse, error) {
	if err := c.requireKey(); err != nil {
		return ProviderResponse{}, err
	}
	req = req.Normalized()
	body := map[string]any{
		"qbase64":  b64Query(req.Query),
		"page":     req.Page,
		"pagesize": req.PageSize,
	}
	var raw struct {
		Code    int              `json:"code"`
		Message string           `json:"message"`
		Total   int64            `json:"total"`
		Data    []map[string]any `json:"data"`
	}
	headers := map[string]string{"API-KEY": c.cfg.APIKey}
	if err := doJSONWithSecrets(ctx, c.client, http.MethodPost, c.endpoint(zoomeyeDefaultBase, "/v2/search"), headers, body, &raw, []string{c.cfg.APIKey}); err != nil {
		return ProviderResponse{}, providerErr(c.name, err)
	}
	// ZoomEye v2 uses 60000 for success in current API responses; older gateways
	// and fixtures may still return 0/200.
	if raw.Code != 0 && raw.Code != 200 && raw.Code != 60000 {
		kind := "bad_request"
		if raw.Code == 401 || raw.Code == 403 {
			kind = "auth"
		}
		return ProviderResponse{}, providerError(c.name, kind, "ZoomEye code=%d: %s", raw.Code, sanitizeProviderMessage(raw.Message, c.cfg))
	}
	resp := ProviderResponse{Total: raw.Total, Page: req.Page, PageSize: req.PageSize}
	resp.HasMore = raw.Total > int64(req.Page*req.PageSize)
	for _, m := range raw.Data {
		r := Result{
			ProviderID:    stringAt(m, "id"),
			Host:          stringAt(m, "hostname", "domain", "site", "ip"),
			Domain:        stringAt(m, "hostname", "domain", "site"),
			IP:            stringAt(m, "ip"),
			Port:          intAt(m, "port"),
			Protocol:      stringAt(m, "protocol", "transport"),
			URL:           stringAt(m, "url"),
			Title:         stringAt(m, "title", "http.title"),
			Technologies:  stringsAt(m, "app", "component", "server", "http.server"),
			StatusCode:    intAt(m, "status_code", "http.status_code"),
			ContentLength: int64At(m, "content_length", "http.content_length"),
			Country:       stringAt(m, "country.name", "country"),
			Region:        stringAt(m, "province", "region"),
			City:          stringAt(m, "city"),
			ICP:           stringAt(m, "icp"),
			UpdatedAt:     stringAt(m, "update_time", "updated_at"),
			Raw:           safeRaw(m),
		}
		r.Finalize(c.name)
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func (c *zoomeyeClient) Test(ctx context.Context) (string, error) {
	return testSearch(ctx, c)
}
