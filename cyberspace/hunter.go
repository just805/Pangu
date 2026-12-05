package cyberspace

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
)

const hunterDefaultBase = "https://hunter.qianxin.com"

type hunterClient struct{ *baseProvider }

func newHunter(cfg Config) (Client, error) {
	b, err := newBase(ProviderHunter, cfg)
	if err != nil {
		return nil, err
	}
	return &hunterClient{b}, nil
}

func (c *hunterClient) Search(ctx context.Context, req SearchRequest) (ProviderResponse, error) {
	if err := c.requireKey(); err != nil {
		return ProviderResponse{}, err
	}
	req = req.Normalized()
	u, _ := url.Parse(c.endpoint(hunterDefaultBase, "/openApi/search"))
	q := u.Query()
	q.Set("api-key", c.cfg.APIKey)
	q.Set("search", b64Query(req.Query))
	q.Set("page", strconv.Itoa(req.Page))
	q.Set("page_size", strconv.Itoa(req.PageSize))
	q.Set("is_web", "3")
	u.RawQuery = q.Encode()
	var raw struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Total     int64            `json:"total"`
			Arr       []map[string]any `json:"arr"`
			RestQuota any              `json:"rest_quota"`
		} `json:"data"`
	}
	if err := doJSONWithSecrets(ctx, c.client, http.MethodGet, u.String(), nil, nil, &raw, []string{c.cfg.APIKey, c.cfg.Email}); err != nil {
		return ProviderResponse{}, providerErr(c.name, err)
	}
	if raw.Code != 200 && raw.Code != 0 {
		kind := "bad_request"
		if raw.Code == 401 || raw.Code == 403 {
			kind = "auth"
		}
		if raw.Code == 429 || raw.Code == 402 {
			kind = "rate_limit"
		}
		return ProviderResponse{}, providerError(c.name, kind, "Hunter code=%d: %s", raw.Code, sanitizeProviderMessage(raw.Message, c.cfg))
	}
	resp := ProviderResponse{Total: raw.Data.Total, Page: req.Page, PageSize: req.PageSize}
	resp.HasMore = raw.Data.Total > int64(req.Page*req.PageSize)
	if raw.Data.RestQuota != nil {
		resp.Quota = "剩余额度: " + stringAt(map[string]any{"q": raw.Data.RestQuota}, "q")
	}
	for _, m := range raw.Data.Arr {
		r := Result{
			ProviderID:    stringAt(m, "url", "ip", "domain"),
			Host:          stringAt(m, "domain", "url", "ip"),
			Domain:        stringAt(m, "domain"),
			IP:            stringAt(m, "ip"),
			Port:          intAt(m, "port"),
			Protocol:      stringAt(m, "protocol", "scheme"),
			URL:           stringAt(m, "url"),
			Title:         stringAt(m, "web_title", "title"),
			Technologies:  stringsAt(m, "component", "components", "os"),
			StatusCode:    intAt(m, "status_code"),
			ContentLength: int64At(m, "content_length"),
			Country:       stringAt(m, "country", "country_name"),
			Region:        stringAt(m, "province", "region"),
			City:          stringAt(m, "city"),
			ICP:           stringAt(m, "icp", "icp_number"),
			UpdatedAt:     stringAt(m, "updated_at", "last_update_time"),
			Raw:           safeRaw(m),
		}
		r.Finalize(c.name)
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func (c *hunterClient) Test(ctx context.Context) (string, error) {
	return testSearch(ctx, c)
}
