package cyberspace

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const fofaDefaultBase = "https://fofa.info"

type fofaClient struct{ *baseProvider }

func newFOFA(cfg Config) (Client, error) {
	b, err := newBase(ProviderFOFA, cfg)
	if err != nil {
		return nil, err
	}
	return &fofaClient{b}, nil
}

var fofaFields = "host,ip,port,protocol,title,server,domain,icp,status_code,content_length,country_name,region_name,city_name,lastupdatetime"

func (c *fofaClient) Search(ctx context.Context, req SearchRequest) (ProviderResponse, error) {
	if err := c.requireKey(); err != nil {
		return ProviderResponse{}, err
	}
	req = req.Normalized()
	if err := req.Validate(); err != nil {
		return ProviderResponse{}, providerError(c.name, "bad_request", "%s", err.Error())
	}
	u, _ := url.Parse(c.endpoint(fofaDefaultBase, "/api/v1/search/all"))
	q := u.Query()
	q.Set("key", c.cfg.APIKey)
	if c.cfg.Email != "" {
		q.Set("email", c.cfg.Email)
	}
	q.Set("qbase64", b64Query(req.Query))
	q.Set("page", strconv.Itoa(req.Page))
	q.Set("size", strconv.Itoa(req.PageSize))
	q.Set("fields", fofaFields)
	q.Set("full", "false")
	u.RawQuery = q.Encode()
	var raw struct {
		Error    bool    `json:"error"`
		ErrMsg   string  `json:"errmsg"`
		Size     int64   `json:"size"`
		Page     int     `json:"page"`
		Results  [][]any `json:"results"`
		Mode     string  `json:"mode"`
		Consumed int     `json:"consumed_fpoint"`
	}
	if err := doJSONWithSecrets(ctx, c.client, http.MethodGet, u.String(), nil, nil, &raw, []string{c.cfg.APIKey, c.cfg.Email}); err != nil {
		return ProviderResponse{}, providerErr(c.name, err)
	}
	if raw.Error {
		kind := "bad_request"
		msg := raw.ErrMsg
		low := strings.ToLower(msg)
		if strings.Contains(low, "401") || strings.Contains(low, "auth") || strings.Contains(msg, "账号") {
			kind = "auth"
		}
		if strings.Contains(msg, "频率") || strings.Contains(low, "429") || strings.Contains(msg, "F点") || strings.Contains(msg, "上限") {
			kind = "rate_limit"
		}
		return ProviderResponse{}, providerError(c.name, kind, "%s", sanitizeProviderMessage(msg, c.cfg))
	}
	fields := strings.Split(fofaFields, ",")
	resp := ProviderResponse{Total: raw.Size, Page: req.Page, PageSize: req.PageSize}
	if raw.Size > int64(req.Page*req.PageSize) {
		resp.HasMore = true
	}
	if raw.Consumed > 0 {
		resp.Quota = fmt.Sprintf("本次消耗 %d F点", raw.Consumed)
	}
	for _, row := range raw.Results {
		m := map[string]any{}
		for i, field := range fields {
			if i < len(row) {
				m[field] = row[i]
			}
		}
		r := Result{
			ProviderID:    stringAt(m, "host"),
			Host:          stringAt(m, "host", "domain"),
			Domain:        stringAt(m, "domain", "host"),
			IP:            stringAt(m, "ip"),
			Port:          intAt(m, "port"),
			Protocol:      stringAt(m, "protocol"),
			Title:         stringAt(m, "title"),
			Technologies:  stringsAt(m, "server"),
			StatusCode:    intAt(m, "status_code"),
			ContentLength: int64At(m, "content_length"),
			Country:       stringAt(m, "country_name"),
			Region:        stringAt(m, "region_name"),
			City:          stringAt(m, "city_name"),
			ICP:           stringAt(m, "icp"),
			UpdatedAt:     stringAt(m, "lastupdatetime"),
			Raw:           safeRaw(m),
		}
		r.Finalize(c.name)
		resp.Results = append(resp.Results, r)
	}
	return resp, nil
}

func (c *fofaClient) Test(ctx context.Context) (string, error) {
	return testSearch(ctx, c)
}
