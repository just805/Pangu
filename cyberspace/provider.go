package cyberspace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type baseProvider struct {
	name    string
	cfg     Config
	client  *http.Client
	timeout time.Duration
}

func newBase(name string, cfg Config) (*baseProvider, error) {
	client, err := HTTPClient(cfg.Proxy, 20*time.Second)
	if err != nil {
		return nil, providerErr(name, err)
	}
	return &baseProvider{name: name, cfg: cfg, client: client, timeout: 20 * time.Second}, nil
}

func (b *baseProvider) Name() string { return b.name }

func (b *baseProvider) endpoint(defaultBase, path string) string {
	base := strings.TrimRight(strings.TrimSpace(b.cfg.APIBase), "/")
	if base == "" {
		base = defaultBase
	}
	if strings.HasSuffix(base, path) {
		return base
	}
	return base + path
}

func (b *baseProvider) requireKey() error {
	if strings.TrimSpace(b.cfg.APIKey) == "" {
		return providerError(b.name, "auth", "尚未配置 API Key")
	}
	return nil
}

// New constructs one provider. Config.Enabled is checked by the service layer;
// direct callers may construct a disabled provider for tests.
func New(name string, cfg Config) (Client, error) {
	if !ValidProvider(name) {
		return nil, fmt.Errorf("未知数据源: %s", name)
	}
	switch strings.ToLower(name) {
	case ProviderFOFA:
		return newFOFA(cfg)
	case ProviderHunter:
		return newHunter(cfg)
	case ProviderQuake:
		return newQuake(cfg)
	case ProviderZoomEye:
		return newZoomEye(cfg)
	case ProviderShodan:
		return newShodan(cfg)
	default:
		panic("unreachable")
	}
}

func b64Query(q string) string {
	return base64.StdEncoding.EncodeToString([]byte(q))
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func pathValue(m map[string]any, path string) any {
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur, ok = mm[part]
		if !ok {
			return nil
		}
	}
	return cur
}

func stringAt(m map[string]any, paths ...string) string {
	for _, p := range paths {
		v := pathValue(m, p)
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				return s
			}
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		case json.Number:
			return x.String()
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		case []string:
			if len(x) > 0 {
				return x[0]
			}
		}
	}
	return ""
}

func intAt(m map[string]any, paths ...string) int {
	for _, p := range paths {
		v := pathValue(m, p)
		switch x := v.(type) {
		case float64:
			return int(x)
		case int:
			return x
		case int64:
			return int(x)
		case json.Number:
			n, _ := x.Int64()
			return int(n)
		case string:
			n, _ := strconv.Atoi(strings.TrimSpace(x))
			if n != 0 {
				return n
			}
		}
	}
	return 0
}

func int64At(m map[string]any, paths ...string) int64 {
	for _, p := range paths {
		v := pathValue(m, p)
		switch x := v.(type) {
		case float64:
			return int64(x)
		case int:
			return int64(x)
		case int64:
			return x
		case json.Number:
			n, _ := x.Int64()
			return n
		case string:
			n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			if n != 0 {
				return n
			}
		}
	}
	return 0
}

func stringsAt(m map[string]any, paths ...string) []string {
	var out []string
	for _, p := range paths {
		v := pathValue(m, p)
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				out = append(out, s)
			}
		case []any:
			for _, e := range x {
				switch y := e.(type) {
				case string:
					if s := strings.TrimSpace(y); s != "" {
						out = append(out, s)
					}
				case map[string]any:
					for _, key := range []string{"name", "product", "component", "title"} {
						if s := stringAt(y, key); s != "" {
							out = append(out, s)
							break
						}
					}
				}
			}
		case []string:
			out = append(out, x...)
		}
	}
	return compactUnique(out)
}

func rawMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func safeRaw(m map[string]any) map[string]any {
	// Keep the original record for the UI, but bound pathological nested data.
	if len(m) == 0 {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > MaxRawJSONBytes {
		return map[string]any{"_truncated": true, "_note": "原始记录超过 256KB，已省略；统一字段仍保留"}
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func testSearch(ctx context.Context, c Client) (string, error) {
	resp, err := c.Search(ctx, SearchRequest{Query: `domain="example.com"`, Page: 1, PageSize: 1})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("连接成功；返回 %d 条，约 %d 条总量", len(resp.Results), resp.Total), nil
}
