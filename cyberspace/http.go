package cyberspace

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/just805/pangu/netguard"
)

const maxResponseBytes = 8 << 20

// HTTPClient builds a guarded client per provider configuration. API bases are
// administrator-configurable for gateways, so redirects and DNS rebinding must
// still pass the dial guard.
func HTTPClient(proxy string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 20 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: netguard.BlockLinkLocalDial}
	transport.DialContext = dialer.DialContext
	if p := strings.TrimSpace(proxy); p != "" {
		u, err := url.Parse(p)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
			return nil, fmt.Errorf("代理地址无效（支持 http/https/socks5）")
		}
		transport.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return fmt.Errorf("重定向次数过多")
			}
			return nil
		},
	}, nil
}

func doJSON(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body any, out any) error {
	return doJSONWithSecrets(ctx, client, method, endpoint, headers, body, out, nil)
}

func doJSONWithSecrets(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body any, out any, secrets []string) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return providerError("", "bad_request", "编码请求失败: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return providerError("", "bad_request", "API 地址无效")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Pangu-Cyberspace/1.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if strings.TrimSpace(v) != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		var pe *ProviderError
		if errors.As(err, &pe) {
			return err
		}
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return providerError("", "timeout", "请求超时，请稍后重试或缩小查询范围")
		}
		return providerError("", "network", "连接数据源失败：%v", safeNetworkError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return providerError("", "network", "读取响应失败")
	}
	if len(raw) > maxResponseBytes {
		return providerError("", "invalid_response", "响应超过 8MB 上限，请缩小查询页大小")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := httpStatusError(resp.StatusCode, raw)
		return redactProviderSecrets(err, secrets)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return providerError("", "invalid_response", "数据源返回的不是有效 JSON")
	}
	// Some providers return 200 with an error envelope containing request
	// details. Individual adapters surface those messages, so expose a helper
	// they can use through sanitizeProviderMessage.
	return nil
}

func safeNetworkError(err error) string {
	msg := err.Error()
	// Go transport errors can include the full URL (with query API keys). Keep
	// only the stable tail after the last colon separator and never echo a URL.
	if i := strings.LastIndex(msg, ": "); i >= 0 && i+2 < len(msg) {
		msg = msg[i+2:]
	}
	if len([]rune(msg)) > 240 {
		msg = string([]rune(msg)[:240])
	}
	return msg
}

func httpStatusError(status int, raw []byte) *ProviderError {
	kind := "bad_request"
	message := ""
	var envelope map[string]any
	if json.Unmarshal(raw, &envelope) == nil {
		message = firstString(envelope, "errmsg", "message", "error", "msg", "detail")
	}
	if message == "" {
		message = strings.TrimSpace(string(raw))
	}
	switch status {
	case http.StatusUnauthorized:
		kind = "auth"
	case http.StatusForbidden:
		kind = "auth"
	case http.StatusTooManyRequests:
		kind = "rate_limit"
	case http.StatusPaymentRequired:
		kind = "quota"
	}
	if status >= 500 {
		kind = "network"
	}
	if message == "" {
		message = fmt.Sprintf("数据源返回 HTTP %d", status)
	}
	return providerError("", kind, "HTTP %d: %s", status, message)
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return v
			}
		case map[string]any:
			if s := firstString(v, keys...); s != "" {
				return s
			}
		}
	}
	return ""
}

// providerErr attaches the provider name without losing its classification.
func redactProviderSecrets(err *ProviderError, secrets []string) *ProviderError {
	if err == nil {
		return nil
	}
	for _, secret := range secrets {
		secret = strings.TrimSpace(secret)
		if len(secret) >= 4 {
			err.Message = strings.ReplaceAll(err.Message, secret, "****")
		}
	}
	return err
}

func sanitizeProviderMessage(msg string, cfg Config) string {
	for _, secret := range []string{cfg.APIKey, cfg.Email} {
		secret = strings.TrimSpace(secret)
		if len(secret) >= 4 {
			msg = strings.ReplaceAll(msg, secret, "****")
		}
	}
	return msg
}

func providerErr(name string, err error) error {
	if err == nil {
		return nil
	}
	var pe *ProviderError
	if errors.As(err, &pe) {
		cp := *pe
		cp.Provider = name
		return &cp
	}
	return &ProviderError{Provider: name, Kind: "network", Message: safeNetworkError(err)}
}
