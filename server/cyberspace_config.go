package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/just805/pangu/cyberspace"
)

const cyberspaceConfigKey = "cyberspace_provider_configs_v1"

// cyberspaceProviderDTO never carries plaintext credentials to the browser.
// HasAPIKey/HasEmail drive the UI; APIKey accepts write-only values.
type cyberspaceProviderDTO struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Enabled     bool   `json:"enabled"`
	Email       string `json:"email,omitempty"`
	APIKey      string `json:"api_key,omitempty"`
	APIKeySet   bool   `json:"api_key_set"`
	APIKeyHint  string `json:"api_key_hint,omitempty"`
	APIBase     string `json:"api_base,omitempty"`
	Proxy       string `json:"proxy,omitempty"`
	NeedsEmail  bool   `json:"needs_email"`
	SyntaxURL   string `json:"syntax_url"`
	LastTestOK  *bool  `json:"last_test_ok,omitempty"`
	LastTestMsg string `json:"last_test_message,omitempty"`
	LastTestAt  string `json:"last_test_at,omitempty"`
}

type cyberspaceProviderTest struct {
	OK        bool   `json:"ok"`
	Message   string `json:"message"`
	LatencyMS int64  `json:"latency_ms"`
}

var providerTitles = map[string]string{
	cyberspace.ProviderFOFA:    "FOFA",
	cyberspace.ProviderHunter:  "Hunter 鹰图",
	cyberspace.ProviderQuake:   "Quake 360",
	cyberspace.ProviderZoomEye: "ZoomEye",
	cyberspace.ProviderShodan:  "Shodan",
}

var providerSyntaxURLs = map[string]string{
	cyberspace.ProviderFOFA:    "https://fofa.info/api",
	cyberspace.ProviderHunter:  "https://hunter.qianxin.com/home/helpCenter?r=5-1-2",
	cyberspace.ProviderQuake:   "https://quake.360.net/quake/#/help",
	cyberspace.ProviderZoomEye: "https://www.zoomeye.ai/doc",
	cyberspace.ProviderShodan:  "https://www.shodan.io/search?query=",
}

type cyberspacePersistedConfig struct {
	Config      cyberspace.Config       `json:"config"`
	LastTest    *cyberspaceProviderTest `json:"last_test,omitempty"`
	LastTestMsg string                  `json:"last_test_message,omitempty"`
	LastTestAt  string                  `json:"last_test_at,omitempty"`
}

func (s *Server) loadCyberspaceConfigs() map[string]cyberspacePersistedConfig {
	out := map[string]cyberspacePersistedConfig{}
	raw, ok, err := s.m.pg.GetSetting(cyberspaceConfigKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (s *Server) saveCyberspaceConfigs(cfg map[string]cyberspacePersistedConfig) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(cyberspaceConfigKey, string(raw))
}

func (s *Server) cyberspaceSelections(names []string, enabledOnly bool) ([]cyberspace.ProviderSelection, error) {
	stored := s.loadCyberspaceConfigs()
	if len(names) > 0 {
		for _, rawName := range names {
			if !cyberspace.ValidProvider(rawName) {
				return nil, errString("包含无效数据源: " + rawName)
			}
		}
	}
	seen := map[string]bool{}
	if len(names) == 0 {
		for _, name := range cyberspace.Providers {
			names = append(names, name)
		}
	}
	out := make([]cyberspace.ProviderSelection, 0, len(names))
	for _, rawName := range names {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if !cyberspace.ValidProvider(name) || seen[name] {
			continue
		}
		seen[name] = true
		pc := stored[name]
		if enabledOnly && !pc.Config.Enabled {
			continue
		}
		out = append(out, cyberspace.ProviderSelection{Name: name, Config: pc.Config})
	}
	return out, nil
}

func (s *Server) listCyberspaceProviders(w http.ResponseWriter, r *http.Request) {
	stored := s.loadCyberspaceConfigs()
	out := make([]cyberspaceProviderDTO, 0, len(cyberspace.Providers))
	for _, name := range cyberspace.Providers {
		pc := stored[name]
		cfg := pc.Config
		dto := cyberspaceProviderDTO{
			Name: name, Title: providerTitles[name], Enabled: cfg.Enabled,
			APIKeySet: strings.TrimSpace(cfg.APIKey) != "", APIKeyHint: maskSecret(cfg.APIKey),
			APIBase: cfg.APIBase, Proxy: cfg.Proxy, NeedsEmail: name == cyberspace.ProviderFOFA,
			SyntaxURL: providerSyntaxURLs[name], LastTestMsg: pc.LastTestMsg, LastTestAt: pc.LastTestAt,
		}
		// Email is an account identifier, not a secret; still trim and never echo APIKey.
		dto.Email = cfg.Email
		if pc.LastTest != nil {
			ok := pc.LastTest.OK
			dto.LastTestOK = &ok
			if pc.LastTest.Message != "" {
				dto.LastTestMsg = pc.LastTest.Message
			}
			if pc.LastTestAt != "" {
				dto.LastTestAt = pc.LastTestAt
			}
		}
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

func (s *Server) saveCyberspaceProvider(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(r.PathValue("name"))
	if !cyberspace.ValidProvider(name) {
		writeErr(w, http.StatusNotFound, "未知数据源")
		return
	}
	var req struct {
		Enabled *bool   `json:"enabled"`
		Email   *string `json:"email"`
		APIKey  *string `json:"api_key"`
		APIBase *string `json:"api_base"`
		Proxy   *string `json:"proxy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	stored := s.loadCyberspaceConfigs()
	pc := stored[name]
	if req.Enabled != nil {
		pc.Config.Enabled = *req.Enabled
	}
	if req.Email != nil {
		pc.Config.Email = strings.TrimSpace(*req.Email)
	}
	if req.APIKey != nil {
		value := strings.TrimSpace(*req.APIKey)
		if value == "" {
			pc.Config.APIKey = ""
		} else if !isMaskedSecret(value) {
			pc.Config.APIKey = value
		}
	}
	if req.APIBase != nil {
		base := strings.TrimSpace(*req.APIBase)
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, http.StatusBadRequest, "API 地址必须是 http(s) URL")
			return
		}
		pc.Config.APIBase = base
	}
	if req.Proxy != nil {
		pc.Config.Proxy = strings.TrimSpace(*req.Proxy)
	}
	stored[name] = pc
	if pc.Config.Enabled && pc.Config.APIKey == "" {
		writeErr(w, http.StatusBadRequest, "启用前请先配置 API Key")
		return
	}
	if err := s.saveCyberspaceConfigs(stored); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存数据源配置失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func isMaskedSecret(v string) bool {
	return strings.Contains(v, "••••") || strings.HasPrefix(v, "****")
}

func (s *Server) testCyberspaceProvider(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(r.PathValue("name"))
	if !cyberspace.ValidProvider(name) {
		writeErr(w, http.StatusNotFound, "未知数据源")
		return
	}
	stored := s.loadCyberspaceConfigs()
	pc := stored[name]
	if pc.Config.APIKey == "" {
		writeJSON(w, http.StatusOK, cyberspaceProviderTest{OK: false, Message: "尚未配置 API Key"})
		return
	}
	ctx := r.Context()
	msg, latency, err := cyberspace.TestProvider(ctx, name, pc.Config)
	result := cyberspaceProviderTest{OK: err == nil, Message: msg, LatencyMS: latency}
	if err != nil {
		result.Message = err.Error()
	}
	pc.LastTest = &result
	pc.LastTestMsg = result.Message
	pc.LastTestAt = timeNowRFC3339()
	stored[name] = pc
	_ = s.saveCyberspaceConfigs(stored)
	writeJSON(w, http.StatusOK, result)
}

func timeNowRFC3339() string {
	return timeNow().UTC().Format("2006-01-02T15:04:05Z07:00")
}

// timeNow is a variable only to keep this file's timestamp formatting testable.
var timeNow = func() time.Time { return time.Now() }

func (s *Server) cyberspaceActor(r *http.Request) string {
	if auth, ok := apiKeyAuthFrom(r); ok {
		return fmt.Sprintf("api-key:%d", auth.ID)
	}
	return "admin"
}
