package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCyberspaceRejectsInvalidProviderSelection(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	if _, err := s.cyberspaceSelections([]string{"fofa", "not-a-source"}, false); err == nil {
		t.Fatal("invalid provider must not be silently ignored")
	}
}

func TestCyberspaceProviderMaskPreserveAndClear(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	secret := "super-secret-provider-key"
	body, _ := json.Marshal(map[string]any{"api_key": secret, "enabled": false})
	req := httptest.NewRequest(http.MethodPut, "/api/cyberspace/providers/fofa", bytes.NewReader(body))
	req.SetPathValue("name", "fofa")
	rec := httptest.NewRecorder()
	s.saveCyberspaceProvider(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET must not contain plaintext.
	req = httptest.NewRequest(http.MethodGet, "/api/cyberspace/providers", nil)
	rec = httptest.NewRecorder()
	s.listCyberspaceProviders(rec, req)
	if strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Body.String(), "api_key_set") {
		t.Fatalf("provider GET leaked secret: %s", rec.Body.String())
	}
	stored := s.loadCyberspaceConfigs()["fofa"].Config.APIKey
	if stored != secret {
		t.Fatalf("stored key = %q", stored)
	}

	// Mask submitted back preserves the original.
	masked := maskSecret(secret)
	body, _ = json.Marshal(map[string]any{"api_key": masked, "enabled": false})
	req = httptest.NewRequest(http.MethodPut, "/api/cyberspace/providers/fofa", bytes.NewReader(body))
	req.SetPathValue("name", "fofa")
	rec = httptest.NewRecorder()
	s.saveCyberspaceProvider(rec, req)
	if rec.Code != http.StatusOK || s.loadCyberspaceConfigs()["fofa"].Config.APIKey != secret {
		t.Fatalf("mask replace changed key: %s", rec.Body.String())
	}

	// Empty string explicitly clears.
	body, _ = json.Marshal(map[string]any{"api_key": ""})
	req = httptest.NewRequest(http.MethodPut, "/api/cyberspace/providers/fofa", bytes.NewReader(body))
	req.SetPathValue("name", "fofa")
	rec = httptest.NewRecorder()
	s.saveCyberspaceProvider(rec, req)
	if rec.Code != http.StatusOK || s.loadCyberspaceConfigs()["fofa"].Config.APIKey != "" {
		t.Fatalf("clear failed: %s", rec.Body.String())
	}
}
