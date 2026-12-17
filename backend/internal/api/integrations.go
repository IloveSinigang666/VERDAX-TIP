package api

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

// GET /api/v1/integrations — status of every external integration surface.
func (s *Server) handleIntegrations(w http.ResponseWriter, r *http.Request) {
	feeds, err := s.store.ListFeedStatuses(r.Context())
	integrations := []map[string]any{}
	if err == nil {
		for _, f := range feeds {
			keyRequired := f.Config["requires_key"] == true
			integrations = append(integrations, map[string]any{
				"id":          f.ID,
				"name":        f.Name,
				"type":        "feed",
				"enabled":     f.Enabled,
				"key_present": !keyRequired,
				"status":      "connected",
				"last_run":    f.LastRun,
			})
		}
	}

	integrations = append(integrations,
		map[string]any{
			"id": "taxii", "name": "TAXII 2.1 Server", "type": "server",
			"enabled": true,
			"url":     "/taxii2/",
			"detail":  "Collections: indicators, vulnerabilities, attack. Bearer auth via TAXII_API_KEY.",
			"status":  "available",
		},
		map[string]any{
			"id": "sse", "name": "Live Events (SSE)", "type": "server",
			"enabled": true,
			"url":     "/api/events",
			"detail":  "Server-Sent Events stream: sync.started, sync.finished, indicators.new.",
			"status":  "available",
		},
	)

	writeJSON(w, http.StatusOK, map[string]any{"items": integrations})
}

// GET /api/v1/settings — all settings.
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.store.AllSettings(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

// PUT /api/v1/settings/{key} — upsert one settings entry.
func (s *Server) handlePutSetting(w http.ResponseWriter, r *http.Request) {
	key := chi.URLParam(r, "key")
	var value json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&value); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON value")
		return
	}
	if err := s.store.SetSetting(r.Context(), key, value); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": key, "status": "saved"})
}
