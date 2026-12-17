package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

// ---------------------------------------------------------------------------
// Threat actors
// ---------------------------------------------------------------------------

// GET /api/v1/actors?q=&limit=&offset=
func (s *Server) handleListActors(w http.ResponseWriter, r *http.Request) {
	items, total, err := s.store.ListActors(r.Context(),
		strings.TrimSpace(r.URL.Query().Get("q")),
		queryInt(r, "limit", 50), queryInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(items), "total": total})
}

// ---------------------------------------------------------------------------
// Malware
// ---------------------------------------------------------------------------

// GET /api/v1/malware?q=&limit=&offset=
func (s *Server) handleListMalware(w http.ResponseWriter, r *http.Request) {
	items, total, err := s.store.ListMalware(r.Context(),
		strings.TrimSpace(r.URL.Query().Get("q")),
		queryInt(r, "limit", 50), queryInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(items), "total": total})
}

// ---------------------------------------------------------------------------
// Campaigns
// ---------------------------------------------------------------------------

// GET /api/v1/campaigns?q=&limit=&offset=
func (s *Server) handleListCampaigns(w http.ResponseWriter, r *http.Request) {
	items, total, err := s.store.ListCampaigns(r.Context(),
		strings.TrimSpace(r.URL.Query().Get("q")),
		queryInt(r, "limit", 50), queryInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(items), "total": total})
}

// ---------------------------------------------------------------------------
// Generic entity detail (all STIX types)
// ---------------------------------------------------------------------------

// GET /api/v1/entities/{stixID}
func (s *Server) handleGetEntity(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "stixID")

	b, err := s.cache.Remember(r.Context(), "entity:"+id, time.Minute, func() ([]byte, error) {
		detail, err := s.store.GetEntity(r.Context(), id)
		if err != nil {
			return nil, err
		}
		return jsonMarshal(detail)
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "entity not found: "+id)
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}

// ---------------------------------------------------------------------------
// ATT&CK
// ---------------------------------------------------------------------------

// GET /api/v1/attack/matrix?domain=enterprise-attack
func (s *Server) handleAttackMatrix(w http.ResponseWriter, r *http.Request) {
	domain := r.URL.Query().Get("domain")

	b, err := s.cache.Remember(r.Context(), "attack:matrix:"+domain, 10*time.Minute, func() ([]byte, error) {
		m, err := s.store.AttackMatrix(r.Context(), domain)
		if err != nil {
			return nil, err
		}
		return jsonMarshal(map[string]any{"domain": domain, "tactics": m})
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}

// GET /api/v1/attack/techniques?q=&tactic=&domain=&limit=&offset=
func (s *Server) handleListTechniques(w http.ResponseWriter, r *http.Request) {
	qp := r.URL.Query()
	items, total, err := s.store.ListTechniques(r.Context(),
		strings.TrimSpace(qp.Get("q")),
		strings.TrimSpace(qp.Get("tactic")),
		strings.TrimSpace(qp.Get("domain")),
		queryInt(r, "limit", 50), queryInt(r, "offset", 0))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": orEmpty(items), "total": total})
}

// GET /api/v1/attack/techniques/{stixID} -> entity detail
func (s *Server) handleGetTechnique(w http.ResponseWriter, r *http.Request) {
	s.handleGetEntity(w, r)
}


