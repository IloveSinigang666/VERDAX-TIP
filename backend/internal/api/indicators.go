package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"tip/backend/internal/store"
)

// GET /api/v1/indicators?type=domain,ipv4&source=otx&tlp=green&country=US&q=&limit=&offset=
func (s *Server) handleListIndicators(w http.ResponseWriter, r *http.Request) {
	f := store.IndicatorFilter{
		Types:   splitCSV(r.URL.Query().Get("type")),
		Sources: splitCSV(r.URL.Query().Get("source")),
		TLP:     splitCSV(r.URL.Query().Get("tlp")),
		Country: strings.TrimSpace(r.URL.Query().Get("country")),
		Q:       strings.TrimSpace(r.URL.Query().Get("q")),
		Limit:   queryInt(r, "limit", 50),
		Offset:  queryInt(r, "offset", 0),
	}
	items, total, err := s.store.ListIndicators(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": f.Limit, "offset": f.Offset})
}

// GET /api/v1/indicators/{stixID}
func (s *Server) handleGetIndicator(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "stixID")
	row, obj, err := s.store.GetIndicator(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "indicator not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"indicator": row, "stix": obj})
}

// GET /api/v1/vulnerabilities?kev=true&severity=CRITICAL&q=&sort=epss&limit=&offset=
func (s *Server) handleListVulnerabilities(w http.ResponseWriter, r *http.Request) {
	f := store.VulnerabilityFilter{
		KEV:      queryBool(r, "kev"),
		Severity: r.URL.Query().Get("severity"),
		Q:        strings.TrimSpace(r.URL.Query().Get("q")),
		Sort:     r.URL.Query().Get("sort"),
		Limit:    queryInt(r, "limit", 50),
		Offset:   queryInt(r, "offset", 0),
	}
	items, total, err := s.store.ListVulnerabilities(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "limit": f.Limit, "offset": f.Offset})
}

// GET /api/v1/vulnerabilities/{cveID}
func (s *Server) handleGetVulnerability(w http.ResponseWriter, r *http.Request) {
	cve := chi.URLParam(r, "cveID")
	v, err := s.store.GetVulnerability(r.Context(), cve)
	if err != nil {
		writeErr(w, http.StatusNotFound, "vulnerability not found: "+cve)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// GET /api/v1/stats/geo — country-level threat activity for the map view
// (cached 10 minutes; aggregation scans reports + indicators).
func (s *Server) handleGeoStats(w http.ResponseWriter, r *http.Request) {
	b, err := s.cache.Remember(r.Context(), "stats:geo", 10*time.Minute, func() ([]byte, error) {
		stats, err := s.store.GetGeoStats(r.Context())
		if err != nil {
			return nil, err
		}
		return jsonMarshal(stats)
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}

// GET /api/v1/stats/geo/recent?limit= — live attack stream feed: geo-
// attributed indicators ingested in the last 24 hours (5s cache).
func (s *Server) handleGeoEvents(w http.ResponseWriter, r *http.Request) {
	limit := queryInt(r, "limit", 150)
	b, err := s.cache.Remember(r.Context(), "stats:geo-recent", 5*time.Second, func() ([]byte, error) {
		events, err := s.store.GetGeoEvents(r.Context(), time.Now().Add(-24*time.Hour), limit)
		if err != nil {
			return nil, err
		}
		return jsonMarshal(map[string]any{"events": orEmpty(events)})
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}

// GET /api/v1/stats/indicator-trend?days=30
func (s *Server) handleIndicatorTrend(w http.ResponseWriter, r *http.Request) {
	days := queryInt(r, "days", 30)
	points, err := s.store.IndicatorTrend(r.Context(), days)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": points})
}

// GET /api/v1/graph?root=<stix_id>&hops=1&limit=500
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	root := r.URL.Query().Get("root")
	if root == "" {
		writeErr(w, http.StatusBadRequest, "root query parameter is required (a STIX id)")
		return
	}
	hops := queryInt(r, "hops", 1)
	limit := queryInt(r, "limit", 500)
	nodes, edges, err := s.store.GraphSubgraph(r.Context(), root, hops, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"root":  root,
		"nodes": orEmpty(nodes), "edges": orEmpty(edges),
	})
}

// GET /api/v1/stats/overview (cached 60s — dashboard hot path)
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	b, err := s.cache.Remember(r.Context(), "stats:overview", time.Minute, func() ([]byte, error) {
		o, err := s.store.OverviewStats(r.Context())
		if err != nil {
			return nil, err
		}
		return jsonMarshal(o)
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}

func splitCSV(v string) []string {
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
