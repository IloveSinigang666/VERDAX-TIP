package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// GET /api/v1/search?q=&limit=
// Unified intelligence search across indicators, actors, malware, campaigns,
// techniques and vulnerabilities. Results are grouped by entity type.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"query": q, "results": map[string]any{}})
		return
	}
	perType := queryInt(r, "limit", 8)

	key := "search:" + q + ":" + strconv.Itoa(perType)
	b, err := s.cache.Remember(r.Context(), key, 30*time.Second, func() ([]byte, error) {
		results, err := s.store.SearchAll(r.Context(), q, perType)
		if err != nil {
			return nil, err
		}
		total := 0
		for _, v := range results {
			total += len(v)
		}
		return jsonMarshal(map[string]any{"query": q, "total": total, "results": results})
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONBytes(w, http.StatusOK, b)
}
