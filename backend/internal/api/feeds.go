package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
)

// GET /api/v1/feeds
func (s *Server) handleListFeeds(w http.ResponseWriter, r *http.Request) {
	feeds, err := s.store.ListFeedStatuses(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": feeds, "total": len(feeds)})
}

// GET /api/v1/feeds/{id}
func (s *Server) handleGetFeed(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	feed, err := s.store.GetFeed(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "feed not found: "+id)
		return
	}
	runs, err := s.store.ListFeedRuns(r.Context(), id, 20)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feed": feed, "runs": runs})
}

// PATCH /api/v1/feeds/{id}  body: {"enabled": bool, "interval_minutes": int}
func (s *Server) handlePatchFeed(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")

	var body struct {
		Enabled         *bool `json:"enabled"`
		IntervalMinutes *int  `json:"interval_minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if body.Enabled != nil {
		if err := s.store.SetFeedEnabled(r.Context(), id, *body.Enabled); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if body.IntervalMinutes != nil {
		if *body.IntervalMinutes < 5 {
			writeErr(w, http.StatusBadRequest, "interval_minutes must be >= 5")
			return
		}
		if err := s.store.SetFeedInterval(r.Context(), id, *body.IntervalMinutes); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	feed, err := s.store.GetFeed(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "feed not found: "+id)
		return
	}
	writeJSON(w, http.StatusOK, feed)
}

// POST /api/v1/feeds/{id}/sync
func (s *Server) handleTriggerSync(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := s.sched.TriggerNow(id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true, "feed": id})
}

// ---------------------------------------------------------------------------
// shared param helpers
// ---------------------------------------------------------------------------

func queryInt(r *http.Request, key string, def int) int {
	v := r.URL.Query().Get(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func queryBool(r *http.Request, key string) *bool {
	v := r.URL.Query().Get(key)
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return nil
	}
	return &b
}

var errNotFound = errors.New("not found")
