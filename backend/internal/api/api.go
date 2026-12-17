// Package api exposes the REST API consumed by the React frontend plus the
// SSE stream for live updates.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"tip/backend/internal/cache"
	"tip/backend/internal/config"
	"tip/backend/internal/events"
	"tip/backend/internal/scheduler"
	"tip/backend/internal/store"
)

// Server wires the HTTP handlers to the platform services.
type Server struct {
	store *store.Store
	cache *cache.Cache
	hub   *events.Hub
	sched *scheduler.Scheduler
	cfg   *config.Config
	log   *slog.Logger
}

// New creates the API server.
func New(st *store.Store, c *cache.Cache, hub *events.Hub, sched *scheduler.Scheduler, cfg *config.Config, log *slog.Logger) *Server {
	return &Server{store: st, cache: c, hub: hub, sched: sched, cfg: cfg, log: log}
}

// Handler builds the HTTP routing tree.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(requestLogger(s.log))
	r.Use(middleware.Recoverer)
	r.Use(cors)

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/readyz", s.handleReady)

	// Live event stream (SSE).
	r.Get("/api/events", s.handleEvents)

	// TAXII 2.1 server for external consumers.
	s.mountTaxii(r)

	r.Route("/api/v1", func(r chi.Router) {
		// Unified intelligence search.
		r.Get("/search", s.handleSearch)

		// Feeds / operations.
		r.Get("/feeds", s.handleListFeeds)
		r.Get("/feeds/{id}", s.handleGetFeed)
		r.Patch("/feeds/{id}", s.handlePatchFeed)
		r.Post("/feeds/{id}/sync", s.handleTriggerSync)

		// Indicators of Compromise.
		r.Get("/indicators", s.handleListIndicators)
		r.Get("/indicators/{stixID}", s.handleGetIndicator)

		// Vulnerabilities.
		r.Get("/vulnerabilities", s.handleListVulnerabilities)
		r.Get("/vulnerabilities/{cveID}", s.handleGetVulnerability)

		// Threat actors / malware / campaigns (lists).
		r.Get("/actors", s.handleListActors)
		r.Get("/malware", s.handleListMalware)
		r.Get("/campaigns", s.handleListCampaigns)

		// MITRE ATT&CK.
		r.Get("/attack/matrix", s.handleAttackMatrix)
		r.Get("/attack/techniques", s.handleListTechniques)
		r.Get("/attack/techniques/{stixID}", s.handleGetTechnique)

		// Generic STIX entity detail (works for every object type).
		r.Get("/entities/{stixID}", s.handleGetEntity)

		// Investigations.
		r.Get("/investigations", s.handleListInvestigations)
		r.Post("/investigations", s.handleCreateInvestigation)
		r.Get("/investigations/{id}", s.handleGetInvestigation)
		r.Patch("/investigations/{id}", s.handleUpdateInvestigation)
		r.Delete("/investigations/{id}", s.handleDeleteInvestigation)
		r.Post("/investigations/{id}/items", s.handleAddInvestigationItem)
		r.Delete("/investigations/{id}/items/{itemId}", s.handleRemoveInvestigationItem)

		// Reports.
		r.Get("/reports", s.handleListReports)
		r.Get("/reports/{id}", s.handleGetReport)
		r.Delete("/reports/{id}", s.handleDeleteReport)
		r.Post("/reports/generate/{id}", s.handleGenerateReport)

		// Integrations & settings.
		r.Get("/integrations", s.handleIntegrations)
		r.Get("/settings", s.handleGetSettings)
		r.Put("/settings/{key}", s.handlePutSetting)

		// Relationship graph.
		r.Get("/graph", s.handleGraph)

		// Dashboard stats.
		r.Get("/stats/overview", s.handleOverview)
		r.Get("/stats/indicator-trend", s.handleIndicatorTrend)
		r.Get("/stats/geo", s.handleGeoStats)
		r.Get("/stats/geo/recent", s.handleGeoEvents)
	})

	return r
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// handleReady reports readiness: postgres and redis reachable.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	status := http.StatusOK
	deps := map[string]string{}

	if err := s.store.Ping(ctx); err != nil {
		deps["postgres"] = "down: " + err.Error()
		status = http.StatusServiceUnavailable
	} else {
		deps["postgres"] = "ok"
	}
	if err := s.cache.Ping(ctx); err != nil {
		deps["redis"] = "down: " + err.Error()
		status = http.StatusServiceUnavailable
	} else {
		deps["redis"] = "ok"
	}
	writeJSON(w, status, map[string]any{"status": map[bool]string{true: "ready", false: "degraded"}[status == http.StatusOK], "dependencies": deps})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONBytes(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "http://localhost:5173" || origin == "http://127.0.0.1:5173" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requestLogger(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			defer func() {
				if r.URL.Path == "/api/events" {
					return // long-lived stream; don't wait for it
				}
				log.Info("http", "method", r.Method, "path", r.URL.Path,
					"status", ww.Status(), "bytes", ww.BytesWritten())
			}()
			next.ServeHTTP(ww, r)
		})
	}
}
