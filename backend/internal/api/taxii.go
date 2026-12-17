package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
)

// TAXII 2.1 server: lets external tools (SIEMs, MISP, custom consumers)
// subscribe to the platform's STIX 2.1 collections.
//
//	GET /taxii2/                              discovery
//	GET /taxii2/tip/                          api-root
//	GET /taxii2/tip/collections/              collection catalog
//	GET /taxii2/tip/collections/{id}/         collection detail
//	GET /taxii2/tip/collections/{id}/objects/ STIX envelope (paged)
//
// When TAXII_API_KEY is set, requests must carry "Authorization: Bearer <key>".

const taxiiMediaType = "application/taxii+json;version=2.1"
const stixMediaType = "application/stix+json;version=2.1"

// collection mirrors a TAXII collection resource.
type collection struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	CanRead     bool     `json:"can_read"`
	CanWrite    bool     `json:"can_write"`
	MediaTypes  []string `json:"media_types"`
}

var taxiiCollections = []collection{
	{ID: "indicators", Title: "Indicators of Compromise", Description: "All STIX indicator objects ingested from enabled feeds.", CanRead: true, MediaTypes: []string{stixMediaType}},
	{ID: "vulnerabilities", Title: "Vulnerabilities", Description: "STIX vulnerability objects from NVD, enriched with EPSS/KEV state.", CanRead: true, MediaTypes: []string{stixMediaType}},
	{ID: "attack", Title: "MITRE ATT&CK Techniques", Description: "attack-pattern objects from the official ATT&CK STIX data.", CanRead: true, MediaTypes: []string{stixMediaType}},
}

func taxiiWrite(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", taxiiMediaType)
	w.WriteHeader(status)
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
}

// taxiiAuth middleware: optional bearer token gate.
func (s *Server) taxiiAuth(next http.Handler) http.Handler {
	key := s.cfg.TAXIIAPIKey
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key != "" && r.Header.Get("Authorization") != "Bearer "+key {
			w.Header().Set("Content-Type", taxiiMediaType)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"title":"Unauthorized"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// GET /taxii2/ — TAXII discovery resource.
func (s *Server) handleTaxiiDiscovery(w http.ResponseWriter, _ *http.Request) {
	taxiiWrite(w, http.StatusOK, map[string]any{
		"title":     "Threat Intelligence Platform TAXII Server",
		"default":   "/taxii2/tip/",
		"api_roots": []string{"/taxii2/tip/"},
	})
}

// GET /taxii2/tip/ — API Root resource.
func (s *Server) handleTaxiiAPIRoot(w http.ResponseWriter, _ *http.Request) {
	taxiiWrite(w, http.StatusOK, map[string]any{
		"title":              "TIP API Root",
		"description":        "STIX 2.1 collections backed by the platform's ingested intelligence.",
		"max_content_length": 10 * 1024 * 1024,
	})
}

// GET /taxii2/tip/collections/
func (s *Server) handleTaxiiCollections(w http.ResponseWriter, _ *http.Request) {
	taxiiWrite(w, http.StatusOK, map[string]any{"collections": taxiiCollections})
}

// GET /taxii2/tip/collections/{id}/
func (s *Server) handleTaxiiCollection(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "collectionId")
	for _, c := range taxiiCollections {
		if c.ID == id {
			taxiiWrite(w, http.StatusOK, c)
			return
		}
	}
	taxiiWrite(w, http.StatusNotFound, map[string]any{"title": "not found", "description": "unknown collection: " + id})
}

// GET /taxii2/tip/collections/{id}/objects/?added_after=&limit=&next=
func (s *Server) handleTaxiiObjects(w http.ResponseWriter, r *http.Request) {
	collID := chi.URLParam(r, "collectionId")
	var stixType string
	switch collID {
	case "indicators":
		stixType = "indicator"
	case "vulnerabilities":
		stixType = "vulnerability"
	case "attack":
		stixType = "attack-pattern"
	default:
		taxiiWrite(w, http.StatusNotFound, map[string]any{"title": "not found", "description": "unknown collection: " + collID})
		return
	}

	q := r.URL.Query()
	limit := 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	offset := 0
	if tok := q.Get("next"); tok != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(tok); err == nil {
			offset, _ = strconv.Atoi(string(raw))
		}
	}
	var addedAfter *time.Time
	if aa := q.Get("added_after"); aa != "" {
		if t, err := time.Parse(time.RFC3339, aa); err == nil {
			addedAfter = &t
		}
	}

	objs, total, err := s.store.ListTaxiiObjects(r.Context(), stixType, addedAfter, limit, offset)
	if err != nil {
		taxiiWrite(w, http.StatusInternalServerError, map[string]any{"title": "error", "description": err.Error()})
		return
	}

	objects := make([]map[string]any, 0, len(objs))
	for _, o := range objs {
		var data map[string]any
		if json.Unmarshal(o.Data, &data) == nil {
			objects = append(objects, data)
		}
	}

	resp := map[string]any{"objects": objects}
	if offset+limit < int(total) {
		resp["more"] = true
		resp["next"] = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset + limit)))
	}
	taxiiWrite(w, http.StatusOK, resp)
}

// mountTaxii wires the /taxii2/ routes.
func (s *Server) mountTaxii(r chi.Router) {
	r.Route("/taxii2", func(r chi.Router) {
		r.Use(s.taxiiAuth)
		r.Get("/", s.handleTaxiiDiscovery)
		r.Route("/tip", func(r chi.Router) {
			r.Get("/", s.handleTaxiiAPIRoot)
			r.Get("/collections/", s.handleTaxiiCollections)
			r.Get("/collections/{collectionId}/", s.handleTaxiiCollection)
			r.Get("/collections/{collectionId}/objects/", s.handleTaxiiObjects)
		})
	})
}
