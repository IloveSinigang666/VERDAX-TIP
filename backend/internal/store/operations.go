package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------------------------------------------------------------------------
// Investigations
// ---------------------------------------------------------------------------

// Investigation is an analyst case.
type Investigation struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ItemCount   int64     `json:"item_count"`
}

// InvestigationItem is one pinned object in a case.
type InvestigationItem struct {
	ID              int64     `json:"id"`
	InvestigationID int64     `json:"investigation_id"`
	StixID          string    `json:"stix_id"`
	ObjectType      string    `json:"object_type"`
	ObjectName      string    `json:"object_name"`
	Note            string    `json:"note"`
	AddedAt         time.Time `json:"added_at"`
}

// CreateInvestigation opens a new case.
func (s *Store) CreateInvestigation(ctx context.Context, title, description string) (*Investigation, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO investigations (title, description) VALUES ($1, $2)
		RETURNING id, title, description, status, created_at, updated_at, 0`, title, description)
	return scanInvestigation(row)
}

// ListInvestigations returns all cases, newest first.
func (s *Store) ListInvestigations(ctx context.Context) ([]Investigation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.title, i.description, i.status, i.created_at, i.updated_at,
		       (SELECT count(*) FROM investigation_items it WHERE it.investigation_id = i.id)
		FROM investigations i ORDER BY i.updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Investigation
	for rows.Next() {
		inv, err := scanInvestigation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

// GetInvestigation returns one case.
func (s *Store) GetInvestigation(ctx context.Context, id int64) (*Investigation, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT i.id, i.title, i.description, i.status, i.created_at, i.updated_at,
		       (SELECT count(*) FROM investigation_items it WHERE it.investigation_id = i.id)
		FROM investigations i WHERE i.id = $1`, id)
	return scanInvestigation(row)
}

// UpdateInvestigation mutates case fields (nil = keep).
func (s *Store) UpdateInvestigation(ctx context.Context, id int64, title, description, status *string) (*Investigation, error) {
	_, err := s.pool.Exec(ctx, `
		UPDATE investigations SET
			title = COALESCE($2, title),
			description = COALESCE($3, description),
			status = COALESCE($4, status),
			updated_at = now()
		WHERE id = $1`, id, title, description, status)
	if err != nil {
		return nil, err
	}
	return s.GetInvestigation(ctx, id)
}

// DeleteInvestigation removes a case and its items.
func (s *Store) DeleteInvestigation(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM investigations WHERE id = $1`, id)
	return err
}

// AddInvestigationItem pins a STIX object into a case, resolving its type/name.
func (s *Store) AddInvestigationItem(ctx context.Context, invID int64, stixID, note string) (*InvestigationItem, error) {
	row := s.pool.QueryRow(ctx, `
		WITH obj AS (
			SELECT type, COALESCE(data->>'name', data->>'value', '') AS name
			FROM stix_objects WHERE id = $2
		)
		INSERT INTO investigation_items (investigation_id, stix_id, object_type, object_name, note)
		SELECT $1, $2, COALESCE((SELECT type FROM obj), ''), COALESCE((SELECT name FROM obj), ''), $3
		ON CONFLICT (investigation_id, stix_id) DO UPDATE SET note = EXCLUDED.note
		RETURNING id, investigation_id, stix_id, object_type, object_name, note, added_at`,
		invID, stixID, note)
	item := &InvestigationItem{}
	err := row.Scan(&item.ID, &item.InvestigationID, &item.StixID, &item.ObjectType,
		&item.ObjectName, &item.Note, &item.AddedAt)
	if err != nil {
		return nil, fmt.Errorf("store: add investigation item: %w", err)
	}
	_, _ = s.pool.Exec(ctx, `UPDATE investigations SET updated_at = now() WHERE id = $1`, invID)
	return item, nil
}

// RemoveInvestigationItem unpins an item.
func (s *Store) RemoveInvestigationItem(ctx context.Context, invID, itemID int64) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM investigation_items WHERE investigation_id = $1 AND id = $2`, invID, itemID)
	return err
}

// ListInvestigationItems returns the pinned objects of a case.
func (s *Store) ListInvestigationItems(ctx context.Context, invID int64) ([]InvestigationItem, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, investigation_id, stix_id, object_type, object_name, note, added_at
		FROM investigation_items WHERE investigation_id = $1 ORDER BY added_at DESC`, invID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []InvestigationItem{}
	for rows.Next() {
		it := InvestigationItem{}
		if err := rows.Scan(&it.ID, &it.InvestigationID, &it.StixID, &it.ObjectType,
			&it.ObjectName, &it.Note, &it.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

type rowScanner interface{ Scan(dest ...any) error }

func scanInvestigation(row rowScanner) (*Investigation, error) {
	inv := &Investigation{}
	err := row.Scan(&inv.ID, &inv.Title, &inv.Description, &inv.Status,
		&inv.CreatedAt, &inv.UpdatedAt, &inv.ItemCount)
	if err != nil {
		return nil, err
	}
	return inv, nil
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

// Report is a generated analysis document.
type Report struct {
	ID              int64     `json:"id"`
	Title           string    `json:"title"`
	InvestigationID *int64    `json:"investigation_id,omitempty"`
	Format          string    `json:"format"`
	Content         string    `json:"content"`
	CreatedAt       time.Time `json:"created_at"`
}

// CreateReport stores a report.
func (s *Store) CreateReport(ctx context.Context, title string, investigationID *int64, format, content string) (*Report, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO reports (title, investigation_id, format, content)
		VALUES ($1, $2, $3, $4)
		RETURNING id, title, investigation_id, format, content, created_at`,
		title, investigationID, format, content)
	r := &Report{}
	err := row.Scan(&r.ID, &r.Title, &r.InvestigationID, &r.Format, &r.Content, &r.CreatedAt)
	return r, err
}

// ListReports returns report metadata (without heavy content).
func (s *Store) ListReports(ctx context.Context) ([]Report, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, title, investigation_id, format, left(content, 120), created_at
		FROM reports ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Report{}
	for rows.Next() {
		r := Report{}
		if err := rows.Scan(&r.ID, &r.Title, &r.InvestigationID, &r.Format, &r.Content, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetReport returns one full report.
func (s *Store) GetReport(ctx context.Context, id int64) (*Report, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, title, investigation_id, format, content, created_at
		FROM reports WHERE id = $1`, id)
	r := &Report{}
	err := row.Scan(&r.ID, &r.Title, &r.InvestigationID, &r.Format, &r.Content, &r.CreatedAt)
	return r, err
}

// DeleteReport removes a report.
func (s *Store) DeleteReport(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM reports WHERE id = $1`, id)
	return err
}

// GenerateInvestigationReport builds a markdown intelligence report for a case.
func (s *Store) GenerateInvestigationReport(ctx context.Context, invID int64) (*Report, error) {
	inv, err := s.GetInvestigation(ctx, invID)
	if err != nil {
		return nil, fmt.Errorf("store: report investigation: %w", err)
	}
	items, err := s.ListInvestigationItems(ctx, invID)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", inv.Title)
	fmt.Fprintf(&b, "**Status:** %s  \n**Created:** %s  \n**Updated:** %s\n\n",
		strings.ToUpper(inv.Status), inv.CreatedAt.Format(time.RFC3339), inv.UpdatedAt.Format(time.RFC3339))
	if inv.Description != "" {
		fmt.Fprintf(&b, "%s\n\n", inv.Description)
	}
	fmt.Fprintf(&b, "## Pinned intelligence (%d)\n\n", len(items))

	byType := map[string][]InvestigationItem{}
	for _, it := range items {
		byType[it.ObjectType] = append(byType[it.ObjectType], it)
	}
	// stable order
	types := make([]string, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	sort.Strings(types)

	for _, t := range types {
		fmt.Fprintf(&b, "### %s\n\n", t)
		for _, it := range byType[t] {
			fmt.Fprintf(&b, "- **%s** (`%s`)", it.ObjectName, it.StixID)
			if it.Note != "" {
				fmt.Fprintf(&b, " — %s", it.Note)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	title := "Report — " + inv.Title
	return s.CreateReport(ctx, title, &invID, "markdown", b.String())
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

// GetSetting reads one settings key. Returns nil when unset.
func (s *Store) GetSetting(ctx context.Context, key string) (json.RawMessage, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// SetSetting upserts one settings key.
func (s *Store) SetSetting(ctx context.Context, key string, value json.RawMessage) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO settings (key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// AllSettings returns every settings entry.
func (s *Store) AllSettings(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k string
		var v json.RawMessage
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}
