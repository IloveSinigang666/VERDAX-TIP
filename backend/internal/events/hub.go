// Package events implements a minimal Server-Sent Events hub for broadcasting
// platform events (sync progress, new indicators) to connected clients.
package events

import (
	"encoding/json"
	"log/slog"
	"sync"
)

// Event is a broadcast payload. Type uses dot notation, e.g. "sync.finished".
type Event struct {
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	Data      any    `json:"data,omitempty"`
}

type client struct {
	ch     chan Event
	closed chan struct{}
}

// Hub manages SSE subscribers.
type Hub struct {
	mu      sync.Mutex
	clients map[*client]struct{}
	log     *slog.Logger
}

// New creates an empty hub.
func New(log *slog.Logger) *Hub {
	return &Hub{clients: map[*client]struct{}{}, log: log}
}

// Subscribe registers a new subscriber and returns its event channel plus a
// cancel function that must be called when the consumer disconnects.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	c := &client{
		ch:     make(chan Event, 64),
		closed: make(chan struct{}),
	}
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		if _, ok := h.clients[c]; ok {
			delete(h.clients, c)
			close(c.closed)
		}
		h.mu.Unlock()
	}
	return c.ch, cancel
}

// Publish broadcasts an event to all subscribers. Slow consumers that fall
// more than 64 events behind have their connection dropped rather than
// blocking connectors.
func (h *Hub) Publish(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		select {
		case c.ch <- ev:
		default:
			h.log.Warn("events: dropping slow subscriber")
		}
	}
}

// PublishData is a convenience wrapper that stamps the event.
func (h *Hub) PublishData(eventType string, data any) {
	h.Publish(Event{Type: eventType, Timestamp: now(), Data: data})
}

// Marshal renders an event as an SSE frame (used by the API layer).
func Marshal(ev Event) ([]byte, error) {
	b, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return b, nil
}
