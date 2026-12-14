package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Event represents a server-sent event payload pushed to connected panel clients.
type Event struct {
	Type    string `json:"type"`
	Topic   string `json:"topic"`
	Message string `json:"message"`
	Time    string `json:"time"`
}

// SSEBroker broadcasts real-time task logs and status events to authenticated SSE listeners.
type SSEBroker struct {
	mu      sync.RWMutex
	clients map[chan Event]struct{}
}

// NewSSEBroker constructs an SSEBroker.
func NewSSEBroker() *SSEBroker {
	return &SSEBroker{
		clients: make(map[chan Event]struct{}),
	}
}

// Publish sends an event to all currently connected SSE subscribers without blocking.
func (b *SSEBroker) Publish(eventType, topic, message string) {
	ev := Event{
		Type:    eventType,
		Topic:   topic,
		Message: message,
		Time:    time.Now().UTC().Format(time.RFC3339),
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients {
		select {
		case ch <- ev:
		default:
		}
	}
}

// ServeHTTP streams SSE events until the client disconnects.
func (b *SSEBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan Event, 32)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.clients, ch)
		b.mu.Unlock()
	}()

	// Initial hello event
	writeSSE(w, Event{
		Type:    "connected",
		Topic:   "system",
		Message: "SSE stream established",
		Time:    time.Now().UTC().Format(time.RFC3339),
	})
	flusher.Flush()

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev := <-ch:
			writeSSE(w, ev)
			flusher.Flush()
		}
	}
}

func writeSSE(w http.ResponseWriter, ev Event) {
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
}
