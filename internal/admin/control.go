package admin

import (
	"log/slog"
	"net/http"
	"net/netip"
	"time"
)

// NewControlHandler returns a local-only HTTP JSON API handler for the Unix
// domain socket (admin.unix_socket). It does not serve the web interface and
// does not create or require administrator accounts or CSRF tokens: access is
// controlled by the socket's filesystem permissions (mode 0660).
func NewControlHandler(b Backend, log *slog.Logger) http.Handler {
	a := &Admin{b: b, log: log, Now: time.Now}
	local := func(fn handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			fn(w, r, &call{ip: netip.MustParseAddr("127.0.0.1"), sess: &session{user: "local-socket"}})
		})
	}
	m := http.NewServeMux()
	m.Handle("GET /api/v1/status", local(a.status))
	m.Handle("GET /api/v1/stats", local(a.stats))
	m.Handle("GET /api/v1/clients", local(a.getClients))
	m.Handle("GET /api/v1/upstreams", local(a.upstreams))
	m.Handle("GET /api/v1/events", local(a.events))
	m.Handle("GET /api/v1/querylog", local(a.getQueryLog))
	m.Handle("POST /api/v1/querylog", local(a.startQueryLog))
	m.Handle("DELETE /api/v1/querylog", local(a.stopQueryLog))
	m.Handle("GET /api/v1/nod", local(func(w http.ResponseWriter, r *http.Request, c *call) {
		st, recent, on := a.b.NOD()
		writeJSON(w, http.StatusOK, map[string]any{"on": on, "state": st, "domains": nonNil(recent)})
	}))
	m.Handle("GET /api/v1/dnssec", local(func(w http.ResponseWriter, r *http.Request, c *call) {
		writeJSON(w, http.StatusOK, a.b.DNSSEC())
	}))
	m.Handle("DELETE /api/v1/dnssec/failures", local(func(w http.ResponseWriter, r *http.Request, c *call) {
		a.b.ClearDNSSECFailures()
		writeJSON(w, http.StatusOK, a.b.DNSSEC())
	}))
	m.Handle("POST /api/v1/cache/clear", local(a.clearCache))
	m.Handle("POST /api/v1/stats/clear", local(a.clearStats))
	m.Handle("POST /api/v1/tools/lookup", local(a.lookup))
	m.Handle("POST /api/v1/tools/trace", local(a.trace))
	m.Handle("POST /api/v1/filter/why", local(func(w http.ResponseWriter, r *http.Request, c *call) {
		var req struct {
			Name string `json:"name"`
		}
		if !decode(w, r, 4<<10, &req) {
			return
		}
		wire, err := wireName(req.Name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, a.b.FilterWhy(wire))
	}))
	m.Handle("POST /api/v1/filter/update", local(func(w http.ResponseWriter, r *http.Request, c *call) {
		a.b.UpdateFilter(r.Context())
		a.log.Info("control: filter lists updated via local socket")
		writeJSON(w, http.StatusOK, a.b.FilterStatus())
	}))
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "no such API endpoint")
	})
	return m
}
