package auth

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"github.com/meijia115/2027vpshub/internal/db"
)

type contextKey string

const sessionContextKey contextKey = "vps_hub_session"

// SessionFromContext returns the authenticated session attached by RequireAuth.
func SessionFromContext(ctx context.Context) (*db.Session, bool) {
	sess, ok := ctx.Value(sessionContextKey).(*db.Session)
	return sess, ok && sess != nil
}

// WithSession injects a session into ctx (also useful in tests).
func WithSession(ctx context.Context, sess *db.Session) context.Context {
	return context.WithValue(ctx, sessionContextKey, sess)
}

// ExtractClientIP extracts the client IP safely, trusting X-Forwarded-For/X-Real-IP
// only when the immediate TCP peer is loopback (e.g. local Caddy proxy on :443).
func ExtractClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peerIP := net.ParseIP(strings.TrimSpace(host))
	if peerIP != nil && peerIP.IsLoopback() {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			candidate := strings.TrimSpace(parts[0])
			if parsed := net.ParseIP(candidate); parsed != nil {
				return parsed.String()
			}
		}
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			if parsed := net.ParseIP(xrip); parsed != nil {
				return parsed.String()
			}
		}
	}
	if peerIP != nil {
		return peerIP.String()
	}
	return strings.TrimSpace(host)
}

// EntryPathMiddleware hides the panel behind /<entry_path>/ and returns 404 for "/" or any non-matching path.
func EntryPathMiddleware(getEntryPath func() string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entry := strings.Trim(getEntryPath(), "/")
		if entry == "" {
			http.NotFound(w, r)
			return
		}
		prefix := "/" + entry
		reqPath := r.URL.Path
		if reqPath == prefix {
			// Only redirect exact /<entry_path> -> /<entry_path>/; unmatched paths get strict 404.
			http.Redirect(w, r, prefix+"/", http.StatusFound)
			return
		}
		if !strings.HasPrefix(reqPath, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		trimmed := strings.TrimPrefix(reqPath, prefix)
		if trimmed == "" {
			trimmed = "/"
		}
		r2.URL.Path = trimmed
		if r2.URL.RawPath != "" {
			r2.URL.RawPath = strings.TrimPrefix(r2.URL.RawPath, prefix)
			if r2.URL.RawPath == "" {
				r2.URL.RawPath = "/"
			}
		}
		next.ServeHTTP(w, r2)
	})
}

// RequireAuth ensures a valid session cookie is present.
func RequireAuth(mgr *Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err != nil || cookie.Value == "" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		sess, err := mgr.ValidateSession(cookie.Value)
		if err != nil || sess == nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		ctx := WithSession(r.Context(), sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireCSRF enforces X-CSRF-Token verification on all state-mutating HTTP methods.
func RequireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		sess, ok := SessionFromContext(r.Context())
		if !ok {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		token := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 {
			http.Error(w, `{"error":"invalid csrf token"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SecurityHeaders sets defensive HTTP headers on every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}
