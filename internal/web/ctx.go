package web

import (
	"context"
	"net/http"

	"github.com/route66traffic66-star/logbell/internal/auth"
)

func contextWith(r *http.Request, s *auth.Session) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, s)
}
