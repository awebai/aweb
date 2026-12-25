// Package chattest serves chat fixtures for tests.
package chattest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
)

// MembersFromList answers the read of one chat's members
// (GET /v1/chat/sessions/{id}/participants) from the list of sessions that
// handler serves, as the service answers both from the same rows. The chat is
// not encrypted, unless the list's row says so under "encrypted".
func MembersFromList(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, isChat := strings.CutPrefix(r.URL.Path, "/v1/chat/sessions/")
		id, isMembers := strings.CutSuffix(id, "/participants")
		if !isChat || !isMembers || r.Method != http.MethodGet {
			handler.ServeHTTP(w, r)
			return
		}
		asked := r.Clone(r.Context())
		asked.URL.Path = "/v1/chat/sessions"
		list := httptest.NewRecorder()
		handler.ServeHTTP(list, asked)
		var page struct {
			Sessions []map[string]any `json:"sessions"`
		}
		_ = json.NewDecoder(list.Body).Decode(&page)
		w.Header().Set("Content-Type", "application/json")
		for _, session := range page.Sessions {
			if session["session_id"] == id {
				if _, said := session["encrypted"]; !said {
					session["encrypted"] = false
				}
				_ = json.NewEncoder(w).Encode(session)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"Session not found"}`))
	})
}
