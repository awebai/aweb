package awid

import (
	"net/http"
	"strings"
)

// olderServerWithoutMemberLookup answers a member lookup as a server that
// predates the routes does: FastAPI's bare 404. A fake server for the roster
// path calls it first, so its test exercises the client's roster fallback
// (aweb-aegq.4.9).
func olderServerWithoutMemberLookup(w http.ResponseWriter, r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/v1/agents/by-alias/") || strings.HasPrefix(r.URL.Path, "/v1/agents/by-did/") {
		http.Error(w, `{"detail":"Not Found"}`, http.StatusNotFound)
		return true
	}
	return false
}
