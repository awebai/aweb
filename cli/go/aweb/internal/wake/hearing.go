package wake

import (
	"context"
	"strings"
	"time"
	"unicode"
)

// deafAfter is how long an agent's stream may be away before it is said, as
// for an agent that listens for itself (packages/channel-core hearing.ts).
const deafAfter = 20 * time.Second

// hearingRetry is how long a home is left alone after a call for it failed.
const hearingRetry = time.Minute

// waitingClaims is the session client that can say in an agent's home that
// somebody has to look at it; message "" takes that back.
type waitingClaims interface {
	SetAttention(ctx context.Context, home, message string) error
}

// hearing keeps, in the home of each agent that this service listens for,
// whether its streams are open. Agents that listen for themselves say so
// themselves.
type hearing struct {
	claims waitingClaims
	log    func(string, ...any)
	now    func() time.Time
	// busy holds one token while a round's calls run: a round that finds it
	// taken leaves its changes to the next.
	busy  chan struct{}
	homes map[string]*heard
}

type heard struct {
	awaySince time.Time
	// held is what the home says now; nil until the first call, since an
	// earlier service may have left a claim.
	held *string
	// notBefore is when a call that failed is made again.
	notBefore time.Time
}

func newHearing(claims waitingClaims, log func(string, ...any), now func() time.Time) *hearing {
	return &hearing{claims: claims, log: log, now: now, busy: make(chan struct{}, 1), homes: map[string]*heard{}}
}

// look compares what each home should say with what it says, and starts the
// calls that differ. It never waits for them.
func (h *hearing) look(ctx context.Context, instances []InstanceStatus) {
	select {
	case h.busy <- struct{}{}:
	default:
		return
	}
	type change struct {
		home, message string
		at            *heard
	}
	var changes []change
	seen := map[string]bool{}
	for _, row := range instances {
		seen[row.Home] = true
		at := h.homes[row.Home]
		if at == nil {
			at = &heard{}
			h.homes[row.Home] = at
		}
		if row.Phase == PhaseInactive {
			// No agent runs there; its next start voids what the home says.
			*at = heard{}
			continue
		}
		message, refused := deafness(row)
		if message == "" {
			at.awaySince = time.Time{}
		} else if at.awaySince.IsZero() {
			at.awaySince = h.now()
		}
		if message != "" && !refused && h.now().Sub(at.awaySince) < deafAfter {
			continue
		}
		if (at.held == nil || *at.held != message) && !h.now().Before(at.notBefore) {
			changes = append(changes, change{row.Home, message, at})
		}
	}
	for home := range h.homes {
		if !seen[home] {
			delete(h.homes, home)
		}
	}
	go func() {
		defer func() { <-h.busy }()
		for _, c := range changes {
			if err := h.claims.SetAttention(ctx, c.home, c.message); err != nil {
				// It may have written all the same: what the home says is not known.
				c.at.held, c.at.notBefore = nil, h.now().Add(hearingRetry)
				h.log("could not say in %s whether its agent hears its mail: %v", c.home, err)
				continue
			}
			c.at.held = &c.message
		}
	}()
}

// deafness is what an agent's home should say of its streams, "" when all are
// open, and whether one is refused, which no wait mends and which it then names.
func deafness(row InstanceStatus) (message string, refused bool) {
	for _, stream := range row.ReceiveIdentities {
		if stream.StreamAdmitted && stream.StreamPhase == string(StreamLive) {
			continue
		}
		isRefused := stream.StreamPhase == string(StreamRefused)
		if message != "" && (refused || !isRefused) {
			continue
		}
		reason := firstText(stream.StreamError, stream.StreamCause, "its connection to the service is not open")
		message, refused = attentionText("It cannot hear its mail: "+reason), isRefused
	}
	return message, refused
}

func firstText(texts ...string) string {
	for _, text := range texts {
		if strings.TrimSpace(text) != "" {
			return text
		}
	}
	return ""
}

// attentionText is text as one line that the framework's claim takes: no
// control or invisible character, and at most 200 characters.
func attentionText(text string) string {
	text = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.C, r) || unicode.Is(unicode.Z, r) {
			return ' '
		}
		return r
	}, text)), " ")
	if line := []rune(text); len(line) > 200 {
		return string(line[:199]) + "…"
	}
	return text
}
