package awid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"time"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// OwnerActPrefix domain-separates owner acts: no team certificate, controller
// envelope or other team-key-signed object can verify as one.
const OwnerActPrefix = "aweb.owner-act/1\n"

// OwnerActMaxLifetime bounds expires_at - issued_at.
const OwnerActMaxLifetime = 10 * time.Minute

// OwnerActClockSkew is how far issued_at may run ahead of the verifier.
const OwnerActClockSkew = 60 * time.Second

const ownerActTimeLayout = "2006-01-02T15:04:05Z"

// OwnerActTime is t as an owner's act, and what answers it, carry a time.
func OwnerActTime(t time.Time) string { return t.UTC().Format(ownerActTimeLayout) }

// Owner-act vocabularies. A verifier accepts only its own closed list.
var (
	// CoreOwnerActs are the acts the coordination server accepts.
	CoreOwnerActs = []string{"hook-binding.activate", "hook-binding.revoke"}
	// CoreSetOwnerActs are the coordination server's set acts. A server that
	// serves hook-binding.activate-set accepts them beside CoreOwnerActs.
	CoreSetOwnerActs = []string{"hook-binding.activate-set"}
	// AppOwnerActs are the generic governance acts every naapp accepts.
	AppOwnerActs = []string{"app-role.designate", "app-role.revoke", "app-credential.recover"}
	// HumanRoleOwnerActs bind an owner-designated role to a team's human
	// member and that member's credential. An app accepts them once it serves
	// them on the owner-act delivery route.
	HumanRoleOwnerActs = []string{"human-credential.replace", "human-role.designate", "human-role.revoke"}
	// LogsOwnerActs are the acts logs accepts in addition to AppOwnerActs.
	LogsOwnerActs = []string{"logs.retention.set", "logs.erase", "logs.legal-hold.set", "logs.legal-hold.release"}
)

var (
	ownerUUID        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	ownerTeamID      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}:[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	ownerOrigin      = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	ownerDIDKey      = regexp.MustCompile(`^did:key:z[1-9A-HJ-NP-Za-km-z]{40,60}$`)
	ownerDIDAW       = regexp.MustCompile(`^did:aw:[1-9A-HJ-NP-Za-km-z]{20,32}$`)
	ownerNonce       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ownerTime        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	ownerAppID       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	ownerDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ownerSHA256      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ownerToken       = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	ownerAppScope    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,127}$`)
	ownerRef         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	ownerPath        = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@/%-]{0,511}$`)
	ownerMethod      = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE)$`)
	ownerHookName    = regexp.MustCompile(`^(post-secret-use-hook|post-governance-hook|post-manifest-command-hook|post-mutation-hook|post-command-hook)$`)
	ownerEventClass  = regexp.MustCompile(`^(all|post-secret-use-hook|post-governance-hook|post-manifest-command-hook|post-mutation-hook|post-command-hook)$`)
	ownerCatalogID   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	maxOwnerActItems = 64
)

// ownerField describes one subject field.
type ownerField struct {
	pattern  *regexp.Regexp
	integer  bool
	min, max int64
	list     bool
	nonEmpty bool
	enum     []string
	truth    bool
}

// ValidOwnerActAudience reports whether origin is in owner-act/1's audience
// grammar: https, a lowercase host, an optional port and nothing after it.
func ValidOwnerActAudience(origin string) bool { return ownerOrigin.MatchString(origin) }

func ownerString(p *regexp.Regexp) ownerField { return ownerField{pattern: p} }
func ownerList(p *regexp.Regexp) ownerField   { return ownerField{pattern: p, list: true} }

// ownerNonEmptyList is a list that must hold at least one item.
func ownerNonEmptyList(p *regexp.Regexp) ownerField {
	return ownerField{pattern: p, list: true, nonEmpty: true}
}
func ownerEnum(v ...string) ownerField       { return ownerField{enum: v} }
func ownerInteger(min, max int64) ownerField { return ownerField{integer: true, min: min, max: max} }

// ownerTrue is a field that is true or absent.
func ownerTrue() ownerField { return ownerField{truth: true} }

// ownerSubject is one act's subject: its fields, those it always requires,
// and those required (and otherwise refused) when another field takes a value.
type ownerSubject struct {
	fields   map[string]ownerField
	required []string
	when     []ownerCondition
}

type ownerCondition struct {
	field, value string
	require      []string
}

func bindingSubject() ownerSubject {
	return ownerSubject{
		fields: map[string]ownerField{
			"binding_id": ownerString(ownerUUID), "installation_id": ownerString(ownerUUID),
			"generation": ownerInteger(1, strictjson.MaxSafeInteger), "app_id": ownerString(ownerAppID),
			"origin": ownerString(ownerOrigin), "digest": ownerString(ownerDigest),
			"kind":       ownerEnum("registration", "production"),
			"catalog_id": ownerString(ownerCatalogID), "catalog_version": ownerInteger(1, strictjson.MaxSafeInteger),
			"hook": ownerString(ownerHookName), "tool": ownerString(ownerToken), "method": ownerString(ownerMethod),
			"path": ownerString(ownerPath), "scopes": ownerList(ownerAppScope), "reads": ownerList(ownerToken),
		},
		required: []string{"binding_id", "installation_id", "generation", "app_id", "origin", "digest", "kind", "catalog_id", "catalog_version", "hook"},
		when: []ownerCondition{
			{field: "kind", value: "registration", require: []string{"tool", "method", "path", "scopes"}},
			{field: "kind", value: "production", require: []string{"reads"}},
		},
	}
}

// MaxOwnerActSetBindings bounds the bindings one hook-binding.activate-set
// activates.
const MaxOwnerActSetBindings = 256

// bindingSetSubject commits to a set of hook bindings without carrying them:
// the installations they belong to, their count, and the SHA-256 of the
// canonical JSON array of their full hook-binding subjects (HookBindingSetSubject).
func bindingSetSubject() ownerSubject {
	return ownerSubject{
		fields: map[string]ownerField{
			"installation_ids": ownerNonEmptyList(ownerUUID),
			"binding_count":    ownerInteger(1, MaxOwnerActSetBindings),
			"bindings_sha256":  ownerString(ownerSHA256),
		},
		required: []string{"installation_ids", "binding_count", "bindings_sha256"},
	}
}

// HookBindingSetSubject builds a hook-binding.activate-set subject from the
// full hook-binding subjects of every binding the set activates, each as a
// hook-binding.activate would name it. The bindings must be in ascending
// binding_id order with no repeat; each must be a valid hook-binding subject.
// A signer and the verifier, which builds it from its own stored rows, get the
// same subject for the same set, and a different one for any change to it.
func HookBindingSetSubject(bindings []map[string]any) (map[string]any, error) {
	if len(bindings) == 0 || len(bindings) > MaxOwnerActSetBindings {
		return nil, strictjson.Refuse("invalid_value", "a binding set holds 1 to %d bindings", MaxOwnerActSetBindings)
	}
	spec := bindingSubject()
	items := make([]any, 0, len(bindings))
	installations := map[string]bool{}
	previous := ""
	for i, binding := range bindings {
		canonical, err := strictjson.Canonical(binding)
		if err != nil {
			return nil, err
		}
		parsed, err := strictjson.ParseCanonicalObject(canonical)
		if err != nil {
			return nil, err
		}
		if err := checkOwnerSubject(spec, parsed); err != nil {
			return nil, err
		}
		id := parsed["binding_id"].(string)
		if i > 0 && id <= previous {
			return nil, strictjson.Refuse("invalid_value", "bindings must be in ascending binding_id order, with no repeat")
		}
		previous = id
		installations[parsed["installation_id"].(string)] = true
		items = append(items, parsed)
	}
	if len(installations) > maxOwnerActItems {
		return nil, strictjson.Refuse("invalid_value", "a binding set spans at most %d installations", maxOwnerActItems)
	}
	encoded, err := strictjson.Canonical(items)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	ids := make([]string, 0, len(installations))
	for id := range installations {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	listed := make([]any, len(ids))
	for i, id := range ids {
		listed[i] = id
	}
	return map[string]any{
		"installation_ids": listed,
		"binding_count":    int64(len(items)),
		"bindings_sha256":  hex.EncodeToString(digest[:]),
	}, nil
}

// enrolmentSubject names a role holder who does not exist yet: the app mints
// the subject, and the act commits to the contact the enrolment link goes to by
// its SHA-256, without carrying it.
func enrolmentSubject() ownerSubject {
	return ownerSubject{
		fields: map[string]ownerField{
			"app_id": ownerString(ownerAppID), "installation_id": ownerString(ownerUUID),
			"role": ownerString(ownerToken), "contact_sha256": ownerString(ownerSHA256),
		},
		required: []string{"app_id", "installation_id", "role", "contact_sha256"},
	}
}

// revocationSubject names an existing role holder.
func revocationSubject() ownerSubject {
	return ownerSubject{
		fields: map[string]ownerField{
			"app_id": ownerString(ownerAppID), "installation_id": ownerString(ownerUUID),
			"role": ownerString(ownerToken), "subject_ref": ownerString(ownerRef),
		},
		required: []string{"app_id", "installation_id", "role", "subject_ref"},
	}
}

// humanHoldingSubject binds a member principal to a role and to the
// credential it uses, by the credential's hash; a role that declares a notice
// contact also names that contact's hash.
func humanHoldingSubject() ownerSubject {
	return ownerSubject{
		fields: appFields(map[string]ownerField{
			"role": ownerString(ownerToken), "principal": ownerString(ownerDIDAW),
			"credential_sha256": ownerString(ownerSHA256), "notice_contact_sha256": ownerString(ownerSHA256),
		}),
		required: []string{"app_id", "installation_id", "role", "principal", "credential_sha256"},
	}
}

// humanRevocationSubject names the holding of a role by a member principal.
func humanRevocationSubject() ownerSubject {
	return ownerSubject{
		fields:   appFields(map[string]ownerField{"role": ownerString(ownerToken), "principal": ownerString(ownerDIDAW)}),
		required: []string{"app_id", "installation_id", "role", "principal"},
	}
}

func appFields(extra map[string]ownerField) map[string]ownerField {
	fields := map[string]ownerField{"app_id": ownerString(ownerAppID), "installation_id": ownerString(ownerUUID)}
	for name, field := range extra {
		fields[name] = field
	}
	return fields
}

var ownerSubjects = map[string]ownerSubject{
	"hook-binding.activate":     bindingSubject(),
	"hook-binding.revoke":       bindingSubject(),
	"hook-binding.activate-set": bindingSetSubject(),
	"app-role.designate":        enrolmentSubject(),
	"app-role.revoke":           revocationSubject(),
	"app-credential.recover":    enrolmentSubject(),
	"human-role.designate":      humanHoldingSubject(),
	"human-credential.replace":  humanHoldingSubject(),
	"human-role.revoke":         humanRevocationSubject(),
	"logs.retention.set": {
		fields: appFields(map[string]ownerField{
			"event_class": ownerString(ownerEventClass), "retention": ownerEnum("keep", "days"),
			"retention_days": ownerInteger(1, 36500),
		}),
		required: []string{"app_id", "installation_id", "event_class", "retention"},
		when:     []ownerCondition{{field: "retention", value: "days", require: []string{"retention_days"}}},
	},
	"logs.erase": {
		fields: appFields(map[string]ownerField{
			"erase_scope": ownerEnum("actor", "range"), "actor_ref": ownerString(ownerRef),
			"chain_epoch": ownerInteger(1, strictjson.MaxSafeInteger), "team_seq_first": ownerInteger(1, strictjson.MaxSafeInteger),
			"team_seq_last": ownerInteger(1, strictjson.MaxSafeInteger), "reason_code": ownerString(ownerToken),
		}),
		required: []string{"app_id", "installation_id", "erase_scope", "reason_code"},
		when: []ownerCondition{
			{field: "erase_scope", value: "actor", require: []string{"actor_ref"}},
			{field: "erase_scope", value: "range", require: []string{"chain_epoch", "team_seq_first", "team_seq_last"}},
		},
	},
	"logs.legal-hold.set": {
		fields: appFields(map[string]ownerField{
			"hold_id": ownerString(ownerRef), "hold_scope": ownerEnum("all", "actor"),
			"actor_ref": ownerString(ownerRef), "reason_code": ownerString(ownerToken),
		}),
		required: []string{"app_id", "installation_id", "hold_id", "hold_scope", "reason_code"},
		when:     []ownerCondition{{field: "hold_scope", value: "actor", require: []string{"actor_ref"}}},
	},
	"logs.legal-hold.release": {
		fields:   appFields(map[string]ownerField{"hold_id": ownerString(ownerRef)}),
		required: []string{"app_id", "installation_id", "hold_id"},
	},
}

// OwnerAct is a verified owner act.
type OwnerAct struct {
	Fields   map[string]any
	Act      string
	TeamID   string
	Audience string
	Subject  map[string]any
	Nonce    string

	issuedAt, expiresAt time.Time
}

// ownerActTime parses a time that must be in its one canonical spelling.
func ownerActTime(value string) (time.Time, error) {
	parsed, err := time.Parse(ownerActTimeLayout, value)
	if err != nil || parsed.UTC().Format(ownerActTimeLayout) != value {
		return time.Time{}, strictjson.Refuse("invalid_value", "time")
	}
	return parsed, nil
}

// OwnerActSigningBytes validates an owner act and returns the bytes the team
// key signs: the prefix followed by the act's canonical JSON. It refuses what
// the act itself gets wrong, its fields, subject and lifetime, so a signer
// never produces bytes a verifier refuses for their content.
func OwnerActSigningBytes(act map[string]any) ([]byte, error) {
	canonical, err := strictjson.Canonical(act)
	if err != nil {
		return nil, err
	}
	parsed, err := strictjson.ParseCanonicalObject(canonical)
	if err != nil {
		return nil, err
	}
	checked, err := checkOwnerAct(parsed)
	if err != nil {
		return nil, err
	}
	if checked.expiresAt.Sub(checked.issuedAt) > OwnerActMaxLifetime {
		return nil, strictjson.Refuse("lifetime_too_long", "an owner act lives at most %s", OwnerActMaxLifetime)
	}
	return append([]byte(OwnerActPrefix), canonical...), nil
}

// SignOwnerAct signs an owner act with the team's controller key, which must
// be the act's team_key_did.
func SignOwnerAct(teamKey ed25519.PrivateKey, act map[string]any) ([]byte, string, error) {
	signing, err := OwnerActSigningBytes(act)
	if err != nil {
		return nil, "", err
	}
	if act["team_key_did"] != ComputeDIDKey(teamKey.Public().(ed25519.PublicKey)) {
		return nil, "", strictjson.Refuse("owner_required", "the key is not the act's team key")
	}
	return signing, signaturewire.SignStd(teamKey, signing), nil
}

// OwnerActVerifyOptions are the verifier's own facts, all required.
// CurrentTeamKeyDID is the team key read fresh from the team's registry;
// Acts is the verifier's closed vocabulary; ExpectedSubject is the stored row
// the act must name exactly; and NonceUsed reports a nonce already consumed.
type OwnerActVerifyOptions struct {
	TeamID            string
	CurrentTeamKeyDID string
	Audience          string
	Acts              []string
	Now               time.Time
	ExpectedSubject   map[string]any
	NonceUsed         func(nonce string) bool
}

// VerifyOwnerAct checks an owner act in the contract's order and returns it,
// or the first refusal.
//
// It proves that the act was signed by the team's current controller key, for
// this verifier, within its lifetime, naming the expected subject. It cannot
// tell who held the key: that only the organization owner signs, after a
// fresh step-up, is the signing deployment's obligation. The caller inserts
// the nonce under a unique constraint in the act's effect transaction, so two
// concurrent uses of one act cannot both commit.
func VerifyOwnerAct(signing []byte, signature string, opts OwnerActVerifyOptions) (*OwnerAct, error) {
	if opts.TeamID == "" || opts.CurrentTeamKeyDID == "" || opts.Audience == "" || len(opts.Acts) == 0 ||
		opts.Now.IsZero() || opts.ExpectedSubject == nil || opts.NonceUsed == nil {
		return nil, strictjson.Refuse("verifier_misconfigured", "every verifier option is required")
	}
	if !bytes.HasPrefix(signing, []byte(OwnerActPrefix)) {
		return nil, strictjson.Refuse("wrong_prefix", "signing bytes do not start with %q", OwnerActPrefix)
	}
	fields, err := strictjson.ParseCanonicalObject(signing[len(OwnerActPrefix):])
	if err != nil {
		return nil, err
	}
	act, err := checkOwnerAct(fields)
	if err != nil {
		return nil, err
	}
	if act.TeamID != opts.TeamID {
		return nil, strictjson.Refuse("team_mismatch", "act for %s, expected %s", act.TeamID, opts.TeamID)
	}
	if act.Audience != opts.Audience {
		return nil, strictjson.Refuse("audience_mismatch", "act for %s", act.Audience)
	}
	if !containsString(opts.Acts, act.Act) {
		return nil, strictjson.Refuse("act_not_allowed", "%s is not in this verifier's vocabulary", act.Act)
	}
	issued, expires := act.issuedAt, act.expiresAt
	if expires.Sub(issued) > OwnerActMaxLifetime {
		return nil, strictjson.Refuse("lifetime_too_long", "an owner act lives at most %s", OwnerActMaxLifetime)
	}
	if issued.After(opts.Now.Add(OwnerActClockSkew)) {
		return nil, strictjson.Refuse("not_yet_valid", "issued at %s", fields["issued_at"])
	}
	if !opts.Now.Before(expires) {
		return nil, strictjson.Refuse("expired", "expired at %s", fields["expires_at"])
	}
	if fields["team_key_did"] != opts.CurrentTeamKeyDID {
		return nil, strictjson.Refuse("owner_required", "not signed for the team's current controller key")
	}
	public, err := ExtractPublicKey(opts.CurrentTeamKeyDID)
	if err != nil {
		return nil, strictjson.Refuse("bad_signature", "current team key does not decode")
	}
	sig, err := strictjson.DecodeSignature(signature)
	if err != nil {
		return nil, err
	}
	if !signaturewire.Verify(signaturewire.Proof{PublicKey: public, Payload: signing, Signature: sig}) {
		return nil, strictjson.Refuse("bad_signature", "signature does not verify under the team key")
	}
	if opts.NonceUsed(act.Nonce) {
		return nil, strictjson.Refuse("nonce_reused", "%s", act.Nonce)
	}
	matches, err := strictjson.EqualValues(canonicaljson.Comparison{Expected: opts.ExpectedSubject, Actual: act.Subject})
	if err != nil {
		return nil, err
	}
	if !matches {
		return nil, strictjson.Refuse("subject_mismatch", "the act names a different subject")
	}
	return act, nil
}

func checkOwnerAct(f map[string]any) (*OwnerAct, error) {
	if err := ownerKeys(f, "", []string{"v", "type", "act", "team_id", "aud", "team_key_did", "subject", "issued_at", "expires_at", "nonce"}, nil); err != nil {
		return nil, err
	}
	if v, ok := f["v"].(int64); !ok || v != 1 {
		return nil, strictjson.Refuse("invalid_value", "v")
	}
	if f["type"] != "aweb.owner-act" {
		return nil, strictjson.Refuse("invalid_value", "type")
	}
	actName, _ := f["act"].(string)
	spec, known := ownerSubjects[actName]
	if !known {
		return nil, strictjson.Refuse("unknown_act", "%v", f["act"])
	}
	for _, check := range []struct {
		name    string
		pattern *regexp.Regexp
	}{
		{"aud", ownerOrigin}, {"expires_at", ownerTime}, {"issued_at", ownerTime},
		{"nonce", ownerNonce}, {"team_id", ownerTeamID}, {"team_key_did", ownerDIDKey},
	} {
		if value, ok := f[check.name].(string); !ok || !check.pattern.MatchString(value) {
			return nil, strictjson.Refuse("invalid_value", "%s", check.name)
		}
	}
	issued, err := ownerActTime(f["issued_at"].(string))
	if err != nil {
		return nil, strictjson.Refuse("invalid_value", "issued_at")
	}
	expires, err := ownerActTime(f["expires_at"].(string))
	if err != nil {
		return nil, strictjson.Refuse("invalid_value", "expires_at")
	}
	if !expires.After(issued) {
		return nil, strictjson.Refuse("invalid_value", "expires_at must follow issued_at")
	}
	if _, err := ExtractPublicKey(f["team_key_did"].(string)); err != nil {
		return nil, strictjson.Refuse("invalid_value", "team_key_did is not an Ed25519 did:key")
	}
	subject, ok := f["subject"].(map[string]any)
	if !ok {
		return nil, strictjson.Refuse("invalid_value", "subject is not an object")
	}
	if err := checkOwnerSubject(spec, subject); err != nil {
		return nil, err
	}
	if first, ok := subject["team_seq_first"].(int64); ok && first > subject["team_seq_last"].(int64) {
		return nil, strictjson.Refuse("invalid_value", "subject.team_seq_last precedes team_seq_first")
	}
	return &OwnerAct{
		Fields: f, Act: actName, TeamID: f["team_id"].(string), Audience: f["aud"].(string),
		Subject: subject, Nonce: f["nonce"].(string), issuedAt: issued, expiresAt: expires,
	}, nil
}

func checkOwnerSubject(spec ownerSubject, subject map[string]any) error {
	required := append([]string{}, spec.required...)
	conditional := map[string]bool{}
	for _, c := range spec.when {
		for _, name := range c.require {
			conditional[name] = true
		}
	}
	for _, c := range spec.when {
		if subject[c.field] == c.value {
			required = append(required, c.require...)
		}
	}
	var optional []string
	for name := range spec.fields {
		if !conditional[name] && !containsString(spec.required, name) {
			optional = append(optional, name)
		}
	}
	allowedConditional := map[string]bool{}
	for _, name := range required {
		allowedConditional[name] = true
	}
	for name := range subject {
		if conditional[name] && !allowedConditional[name] {
			return strictjson.Refuse("unknown_field", "subject.%s", name)
		}
	}
	if err := ownerKeys(subject, "subject.", required, optional); err != nil {
		return err
	}
	names := make([]string, 0, len(subject))
	for name := range subject {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !spec.fields[name].accepts(subject[name]) {
			return strictjson.Refuse("invalid_value", "subject.%s", name)
		}
	}
	return nil
}

func (f ownerField) accepts(value any) bool {
	switch {
	case f.truth:
		return value == true
	case f.integer:
		n, ok := value.(int64)
		return ok && n >= f.min && n <= f.max
	case f.list:
		items, ok := value.([]any)
		if !ok || len(items) > maxOwnerActItems || (f.nonEmpty && len(items) == 0) {
			return false
		}
		// Strictly ascending by code point, so the list is distinct and
		// every signer of the same subject signs the same bytes.
		previous := ""
		for i, item := range items {
			s, ok := item.(string)
			if !ok || !f.pattern.MatchString(s) || (i > 0 && s <= previous) {
				return false
			}
			previous = s
		}
		return true
	case f.enum != nil:
		s, ok := value.(string)
		return ok && containsString(f.enum, s)
	default:
		s, ok := value.(string)
		return ok && f.pattern.MatchString(s)
	}
}

func ownerKeys(object map[string]any, prefix string, required, optional []string) error {
	allowed := map[string]bool{}
	for _, name := range append(append([]string{}, required...), optional...) {
		allowed[name] = true
	}
	names := make([]string, 0, len(object))
	for name := range object {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !allowed[name] {
			return strictjson.Refuse("unknown_field", "%s%s", prefix, name)
		}
	}
	sorted := append([]string{}, required...)
	sort.Strings(sorted)
	for _, name := range sorted {
		if _, present := object[name]; !present {
			return strictjson.Refuse("missing_field", "%s%s", prefix, name)
		}
	}
	return nil
}

func containsString(options []string, value string) bool {
	for _, option := range options {
		if option == value {
			return true
		}
	}
	return false
}
