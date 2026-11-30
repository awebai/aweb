import TrustWeb.Model

/-!
# Standing statements and the ordered registry feed

This layer models the admission decision using verified evidence. Its values
are logical inputs. The request contract, encoding and transport live outside
this model.
-/

namespace TrustWeb

/-- The exact team certificate the request uses. The credential number
abstracts the certificate's full verified binding. -/
structure StandingCredential where
  organisation : Org
  team : Team
  member : Key
  credential : Nat
  deriving DecidableEq, Repr

/-- The registry's signed ordinary membership evidence and its committed cut.
The handle abstracts the opaque invalidation binding. Signature validity is
a verification result, outside the signed fields. -/
structure StandingStatement where
  issuer : Nat
  memberCredential : StandingCredential
  cut : Nat
  expiry : Nat
  handle : Nat
  signatureValid : Bool
  deriving DecidableEq, Repr

/-- Committed member credentials, commit times and opaque invalidations of a
single issuer. A rolled-back change has no place in this history. -/
structure StandingRegistry where
  issuer : Nat
  credentials : Nat → List StandingCredential
  time : Nat → Nat
  handle : Nat → StandingCredential → Nat
  feed : Nat → List Nat

/-- Issuance attests the exact live credential and its handle at one cut.
Times in this layer are seconds. Expiry is bound to the original cut. -/
def StandingIssued (registry : StandingRegistry) (statement : StandingStatement) : Prop :=
  statement.issuer = registry.issuer ∧
  statement.memberCredential ∈ registry.credentials statement.cut ∧
  statement.handle = registry.handle statement.cut statement.memberCredential ∧
  statement.expiry ≤ registry.time statement.cut + 1800

/-- The authority and state available locally when a new request is decided.
`observedAt` is the issuer's authenticated time for the applied cut. `now`
is a qualified upper bound on issuer time. An incomplete prefix is unusable. -/
structure StandingVerifier where
  issuer : Nat
  applied : Nat
  observedAt : Nat
  now : Nat
  complete : Bool
  rows : List StandingCredential
  denied : List Nat
  deriving Repr

/-- The exact credential, signer and existing signature-verification result.
The service classifies the act and supplies its exact request binding. -/
structure StandingRequest where
  memberCredential : StandingCredential
  signer : Key
  binding : Nat
  signatureValid : Bool
  createsAuthority : Bool
  deriving DecidableEq, Repr

/-- An observation is usable for a new ordinary effect for less than 30 seconds.
The same rule applies to an authenticated observation of an unchanged cut. -/
def StandingFresh (verifier : StandingVerifier) : Prop :=
  verifier.complete = true ∧ verifier.observedAt ≤ verifier.now ∧
  verifier.now < verifier.observedAt + 30

instance StandingFresh.decidable (verifier : StandingVerifier) : Decidable (StandingFresh verifier) := by
  unfold StandingFresh
  infer_instance

/-- The checks common to team and identity statements at their own issuer. -/
def StandingUsable (v : StandingVerifier) (issuer cut expiry handle : Nat) (signature : Bool) : Prop :=
  issuer = v.issuer ∧ cut ≤ v.applied ∧ v.now < expiry ∧ StandingFresh v ∧
  handle ∉ v.denied ∧ signature = true

instance (v : StandingVerifier) (issuer cut expiry handle : Nat) (signature : Bool) :
    Decidable (StandingUsable v issuer cut expiry handle signature) := by
  unfold StandingUsable
  infer_instance

/-- Ordinary admission uses only the already authenticated statement, the
request and local state. A matching deny defeats the statement regardless of
when the verifier first saw it. -/
def StandingAdmits (verifier : StandingVerifier) (request : StandingRequest)
    (statement : StandingStatement) : Prop :=
  request.createsAuthority = false ∧ request.signatureValid = true ∧
  statement.memberCredential = request.memberCredential ∧ request.signer = statement.memberCredential.member ∧
  statement.memberCredential ∈ verifier.rows ∧
  StandingUsable verifier statement.issuer statement.cut statement.expiry statement.handle statement.signatureValid

instance StandingAdmits.decidable (verifier : StandingVerifier) (request : StandingRequest)
    (statement : StandingStatement) : Decidable (StandingAdmits verifier request statement) := by
  unfold StandingAdmits
  infer_instance

/-- An authority-creating act needs its owner's live decision for this exact
request. The predicate represents a decision at the effect boundary. -/
def LiveAuthorityAdmits (authorisesNow : StandingRequest → Prop) (request : StandingRequest) : Prop :=
  request.createsAuthority = true ∧ request.signatureValid = true ∧ authorisesNow request

/-- The complete local view binds to the selected registry and contains its
positive credential rows at the applied cut. -/
def StandingRowsApplied (registry : StandingRegistry) (verifier : StandingVerifier) : Prop :=
  verifier.issuer = registry.issuer ∧
  ∀ credential, credential ∈ verifier.rows ↔ credential ∈ registry.credentials verifier.applied

/-- Applied invalidations stay in the local deny state for every still-live
statement they can defeat. -/
def StandingDenialsApplied (registry : StandingRegistry) (verifier : StandingVerifier)
    (statement : StandingStatement) : Prop :=
  ∀ cut, cut ≤ verifier.applied → statement.handle ∈ registry.feed cut →
    verifier.now < statement.expiry → statement.handle ∈ verifier.denied

/-- A committed change that ends exact membership retires its handle within
that same committed history. -/
def StandingFeedComplete (registry : StandingRegistry) : Prop :=
  ∀ credential start finish, start ≤ finish → credential ∈ registry.credentials start →
    credential ∉ registry.credentials finish →
    ∃ cut, start < cut ∧ cut ≤ finish ∧ registry.handle start credential ∈ registry.feed cut

/-- Commit times are monotone. The authenticated observation of an applied
point precedes or meets the next commit. These are premises about the issuer. -/
def StandingObservationSound (registry : StandingRegistry) (verifier : StandingVerifier) : Prop :=
  (∀ start finish, start ≤ finish → registry.time start ≤ registry.time finish) ∧
  verifier.observedAt ≤ registry.time (verifier.applied + 1)

/-- An ordinary admission with reconciled positive rows has the exact
credential at its applied cut. -/
theorem standing_admitted_member_at_cut {registry : StandingRegistry} {verifier : StandingVerifier}
    {request : StandingRequest} {statement : StandingStatement}
    (rows : StandingRowsApplied registry verifier) (admitted : StandingAdmits verifier request statement) :
    request.memberCredential ∈ registry.credentials verifier.applied := by
  obtain ⟨_, _, credential, _, localRow, _⟩ := admitted
  rw [← credential]
  exact (rows.2 _).mp localRow

/-- An expired statement and a stale observation each refuse. -/
theorem standing_expired_refuses {verifier : StandingVerifier} {request : StandingRequest}
    {statement : StandingStatement} (expired : statement.expiry ≤ verifier.now) :
    ¬ StandingAdmits verifier request statement := by
  rintro ⟨_, _, _, _, _, _, _, beforeExpiry, _⟩
  omega

theorem standing_stale_refuses {verifier : StandingVerifier} {request : StandingRequest}
    {statement : StandingStatement} (stale : verifier.observedAt + 30 ≤ verifier.now) :
    ¬ StandingAdmits verifier request statement := by
  rintro ⟨_, _, _, _, _, _, _, _, ⟨_, _, fresh⟩, _⟩
  omega

/-- A matching local invalidation refuses even a newly presented statement. -/
theorem standing_denied_refuses {verifier : StandingVerifier} {request : StandingRequest}
    {statement : StandingStatement} (denied : statement.handle ∈ verifier.denied) :
    ¬ StandingAdmits verifier request statement := by
  rintro ⟨_, _, _, _, _, _, _, _, _, notDenied, _⟩
  exact notDenied denied

/-- After retirement of a handle, an applied deny or an aged observation
ends use of any statement carrying it, at either kind of issuer. -/
theorem standing_handle_retirement_bound {registry : StandingRegistry} {v : StandingVerifier}
    {issuer cut expiry handle retired : Nat} {signature : Bool}
    (retain : retired ≤ v.applied → v.now < expiry → handle ∈ v.denied)
    (observation : StandingObservationSound registry v)
    (elapsed : registry.time retired + 30 ≤ v.now) :
    ¬ StandingUsable v issuer cut expiry handle signature := by
  rintro ⟨_, _, live, ⟨_, _, fresh⟩, notDenied, _⟩
  by_cases delivered : retired ≤ v.applied
  · exact notDenied (retain delivered live)
  · have next : v.applied + 1 ≤ retired := by omega
    have ordered := observation.1 _ _ next
    have observed := observation.2
    omega

/-- Once the committed removal is applied, its deny defeats an unexpired
statement. If application lags, the authenticated observation ages out within
30 seconds of the removal. -/
theorem standing_removal_bound {registry : StandingRegistry} {verifier : StandingVerifier}
    {request : StandingRequest} {statement : StandingStatement} {removed : Nat}
    (issued : StandingIssued registry statement) (complete : StandingFeedComplete registry)
    (applied : StandingDenialsApplied registry verifier statement)
    (observation : StandingObservationSound registry verifier)
    (ordered : statement.cut ≤ removed)
    (ended : statement.memberCredential ∉ registry.credentials removed)
    (elapsed : registry.time removed + 30 ≤ verifier.now) :
    ¬ StandingAdmits verifier request statement := by
  obtain ⟨_, hadMember, handle, _⟩ := issued
  obtain ⟨cut, _, cutBound, retired⟩ := complete _ _ _ ordered hadMember ended
  intro admitted
  obtain ⟨_, _, _, _, _, usable⟩ := admitted
  exact standing_handle_retirement_bound (retired := removed)
    (fun delivered live => applied cut (Nat.le_trans cutBound delivered) (handle ▸ retired) live)
    observation elapsed usable

/-- An ordinary statement cannot admit an authority-creating request. -/
theorem standing_cannot_create_authority {verifier : StandingVerifier} {request : StandingRequest}
    {statement : StandingStatement} (creates : request.createsAuthority = true) :
    ¬ StandingAdmits verifier request statement := by
  intro admitted
  have ordinary := admitted.1
  simp [creates] at ordinary

/-- Verified local row from live connect. The nearest registered identity may be
an ancestor of the local request signer. The two registry selections come from
the checked bindings. The identity handle is recorded at cross-issuer connect. -/
structure ConnectedStanding where
  memberCredential : StandingCredential
  teamIssuer : Nat
  identityIssuer : Nat
  identityKey : Key
  identityCertificate : Nat
  identityHandle : Option Nat

/-- Verified identity-statement fields. The certificate number identifies
the exact signed ID certificate. -/
structure IdentityStandingStatement where
  issuer : Nat
  key : Key
  certificate : Nat
  cut : Nat
  expiry : Nat
  handle : Nat
  signatureValid : Bool

/-- The signed array, decoded in order according to the expected credential type. -/
inductive StandingEvidence where
  | team (statement : StandingStatement)
  | identity (statement : IdentityStandingStatement)

/-- Cross-issuer identity evidence must match the live-connected row, including
its handle, and pass the identity registry's independent feed checks. -/
def IdentityStandingAdmits (row : ConnectedStanding) (v : StandingVerifier)
    (id : IdentityStandingStatement) : Prop :=
  v.issuer = row.identityIssuer ∧ id.key = row.identityKey ∧
  id.certificate = row.identityCertificate ∧ row.identityHandle = some id.handle ∧
  StandingUsable v id.issuer id.cut id.expiry id.handle id.signatureValid

instance (row : ConnectedStanding) (v : StandingVerifier) (id : IdentityStandingStatement) :
    Decidable (IdentityStandingAdmits row v id) := by
  unfold IdentityStandingAdmits
  infer_instance

/-- Ordinary request admission, for one or two issuers. The request signature
verdict covers the entire presented array. Each view is selected independently
from the authenticated row. Only the team credential names the request signer. -/
def OrdinaryStandingAdmits (row : ConnectedStanding) (view : Nat → StandingVerifier)
    (req : StandingRequest) (evidence : List StandingEvidence) : Prop :=
  row.memberCredential = req.memberCredential ∧ (view row.teamIssuer).issuer = row.teamIssuer ∧
  match evidence with
  | [.team team] =>
      row.teamIssuer = row.identityIssuer ∧ StandingAdmits (view row.teamIssuer) req team
  | [.team team, .identity id] =>
      row.teamIssuer ≠ row.identityIssuer ∧ StandingAdmits (view row.teamIssuer) req team ∧
        IdentityStandingAdmits row (view row.identityIssuer) id
  | _ => False

instance (row : ConnectedStanding) (view : Nat → StandingVerifier) (req : StandingRequest)
    (evidence : List StandingEvidence) : Decidable (OrdinaryStandingAdmits row view req evidence) := by
  unfold OrdinaryStandingAdmits
  split <;> infer_instance

/-- Either issuer's applied invalidation independently defeats the cross-issuer request. -/
theorem cross_issuer_denial_refuses {row : ConnectedStanding} {view : Nat → StandingVerifier}
    {req : StandingRequest} {team : StandingStatement} {id : IdentityStandingStatement}
    (denied : team.handle ∈ (view row.teamIssuer).denied ∨ id.handle ∈ (view row.identityIssuer).denied) :
    ¬ OrdinaryStandingAdmits row view req [.team team, .identity id] := by
  rintro ⟨_, _, _, teamOK, _, _, _, _, _, _, _, _, idNotDenied, _⟩
  exact denied.elim (fun h => standing_denied_refuses h teamOK) idNotDenied

/-- Once the identity registry commits retirement of the connected handle,
its own retention and clock premises give the same exclusive bound. This
also covers an identity binding changing while its certificate remains. -/
theorem cross_issuer_identity_removal_bound {row : ConnectedStanding} {view : Nat → StandingVerifier}
    {registry : StandingRegistry} {req : StandingRequest} {team : StandingStatement}
    {id : IdentityStandingStatement} {removed : Nat}
    (selected : registry.issuer = row.identityIssuer)
    (retired : id.handle ∈ registry.feed removed)
    (retained : ∀ cut, cut ≤ (view registry.issuer).applied → id.handle ∈ registry.feed cut →
      (view registry.issuer).now < id.expiry → id.handle ∈ (view registry.issuer).denied)
    (observation : StandingObservationSound registry (view registry.issuer))
    (elapsed : registry.time removed + 30 ≤ (view registry.issuer).now) :
    ¬ OrdinaryStandingAdmits row view req [.team team, .identity id] := by
  rintro ⟨_, _, _, _, _, _, _, _, usable⟩
  rw [← selected] at usable
  exact standing_handle_retirement_bound (retained removed · retired) observation elapsed usable

end TrustWeb
