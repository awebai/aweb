import TrustWeb.Standing

/-!
# Paired cases for standing admission

Each changed standing decision has an admitted case and refused neighbours.
A refused neighbour differs from its admitted case in one input. The
decisions are checked by evaluation or by the rows of the standing
layer. The registry and the request target are logical values here; cases
that need the real registry transaction or the request target belong to the
integration suites.

The example registry has issuer 7. Its member credential is committed at cut
2 and ended at cut 5, which publishes the credential's handle 55. Cut `c`
commits at time `100 * c`. The statement is issued at cut 3, time 300, with
the original deadline of 1800 seconds, so it expires at 2100.
-/

namespace TrustWeb

/-- The example member's exact team certificate. -/
def standingCaseCredential : StandingCredential :=
  { organisation := 1, team := .named 1, member := 10, credential := 100 }

/-- The registry in which the member is committed at cut 2 and removed at cut 5. -/
def standingCaseRegistry : StandingRegistry where
  issuer := 7
  credentials := fun cut => if 2 ≤ cut ∧ cut < 5 then [standingCaseCredential] else []
  time := fun cut => 100 * cut
  handle := fun _ _ => 55
  feed := fun cut => if cut = 5 then [55] else []

/-- The same history with the revoke at cut 5 aborted: it has no place in the
committed history, so the member stays and no handle is published. The
registry stays idle after cut 3. -/
def standingCaseAbortedRegistry : StandingRegistry where
  issuer := 7
  credentials := fun cut => if 2 ≤ cut then [standingCaseCredential] else []
  time := fun cut => if cut ≤ 3 then 100 * cut else 10000
  handle := fun _ _ => 55
  feed := fun _ => []

/-- The statement issued at cut 3 with the original deadline. -/
def standingCaseStatement : StandingStatement :=
  { issuer := 7, memberCredential := standingCaseCredential, cut := 3, expiry := 2100,
    handle := 55, signatureValid := true }

/-- The verifier with a complete prefix applied to cut 3, observed at time 310. -/
def standingCaseVerifier : StandingVerifier :=
  { issuer := 7, applied := 3, observedAt := 310, now := 320, complete := true,
    rows := [standingCaseCredential], denied := [] }

/-- The member's ordinary signed request. -/
def standingCaseRequest : StandingRequest :=
  { memberCredential := standingCaseCredential, signer := 10, binding := 1,
    signatureValid := true, createsAuthority := false }

/-! ## Row 79: issuance at the committed cut with the original deadline -/

theorem standing_case_issued : StandingIssued standingCaseRegistry standingCaseStatement := by
  unfold StandingIssued; decide

theorem standing_case_issued_past_deadline_refused :
    ¬ StandingIssued standingCaseRegistry { standingCaseStatement with expiry := 2101 } := by
  unfold StandingIssued; decide

/-- Issued at the commit at cut 2, time 200, and expiring within its deadline. -/
theorem standing_case_issued_at_commit :
    StandingIssued standingCaseRegistry { standingCaseStatement with cut := 2, expiry := 1900 } := by
  unfold StandingIssued; decide

theorem standing_case_issued_before_commit_refused :
    ¬ StandingIssued standingCaseRegistry { standingCaseStatement with cut := 1, expiry := 1900 } := by
  unfold StandingIssued; decide

theorem standing_case_issued_other_issuer_refused :
    ¬ StandingIssued standingCaseRegistry { standingCaseStatement with issuer := 8 } := by
  unfold StandingIssued; decide

theorem standing_case_issued_other_handle_refused :
    ¬ StandingIssued standingCaseRegistry { standingCaseStatement with handle := 56 } := by
  unfold StandingIssued; decide

/-! ## Row 80: the admitted case, with reconciled rows and a sound observation -/

theorem standing_case_admits :
    StandingAdmits standingCaseVerifier standingCaseRequest standingCaseStatement := by
  decide

theorem standing_case_rows_applied : StandingRowsApplied standingCaseRegistry standingCaseVerifier :=
  ⟨rfl, fun _ => Iff.rfl⟩

theorem standing_case_observation_sound :
    StandingObservationSound standingCaseRegistry standingCaseVerifier :=
  ⟨fun _ _ ordered => Nat.mul_le_mul_left 100 ordered, by decide⟩

/-! ## Row 81: the exact issuer and both signature verdicts -/

theorem standing_case_other_issuer_refused :
    ¬ StandingAdmits standingCaseVerifier standingCaseRequest
      { standingCaseStatement with issuer := 8 } := by
  decide

theorem standing_case_request_signature_refused :
    ¬ StandingAdmits standingCaseVerifier { standingCaseRequest with signatureValid := false }
      standingCaseStatement := by
  decide

theorem standing_case_statement_signature_refused :
    ¬ StandingAdmits standingCaseVerifier standingCaseRequest
      { standingCaseStatement with signatureValid := false } := by
  decide

/-! ## Row 82: the exact credential and signer -/

theorem standing_case_other_certificate_refused :
    ¬ StandingAdmits standingCaseVerifier
      { standingCaseRequest with memberCredential := { standingCaseCredential with credential := 101 } }
      standingCaseStatement := by
  decide

theorem standing_case_other_team_refused :
    ¬ StandingAdmits standingCaseVerifier
      { standingCaseRequest with memberCredential := { standingCaseCredential with team := .named 2 } }
      standingCaseStatement := by
  decide

theorem standing_case_other_organisation_refused :
    ¬ StandingAdmits standingCaseVerifier
      { standingCaseRequest with memberCredential := { standingCaseCredential with organisation := 2 } }
      standingCaseStatement := by
  decide

theorem standing_case_other_member_refused :
    ¬ StandingAdmits standingCaseVerifier
      { standingCaseRequest with memberCredential := { standingCaseCredential with member := 11 } }
      standingCaseStatement := by
  decide

theorem standing_case_other_signer_refused :
    ¬ StandingAdmits standingCaseVerifier { standingCaseRequest with signer := 11 }
      standingCaseStatement := by
  decide

/-! ## Row 83: the statement expiry edge

The observation is fresh on both sides of the edge, so only expiry decides. -/

theorem standing_case_before_expiry_admits :
    StandingAdmits { standingCaseVerifier with observedAt := 2090, now := 2099 }
      standingCaseRequest standingCaseStatement := by
  decide

theorem standing_case_at_expiry_refused :
    ¬ StandingAdmits { standingCaseVerifier with observedAt := 2090, now := 2100 }
      standingCaseRequest standingCaseStatement := by
  decide

/-! ## Row 84: the 30-second edge while the feed is idle

An authenticated observation of the unchanged cut 3 renews freshness. -/

theorem standing_case_idle_last_second_admits :
    StandingAdmits { standingCaseVerifier with now := 339 } standingCaseRequest
      standingCaseStatement := by
  decide

theorem standing_case_idle_stale_refused :
    ¬ StandingAdmits { standingCaseVerifier with now := 340 } standingCaseRequest
      standingCaseStatement := by
  decide

theorem standing_case_idle_renewed_admits :
    StandingAdmits { standingCaseVerifier with observedAt := 340, now := 340 } standingCaseRequest
      standingCaseStatement := by
  decide

theorem standing_case_observation_ahead_refused :
    ¬ StandingAdmits { standingCaseVerifier with now := 309 } standingCaseRequest
      standingCaseStatement := by
  decide

/-! ## Row 85: a lost prefix and a complete resync -/

theorem standing_case_lost_prefix_refused :
    ¬ StandingAdmits { standingCaseVerifier with complete := false } standingCaseRequest
      standingCaseStatement := by
  decide

theorem standing_case_statement_ahead_refused :
    ¬ StandingAdmits standingCaseVerifier standingCaseRequest
      { standingCaseStatement with cut := 4, expiry := 2200 } := by
  decide

theorem standing_case_resynced_admits :
    StandingAdmits { standingCaseVerifier with applied := 4, observedAt := 410, now := 420 }
      standingCaseRequest { standingCaseStatement with cut := 4, expiry := 2200 } := by
  decide

theorem standing_case_resynced_rows_applied :
    StandingRowsApplied standingCaseRegistry
      { standingCaseVerifier with applied := 4, observedAt := 410, now := 420 } :=
  ⟨rfl, fun _ => Iff.rfl⟩

/-! ## Row 86: a positive row added and removed -/

theorem standing_case_row_missing_refused :
    ¬ StandingAdmits { standingCaseVerifier with rows := [] } standingCaseRequest
      standingCaseStatement := by
  decide

theorem standing_case_row_added_admits :
    StandingAdmits { standingCaseVerifier with applied := 2, observedAt := 210, now := 220 }
      standingCaseRequest
      { standingCaseStatement with cut := 2, expiry := 2000 } := by
  decide

theorem standing_case_row_added_rows_applied :
    StandingRowsApplied standingCaseRegistry
      { standingCaseVerifier with applied := 2, observedAt := 210, now := 220 } :=
  ⟨rfl, fun _ => Iff.rfl⟩

/-- Before the commit at cut 2, reconciled rows have no row for the member. -/
theorem standing_case_before_row_refused (verifier : StandingVerifier) (statement : StandingStatement)
    (rows : StandingRowsApplied standingCaseRegistry verifier) (early : verifier.applied < 2) :
    ¬ StandingAdmits verifier standingCaseRequest statement := by
  intro admitted
  have member := standing_admitted_member_at_cut rows admitted
  have absent : standingCaseRegistry.credentials verifier.applied = [] := by
    simp [standingCaseRegistry]; omega
  rw [absent] at member
  simp at member

/-- After the removal at cut 5 is applied, reconciled rows have no row for the
member, whatever statement is presented. -/
theorem standing_case_row_removed_refused (verifier : StandingVerifier) (statement : StandingStatement)
    (rows : StandingRowsApplied standingCaseRegistry verifier) (removed : 5 ≤ verifier.applied) :
    ¬ StandingAdmits verifier standingCaseRequest statement := by
  intro admitted
  have member := standing_admitted_member_at_cut rows admitted
  have absent : standingCaseRegistry.credentials verifier.applied = [] := by
    simp [standingCaseRegistry]; omega
  rw [absent] at member
  simp at member

/-! ## Row 87: a committed deny and an aborted revoke

The same idle verifier, applied to cut 3 and observed at 520, is sound for the
aborted history and admits. For the committed removal no verifier behind it
can have a sound observation that late, and every verifier with the deny
applied refuses. -/

/-- The idle verifier at time 530. -/
def standingCaseIdleVerifier : StandingVerifier :=
  { standingCaseVerifier with observedAt := 520, now := 530 }

theorem standing_case_aborted_revoke_admits :
    StandingAdmits standingCaseIdleVerifier standingCaseRequest standingCaseStatement := by
  decide

theorem standing_case_aborted_revoke_premises :
    StandingRowsApplied standingCaseAbortedRegistry standingCaseIdleVerifier ∧
    StandingObservationSound standingCaseAbortedRegistry standingCaseIdleVerifier ∧
    StandingDenialsApplied standingCaseAbortedRegistry standingCaseIdleVerifier standingCaseStatement := by
  refine ⟨⟨rfl, fun _ => Iff.rfl⟩, ⟨?_, by decide⟩, ?_⟩
  · intro start finish ordered
    simp only [standingCaseAbortedRegistry]
    split <;> split <;> omega
  · intro _ _ published
    simp [standingCaseAbortedRegistry] at published

theorem standing_case_committed_feed_complete : StandingFeedComplete standingCaseRegistry := by
  intro credential start finish ordered present absent
  simp only [standingCaseRegistry] at present absent
  split at present
  · split at absent
    · exact absurd present absent
    · exact ⟨5, by omega, by omega, by simp [standingCaseRegistry]⟩
  · simp at present

theorem standing_case_committed_unsound_late_observation :
    ¬ StandingObservationSound standingCaseRegistry standingCaseIdleVerifier := by
  intro sound
  have late := sound.2
  simp [standingCaseRegistry, standingCaseIdleVerifier, standingCaseVerifier] at late

/-- By 30 seconds after the committed removal, a verifier still at cut 3 with
a sound observation refuses. -/
theorem standing_case_committed_removal_refused (verifier : StandingVerifier)
    (applied : StandingDenialsApplied standingCaseRegistry verifier standingCaseStatement)
    (sound : StandingObservationSound standingCaseRegistry verifier) (late : 530 ≤ verifier.now) :
    ¬ StandingAdmits verifier standingCaseRequest standingCaseStatement :=
  standing_removal_bound standing_case_issued standing_case_committed_feed_complete applied sound
    (removed := 5) (by decide) (by decide) (by show 100 * 5 + 30 ≤ verifier.now; omega)

theorem standing_case_committed_deny_refused :
    ¬ StandingAdmits { standingCaseIdleVerifier with applied := 5, denied := [55] }
      standingCaseRequest standingCaseStatement := by
  decide

/-! ## Row 88: the live authority lane after removal

The owner decides from the committed membership at the decision's cut, for
the exact signed request. -/

/-- The owner's live decision at a cut: the exact request binding 1, by a
member at that cut. -/
def standingCaseOwnerAt (cut : Nat) (request : StandingRequest) : Prop :=
  request.binding = 1 ∧ request.memberCredential ∈ standingCaseRegistry.credentials cut

instance standingCaseOwnerAt.decidable (cut : Nat) (request : StandingRequest) :
    Decidable (standingCaseOwnerAt cut request) := by
  unfold standingCaseOwnerAt; infer_instance

/-- The member's authority-creating request. -/
def standingCaseCreation : StandingRequest :=
  { standingCaseRequest with createsAuthority := true }

theorem standing_case_live_member_admits :
    LiveAuthorityAdmits (standingCaseOwnerAt 3) standingCaseCreation := by
  unfold LiveAuthorityAdmits; decide

theorem standing_case_live_after_removal_refused :
    ¬ LiveAuthorityAdmits (standingCaseOwnerAt 5) standingCaseCreation := by
  unfold LiveAuthorityAdmits; decide

theorem standing_case_live_other_request_refused :
    ¬ LiveAuthorityAdmits (standingCaseOwnerAt 3) { standingCaseCreation with binding := 2 } := by
  unfold LiveAuthorityAdmits; decide

theorem standing_case_live_signature_refused :
    ¬ LiveAuthorityAdmits (standingCaseOwnerAt 3) { standingCaseCreation with signatureValid := false } := by
  unfold LiveAuthorityAdmits; decide

theorem standing_case_live_ordinary_refused :
    ¬ LiveAuthorityAdmits (standingCaseOwnerAt 3) standingCaseRequest := by
  unfold LiveAuthorityAdmits; decide

/-- The unexpired statement does not stand in for the live decision. -/
theorem standing_case_statement_cannot_create :
    ¬ StandingAdmits standingCaseVerifier standingCaseCreation standingCaseStatement := by
  decide

/-- A local seat signs as key 10. Its registered ancestor signs as key 20 at
registry 8. The two registry feeds have independent cuts and handles. -/
private def crossRow : ConnectedStanding := ⟨standingCaseCredential, 7, 8, 20, 200, some 66⟩
private def identityProof : IdentityStandingStatement := ⟨8, 20, 200, 1, 2000, 66, true⟩
/-- All inputs that a product adapter needs for one ordinary admission. -/
structure StandingFixture where
  row : ConnectedStanding
  teamView : StandingVerifier
  identityView : StandingVerifier
  request : StandingRequest
  evidence : List StandingEvidence

def StandingFixture.admitted (c : StandingFixture) : Bool :=
  decide (OrdinaryStandingAdmits c.row
    (fun i => if i = c.row.teamIssuer then c.teamView else c.identityView) c.request c.evidence)

private def crossFixture : StandingFixture :=
  ⟨crossRow, standingCaseVerifier, { standingCaseVerifier with issuer := 8, applied := 1, rows := [] },
    standingCaseRequest, [.team standingCaseStatement, .identity identityProof]⟩

/-- Both admitted shapes and their refused neighbours. The rule computes the
verdict. The final Boolean records which behaviour the fixture is testing. -/
def standingFixtures : List (String × StandingFixture × Bool) :=
  let c := crossFixture
  let team := StandingEvidence.team standingCaseStatement
  let id := StandingEvidence.identity identityProof
  let same := { c with row := { c.row with identityIssuer := 7, identityHandle := none }, evidence := [team] }
  [("ordinary-one-issuer", same, true), ("ordinary-two-issuers", c, true),
   ("missing-team", { same with evidence := [] }, false),
   ("missing-identity", { c with evidence := [team] }, false),
   ("reversed", { c with evidence := [id, team] }, false),
   ("duplicate-team", { c with evidence := [team, team] }, false),
   ("extra-identity", { same with evidence := [team, id] }, false),
   ("extra-third", { c with evidence := [team, id, id] }, false),
   ("missing-handle", { c with row := { c.row with identityHandle := none } }, false),
   ("replaced-handle", { c with row := { c.row with identityHandle := some 77 } }, false),
   ("wrong-identity-key", { c with row := { c.row with identityKey := 10 } }, false),
   ("wrong-identity-cert", { c with row := { c.row with identityCertificate := 201 } }, false),
   ("wrong-identity-issuer", { c with evidence := [team, .identity { identityProof with issuer := 7 }] }, false),
   ("wrong-identity-view", { c with identityView := c.teamView }, false),
   ("bad-identity-signature", { c with evidence := [team, .identity { identityProof with signatureValid := false }] }, false),
   ("bad-request-signature", { c with request := { c.request with signatureValid := false } }, false),
   ("identity-expired", { c with evidence := [team, .identity { identityProof with expiry := 320 }] }, false),
   ("identity-stale", { c with identityView := { c.identityView with now := 340 } }, false),
   ("identity-gap", { c with identityView := { c.identityView with complete := false } }, false),
   ("identity-cut-ahead", { c with identityView := { c.identityView with applied := 0 } }, false),
   ("team-denied", { c with teamView := { c.teamView with denied := [55] } }, false),
   ("identity-denied", { c with identityView := { c.identityView with denied := [66] } }, false),
   ("authority-creating", { c with request := { c.request with createsAuthority := true } }, false)]

theorem standing_fixtures_match : standingFixtures.all (fun (_, c, expected) => c.admitted == expected) = true := by
  decide

end TrustWeb
