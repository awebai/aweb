import TrustWeb.Operations
import TrustWeb.Decide

/-!
# Requester ancestry in operation policy

The organisation selects which held-key operations require human ancestry.
The existing approval premise remains independent. Approvals supplied to the
model are authenticated, unused approvals for this exact act (assumption 6).
-/

namespace TrustWeb

/-- A person can request on their own identity. An agent must reach a valid
person through its unrevoked chain under its actual issuer. -/
def HumanBacked (s : State) (k : Key) : Prop :=
  ∃ issuer human, AnswersFor s issuer k human

/-- A bounded certificate search for a path to a person. A valid person can
terminate the path, including when they are the requester. -/
private def humanPath (s : State) (issuer : Org) (k : Key) : Prop :=
  ∃ path, CertChain s.certs
    (fun c => c.org = issuer ∧ c.subject ∉ s.revoked ∧
      (c.kind = .agent ∨ Valid s issuer c.subject .person))
    (fun c => Valid s issuer c.subject .person) k path

private instance (s : State) (issuer : Org) (k : Key) : Decidable (humanPath s issuer k) := by
  unfold humanPath
  infer_instance

private theorem humanPath_iff {s : State} {issuer : Org} {k : Key} :
    humanPath s issuer k ↔ ∃ human, AnswersFor s issuer k human := by
  constructor
  · rintro ⟨path, hp⟩
    induction hp with
    | base _ _ hs valid => exact ⟨_, .self (hs ▸ valid)⟩
    | link hc ok hs hi _ ih =>
      rcases ok with ⟨ho, live, agent | person⟩
      · obtain ⟨human, answers⟩ := ih
        exact ⟨human, .up hc ho agent hi hs (hs ▸ live) answers⟩
      · exact ⟨_, .self (hs ▸ person)⟩
  · rintro ⟨human, answers⟩
    induction answers with
    | self valid =>
      obtain ⟨c, hc, hs, _, ho⟩ := valid.cert
      have live := (valid_person_iff.mp valid).2
      exact ⟨_, .base hc ⟨ho, hs ▸ live, .inr (hs ▸ valid)⟩ hs (hs ▸ valid)⟩
    | up hc ho agent hi hs live _ ih =>
      obtain ⟨path, hp⟩ := ih
      exact ⟨_, .link hc ⟨ho, hs ▸ live, .inl agent⟩ hs hi hp⟩

instance (s : State) (k : Key) : Decidable (HumanBacked s k) := by
  apply decidable_of_iff (∃ c ∈ s.certs, c.subject = k ∧ humanPath s c.org k)
  constructor
  · rintro ⟨c, _, _, path⟩
    exact ⟨c.org, humanPath_iff.mp path⟩
  · rintro ⟨issuer, human, answers⟩
    have path := humanPath_iff.mpr ⟨human, answers⟩
    have startsAt : ∃ c ∈ s.certs, c.subject = k ∧ c.org = issuer := by
      obtain ⟨_, proof⟩ := path
      cases proof with
      | base hc ok hs _ | link hc ok hs _ _ => exact ⟨_, hc, hs, ok.1⟩
    obtain ⟨c, hc, hs, ho⟩ := startsAt
    exact ⟨c, hc, hs, ho ▸ path⟩

/-- The assignment and ancestry setting come from the operation owner's
policy. Identity validity and ancestry follow the requester's own issuer. -/
def operationRule (assign : Assignment) (ancestry : Org → ActKind → Bool) : AskRule :=
  fun s o act k => teamRule assign s o act k ∧ (ancestry o act = true → HumanBacked s k)

instance (assign : Assignment) (ancestry : Org → ActKind → Bool) :
    AskDecidable (operationRule assign ancestry) where
  dec s o act k := by unfold operationRule teamRule; infer_instance

/-- For every held key and operation, the requester must hold the assignment,
meet its configured ancestry condition and supply all approvals of the act.
An empty approval policy or a disabled ancestry setting adds no condition. -/
theorem held_operation_iff {assign : Assignment} {ancestry : Org → ActKind → Bool}
    {s : State} {key : OrgKey} {act : ActKind} {k : Key} {approvals : List Key}
    (held : key ∈ s.held) :
    Authorised (operationRule assign ancestry) s key act (.id k) approvals ↔
      teamRule assign s key.org act k ∧ (ancestry key.org act = true → HumanBacked s k) ∧
      Approved s key.org act approvals := by
  constructor
  · rintro (⟨free, _⟩ | ⟨_, caller, eq, ⟨holder, chain⟩, approval⟩)
    · exact absurd held free
    · cases eq
      exact ⟨holder, chain, approval⟩
  · rintro ⟨holder, chain, approval⟩
    exact .inr ⟨held, k, rfl, ⟨holder, chain⟩, approval⟩

end TrustWeb
