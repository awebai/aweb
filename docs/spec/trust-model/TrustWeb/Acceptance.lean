import TrustWeb.Run

/-!
# The serving service's acceptance of a member

The registry's team certificate (`HasTeamCert`) and the service's acceptance
of a member under it (`State.accepted`) are separate facts. `Step.accept` is
the only act that adds an acceptance, under the service's admission policy
(`State.admission`), which no act changes. These results speak about the
evidence at the accepting transition; an acceptance is a past verification,
not live authority, which `InTeam` keeps checking.
-/

namespace TrustWeb

/-- No act changes the service's admission policy or its reserved local
namespace: both are fixed for the whole trace. -/
theorem step_keeps_admission {ask : AskRule} {s s' : State} {who : Party}
    (h : Step ask s who s') : s'.admission = s.admission ∧ s'.localNs = s.localNs := by
  cases h <;> exact ⟨rfl, rfl⟩

/-- In one act. A member newly accepted by the service was asked for by that
member, its team certificate stood, and its request carried evidence that
admits it under the service's policy. -/
theorem new_acceptance_had_evidence {ask : AskRule} {s s' : State} {who : Party}
    {m : Membership} (h : Step ask s who s') (hnew : m ∈ s'.accepted)
    (hold : m ∉ s.accepted) :
    who = .id m.member ∧ m ∈ s.members ∧ ∃ ev, MemberChain s m ev := by
  cases h with
  | accept hm hc =>
      rename_i m0 ev
      rcases List.mem_cons.mp hnew with rfl | h
      · exact ⟨rfl, hm, ev, hc⟩
      · exact absurd h hold
  | rekeyTeam _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | remove _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | leave _ _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | createOrg _ => exact absurd hnew hold
  | replaceRoot _ => exact absurd hnew hold
  | readmitByRoot _ _ _ _ => exact absurd hnew hold
  | readmitByParent _ _ _ _ => exact absurd hnew hold
  | release _ _ => exact absurd hnew hold
  | entrust _ => exact absurd hnew hold
  | registerByRoot _ _ _ _ => exact absurd hnew hold
  | registerByParent _ _ _ _ => exact absurd hnew hold
  | revokeSelf _ => exact absurd hnew hold
  | revokeChild _ _ _ => exact absurd hnew hold
  | revokeByOrg _ _ => exact absurd hnew hold
  | admit _ _ _ => exact absurd hnew hold
  | admitAdmin _ _ _ => exact absurd hnew hold
  | invite _ _ _ => exact absurd hnew hold
  | redeem _ _ _ => exact absurd hnew hold
  | mintGrant _ _ _ => exact absurd hnew hold
  | revokeGrant _ => exact absurd hnew hold
  | sendOwn _ => exact absurd hnew hold
  | sendGrant _ _ => exact absurd hnew hold

/-- Under the creator-chain policy a request that carries no evidence admits
no member, whatever its namespace. -/
theorem creator_chain_needs_evidence {s : State} {m : Membership}
    (hp : s.admission = .creatorChain) : ¬ MemberChain s m .none := by
  rintro ⟨h, _⟩
  rw [hp] at h
  cases h

/-- Under the implicit-local policy a request with no evidence admits a member
only in the reserved local namespace. -/
theorem chainless_acceptance_is_local {s : State} {m : Membership}
    (h : MemberChain s m .none) : s.admission = .implicitLocal ∧ m.org = s.localNs := h

/-- In one act, under the creator-chain policy. A member newly accepted by the
service had, at that act, either its own registered identity valid in some
organisation, or a carried agent leaf for its exact unregistered key, valid
with its issuer above it. -/
theorem creator_chain_acceptance_has_a_chain {ask : AskRule} {s s' : State} {who : Party}
    {m : Membership} (h : Step ask s who s') (hp : s.admission = .creatorChain)
    (hnew : m ∈ s'.accepted) (hold : m ∉ s.accepted) :
    (Registered s m.member ∧ ∃ o kind, Valid s o m.member kind) ∨
      ∃ c, c.subject = m.member ∧ c.kind = .agent ∧ ¬ Registered s m.member ∧
        Valid { s with certs := c :: s.certs } c.org m.member .agent := by
  obtain ⟨_, _, ev, hc⟩ := new_acceptance_had_evidence h hnew hold
  cases ev with
  | none => exact absurd hc (creator_chain_needs_evidence hp)
  | registered => exact .inl hc
  | carried c => exact .inr ⟨c, hc⟩

/-- Acceptance writes only the service's record: after the act the registry's
certificates, revocations and team certificates, and the grants, are those
before it. -/
theorem accept_keeps_the_registry (s : State) (m : Membership) (ev : Evidence) :
    ((Act.accept m ev).effect s).certs = s.certs ∧ ((Act.accept m ev).effect s).revoked = s.revoked ∧
      ((Act.accept m ev).effect s).members = s.members ∧
      ((Act.accept m ev).effect s).grants = s.grants :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- In one act. A grant newly minted is from a team in which the service had
accepted its subject. -/
theorem new_grant_was_accepted {ask : AskRule} {s s' : State} {who : Party} {g : Grant}
    (h : Step ask s who s') (hnew : g ∈ s'.grants) (hold : g ∉ s.grants) :
    (⟨g.org, g.team, g.subject⟩ : Membership) ∈ s.accepted := by
  cases h with
  | mintGrant ha _ _ =>
      rename_i g0
      rcases List.mem_cons.mp hnew with rfl | h
      · exact ha
      · exact absurd h hold
  | rekeyTeam _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | remove _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | leave _ _ _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | revokeGrant _ => exact absurd (List.mem_filter.mp hnew).1 hold
  | createOrg _ => exact absurd hnew hold
  | replaceRoot _ => exact absurd hnew hold
  | readmitByRoot _ _ _ _ => exact absurd hnew hold
  | readmitByParent _ _ _ _ => exact absurd hnew hold
  | release _ _ => exact absurd hnew hold
  | entrust _ => exact absurd hnew hold
  | registerByRoot _ _ _ _ => exact absurd hnew hold
  | registerByParent _ _ _ _ => exact absurd hnew hold
  | revokeSelf _ => exact absurd hnew hold
  | revokeChild _ _ _ => exact absurd hnew hold
  | revokeByOrg _ _ => exact absurd hnew hold
  | admit _ _ _ => exact absurd hnew hold
  | admitAdmin _ _ _ => exact absurd hnew hold
  | invite _ _ _ => exact absurd hnew hold
  | redeem _ _ _ => exact absurd hnew hold
  | accept _ _ => exact absurd hnew hold
  | sendOwn _ => exact absurd hnew hold
  | sendGrant _ _ => exact absurd hnew hold

/-- Under the creator-chain policy there is a record the system reaches in which
a team certificate stands for an unregistered member and the service has not
accepted it; evidence of none does not admit it, and a carried agent leaf for
its key, issued by the root, does. In the construction organisation 1 exists
and admits carol (key 4) to its team 1. -/
theorem certificate_stands_without_acceptance (ask : AskRule) :
    ∃ s, Reachable ask s ∧ s.admission = .creatorChain ∧
      HasTeamCert s 1 (.named 1) 4 ∧ (⟨1, .named 1, 4⟩ : Membership) ∉ s.accepted ∧
      ¬ MemberChain s ⟨1, .named 1, 4⟩ .none ∧
      MemberChain s ⟨1, .named 1, 4⟩ (.carried ⟨1, 4, .agent, .root⟩) := by
  let e : State := ⟨[], [], [], [], [], [], [], [], [], [], [], .creatorChain, 0⟩
  let m : Membership := ⟨1, .named 1, 4⟩
  let s1 : State := { e with orgs := [1] }
  let s2 : State := { s1 with members := [m] }
  have r1 : Reachable ask s1 := .step (.start [] .creatorChain 0) (Step.createOrg (o := 1) (by simp))
  have r2 : Reachable ask s2 :=
    .step r1 (Step.admit (m := m) (who := .controller (.team 1 (.named 1))) (approvals := [])
      (by simp [m]) (.inl ⟨by simp [s1, e], rfl⟩) (.inr (by simp [s1, e])))
  refine ⟨s2, r2, rfl, by simp [HasTeamCert, s2, m], by simp [s2, s1, e],
    creator_chain_needs_evidence rfl, ?_⟩
  refine ⟨rfl, rfl, ?_, ?_⟩
  · rintro ⟨c, hc, _⟩
    simp [s2, s1, e] at hc
  · exact .agentOfRoot (c := ⟨1, 4, .agent, .root⟩) List.mem_cons_self rfl rfl rfl rfl
      (by simp [s2, s1, e])

end TrustWeb
