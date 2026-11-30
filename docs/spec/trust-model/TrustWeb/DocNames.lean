import Lean
import TrustWeb.Evidence
import TrustWeb.Operations
import TrustWeb.Core
import TrustWeb.SphereActs
import TrustWeb.Spheres
import TrustWeb.SphereApprovals
import TrustWeb.SphereAdmins
import TrustWeb.Standing
import TrustWeb.StandingCases
import TrustWeb.Acceptance
import TrustWeb.Decide
import TrustWeb.Run
import TrustWeb.Emit

/-!
# Every name the prose cites exists in the model

The build's check of the names that the README, `CLAIMS.md` and the model's
doc comments cite.
-/

namespace TrustWeb.DocNames

open Lean Elab Command

/-- The backquote character. -/
def backquote : Char := Char.ofNat 96

/-- Identifiers that are not names: variables, keywords, the protocol's names
and the build's own library name. -/
def skipped : List String :=
  ["a", "b", "c", "g", "g'", "h", "h'", "i", "k", "m", "n", "o", "o'", "p", "pk",
   "r", "s", "s'", "s1", "s2", "s3", "t", "x", "L", "ev", "ask", "who", "approvals", "assign",
   "key", "keep", "as", "w", "w'", "z", "z'", "z0", "init", "Talk",
   "Persuadable", "occ", "P", "y", "v", "Adv", "joiner", "approvals", "w0", "a", "received", "happ", "st", "head", "ok", "l", "certs", "base", "Prop", "sorry", "axiom", "native_decide", "opaque",
   "implemented_by", "controller_asserted_person", "nearest_human",
   "rotate_team_key", "DocCheck"]

/-- The Lean names outside `TrustWeb` that the prose means to cite. -/
def leanNames : List String :=
  ["propext", "Classical.choice", "Quot.sound", "List", "Decidable", "decidable_of_iff"]

/-- The namespaces a name may resolve under: the model's inductive and
structure types, the predicate `AdminTeamLocked`, and this check's own. -/
def modelTypes : List Name :=
  [`Kind, `Issuer, `Team, `OrgKey, `Party, `Cert, `Membership, `ActKind, `Approver,
   `Rule, `Grant, `Invite, `Message, `State, `Person, `Valid, `ChainToRoot,
   `AnswersFor, `Step, `Reachable, `CoreStep, `CoreReachable, `Enrolment,
   `Assertion, `AdminTeamLocked, `Steps, `Secret, `World, `WStep, `WReachable,
   `Flows, `Occupant, `StepVia, `AStep, `AReachable, `NamedStep, `Attack, `StandingCredential,
   `StandingStatement, `StandingRegistry, `StandingVerifier, `StandingRequest, `Act, `Check, `CertChain, `AskDecidable, `DocNames,
   `Admission, `Evidence]

/-- The model's inductive types: a leading-dot name must be a constructor of
one of them. -/
def inductives : List Name :=
  [`Kind, `Issuer, `Team, `OrgKey, `Party, `ActKind, `Approver, `Person, `Valid,
   `ChainToRoot, `AnswersFor, `Step, `Reachable, `CoreStep, `CoreReachable,
   `Steps, `Enrolment, `Secret, `WStep, `WReachable, `Flows, `Occupant, `StepVia, `AStep, `AReachable, `NamedStep, `Attack, `Act, `CertChain,
   `Admission, `Evidence]

def resolvesInModel (env : Environment) (n : Name) : Bool :=
  n == `TrustWeb || env.contains (`TrustWeb ++ n) || modelTypes.any fun t => env.contains (`TrustWeb ++ t ++ n)

def isConstructorOfModel (env : Environment) (n : Name) : Bool :=
  inductives.any fun t => (env.find? (`TrustWeb ++ t ++ n)).any (·.isCtor)

def isTokenChar (c : Char) : Bool :=
  c.isAlphanum || c == '_' || c == '\'' || c == '.'

/-- The runs of identifier characters in a text. -/
def runs (s : String) : List String :=
  let step := fun (st : Array String × String) (c : Char) =>
    if isTokenChar c then (st.1, st.2.push c)
    else if st.2.isEmpty then st else (st.1.push st.2, "")
  let (acc, cur) := s.toList.foldl step (#[], "")
  (if cur.isEmpty then acc else acc.push cur).toList

/-- Whether an identifier passes. -/
def passes (env : Environment) (raw : String) : Bool :=
  if !(raw.toList.any Char.isAlpha) then true
  else
    let body := String.ofList (raw.toList.dropWhile (· == '.'))
    if raw.startsWith "." then isConstructorOfModel env body.toName
    else
      match body.splitOn "." with
      | [] => true
      | head :: rest =>
        if skipped.contains head then
          rest.isEmpty || resolvesInModel env (String.intercalate "." rest).toName
        else resolvesInModel env body.toName || leanNames.contains body

/-- File paths and shell commands, which are not checked. -/
def isPathOrCommand (q : String) : Bool :=
  q.toList.any (fun c => c == '/' || c == '-' || c == '\n') || q.startsWith "#" ||
    q == "lake build" || [".lean", ".md", ".toml", ".json"].any fun (e : String) => q.endsWith e

/-- Every second piece of a text split at backquotes: the quoted texts. -/
def quoted : List String → List String
  | _ :: q :: rest => q :: quoted rest
  | _ => []

/-- The identifiers in a file's quoted texts that do not pass. -/
def failures (env : Environment) (text : String) : List String :=
  (quoted (text.splitOn (String.singleton backquote))).flatMap fun q =>
    if isPathOrCommand q then [] else
      ((runs q).filter fun r => !(passes env r)).map fun r => s!"{r} (in {q})"

/-- `#doc_names_resolve "f1" "f2" ...` fails if a file cites an identifier
that does not pass. -/
elab "#doc_names_resolve " files:str* : command => do
  let env ← getEnv
  let mut bad : Array String := #[]
  for f in files do
    let text ← liftIO <| IO.FS.readFile f.getString
    for q in failures env text do
      bad := bad.push s!"{f.getString}: {q}"
  unless bad.isEmpty do
    throwError m!"names cited in the prose that do not exist in the model:\n{String.intercalate "\n" bad.toList}"

#doc_names_resolve "README.md" "CLAIMS.md" "TrustWeb/Model.lean"
  "TrustWeb/Properties.lean" "TrustWeb/Abilities.lean" "TrustWeb/Operations.lean"
  "TrustWeb/Core.lean" "TrustWeb/Evidence.lean" "TrustWeb/SphereActs.lean" "TrustWeb/Spheres.lean"
  "TrustWeb/SphereApprovals.lean" "TrustWeb/SphereAdmins.lean" "TrustWeb/Standing.lean"
  "TrustWeb/StandingCases.lean" "TrustWeb/Acceptance.lean"
  "TrustWeb/Decide.lean" "TrustWeb/Run.lean" "TrustWeb/Emit.lean"

end TrustWeb.DocNames
