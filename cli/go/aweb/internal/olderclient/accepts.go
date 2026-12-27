package olderclient

// accepts is what the clients of releases 0.1.5 to 0.1.8 accept: the names at
// the top level of a home, and, as 0.1.8 has them, the members of each file that
// a client reads with unknown members refused.
var accepts = map[string]string{
	"standing home": `
		admissions app-approvals.json controllers credential-generation.json credential-reader.lock
		credential-update.json credential-update.lock encryption-keys encryption.yaml grants id-chain.json
		id-create.json id-create.lock id-issuance id-standing.json identity.yaml invitations plugins
		requests retirements seat-create.json signing.key standing-home.json team-certs team-keys teams.yaml
		unaddressed-identity-create.json unaddressed-identity-create.json.lock workspace.yaml`,
	"grant seat's home": "grant-registry.json grant-signing.key grant.yaml standing-home.json",
	"admissions/BINDING.json": `
		alias attempt_key binding_id certificate certificate_id certificate_sha256 intent_sha256
		member_did_key registry_url state team_did_key team_id version`,
	"admissions/hosted/BINDING.json": `
		admission_id alias api_base attempt_key binding_id certificate certificate_id certificate_sha256
		creator_id intent_sha256 invitation_file invite_id member_did_key preparation_request_sha256
		preparation_response_sha256 registry_url request request_sha256 state subject_issuer_domain
		team_did_key team_id token_sha256 version`,
	"admissions/hosted/BINDING.json request": `
		alias identity_scope subject_did_key subject_id subject_id_chain token`,
	"app-approvals.json": "apps installations installations.*.*.installation_id installations.*.*.origin version",
	// holder_url is refused by 0.1.5 to 0.1.8, on purpose, and is here so that
	// only it is: it is written only for an organisation founded with --holder,
	// whose key is on a server. Those clients cannot use such a founding; one
	// that opened it would find an empty controller_key_path and go on without
	// knowing why. A founding without --holder does not write it, and they open
	// that home as before (TestAnOlderClientReadsAFounderHome).
	"founder.json": `
		admin_certificate admin_did admin_key_path chain completed controller_did controller_key_path domain
		founder_did founder_id founder_key_path holder_url main_certificate main_did member_name name organisation
		proof_requested registry_trusted registry_url v writes_started`,
	"grant-registry.json": "identity_registry_url registry_url",
	"grants/GRANT/app-tools.json": `
		apps apps.*.app apps.*.app.id apps.*.app.llms_txt apps.*.app.origin apps.*.app.skills
		apps.*.app.version apps.*.installation_id apps.*.manifest_sha256 apps.*.manifest_version
		apps.*.tools apps.*.tools.auth apps.*.tools.body apps.*.tools.body.content_type
		apps.*.tools.body.mode apps.*.tools.body.raw_param apps.*.tools.description
		apps.*.tools.input_schema apps.*.tools.invocation_contexts apps.*.tools.method apps.*.tools.mutation
		apps.*.tools.name apps.*.tools.params apps.*.tools.params.in apps.*.tools.params.name
		apps.*.tools.path apps.*.tools.scopes grant_id team_id version`,
	"grants/permanent-runs/RUN.json": `
		binding binding.address binding.definition_commit binding.did_aw binding.name binding.organization
		binding.owner_did_aw binding.registry_url binding.service_url binding.soul binding.team_id custody
		custody.certificate_id custody.service_id custody.socket grant_id issuer_certificate_id phase run_id
		runtime_home session_did_key`,
	"hosted-join/INVITATION/join.json": `
		acceptance_sha256 address branch origin subject subject.custody subject.did_aw subject.did_key
		subject.domain target target.invite_id target.name target.team_id v`,
	// domain and person.domain are refused by 0.1.5 to 0.1.8, on purpose, and
	// are here so that only they are: they are written only for a person whose
	// ID is under another domain than the service's own, their organisation's.
	// Those clients take a person's domain from the service, so they cannot act
	// as such a person whatever file says it. A sign-in of a person under the
	// service's domain does not have them, and they read it as before
	// (TestAnOlderClientReadsAServiceDomainPersonsSignIn).
	"login.json": `
		account_id address attempt_expires attempt_id chain did_aw did_key domain invitation invitation.domain
		invitation.expires_at invitation.invitation_id invitation.kind invitation.parent
		invitation.parent.id invitation.parent.kind issue_session issuer_domain key_path origin
		original_request original_response person person.custody person.did_aw person.did_key person.domain
		registration_receipt registration_verified registry scopes session session.account_id
		session.audience session.expires_at session.idle_expires_at session.scopes session.session_id
		subject subject.did_aw subject.did_key subject.domain v`,
	"seat-create.json":              "attempt_key binding_id did_key intent_sha256 seat_home state version",
	"selected person":               "address did_aw domain home kind origin registry v",
	"id-standing.json":              "certificate_sha256 did_aw did_key registry_url statement version",
	"team-creates/DOMAIN/NAME.json": "acting_team instruction_id original person person_did_key registry request sends service team_id",
	"workspace.yaml": `
		active_team agent_type api_key aweb_tmux_tmpdir aweb_url canonical_origin hostname human_name
		memberships repo_id updated_at workspace_path`,
	"workspace.yaml memberships": "alias cert_path joined_at role_name team_id workspace_id",
	"machine-custody.json": `
		drain drain_lease drain_owner runs runs.*.device runs.*.endpoint runs.*.endpoint.certificate_id
		runs.*.endpoint.service_id runs.*.endpoint.socket runs.*.inode runs.*.previous
		runs.*.previous.certificate_id runs.*.previous.service_id runs.*.previous.socket runs.*.request
		runs.*.request.binding runs.*.request.binding.address runs.*.request.binding.definition_commit
		runs.*.request.binding.did_aw runs.*.request.binding.name runs.*.request.binding.organization
		runs.*.request.binding.owner_did_aw runs.*.request.binding.registry_url
		runs.*.request.binding.service_url runs.*.request.binding.soul runs.*.request.binding.team_id
		runs.*.request.run_id runs.*.request.runtime_home runs.*.resident_home version`,
	"registry.d/HOME.json": `
		backend delivery home identity_home primary_identity_home receive_identities registered_at
		runtime_delivery`,
	"registry.d/HOME.json receive_identities": "controls delivery_owner event_classes identity_home label team_id",
}
