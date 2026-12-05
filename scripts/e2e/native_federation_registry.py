"""The probe's registry: the real AWID app with its own standing signer.

The registry attaches signed standing statements to the member and identity
lookups it answers (team certificate fetches, did:aw resolution) only when it
has a signer, and native aweb carries those statements in its team-signed
requests. The service loads a configured signer only for an HTTPS issuer,
and the probe's registry is plain HTTP inside its isolated stack, so, as the
user-paths lane and the in-process fixture do, the app gets a StandingSigner
for its own origin with a disposable seed. Its settings and validation are
unchanged. This probe makes no claim that any client verifies an applied
standing feed.
"""

import uvicorn
from awid.did import did_key_from_signing_key, generate_keypair
from awid_service.main import create_app
from awid_service.standing_feed import StandingSigner

app = create_app()
seed, _ = generate_keypair()
app.state.standing_signer = StandingSigner(
    "http://awid:8010", seed, did_key_from_signing_key(seed)
)
uvicorn.run(app, host="0.0.0.0", port=8010)
