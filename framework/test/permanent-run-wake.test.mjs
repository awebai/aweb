import assert from "node:assert/strict";
import test from "node:test";
import {
  allowPermanentRelease, confirmPermanentWakeStop, permanentWakeRegistration, readyPermanentWake,
} from "../oats-package/capabilities/aweb-messaging/lib/permanent-run-wake.mjs";

const registration = permanentWakeRegistration({
  runtime_home: "/disposal/agents/resident/instances/current",
  grant_home: "/disposal/agents/resident/instances/current/.aweb-permanent-grant",
  binding: { team_id: "crew:fixture.test" },
  run_id: "0437ece1-b44d-4ce1-8a9d-0c4a7bd48882",
  grant_id: "9d076508-4290-4b70-8e26-ff9018c18cb6",
});
const tuple = registration.permanent_receiver;
const at = "2026-12-12T19:20:00Z";
const receiver = {
  registration: { ...registration, registered_at: at },
  generation: 3,
  owner_id: "verified-disposable-broker",
};
const ready = { status: "ready", ...tuple, managed_receiver: receiver };
const joined = {
  version: 1, scope: "captured-managed-worker", receiver, managed_joined: true,
  completed_at: at, accepted_input_disposition: "not_certified",
};

test("wake readiness requires the exact scoped managed receiver", () => {
  assert.equal(readyPermanentWake(ready, registration), receiver);
  assert.equal(readyPermanentWake({ status: "pending", ...tuple }, registration), null);
  const changes = [
    { permanent_receiver: { ...tuple, run_id: "old-run" } },
    { permanent_receiver: { ...tuple, grant_id: "old-grant" } },
    { home: "/another-home" },
    { runtime_delivery: "native-pi" },
    { presence_identities: [{ identity_home: "/somewhere" }] },
    ...[{ team_id: "other:fixture.test" }, { event_classes: ["mail", "chat"] }, { controls: true }].map(
      (patch) => ({ receive_identities: [{ ...registration.receive_identities[0], ...patch }] }),
    ),
  ];
  for (const patch of changes) {
    const crossed = { ...receiver, registration: { ...receiver.registration, ...patch } };
    assert.equal(readyPermanentWake({ ...ready, managed_receiver: crossed }, registration), null);
  }
});

test("release requires an authorized exact terminal wake result", () => {
  assert.equal(allowPermanentRelease({ status: "not_admitted", ...tuple }, registration), true);
  assert.equal(allowPermanentRelease({ status: "joined", ...tuple, managed_stop: joined }, registration), true);
  for (const answer of [
    null, ready, { status: "pending", ...tuple }, { status: "missing", ...tuple },
    { status: "not_admitted", ...tuple, grant_id: "crossed" },
    { status: "joined", ...tuple, managed_stop: { ...joined, managed_joined: false } },
    { status: "joined", ...tuple, managed_stop: { ...joined, completed_at: "" } },
  ]) {
    assert.equal(allowPermanentRelease(answer, registration), false);
  }
});

test("a direct stop joins only the freshly captured complete receiver", () => {
  assert.equal(confirmPermanentWakeStop(joined, registration, receiver), true);
  for (const patch of [{ generation: 4 }, { owner_id: "replacement" }]) {
    assert.equal(confirmPermanentWakeStop({ ...joined, receiver: { ...receiver, ...patch } }, registration, receiver), false);
  }
});
