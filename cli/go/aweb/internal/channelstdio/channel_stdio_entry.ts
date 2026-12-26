// The standing client's channel on stdio: channel-core's own loop, as the
// Claude Code channel runs it (packages/channel/src/index.ts main()), with
// each awakening written as one JSON line on stdout instead of an MCP
// notification, and each change of the event stream's state as a typed line
// (packages/channel-core/src/stdio_wire.ts). aweb embeds its build and runs it with node, as aw embeds
// the wake runner (cli/go/internal/wake/channel_core_runner.go).
//
// Like the wake runner, it writes no receive receipt: a standing home holds
// only the files its table names, and every store this channel keeps is at
// the path aweb passes.
import {
  createChannelClient,
  createChannelCredentialReload,
  createLocalAWDecryptProvider,
  createLocalAWPinStoreWriter,
  createLocalAWStandingSource,
  createRegistryResolver,
  formatEventStreamState,
  hearing,
  loadPinStore,
  loadSessionPinStore,
  mailEventLine,
  nameRequests,
  resolveConfig,
  type SelfIdentity,
  SenderTrustManager,
  startChannelLoop,
  startPresenceHeartbeat,
  stdioAwakening,
  streamStateLine,
} from "../../../../../packages/channel-core/src/index.js";

// Init is aweb's description of this run: the selected standing home, the
// aweb binary core calls back into, and where each store lives.
interface Init {
  identity_home: string;
  aw_command: string;
  pin_store_path: string;
  delivery_store_path: string;
  undelivered_log_path: string;
  team: string;
  service_base: string;
  registry: string;
  identity_registry: string;
  team_registry: string;
  user_agent: string;
}

function parseInit(raw: string | undefined): Init {
  if (!raw) throw new Error("missing init");
  const init = JSON.parse(raw) as Partial<Init>;
  for (const key of ["identity_home", "aw_command", "pin_store_path", "delivery_store_path", "undelivered_log_path", "team", "service_base", "registry", "user_agent"] as const) {
    if (typeof init[key] !== "string" || !init[key]) throw new Error(`init needs ${key}`);
  }
  for (const key of ["identity_registry", "team_registry"] as const) {
    if (typeof init[key] !== "string") throw new Error(`init needs ${key}`);
  }
  return init as Init;
}

const ears = hearing(process.env);

async function main(): Promise<void> {
  const init = parseInit(process.argv[2]);
  nameRequests(init.user_agent);
  const workdir = process.cwd();
  // The configuration channel-core reads, at launch and at every credential
  // reload, is the team aweb verified with exactly the stored values it
  // verified: workspace.yaml's aweb_url and the membership's service, both
  // the base, and the identity's and membership's registry_url. Any change,
  // padding included, stops the load before it signs; the same spelling
  // keeps working. Requests then use the verified registry. The refusal
  // names no URL from the changed files.
  const load = async () => {
    const loaded = await resolveConfig(workdir, { identityHome: init.identity_home, teamID: init.team });
    if (loaded.teamID !== init.team
      || loaded.storedBaseURL !== init.service_base
      || loaded.teamServiceURL !== init.service_base
      || loaded.storedIdentityRegistryURL !== init.identity_registry
      || loaded.teamRegistryURL !== init.team_registry) {
      throw new Error(`the service binding changed after aweb verified it; restart the channel`);
    }
    return { ...loaded, registryURL: init.registry };
  };
  const config = await load();
  const client = createChannelClient(config, createLocalAWStandingSource({ workdir, awCommand: init.aw_command, identityHome: init.identity_home, teamID: config.teamID }));
  const abort = new AbortController();
  process.once("SIGINT", () => abort.abort());
  process.once("SIGTERM", () => abort.abort());
  process.stdin.once("end", () => abort.abort());
  process.stdin.resume();
  abort.signal.addEventListener("abort", () => ears.stop(), { once: true });
  startPresenceHeartbeat(client, abort.signal, console.error);

  // Fail closed: a corrupt or unreadable trust store aborts startup, never a
  // silent start with an empty store.
  const pinStore = await loadSessionPinStore((message) => {
    void end(`trust pin store unreadable or corrupt: ${message}`);
  }, () => loadPinStore(init.pin_store_path));
  if (!pinStore) return;
  const trust = new SenderTrustManager(client, createRegistryResolver({ ...config, defaultRegistryURL: null }), config.teamID, config.did, config.stableID);
  const self: SelfIdentity = { alias: config.alias, address: config.address, did: config.did, stableID: config.stableID };

  await startChannelLoop({
    client,
    pinStore,
    pinStorePath: init.pin_store_path,
    pinStoreWriter: createLocalAWPinStoreWriter({ workdir, awCommand: init.aw_command }),
    trust,
    self,
    signal: abort.signal,
    // Each change of the stream's state is also a typed line, for the
    // reader's status (packages/channel-core/src/stdio_wire.ts). It is not
    // an awakening: the refusal that starts an episode is presented on its
    // own, as the channel loop's awakening. stderr keeps the text.
    onStreamState: (state) => {
      ears.state(state);
      process.stdout.write(`${JSON.stringify(streamStateLine(state))}\n`);
      if (state.state !== "connected") console.error(formatEventStreamState(state));
    },
    // A reader that asked for it is told of a mail's event before the mail
    // is fetched, so that it can show the sender that the mail arrived
    // (packages/channel-core/src/stdio_wire.ts). The awakening follows.
    onMailEvent: process.env.AWEB_CHANNEL_MAIL_EVENTS === "1"
      ? (event) => { process.stdout.write(`${JSON.stringify(mailEventLine(event))}\n`); }
      : undefined,
    // Writing the line is the presentation: the reader owns the agent. A
    // command the awakening teaches names this seat's client and home.
    onAwakening: (awakening) => new Promise<void>((resolve, reject) => {
      const line = stdioAwakening(awakening, { client: init.aw_command, identityHome: init.identity_home });
      process.stdout.write(`${JSON.stringify(line)}\n`, (error) => (error ? reject(error) : resolve()));
    }),
    // The integration acks mail itself once it has handled the message
    // (aweb mail ack), so refused or failed mail stays unread and can be
    // recovered from the inbox. The delivery store keeps this channel from
    // presenting it again. Chat is marked read on presentation, as core does,
    // unless the integration says it marks that itself too (aweb chat read).
    mailAcknowledgment: "manual",
    chatAcknowledgment: process.env.AWEB_CHANNEL_CHAT_READ === "manual" ? "manual" : "delivery",
    deliveryStorePath: init.delivery_store_path,
    undeliveredLogPath: init.undelivered_log_path,
    localDecrypt: createLocalAWDecryptProvider({ workdir, awCommand: init.aw_command, identityHome: init.identity_home, teamID: config.teamID }),
    teamID: config.teamID,
    workdir,
    awCommand: init.aw_command,
    // aweb has no room reader: the notice keeps its IDs and teaches none.
    roomReader: "",
    reloadCredentials: createChannelCredentialReload({ client, config, load, self, trust }),
    log: (message) => console.error(message),
  });
}

/** What the agent cannot listen for, on stderr and in its home. */
async function end(reason: string): Promise<never> {
  console.error(`[aweb-channel] fatal: ${reason}`);
  await ears.ended(reason);
  process.exit(1);
}

main().catch((error) => end(error instanceof Error ? error.message : String(error)));
