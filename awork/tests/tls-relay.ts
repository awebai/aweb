/**
 * For the tests: an HTTPS address in front of the test server, because `omnigraph` sends a key to
 * an HTTPS address only. It passes on each byte, and writes its own port to a file.
 *
 *   node tls-relay.ts <certificate> <its key> <port of the server> <file for the port>
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { connect, type AddressInfo, type Socket } from 'node:net';
import { createServer } from 'node:tls';

const [cert, key, port, portFile] = process.argv.slice(2) as [string, string, string, string];

const relay = createServer({ cert: readFileSync(cert), key: readFileSync(key) }, (client) => {
  const server = connect(Number(port), '127.0.0.1');
  const ends: [Socket, Socket][] = [
    [client, server],
    [server, client],
  ];
  for (const [from, to] of ends) {
    from.pipe(to);
    from.on('error', () => to.destroy());
    from.on('close', () => to.destroy());
  }
});
relay.listen(0, '127.0.0.1', () => writeFileSync(portFile, String((relay.address() as AddressInfo).port)));
