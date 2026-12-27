# Large files in signed app requests

Status: **specified, not shipped** (aweb-aeke). This page states how a member
sends one large file to an app in one request under the
[team-auth v2 envelope](team-auth-envelope-v2.md). The app checks who is
calling before reading any byte. It then reads the file in a stream and checks
it against a digest the caller signed. Its memory per request does not grow
with the file. Manifest support is the `file` body mode, which needs a new manifest
version, 5: version 4 ([app-manifest.md](app-manifest.md#manifest-version-4))
plus this mode, and nothing else that this page defines. No released client or
app implements it.

## The model

- **Who authorizes.** The member signs the request, as for any team-auth tool
  call. The signed payload binds the audience, method, raw target, team,
  timestamp and standing, as v2 already does. It also binds the file's
  SHA-256 digest, its length in bytes and its declared media type. The app
  verifies the signature and the member's certificate and standing from the
  headers alone, before reading the body.
- **What the app learns.** Only after the last byte, when the digest and
  length match what the member signed, does the app's handler run. It gets the
  verified digest, the length, the declared media type, the caller and the
  bytes. Until then the bytes are unverified, and no effect may depend on them.
- **What a digest is.** A later call may name the file by its digest. The
  digest names bytes; it is not authority. The app honours the name only for
  the member who uploaded those bytes (see [Reference by digest](#reference-by-digest)).
- **One file per request.** There is no multipart form and no resume. A failed
  upload is sent again whole.

## Manifest: the `file` body mode

A tool declares the mode in its `body` member:

```json
{
  "name": "upload-article",
  "method": "POST",
  "path": "/v1/uploads/articles",
  "input_schema": {
    "type": "object",
    "properties": {"file": {"type": "string"}},
    "required": ["file"],
    "additionalProperties": false
  },
  "params": [{"name": "file", "in": "body"}],
  "body": {
    "mode": "file",
    "raw_param": "file",
    "content_types": ["application/zip"],
    "max_bytes": 33554432
  },
  "scopes": ["articles:write"],
  "mutation": true
}
```

Rules, enforced when the manifest is loaded:

1. `mode: "file"` is valid only in manifest version 5. A reader that does not
   support version 5 refuses the whole manifest before it reads any `body`
   ([app-manifest.md](app-manifest.md), Compatibility). In a version 4 or older
   manifest, the `file` mode's members are unknown fields and the manifest is
   `manifest_invalid`
   ([Parsing and size bounds](app-manifest.md#parsing-and-size-bounds-fail-closed)).
2. `raw_param` names exactly one `in: body` param. It carries the file and
   must be the only `in: body` param. Other params are `in: path` or
   `in: query`, so a file name or caption travels in the signed target.
3. `content_types` is a non-empty array of distinct media types. Each is a
   lowercase `type/subtype` with no parameters, such as `image/jpeg`.
4. `max_bytes` is an integer from 1 to the client's file ceiling of
   67,108,864 bytes (64 MiB). Declaring a larger value is `manifest_invalid`.
   The client does not quietly lower it.
5. `method` is `POST` or `PUT`.
6. The tool uses team auth. The `file` mode on an `"auth": "identity"` or
   `"auth": "none"` tool is `manifest_invalid`.
7. Install preview shows each file tool's media types and `max_bytes`.
   Raising `max_bytes`, adding a media type, or changing a tool to `file` mode
   changes the manifest bytes, so it takes effect only through a new preview
   whose `diff` lists the changed tool and the admin's confirmation of the new
   digest ([Preview and confirmation](app-installation-api.md#preview-and-confirmation)).

## Client

For a call to a `file` tool, the client:

1. Reads the file from a path (`--file <path>`, never argv or stdin). It
   refuses anything other than a regular file, and refuses a file larger than
   the tool's `max_bytes` before it signs anything.
2. Takes the media type from `--content-type`. The flag may be omitted only
   when `content_types` has exactly one entry. A value not in the list is
   refused. The client never infers the type from the file name or contents.
3. Computes SHA-256 and the length in one streaming pass. It signs the v2
   payload with `body_sha256` set to that digest and two more fields, both
   covered by the signature:
   - `body_length`: the length, as a JSON integer;
   - `body_content_type`: the media type, byte-equal to the list entry.
4. Sends the request with `Content-Length` equal to `body_length`,
   `Content-Type` equal to `body_content_type`, and `Expect: 100-continue`.
   It sends no `Transfer-Encoding` and no `Content-Encoding`. It streams the
   file from disk and never holds the whole file in memory.
5. If the file changes between hashing and sending, the app refuses the
   request with `body_digest_mismatch`. The client may hash the file again
   while sending and abort early.

The cap on the response body is unchanged: a file tool's answer is ordinary
JSON.

## App verifier

The verifier handles a request for a `file` tool in this order. Steps 1 to 4
happen before the body is read. An HTTP server that honours
`Expect: 100-continue` sends `100 Continue` only when the handler first reads
the body. A refusal in steps 1 to 4 therefore reaches the client before it
sends the file, provided every hop in between honours `Expect`.

1. **Framing.** `Content-Length` must be present.
   A chunked request, or one with no length, is refused with `411`
   `length_required`. A request with any `Content-Encoding` is refused with
   `415` `content_encoding_unsupported`.
2. **Authentication.** The verifier checks the v2 envelope from the headers
   alone: signature, timestamp window, audience, method, raw target, team,
   certificate and standing. It also applies the app's own admission. Every
   refusal is the same as for any team-auth tool. The verifier may refuse an
   unauthenticated `Content-Length` above `max_bytes` with `413` before this
   step. It never accepts anything on an unauthenticated value.
3. **Declared size and kind.** The signed payload must carry `body_length`
   and `body_content_type`, or the request is refused with `400`
   `file_claims_missing`. Then:
   - `body_length` must equal `Content-Length`, or it is `400`
     `body_length_mismatch`;
   - `body_length` must be at most the tool's `max_bytes` and the app's own
     bound for the route, or it is `413` `body_too_large`;
   - `body_content_type` must be in the tool's `content_types`, and the
     `Content-Type` header must be byte-equal to it, or it is `415`
     `unsupported_content_type`.

   An app may apply further policy here, such as a per-member quota. This
   policy runs on signed claims, before the bytes arrive.
4. **Spool.** The verifier opens a destination for the bytes: a temporary
   file or the app's own sink, never a buffer the size of the file.
5. **Stream.** It reads the body in bounded chunks and updates the digest
   and a byte count with each chunk. More bytes than `body_length`, or the end
   of the body before `body_length`, is `400` `body_length_mismatch`.
6. **Digest.** At the end, the digest must equal `body_sha256`, or the
   request is refused with `400` `body_digest_mismatch`. On any refusal after
   step 4, the verifier discards what it spooled and the handler never runs.
7. **Handler.** The handler gets a verified upload holding:
   - `sha256`: the lowercase hex digest;
   - `length`: the byte count;
   - `content_type`: the signed `body_content_type`;
   - the caller, as on any team-auth tool call: `team_id`, the signing
     `did:key`, the certificate id, and the certificate's `member_did_aw` and
     `member_address` when it has them;
   - a read handle to the spooled bytes.

   Checking the file's contents against its declared kind, such as its magic
   bytes, is the app's own policy. It runs here on verified bytes.

Memory per request is bounded by the chunk size, not the file. An app's
library bound for buffered (`json` and `raw`) bodies does not apply to a
`file` route. A host in front of the app must not hold the whole body in
memory before the app reads it.

Authorization is decided at the headers. The timestamp window and standing are
checked when the request arrives, not at its last byte, so a slow upload is
not refused for taking its time. A certificate revoked during the stream does
not undo an accepted upload. This is the same as any request already admitted.

## Reference by digest

A later call (any tool, usually a `json` one) names an upload as
`sha256:<64 lowercase hex>` inside its signed body. The app honours the
reference only if it holds an upload with that digest, in the same team,
from the same member, that has not expired. The member is matched by the
certificate's `member_did_aw` when it has one, otherwise by its signing
`did:key`.

The app refuses an unknown digest, an expired upload and another member's
upload with one and the same refusal (`upload_not_found`), so a member cannot
probe for files others have uploaded. The app states how long it holds an
unreferenced upload. Uploading the same bytes twice yields the same digest.
The app may keep one copy and extend its hold.

## Worked case

A publishing app accepts a post of at most one article (a zip, up to 32 MiB)
and ten photos (up to 8 MiB each). That is eleven files and 112 MiB, more than
one request may carry. With this contract:

- The app declares `upload-article` (`application/zip`, `max_bytes`
  33,554,432) and `upload-photo` (`image/jpeg` and `image/png`, `max_bytes`
  8,388,608).
- The agent makes up to eleven upload calls, one file each. Each answer
  carries the verified `sha256`.
- The agent then calls `post` with a JSON body naming the eleven digests. The
  app accepts each name only from the member who uploaded it, within its
  ten-minute hold.
- An oversize file or a wrong kind is refused at step 3, before the bytes are
  sent.

## Changes this needs

- **Manifest** (app-manifest.md, the Go and Python readers): the `file` mode
  and the rules above, as manifest version 5, with the file tool's media
  types and `max_bytes` shown in install and update previews.
- **Client** (the new client's dispatcher and request signer, `cli/go/aweb`):
  `--file` and `--content-type`; streaming hash and send; the two signed
  fields; `Expect: 100-continue`; the 64 MiB file ceiling. The frozen `aw`
  does not gain the mode; it refuses a version 5 manifest.
- **App library** (the naapp verifier): the ordered verifier above, the
  verified-upload value given to the handler, and the digest-reference check
  as a helper apps call.
- **Server**: nothing. The aweb server's team-auth layer ignores extra signed
  fields, and the server is not a `file` tool.

## Vectors

- `test-vectors/app-manifests/`, in the version's manifest vector file. It
  covers loading a valid `file` tool and each refusal from the manifest rules:
  `max_bytes` 0 and 67,108,865; an empty, duplicate, uppercase or
  parameterized media type; a second `in: body` param; `GET`; and
  `"auth": "identity"`.
- The interpretation vector. From a manifest, verb, args and file bytes, it
  gives the exact method, URL, `Content-Type`, `Content-Length`, `Expect`,
  `body_sha256`, `body_length` and `body_content_type`.
- The verifier vector, a new file `app-file-upload-v1` in `docs/vectors`. Each case
  gives the headers, signed payload and body bytes, and the expected outcome:
  accepted with digest, length and type, or refused with its status, its code,
  and whether it was refused before or after the body. It covers:
  - accepted;
  - no `Content-Length`, and chunked;
  - `Content-Encoding: gzip`;
  - signed fields missing;
  - `Content-Length` not equal to `body_length`;
  - over `max_bytes`;
  - a media type not in the list;
  - a header type not equal to the signed type;
  - a body shorter or longer than declared;
  - one flipped byte, refused as `body_digest_mismatch` after the body.
