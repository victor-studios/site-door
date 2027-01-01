# Changelog

All notable changes to this project are written here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/). The wire format has its own version number (SPEC.md section 10).

## [Unreleased]

### Fixed

- Node and Python: a push that was answered with a redirect was followed. After a 301 or 302 the receiver got an empty `GET`, and its `200` marked the changes as delivered. Redirects are no longer followed; the changes wait, and the problem says so. PHP and Ruby already worked this way. SPEC.md section 3 now says it.
- All four packages: after a crash that cut the last line of the outbox file short, the next change was written onto that line and lost.

## [0.1.0] - 2026-12-18

First release. The Node package is on npm; Python, PHP and Ruby are not on a registry yet.

### Added

- The protocol, version 1, written down in `SPEC.md`: MCP tool calls over HTTP with a bearer key, HMAC-signed users on each call, signed change events with an outbox and a catch-up feed, and short identity tokens.
- `vectors.json`: shared test vectors for push signatures, signed users, identity tokens, redaction and 35 door requests, made by `scripts/make-vectors.mjs` from `node:crypto` alone.
- `packages/node`: `@victor-studios/site-door` (TypeScript, ESM, types, no dependencies). Memory and file outboxes, background pushes with retry, a first feed read from your own tables.
- `packages/python`, `packages/php`, `packages/ruby`: one dependency-free file each, with a file outbox.
- `signUser`, `verifyBody` and `verifyIdentity` in every package, for the calling side and for tests.
- `interop/`: the official MCP TypeScript clients (`@modelcontextprotocol/sdk` 1.x and `@modelcontextprotocol/client` 2.x) connecting to a door.

### Changed from the internal kit this was extracted from

- Every name is neutral: `SITE_DOOR_*` environment variables, `X-Site-Door-*` headers, `site-door/user` in `_meta`.
- The address that events are pushed to is now the whole URL (`SITE_DOOR_URL`); there is no default, so nothing is pushed until you set one.
- Record kinds are no longer a fixed list.
- A signed user is now signed over seven lines separated by line feeds, starts with a version, covers the user's name, and may not contain control characters. The earlier dot-separated form let two different sets of fields produce the same signed text.
- Redaction drops values nested too deep in every package (two ports kept them as `null`), and caps objects at 500 keys.
- A request whose headers arrive as a plain object with capitalised names (`Authorization`) is now read correctly in Node.

### Also in 0.1.0 (made before it was published)

#### Added

- Python, PHP and Ruby: the outbox file is rewritten to the newest `keep` events (10,000 unless set) and every event not yet pushed once it holds more than twice that many, as the Node file outbox already was. The rewrite happens under the file's lock, through `<outbox>.tmp`, and keeps the file mode at `0600`.
- Python: `changes(..., snapshot=)` answers the feed's first read from the site's own records, kind after kind, then hands over to the outbox, with the same cursors as the Node package (SPEC.md section 8).
- Seven door vectors for odd requests: arguments that are a list, text or `{}`, an id of `null`, an id that is text that looks like a number, a tool name that is a number, and `initialize` with no `params`.

#### Fixed

- All four packages now require `Authorization: Bearer <key>` as SPEC.md section 2 says. A bare key with no scheme used to be accepted and is now answered with 401; the word `Bearer` is not case sensitive. Two new door vectors pin this in every package.
- Node: a tool that threw an error carrying an HTTP-style `status` of 400 to 499 had its message sent to the agent. As SPEC.md section 6.2 and the other three packages say, only `Refusal` and `SiteDoorError` messages are passed on; any other error answers "The website could not do that just now."
