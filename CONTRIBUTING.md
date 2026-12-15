# Contributing to site-door

Thank you for looking. This project is small on purpose, and most useful contributions are small too.

## What we would most like

- **Bug reports with a failing input.** A request body, a record or a token that one package handles differently from another, or differently from SPEC.md.
- **New test vectors.** Add the case to `scripts/make-vectors.mjs`, run `node scripts/make-vectors.mjs`, and make all four packages pass.
- **Ports.** A new language is welcome as `packages/<language>` when it is one dependency-free file (or as near as the language allows), passes every section of `vectors.json`, and has a test that runs in CI.
- **Framework notes.** A short, tested snippet for a framework the README does not cover.

Please open an issue before a large change, and before any change to the wire format. A change that an existing verifier would reject needs a new protocol version (SPEC.md section 10), and we will be slow to add one.

## Ground rules

- **No runtime dependencies** in any package.
- **The four packages behave alike.** If you change what one does on the wire, change all four and add a vector that proves it.
- **Nothing logs a secret, a signature, a token or a record.** Error messages are plain sentences for a developer and never include request data.
- **Constant-time comparison** for every signature and key.
- Test values must be obviously fake (`example.com`, `test-secret-not-real-…`). Never paste a real key, even an expired one.

## Running the checks

```bash
node scripts/make-vectors.mjs --check                 # vectors.json is what the script makes

cd packages/node && npm install
npm run lint && npm run typecheck && npm test && npm run build
cd ../..

python3 -m unittest discover -s packages/python/tests
php packages/php/tests/run.php
ruby -w packages/ruby/test/site_door_test.rb

cd interop && npm install && npm test                 # the official MCP clients against a door
```

Node 22.18 or newer is needed to run the TypeScript tests directly; the built package itself supports Node 18+.

## Pull requests

- One change per pull request, with a test.
- Update `CHANGELOG.md` under "Unreleased".
- By contributing you agree that your work is licensed under Apache-2.0, as the rest of the project is.

## Conduct

Be kind and specific. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Response times

This project is maintained by a small team. We read every issue and pull request, but replies are best effort and can take a few days. Small, focused pull requests with a test are the quickest to review and merge. For a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.
