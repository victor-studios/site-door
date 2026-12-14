# Security policy

site-door signs and verifies things. A bug here can let one user act as another, so we treat reports seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead: on this repository, open **Security → Report a vulnerability**. Include the package (Node, Python, PHP or Ruby), the version or commit, and an input that shows the problem.

We aim to answer within 48 hours and to release a fix, or a clear statement of why it is not one, within 14 days. We will credit you in the changelog unless you ask us not to.

## Supported versions

The latest release. Before 1.0, fixes are not back-ported.

## In scope

- A signature, key or token that verifies when it should not (in any package).
- Any difference between the packages, or between a package and SPEC.md, in what is accepted.
- A secret, signature, token or record contents reaching a log line or an error message.
- A key that should be redacted (SPEC.md section 7) leaving the server.
- Timing differences in comparisons of secrets.

## Known limits (not vulnerabilities)

These are documented properties of the design; see the README's "What it does not do" and SPEC.md section 4.3.

- The signed user is asserted by the caller, does not cover tool arguments, and can be reused for the same tool within five minutes.
- A holder of the bearer key alone can call tools as the business.
- Redaction is by key name only.
- A receiver must remember delivery ids itself to stop a push being replayed inside the five-minute window.
