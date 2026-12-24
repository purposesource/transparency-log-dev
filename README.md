# Purpose Source transparency log: practice copy

**Practice data with no legal meaning.** This is the copy of the development log, used to rehearse the real one at [purposesource/transparency-log](https://github.com/purposesource/transparency-log). Nothing here is evidence about a real certificate.

It works exactly like the real copy: the development log's entries are hashes, types and times only, a workflow copies them every hour, and [Software Heritage](https://www.softwareheritage.org/) archives each change. Its keys start with `psn-dev-`.

## What is in here

- `ct/`: the log, in numbered segments, byte for byte as served at `https://dev-api.purposesource.org/ct/latest.json` and the numbered files beside it.
- `checkpoints/`: every signed checkpoint seen, each with the Software Heritage snapshot that holds it.
- `jwks.json`: the public keys the checkpoints are signed with.
- `tools/` and `tests/`: the verifier and its tests, the same as in the real copy.

## Verify it yourself

You need git and Node.js 22 or later. There is nothing to install.

```sh
git clone https://github.com/purposesource/transparency-log-dev
cd transparency-log-dev
node tools/verify.mjs --env dev              # the files as they stand
node tools/verify.mjs --env dev --history    # every commit against the one before
node --test tests/*.test.mjs                 # the verifier's own tests
```

The verifier prints `every check holds` and exits 0, or names each failure and exits 1. What it checks is in [`HOW-IT-WORKS.md`](HOW-IT-WORKS.md).

## Related

[purposesource.org](https://purposesource.org) · [The licence](https://purposesource.org/license) · [The registry](https://purposesource.org/registry) · [Keys and the transparency log](https://purposesource.org/trust/keys) · [Specification](https://github.com/purposesource/spec)

## Licence

The log files are public data. The tools are under the Apache License 2.0 ([`tools/LICENSE`](tools/LICENSE)).

---

Kept by the [Purpose Source Association](https://purposesource.org/about), Switzerland. If something here is wrong or unclear, please open an issue. For a security hole, write to security@purposesource.org instead.
