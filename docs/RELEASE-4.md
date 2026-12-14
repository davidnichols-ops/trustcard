# Trustcard 4.0 migration and release checks

## Before upgrading

Back up the client configuration, pin stores, local policies and previous package. Keep signing keys separate. Test one configured route before rolling out to the fleet.

- For automation use `mcp-trustcard verify signed.json --publisher-key publisher.public.json`. Obtain the public key or SHA-256 key ID independently. A public JSON file can contain just `keyId` and `publicKey`. Repeat the flag for alternatives or supply a reviewed Trustcard publisher store with `--pins`. Any listed publisher can satisfy that verification, so scope each keyring to the intended publisher set. Review old stores first because earlier fingerprint runs could add self-asserted keys. `descriptor verify` uses the same anchor rule. A `sha256:` key ID or raw public key is never read from a same-named file in the working directory; pass a path such as `./publisher.public.json` for a key file.
- Secret files for the auth CLI and both proxies must be regular files owned by the current user and not readable or writable by group or others. Symlinks are rejected. Rotate any secret that was previously passed with `--secret` or `--secret=<value>`. Receipt private keys used by `mcp-http-proxy --receipt-key` follow the same file rules.
- Bare verification now exits 1 even for a valid signature. CLI JSON `ok` follows the exit verdict, `valid` covers integrity and freshness, and `trusted` requires an anchor. Library users must check `verifyManifest(...).trusted`. Use `--signature-only` for standalone integrity checks. Live `--spec` runs code only after anchored verification. Publisher trust does not establish runtime safety.
- Signing derives identity from the private key. New provenance and proxy manifests default to 90 days. Review older nonexpiring policies and reissue them separately. Never sign proxy policy as publisher provenance.
- Server pins include the npm spec or a digest of the realpath of the local working directory, the realpath of a path-like command, and the argument vector. A symlink retarget is a different origin. Dangling symlinks are rejected. Review the old and new observations before explicitly re-pinning old local commands, unbound pins or identities with escaped delimiters. Origin records describe the configured route and cannot prove executable bytes. A bare command name such as `node` is not resolved through `PATH`. Fingerprinting no longer enrolls publishers.
- Replace auth CLI `--secret` with `--secret-file <path>`, `--secret-file -` for stdin, or `TRUSTCARD_AUTH_SECRET`. Rotate previously exposed secrets.
- The scan and manifest commands can start packages. Behavior probes also call tools. Use an isolated disposable VM with restricted networking, no host mounts and no credentials for unknown code. The process harness provides no OS containment.
- Check scan thresholds against the new destructive score cap. Inspect all four package entry points, the composite Action version and Colab examples before rollout. Run `mcp-trustcard status --config client.json --json`, review drift and expiry, then reload and verify each actual proxy route. Inventory cannot establish runtime coverage.

## Publishing prerequisites

Configure the npm trusted publisher for `mcp-trustcard` with GitHub owner `davidnichols-ops`, repository `trustcard`, workflow filename `publish.yml` and no environment. Restrict creation of release tags to authorized maintainers. The workflow uses GitHub-hosted runners, Node 24 and npm 11.5.1 or later. Only the publish job receives OIDC permission. No npm token is needed.

After release approval, a stable tag matching the package version exactly (for example `v4.0.0`) triggers source tests, a clean archive install and a second test run. The publish job verifies the SHA-256 digest of that archive and the SHA-256 of the SBOM, then checks that the SBOM root name and version match `package/package.json` inside the archive, and publishes that same archive. Confirm the npm provenance link points to the intended repository, workflow and commit. Check `npm view mcp-trustcard@4.0.0 dist.attestations --json` and verify signatures with `npm audit signatures` in a clean consumer install. A local tarball has no registry attestation. Earlier versions cannot gain provenance from this workflow.

The workflow file that runs is the one in the tagged commit. Tag protection is what stops a different commit from publishing. npm trusted publishing, as configured with no GitHub environment, accepts any run of `.github/workflows/publish.yml` in this repository. Restrict who can create `v*` tags before the first publish. A GitHub environment with required reviewers, set both in the trusted-publisher policy and in the publish job, is an additional gate if you want a human check on the OIDC token itself.

For rollback, restore the previous tested package and matching configuration and pin backups. Keep affected routes disabled if rollback would reintroduce unsafe verification. Preserve new receipts and evidence.

See [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).
