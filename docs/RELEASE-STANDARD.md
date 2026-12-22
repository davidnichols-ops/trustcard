# TrustCard release standard

An operator upgrading TrustCard should keep every reviewed decision, understand every refusal and have a way back. Use the last published package as the baseline. For the next update that baseline is `mcp-trustcard@4.0.1`.

## What changes need to show

1. **Protect existing users.** Run the same inputs through the baseline and candidate. Compare CLI exit codes and JSON, library exports, client routes, pins, signed artifacts and policy decisions wherever the change can affect them. Treat an unexpected new permission as a release blocker. If compatibility would preserve unsafe behavior, document the risk, migration and rollback before shipping.
2. **Prove the improvement.** For a bug, capture the smallest failing command and expected result, then keep a regression test. For performance or resource claims, use the same fixture, machine, Node version and workload for both builds. Report sample count, units, median and range. Count leftover files or processes for cleanup fixes. Record skipped checks and why.
3. **Respect the architecture.** Trace the existing path and explain the invariant it protects. Keep contract identity, publisher trust, invocation policy and behavioral evidence separate. A matching digest alone cannot authorize a call. Keep v1 digest and receipt bytes stable.
4. **Keep maintenance small.** Check existing primitives in `lib/` and test helpers before writing another implementation. Keep the runtime dependency-free. Explain the concrete limitation that warrants any new abstraction and who will maintain it.
5. **Own failure and recovery.** Exercise clean install, normal use, failure, retry, upgrade and rollback for the affected path. Keep test state in private temporary directories. Close servers and child processes and remove files on success and failure. Never use a contributor's real pins or credentials in examples or tests.
6. **Make the safe path easy.** Put working commands and expected results in the first-run guide. Check help before side effects, keep JSON parseable and give operators a safe next action on failure. Test the commands from the packed package.
7. **Review with evidence.** Restate a concern in terms the reporter can verify. Reproduce it, share the result and explain what changed in the decision. When evidence is incomplete, record the open question and the test that would resolve it. Correct earlier claims wherever users encounter them.

## Next update acceptance checks

| Scenario | Evidence to retain |
|---|---|
| Upgrade an existing installation | Generate a signed manifest, pin and policy with 4.0.1 in a disposable directory. Run the candidate at the same origin. Compare the fingerprint, verification JSON, expiry, denials, scopes and overrides. Reopen the original files with 4.0.1. |
| Verify publisher trust | Test the independent key, a different key and no key. Only the matching anchor yields `trusted: true`. Bare verification of a self-signed artifact exits 1. |
| Exercise the proxy | Send an approved call and a denied call through the configured test route. Check the upstream saw only the approved call. Repeat after an expired policy and after recovery. |
| Check cleanup | Run two HTTP proxy suites concurrently under a fresh `TMPDIR`. Both must pass and leave no test keys, policies or receipt directories. |
| Validate distribution | Run `npm test`, install the exact archive offline and rerun the suite there. Check the [walkthrough](FIVE-MINUTES.md), all four executables, Action and Colab version pins. Follow the [release and rollback checks](RELEASE-4.md). |

Attach the baseline version, candidate commit, commands, results and remaining limitations to the review. Redact secrets. Label each check passed, failed, skipped or inapplicable. A planned check counts as pending until someone runs it.
