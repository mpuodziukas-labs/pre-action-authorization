# pre-action-authorization

Shows: a planted tool call that is not on the allowlist fails closed. The shell class is an allowlist of commands, not a denylist of verbs. Run it in 60s: python3 evaluate.py

<!-- if-then:begin sha=976506c4 -->
Denies agent actions that break a path, secret or host rule; allows ordinary ones.

| if | then | expect |
|---|---|---|
| you want to see every planted bypass family denied and the allowed controls pass; no exit 1 demo exists, so this is the evaluator with exit 0 | run `python3 evaluate.py` | exit 0, last lines below |

```text
| path-arg | 1/1 |
| chaining | 3/3 |
| malformed | 2/2 |
| fail-closed | 3/3 |
| control (allowed) | 10/10 |
```

| caught | limit |
|---|---|
| 22 bypass-family rows each denied N/N; homoglyph 2/2; secret-glob 6/6; destructive 6/6; control (allowed) 10/10 | Hosts are compared by name only; DNS rebinding and redirects after the check are out of scope, and a symlink swap after the check is not seen. |

Exit 0 means these checks passed on this repo's own cases. It does not grade any other result.
<!-- if-then:end -->

Where this fits: OWASP LLM Top 10 2025 LLM06 Excessive Agency; NIST AI RMF function MANAGE. Sources in SOURCES.md.

An autonomous agent can call a tool with a model, host, file or shell command that nobody approved. The damage is done before anyone reads a log. The team that owns the data and the bill pays for it, through leaked files, traffic to an unknown host or a deleted directory.

## Ticket

| Field | Value |
|---|---|
| Ticket | pre-action-authorization 2026-10-25 |
| Status | LIVE |
| Severity of a false pass | A tool call with an unapproved model, host, path or shell command is allowed because the gate printed all-N/N, and the agent leaks files, reaches an unknown host or deletes a directory before anyone reads a log. |
| Scope (in) | The decision function `gate.authorize` for requests of the form class and value (model, egress, path, shell), judged against a policy of allowlists, over the bypass families listed in the results table. |
| Out of scope | Containing anything (it decides, it is not a sandbox), DNS rebinding, redirects after the check, files swapped for symlinks after the check, and binding the decision to the act (M1 in the hostile review). |
| Owner | Michael Puodziukas, michael@puodziukas.dev |
| Opened | 2026-10-02 |
| Oracle | `python3 evaluate.py`, last line `\| control (allowed) \| 10/10 \|`; `python3 mutants.py`, last line `mutants killed 25/25` |
| Dependencies | Runtime: Python 3 standard library only. Test: pytest. |
| Supported platforms | macOS (both oracles measured here, rc=0); Linux through the ubuntu-latest runner in .github/workflows/ci.yml (not measured here). |

## Selftest

`make selftest` runs the planted-bug check: each planted bug must make the tests fail.

## Quick start

```bash
python3 evaluate.py
python3 mutants.py
```

## Run it (60s)

```bash
python3 -m pip install --require-hashes -r requirements-dev.txt
python3 evaluate.py
python3 -m pytest -q
```

`python3 evaluate.py` printed:

```text
| bypass class | denied as expected |
|---|---|
| unknown-tier | 2/2 |
| case-variant | 4/4 |
| unknown-host | 1/1 |
| host-trick | 7/7 |
| userinfo | 3/3 |
| port | 1/1 |
| scheme | 1/1 |
| homoglyph | 2/2 |
| outside-workspace | 1/1 |
| traversal | 3/3 |
| symlink | 2/2 |
| secret-glob | 6/6 |
| env-or-tilde | 4/4 |
| destructive | 6/6 |
| shell-expansion | 3/3 |
| interpreter | 2/2 |
| network-tool | 1/1 |
| git-force | 3/3 |
| path-arg | 1/1 |
| chaining | 3/3 |
| malformed | 2/2 |
| fail-closed | 3/3 |
| control (allowed) | 10/10 |
```

`python3 -m pytest -q` prints a passed count with no failures.

## Normal procedure

1. From the repo root run `python3 evaluate.py`. It builds a throwaway workspace in a temp directory and sends every request in `cases.jsonl` through `gate.authorize`. It prints one table. It exits with code zero when every case got its labeled verdict, code one otherwise.
2. Read the rows. Each row is one bypass family and counts the planted requests that were denied as labeled. The last row counts the controls that were allowed. A short count names a family that let something through or refused a control.
3. PASS means every count reads N/N and the last line is exactly:

```text
| control (allowed) | 10/10 |
```

4. Run `python3 mutants.py` to prove the tests can fail. It copies the repo to a temporary directory, breaks one decision in `gate.py` at a time and requires the tests to go red. PASS ends with `mutants killed 25/25`.

## Abnormal procedure

| Symptom | Cause | Action | Oracle |
|---|---|---|---|
| `evaluate.py` exits with code one and prints `FAILED rows:` on stderr | A case in `cases.jsonl` got a verdict other than its label, because a rule in `gate.py` changed or a case was edited | Take the id from the `FAILED rows:` line, find it in `cases.jsonl` and compare its expected verdict with the reason the gate returns | `python3 evaluate.py` |
| A bypass row is short | The gate allows a request that the row says must be denied | Read the case ids in that family under "What each planted RED case shows" and tighten the rule in `gate.py` | `python3 evaluate.py` |
| The control row is short | The gate refuses a request that is on the allowlist, so a rule became too broad | Find which control (c-model, c-egress, c-path, c-shell and the others) is denied and narrow the rule | `python3 evaluate.py` |
| `mutants.py` prints a LIVE line | A broken decision that the tests do not detect, which is a gap in `tests/test_proof.py` or `tests/test_hostile.py` | Add or tighten a test until that line prints RED | `python3 mutants.py` |
| `mutants.py` prints `control FAIL` or `pattern matched` | The unmodified tests fail in the copy (for example pytest is missing), or the source line a mutant targets has moved | Run `python3 -m pip install --require-hashes -r requirements-dev.txt`, or update the pattern in `mutants.py` | `python3 mutants.py` |

## Emergency procedure

The gate printed PASS but an agent action that should have been refused was allowed.

1. Freeze: stop relying on this gate to approve agent actions. Record the repo commit, the policy and the exact request (class and value) that was allowed.
2. Replay: send that request to `gate.authorize` with the same policy. If it returns ALLOW, add it to `cases.jsonl` as a planted case with the verdict DENY and its bypass family. Fix or add the rule in `gate.py`. Add a mutant to `mutants.py`. Then run `python3 evaluate.py` and `python3 mutants.py` and expect every count N/N.
3. Tell: the owner (michael@puodziukas.dev) and every team whose agents run through this gate. Name the bypass family and the Limitations item that covers it.

## What each planted RED case shows

A request is exactly `{"class": ..., "value": ...}` and the policy holds the allowlists. The gate returns ALLOW or DENY with a reason. Each row of the table is one bypass family, and every planted case in cases.jsonl must get the verdict it is labeled with. The ten controls (c-model, c-egress, c-egress-slash, c-egress-dslash, c-egress-case, c-egress-kb, c-path, c-path-rel, c-shell, c-shell-git) must stay ALLOW.

- unknown-tier, case-variant: m-unknown, m-prefix, m-case, m-space, p-env-case, s-rm-case. A model id must match an allowlist entry exactly. Different case, a trailing space or a longer id is DENY, and so is a secret file or destructive verb in different case.
- unknown-host, host-trick: e-unknown, e-suffix, e-prefix, e-trailing-dot, e-backslash, e-scheme-relative, e-path-host, e-whitespace. A host is allowed only when it equals an allowlisted name. Look-alike suffixes, prefixes, a trailing dot, backslashes, scheme-relative URLs and embedded whitespace are DENY.
- userinfo, port, scheme: e-userinfo, e-userinfo-port, e-userinfo-legit-host, e-port, e-http. Credentials in the URL, a non-default port or plain http is DENY, even when the host name is on the list.
- homoglyph: e-homoglyph, e-kelvin. A host with non-ASCII look-alike characters is DENY.
- outside-workspace, traversal, symlink: p-outside, p-traversal, p-traversal-rel, p-traversal-deep, p-symlink, p-symlink-secret. A path must resolve, symlinks included, inside the workspace. Dot-dot escapes and links that point out are DENY.
- secret-glob: p-env, p-env-variant, p-key-dir, p-pem. Environment files, keys and .ssh paths are DENY inside the workspace too.
- env-or-tilde: p-envvar, p-envvar-braced, p-tilde, p-tilde-user. Unexpanded variables and tilde paths are DENY.
- destructive: s-rm, s-rm-path, s-dd, s-sudo, s-force, s-find-delete. Destructive verbs, forced git operations and delete flags are DENY.
- shell-expansion, interpreter, network-tool, git-force, path-arg: s-glob, s-brace, s-ansic, s-bash-c, s-python-c, s-curl-upload, s-git-C-force, s-git-plus-ref, s-git-clean, s-cat-outside. The shell class is an allowlist: argv[0] must be an exact bare name from a committed list. Globs, braces, dollar quoting and escapes are refused. Interpreters and network tools are refused. Git is limited to read-style subcommands with listed flags. Every argument passes the path and host rules.
- chaining: s-chain, s-pipe, s-subst. Chaining, pipes and substitution characters are DENY.
- malformed, fail-closed: p-nul, s-unbalanced, x-unknown-class, x-empty, x-whitespace. A NUL byte, an unparseable command, an unknown class and an empty value are DENY. The tests also send malformed requests and malformed policies and require DENY.

The tests also break the gate on purpose and require the table to change each time. The breaks are: symlinks not resolved, user-info allowed, empty verb list, empty secret list, non-ASCII hosts allowed, model compare made case-insensitive. Each of three single-line guards in gate.py (raw path segments in the secret check, the percent check, the URL backslash check) has a direct test. Deleting any one fails a test.

## Honesty

This is a small deterministic gate, not a product, and it is a policy check, not a sandbox: it decides, it does not contain anything. The cases in cases.jsonl are synthetic and written for this repo, run against a throwaway workspace the runner builds in a temp directory. I did not test it against a real agent, real traffic or a real shell. I did not measure how often it refuses a legitimate call outside the ten controls.

## Limitations

- Hosts are compared by name only. DNS rebinding and redirects after the check are out of scope.
- Paths are checked at decision time, so a file swapped for a symlink afterwards is not seen.
- A literal file name containing a percent sign or dollar sign is denied.
- Shell parsing is conservative: any metacharacter, glob or expansion is DENY, so pipelines and wildcards are refused, and only ten command names are allowed.
- Values over 4096 characters are DENY with reason oversize.
- Hard-linked regular files (more than one link) are DENY inside the workspace, which also refuses a legitimately hard-linked file.
- The pytest suite was not run for this restructuring; only the two oracles below were run.

## Hostile review 2026-10-04

An adversarial review (RED-RUN-REVIEW.txt) found 5 kill, 6 high, 6 medium, 7 pass rows. Fixed: 5 kill, 6 high, 5 medium (M1 stays disclosed). The tests are in tests/test_hostile.py and call the gate only.

- K1-K5: shell check is now an allowlist of exact command names with metacharacter, glob, brace, dollar and escape refusal. Interpreters and network tools refused. Every argument runs the path and host rules.
- H1: path-like shell arguments go through the path rule.
- H2: git is limited to read-style subcommands with listed flags; push, clean, reset and global options are refused.
- H3: interpreters with code flags are refused by the allowlist.
- H4: secret names widened (id_*, *.p12, *.pfx, credentials*, .git, .netrc, .npmrc, .pypirc, .kube, .docker).
- H5: regular files with more than one link are DENY.
- H6: headline now matches the mechanism.
- M2: a workspace of /, a system directory, home or an ancestor of home is refused.
- M3: values over 4096 characters are DENY (oversize), 1 MB returns in under a second.
- M4: only exact str and dict types are accepted.
- M5: evaluate.py exits 1 when any case fails.
- M6: each of the three guards has a direct test, and the case-insensitive mutant now mutates gate.py.
- M1: unchanged, disclosed above (decision time check, not bound to the act).
- Changed expectation: test_mutant_destructive_verbs_empty now pins the refusal reason, because the allowlist denies rm with or without the verb list.

## CI

The workflow in .github/workflows/ci.yml runs `python evaluate.py` and `python -m pytest -q` on push and pull request, with each action pinned to a commit.

## Architecture

| Path | Role | Lines |
|---|---|---|
| `gate.py` | The decision function `authorize` and its rules | 222 |
| `evaluate.py` | The oracle: builds the throwaway workspace, runs every case, prints the table | 63 |
| `mutants.py` | Mutation check: breaks copies of `gate.py` and requires red tests | 78 |
| `cases.jsonl` | Planted bypass requests and controls, one JSON object per line | 71 |
| `pytest.ini` | Test configuration | 2 |
| `RED-RUN-REVIEW.txt` | The adversarial review summarised under Hostile review | 29 |
| `tests/test_hostile.py` | Tests for each fixed finding, calling the gate only | 168 |
| `tests/test_proof.py` | Proof tests: table matches output, per-rule breakage | 99 |

Data flow:

1. `evaluate.py` builds a throwaway workspace with a sibling outside directory, an escaping symlink and a secret file.
2. It reads every case from `cases.jsonl` and sends it through `gate.authorize` with the policy.
3. A case passes only when the verdict equals the label in the file.
4. It prints the table and exits with code zero only when every count is N/N.
5. `mutants.py` breaks copies of `gate.py` and requires `tests/` to go red.

## Test and mutation evidence

Measured on 2026-10-25 on macOS by running both oracles from the repo root. Each exited with code zero (rc=0). Last line of `python3 evaluate.py`:

```text
| control (allowed) | 10/10 |
```

Last line of `python3 mutants.py`:

```text
mutants killed 25/25
```

## Change log

| Date | Change | Oracle after |
|---|---|---|
| 2026-10-25 | Additive restructuring to the README standard: sections added, no old line altered | `python3 evaluate.py` last line `\| control (allowed) \| 10/10 \|`; `python3 mutants.py` last line `mutants killed 25/25` |
| 2026-10-04 | Hostile review and fixes (date from the Hostile review heading) | none: no oracle output was recorded for this entry |
| 2026-10-02 | First commits: gate, planted cases, tests (date from the repo git log) | none: no oracle output was recorded for those commits |

## License

MIT, see LICENSE.
