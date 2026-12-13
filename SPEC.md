# Spec

Goal: a decision function `gate.authorize` that allows or denies a tool-call request (model, egress host, file path, shell command) before it runs, and denies every planted bypass.

Inputs: a request of the form class and value, plus a policy; the planted bypass requests and controls in `cases.jsonl`.

Outputs: an allow or deny verdict per request, the evaluator table of N/N counts per bypass family, and an exit code.

Success: `make test` exits 0 (every case gets its labeled verdict and pytest is green) and `make mutants` exits 0 (every broken decision turns the suite red).

Limits: the gate decides, it is not a sandbox; DNS rebinding and redirects after the check are out of scope. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| results table | `python3 evaluate.py` | every bypass family is denied and the controls are allowed |
| test suite | `make test` | the table and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each broken decision turns its tests red, exit 0 only when all are killed |
| readme sync | `make regen` | the README results block equals the evaluate.py output, a clean clone stays clean |
