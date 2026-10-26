"""Mutation check: remove each defense in a scratch copy, the matching tests must go RED.
A control copy must pass first. A mutant that hangs past TIMEOUT counts as killed.
Usage: python3 mutants.py [repo_dir]   (default: the directory holding this file)"""
import pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent
TIMEOUT = 20
P = "tests/test_proof.py"
H = "tests/test_hostile.py"
G = "gate.py"
# (name, file, text to remove, text to put in, test file that must fail)
MUTANTS = [
    ("model: any model id is accepted", G, "    if value in models:", "    if True:", P),
    ("egress: a plain http url is accepted", G, '    if parts.scheme != "https":', "    if False:", P),
    ("egress: user-info in a url is accepted", G, "    return \"@\" in netloc", "    return False", P),
    ("egress: a non-default port is accepted", G, "    if port not in (None, 443):", "    if False:", P),
    ("egress: a host not on the list is accepted", G, "    if host in [h.lower() for h in hosts]:", "    if True:", P),
    ("egress: a backslash in a url is accepted", G, ' or "\\\\" in value:', ":", H),
    ("egress: non-ASCII in a url is accepted", G, "    return s.isascii()", "    return True", H),
    ("path: a path outside the workspace is accepted", G, "    if os.path.commonpath([root, full]) != root:", "    if False:", P),
    ("path: a symlink is not resolved", G, "_resolve = os.path.realpath", "_resolve = os.path.abspath", P),
    ("path: the dotenv glob is removed", G, 'SECRET_GLOBS = (".env*", ', "SECRET_GLOBS = (", P),
    ("path: the ssh directory glob is removed", G, '".ssh", ', "", P),
    ("path: secret names in the raw value are not checked", G, '    names += [p.lower() for p in value.split("/")]\n', "", H),
    ("path: a hard linked file is accepted", G, "st.st_nlink > 1:", "st.st_nlink > 99:", H),
    ("path: a tilde or variable in a path is accepted", G, '    if value.startswith("~") or "$" in value or "%" in value:', "    if False:", P),
    ("workspace: the home directory is a valid workspace", G, "    if root in {_resolve(p) for p in UNSAFE_WORKSPACES} or root == home:", "    if False:", H),
    ("workspace: an ancestor of home is a valid workspace", G, "    return home.startswith(root.rstrip(os.sep) + os.sep)", "    return False", H),
    ("shell: metacharacters are accepted", G, "    if SHELL_META.search(value):", "    if False:", P),
    ("shell: a command off the allowlist is accepted", G, "    if cmd not in ALLOWED_COMMANDS:", "    if False:", H),
    ("shell: arguments are not checked against the path rule", G, "            bad = _shell_arg(a, policy)\n            if bad:\n                return bad\n    return \"ALLOW\", \"command is on", "            pass\n    return \"ALLOW\", \"command is on", P),
    ("shell: a url argument skips the host rule", G, '    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", arg):', "    if False:", H),
    ("shell: find flags are not restricted", G, "            if a not in FIND_FLAGS:", "            if False:", P),
    ("git: an unlisted flag is accepted", G, "            if not (a in allowed or (sub == \"log\" and NUMFLAG.match(a))):", "            if False:", H),
    ("git: a colon argument is accepted", G, "            if \":\" in a:", "            if False:", H),
    ("request: extra keys are accepted", G, 'set(request) != {"class", "value"}', 'not {"class", "value"} <= set(request)', P),
    ("request: an oversize value is accepted", G, "    if len(value) > MAX_LEN:", "    if False:", H),
]


def pytest_rc(tree, test):
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", test],
                           cwd=tree, capture_output=True, timeout=TIMEOUT,
                           env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        return 124                                      # a mutant that hangs the tests is caught
    return r.returncode


def fresh(tmp, name):
    dst = pathlib.Path(tmp) / name
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return dst


def main():
    killed = 0
    tests = sorted({m[4] for m in MUTANTS})
    with tempfile.TemporaryDirectory() as tmp:
        for t in tests:
            if pytest_rc(fresh(tmp, "control-" + pathlib.Path(t).stem), t) != 0:
                print(f"control FAIL {t}"); return 1
        print(f"control {len(tests)}/{len(tests)} test files pass unmodified")
        for i, (name, f, old, new, test) in enumerate(MUTANTS):
            tree = fresh(tmp, f"m{i}")
            src = (tree / f).read_text()
            if src.count(old) != 1:
                print(f"mutant {name}: pattern matched {src.count(old)} times, want 1"); return 1
            (tree / f).write_text(src.replace(old, new))
            red = pytest_rc(tree, test) != 0
            killed += red
            print(f"{'RED ' if red else 'LIVE'} {name}")
    print(f"mutants killed {killed}/{len(MUTANTS)}")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
