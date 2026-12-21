#!/usr/bin/env python3
"""Runs the mutation suite. See README.md in this directory.

Usage: python3 mutation/run.py <phase1|...|phase8|phase7w|phase8w|stage3|stage4_1|stage5a|all> <workers> [fault id ...]

Each fault of faults.py is applied to a copy of the committed HEAD, one at
a time; the tests of the affected crates run; the file is restored. The
copies live under mutation/work/, one per worker, each with its own target
directory. The working tree of the repository is never modified. The
stdout and stderr of every cargo run are kept under mutation/work/logs/.

The exit code is 0 when every fault has the outcome its entry expects, 1
when one does not, and 2 or 3 when the suite could not start.

It runs on Linux and on Windows; the lists `phase7w` and `phase8w`, of
code built on Windows only, run on Windows only, and `all` leaves them out.
"""

import concurrent.futures
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time

import faults

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
WORK = os.path.join(HERE, "work")
# The stdout and stderr of every cargo run, one directory for each run of
# the runner.
LOGS = os.path.join(WORK, "logs")
# The bound of the unmodified run of a copy. The bound of the run of a
# fault is the slowest unmodified run, SLOWER times for each worker, and
# never less than TIMEOUT: a fault is counted caught by the timeout only
# when its run takes far longer than the tests take with nothing applied
# on this machine, however long that is.
UNMODIFIED_TIMEOUT = 7200
TIMEOUT = 1200
SLOWER = 2
# The fault each copy is checked with before a run, and the unit test
# that is certain to catch it.
CANARY = "X1"
CANARY_TEST = "chat_text_length_bounds"

print_lock = threading.Lock()

# The cargo processes that run now. Each runs in a process group of its
# own, so that the test binaries it starts can be ended with it.
running = set()
running_lock = threading.Lock()

WINDOWS = sys.platform == "win32"


def read(path):
    """The text of the file at `path`, as its bytes say: UTF-8, line ends
    untranslated, on every platform."""
    with open(path, encoding="utf-8", newline="") as handle:
        return handle.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def log(text):
    with print_lock:
        print(text, flush=True)


def prepare(worker, commit):
    tree = os.path.join(WORK, f"tree{worker}")
    marker = os.path.join(tree, ".mutation-commit")
    if os.path.exists(marker) and read(marker).strip() == commit:
        return tree
    shutil.rmtree(tree, ignore_errors=True)
    os.makedirs(tree)
    archive = subprocess.run(
        ["git", "-C", REPO, "archive", "--format=tar", commit], check=True, capture_output=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        # The archive of our own commit; the filter, where Python has one,
        # keeps the modes git gives.
        if hasattr(tarfile, "tar_filter"):
            files.extractall(tree, filter="tar")
        else:
            files.extractall(tree)
    write(marker, commit)
    return tree


def retired_check(tree):
    """A retired fault must name a fault of the lists and must not apply to
    the code: one that applies runs instead."""
    problems = []
    known = {
        item["id"]: item
        for name in dir(faults)
        if name.startswith(("PHASE", "STAGE"))
        for item in getattr(faults, name)
    }
    for fid in faults.RETIRED:
        item = known.get(fid)
        if item is None:
            problems.append(f"{fid}: retired, and no list has it")
            continue
        path = os.path.join(tree, item["path"])
        if not os.path.exists(path):
            continue
        text = read(path)
        applies = True
        for old, new in item["pairs"]:
            if text.count(old) != 1:
                applies = False
                break
            text = text.replace(old, new, 1)
        if applies:
            problems.append(f"{fid}: retired, and it applies to the code")
    return problems


def precheck(selected, tree):
    problems = []
    for item in selected:
        text = read(os.path.join(tree, item["path"]))
        for old, new in item["pairs"]:
            count = text.count(old)
            if count != 1:
                problems.append(f"{item['id']}: pattern found {count} times in {item['path']}")
            if old == new:
                problems.append(f"{item['id']}: replacement changes nothing")
            text = text.replace(old, new, 1)
    return problems


def cargo_test(tree, crates, limit, logged):
    """Runs the tests of `crates` in `tree`; stdout and stderr go to
    `logged` + ".stdout" and ".stderr". Returns the exit code and whether
    the run reached `limit`."""
    command = ["cargo", "test", "--locked", "--no-fail-fast"]
    for crate in crates:
        command += ["-p", crate]
    # The screens are tested in the states their fixtures build.
    if "monolith-ui" in crates:
        command += ["--features", "monolith-ui/fixtures"]
    env = dict(os.environ, CARGO_TERM_COLOR="never")
    return run_logged(command, tree, env, limit, logged)


def copy_stream(stream, path):
    """Writes what `stream` gives to the file at `path` as it comes, so
    that the output of a run is on disk whatever ends it, and none of it
    is held in memory."""
    with open(path, "wb") as sink:
        for chunk in iter(lambda: stream.read1(65536), b""):
            sink.write(chunk)
            sink.flush()
    stream.close()


def run_logged(command, cwd, env, limit, logged):
    """Runs `command` with its stdout and stderr written to `logged` +
    ".stdout" and ".stderr" as they come. The run ends when the command
    has exited and both streams are closed, as with
    `Popen.communicate`; one that has not ended in `limit` seconds is
    killed. Returns the exit code, None for a run killed, and whether it
    reached the limit."""
    group = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        if WINDOWS
        else {"start_new_session": True}
    )
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **group,
    )
    with running_lock:
        running.add(process)
    copies = [
        threading.Thread(target=copy_stream, args=(stream, logged + suffix), daemon=True)
        for stream, suffix in ((process.stdout, ".stdout"), (process.stderr, ".stderr"))
    ]
    for copy in copies:
        copy.start()

    def wait(seconds):
        """Whether the command exited and both streams closed in time."""
        ends = time.monotonic() + seconds
        try:
            process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            return False
        for copy in copies:
            copy.join(max(0, ends - time.monotonic()))
        return not any(copy.is_alive() for copy in copies)

    try:
        if wait(limit):
            return process.returncode, False
        # Killing cargo alone would leave the test binary it started
        # running beside the next fault.
        kill_group(process)
        # A process the kill did not reach may still hold the streams;
        # what they gave until then is kept.
        wait(60)
        return None, True
    finally:
        with running_lock:
            running.discard(process)


def output(logged):
    """The text of a run of `run_logged`: its stdout, then its stderr,
    decoded as `Popen.communicate` decodes them, which is what `classify`
    reads."""
    text = ""
    for suffix in (".stdout", ".stderr"):
        if os.path.exists(logged + suffix):
            with open(logged + suffix, encoding="utf-8", errors="replace") as handle:
                text += handle.read()
    return text


# How much of the failures of a run the summary shows; the whole of
# them is in the files of the run.
FAILURES_SHOWN = 20000


def lines(path):
    """The lines of the file at `path`, one at a time, without their line
    ends; none if there is no such file."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            yield line.rstrip("\n")


def failure_report(logged, code, timed_out):
    """What a run of `run_logged` that did not pass tells: its exit code,
    the tests that failed, the `failures:` sections of their binaries and
    the errors cargo gave, read line by line from the files of the run."""
    failed, slow, sections = [], [], []
    shown, cut = 0, False
    section = None
    for line in lines(logged + ".stdout"):
        name = re.match(r"^test (.+) \.\.\. FAILED$", line)
        if name:
            failed.append(name.group(1))
        name = re.match(r"^test (.+) has been running for over 60 seconds$", line)
        if name:
            slow.append(name.group(1))
        if section is None and line == "failures:":
            section = []
        if section is not None:
            if shown + len(line) < FAILURES_SHOWN:
                section.append(line)
                shown += len(line) + 1
            else:
                cut = True
            if line.startswith("test result:"):
                sections.append("\n".join(section))
                section = None
    if section:
        sections.append("\n".join(section))
    errors = [
        line for line in lines(logged + ".stderr")
        if line.startswith("error") or line.startswith("    `-p ")
    ]
    report = ["timed out" if timed_out else f"exit code {code}"]
    report.append(f"tests that failed: {len(failed)}")
    report += [f"    {name}" for name in failed]
    if slow:
        report.append("tests that ran for over 60 seconds:")
        report += [f"    {name}" for name in slow]
    if errors:
        report.append("errors of cargo:")
        report += [f"    {line}" for line in errors[:40]]
    report += sections
    if cut:
        report.append(f"(the failures are cut at {FAILURES_SHOWN} characters)")
    report.append(f"the whole output: {logged}.stdout and {logged}.stderr")
    return "\n".join(report)


def kill_group(process):
    if WINDOWS:
        # The tree of processes cargo started, the test binaries included.
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(process.pid)],
            capture_output=True,
        )
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def classify(code, output, timed_out):
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", output, re.M)))
    if timed_out:
        return "caught", ["(timeout)"] + failed
    if code == 0:
        return "survived", []
    if failed:
        return "caught", failed
    errors = [line for line in output.splitlines() if line.startswith("error")][:5]
    if re.search(r"^error(\[E\d+\])?:", output, re.M) and "could not compile" in output:
        return "invalid", errors
    # A non-zero exit counts only once the tests ran: a build that failed
    # for another reason (on Windows, a test binary another process still
    # holds) tells nothing of the fault.
    if re.search(r"^running \d+ tests?$", output, re.M):
        return "caught", ["(non-zero exit, no failing test named)"]
    return "invalid", errors or ["(non-zero exit before any test ran)"]


def mutate(path, pairs):
    """Applies a fault to the file at `path` and returns what it held."""
    original = read(path)
    mutated = original
    for old, new in pairs:
        mutated = mutated.replace(old, new, 1)
    write(path, mutated)
    if mutated == original or read(path) != mutated:
        log(f"{path} does not hold the fault")
        sys.exit(3)
    return original


def restore(path, original):
    """Puts back what the file at `path` held, with a time newer than any
    build of the fault, so that cargo builds it again, and checks that it
    holds exactly that. A copy that would keep running the build of a
    fault falsifies every result after it."""
    write(path, original)
    os.utime(path, None)
    if read(path) != original:
        log(f"{path} was not restored")
        sys.exit(3)


def run_one(item, tree, limit, logs):
    path = os.path.join(tree, item["path"])
    logged = os.path.join(logs, item["id"])
    started = time.time()
    original = mutate(path, item["pairs"])
    try:
        code, timed_out = cargo_test(tree, item["crates"], limit, logged)
    finally:
        restore(path, original)
    verdict, details = classify(code, output(logged), timed_out)
    seeds_only = (
        verdict == "caught"
        and any("seeds" in name for name in details)
        and all("seeds" in name or name.startswith("(") for name in details)
    )
    return {
        "id": item["id"],
        "path": item["path"],
        "what": item["what"],
        "group": item["group"],
        "expect": item["expect"],
        "verdict": verdict,
        "seeds_only": bool(seeds_only),
        "failed": details,
        "seconds": round(time.time() - started),
    }


def unmodified_run(tree, crates, logged):
    """Runs the tests of `crates` on the unmodified copy `tree` and returns
    how long they took. A run that does not pass stops the runner, with
    what it tells: the exit code, the tests that failed and why."""
    started = time.time()
    code, timed_out = cargo_test(tree, crates, UNMODIFIED_TIMEOUT, logged)
    if code != 0:
        log(failure_report(logged, code, timed_out))
        if timed_out:
            log(f"the unmodified tree does not end its tests in {UNMODIFIED_TIMEOUT}s")
        else:
            log("the unmodified tree does not pass its tests")
        sys.exit(3)
    return round(time.time() - started)


def check_copy(tree):
    """Checks that a copy builds what it holds, on its own target
    directory, before any fault runs on it: the unit tests pass, fail with
    the canary fault applied, and pass again once the file is restored,
    with its crate built again. They are built for the crates of the
    unmodified run, so that the features are those of every other build of
    the copy, and only the test that catches the canary runs. Returns what
    went wrong, or None."""
    canary = next(item for item in faults.PHASE1 if item["id"] == CANARY)
    path = os.path.join(tree, canary["path"])
    crate = canary["path"].split("/")[1]
    command = ["cargo", "test", "--locked"]
    for name in faults.TESTS["monolith-identity"]:
        command += ["-p", name]
    command += ["--lib", CANARY_TEST]

    def check():
        result = subprocess.run(
            command,
            cwd=tree,
            env=dict(os.environ, CARGO_TERM_COLOR="never"),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
        )
        return result.returncode, result.stdout + result.stderr

    code, _ = check()
    if code != 0:
        return "the unit tests fail on the unmodified copy"
    original = mutate(path, canary["pairs"])
    try:
        code, output = check()
    finally:
        restore(path, original)
    if code == 0 or not re.search(r"^test \S+ \.\.\. FAILED", output, re.M):
        return f"{CANARY} applied was not caught: the copy may not build what it holds"
    code, output = check()
    if code != 0:
        return f"the copy fails once {CANARY} is restored: the build kept the fault"
    if f"Compiling {crate}" not in output:
        return f"{crate} was not built again once {CANARY} was restored"
    return None


def alive(pid):
    """Whether the process `pid` runs. On Windows `os.kill` would end it,
    so the list of processes is asked."""
    if WINDOWS:
        listed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
        ).stdout
        return f'"{pid}"' in listed
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def lock_work():
    """Refuses to start while another run uses the same copies: two runners
    would restore each other's files and leave trees that do not build."""
    os.makedirs(WORK, exist_ok=True)
    lock = os.path.join(WORK, "lock")
    try:
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        try:
            other = int(read(lock).strip() or "0")
        except ValueError:
            other = 0
        if other and alive(other):
            log(f"another run (process {other}) uses {WORK}")
            sys.exit(2)
        # The process that held the lock is gone.
        os.remove(lock)
        descriptor = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.write(descriptor, str(os.getpid()).encode())
    os.close(descriptor)
    return lock


def main():
    lock = lock_work()

    def stop(number, _frame):
        # A runner that is stopped ends the tests it started and frees
        # the copies; the worker threads end with the process.
        with running_lock:
            for process in running:
                kill_group(process)
        os.remove(lock)
        os._exit(128 + number)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        run_main()
    finally:
        os.remove(lock)


def run_main():
    phase = sys.argv[1]
    workers = int(sys.argv[2])
    only = set(sys.argv[3:])
    selected = {
        "phase1": faults.PHASE1,
        "phase2": faults.PHASE2,
        "phase3": faults.PHASE3,
        "phase4": faults.PHASE4,
        "phase5": faults.PHASE5,
        "phase6": faults.PHASE6,
        "phase7": faults.PHASE7,
        "phase7w": faults.PHASE7_WINDOWS,
        "phase8": faults.PHASE8,
        "phase8w": faults.PHASE8_WINDOWS,
        "stage3": faults.STAGE3,
        "stage4_1": faults.STAGE4_1,
        "stage5a": faults.STAGE5A,
    }.get(
        phase,
        faults.PHASE1
        + faults.PHASE2
        + faults.PHASE3
        + faults.PHASE4
        + faults.PHASE5
        + faults.PHASE6
        + faults.PHASE7
        + faults.PHASE8
        + faults.STAGE3
        + faults.STAGE4_1
        + faults.STAGE5A,
    )
    # The faults whose code was removed or rewritten (faults.RETIRED) run
    # in no list.
    retired = [item["id"] for item in selected if item["id"] in faults.RETIRED]
    selected = [item for item in selected if item["id"] not in faults.RETIRED]
    if only:
        selected = [item for item in selected if item["id"] in only]
    # Code built on Windows only: elsewhere its faults change nothing that
    # is compiled, and would be counted survived.
    if phase in ("phase7w", "phase8w") and not WINDOWS:
        log(f"the list {phase} runs on Windows only")
        sys.exit(2)
    commit = subprocess.run(
        ["git", "-C", REPO, "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    trees = [prepare(worker, commit) for worker in range(workers)]
    if retired:
        log(f"{len(retired)} faults of the list are retired (faults.RETIRED)")
    problems = retired_check(trees[0]) + precheck(selected, trees[0])
    if problems:
        for problem in problems:
            log(problem)
        sys.exit(2)

    # Build each copy once, so that the first fault of a worker is not
    # charged with the whole build, check that the unmodified tree passes,
    # and measure how long its tests take.
    # The unmodified run covers the crates of the protocol and the core, as
    # it always has, and every other crate a selected fault is tested with.
    unmodified = sorted(
        set(faults.TESTS["monolith-identity"])
        | {crate for item in selected for crate in item["crates"]}
    )
    logs = os.path.join(LOGS, f"{phase}-{commit[:7]}-{time.strftime('%Y%m%d-%H%M%S')}")
    os.makedirs(logs)
    log(f"the output of each run goes to {logs}")
    slowest = 0
    for tree in trees:
        logged = os.path.join(logs, f"{os.path.basename(tree)}-unmodified")
        slowest = max(slowest, unmodified_run(tree, unmodified, logged))
        problem = check_copy(tree)
        if problem:
            log(problem)
            sys.exit(3)
    limit = max(TIMEOUT, SLOWER * workers * slowest)
    log(
        f"commit {commit}, {len(selected)} faults, {workers} workers, "
        f"unmodified run {slowest}s, timeout {limit}s"
    )

    free = list(trees)
    free_lock = threading.Lock()

    def task(item):
        with free_lock:
            tree = free.pop()
        try:
            result = run_one(item, tree, limit, logs)
        finally:
            with free_lock:
                free.append(tree)
        note = " (seed tests only)" if result["seeds_only"] else ""
        if "(timeout)" in result["failed"]:
            note += " (timeout)"
        log(f"{result['id']:5} {result['verdict']:8} {result['seconds']:4}s  {result['what']}{note}")
        return result

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(task, selected))

    out = os.path.join(HERE, f"results-{phase}-{commit[:7]}.json")
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(
            {
                "commit": commit,
                "unmodified_seconds": slowest,
                "timeout": limit,
                "results": results,
            },
            handle,
            indent=1,
        )
    counts = {}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
    log(f"done: {counts}; written to {out}")

    # A fault that is caught must be expected to be caught; one that
    # survives must be listed with its reason; an invalid fault is a
    # mistake in the list.
    unexpected = [
        result for result in results
        if (result["verdict"] == "caught") != (result["expect"] == "caught")
        or result["verdict"] == "invalid"
    ]
    for result in unexpected:
        log(f"UNEXPECTED {result['id']}: {result['verdict']}, expected {result['expect']}")
    sys.exit(1 if unexpected else 0)


if __name__ == "__main__":
    main()
