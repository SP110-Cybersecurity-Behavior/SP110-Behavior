"""Read bounded SP-110 log evidence using only the standard library.

One host, one boot per input, ISO-8601 OpenSSH + PAM sessions with numeric UIDs,
Linux x86-64 SYSCALL records keyed sp110_exec/sp110_file. read_lab requires
the launcher receipts plus a complete, independently captured EXECVE sidecar.
read_logs and collect_logs use actual EXECVE records instead. They only score
unambiguously linked, closed SSH sessions. The caller must discard argv after
extracting operation types. This module never persists arguments or raw logs.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple
import hashlib
import json
import re

TOOLS = frozenset("awk cat cp cut git grep head sha256sum sort stat tail wc".split())
ACCOUNTS = dict(alice=1003, bob=1004, charlie=1005, david=1006)
SHELLS = frozenset("bash dash sh zsh ksh fish".split())
SSH = re.compile(r"^(\S+)\s+(\S+)\s+sshd(?:-session)?\[(\d+)\]: (.*)")
ACCEPT = re.compile(r"Accepted (?:publickey|password|keyboard-interactive(?:/pam)?) for (\S+) from \S+ port (\d+)\b")
OPEN = re.compile(r"pam_unix\(sshd:session\): session opened for user ([^\s(]+)\(uid=(\d+)\)")
CLOSE = re.compile(r"pam_unix\(sshd:session\): session closed for user ([^\s(]+)")
EVENT = re.compile(rb"^(?:node=(\S+) )?type=(SYSCALL|EXECVE) msg=audit\((\d+\.\d{1,9}:\d+)\):")
KV = re.compile(rb' (\w+)=("[^"]*"|[^\s]+)')
NS = 1_000_000_000


def require(test, reason):
    if not test:
        raise ValueError(reason)


def iso(ns):
    return datetime.fromtimestamp(ns // NS, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ns%NS:09d}Z"


def nanos(value):
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError("Invalid ISO timestamp") from None
    require(dt.tzinfo is not None, "Time zone missing")
    return round(dt.timestamp() * NS)


def token(value):
    if value.startswith(b'"') and value.endswith(b'"'):
        return value[1:-1].decode()
    if re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", value):
        return bytes.fromhex(value.decode("ascii")).decode()
    raise ValueError("Unsupported audit encoding")


def system_tool(path):
    prefix, _, name = path.rpartition("/")
    if prefix not in ("", "/bin", "/usr/bin"):
        return "other"
    if name in ("gawk", "mawk", "nawk", "original-awk"):
        return "awk"
    if re.fullmatch(r"python3(?:\.\d+)?", name):
        return "python3"
    return name


def json_rows(file):
    with Path(file).open(encoding="utf-8-sig") as data:
        for line in data:
            require(line.endswith("\n"), "Incomplete JSONL input")
            try:
                yield json.loads(line)
            except ValueError:
                raise ValueError("Invalid JSONL record") from None


def log_lines(paths):
    for path in paths:
        with Path(path).open("rb") as data:
            for line in data:
                require(line.endswith(b"\n"), "Incomplete input line")
                yield line.rstrip(b"\r\n").partition(b"\x1d")[0]


class Login(NamedTuple):
    pid: int
    name: str
    uid: int
    port: int
    accepted: int
    opened: int
    closed: int


def logins(paths, accounts, ports=None, span=None, lab=False):
    parts = defaultdict(lambda: defaultdict(list))
    hosts = set()
    for line in log_lines(paths):
        if b"sshd" not in line:
            require(not lab, "Unexpected authentication line")
            continue
        row = SSH.match(line.decode("utf8", "replace"))
        match = None
        if row:
            for action, pattern in (("accepted", ACCEPT), ("opened", OPEN), ("closed", CLOSE)):
                match = pattern.match(row[4])
                if match:
                    break
        if not match or match[1] not in accounts:
            require(not lab, "Unexpected SSH evidence")
            continue
        time = nanos(row[1])
        if span and not span[0] <= time <= span[1]:
            continue
        hosts.add(row[2])
        parts[int(row[3]), match[1]][action].append((time, int(match[2]) if action != "closed" else None))
    require(len(hosts) <= 1, "Multiple SSH hosts")
    out = []
    bad = 0
    for (pid, name), steps in parts.items():
        if ports is not None and not any(port in ports for _, port in steps["accepted"]):
            continue
        if any(len(steps[key]) != 1 for key in ("accepted", "opened", "closed")):
            bad += 1
            continue
        (a, port), (o, uid), (c, _) = (steps[k][0] for k in ("accepted", "opened", "closed"))
        if not (a <= o <= c and uid == accounts[name] and 1 <= port <= 65535):
            bad += 1
            continue
        out.append(Login(pid, name, uid, port, a, o, c))
    return out, bad


class Audit(NamedTuple):
    key: str
    serial: int
    time: int
    login_uid: int
    uid: int
    euid: int
    pid: int
    parent: int
    program: str
    execute: bool
    success: bool
    syscall: int


def audit_events(paths, targets=None, span=None, strict=False):
    grouped = defaultdict(list)
    nodes, serials = set(), {}
    corrupt = set()
    for line in log_lines(paths):
        if b"sp110_exec" not in line and b"sp110_file" not in line:
            require(not strict, "Unrecognized audit key")
            continue
        m = EVENT.match(line)
        if not m or m[2] != b"SYSCALL":
            require(not strict, "Expected SYSCALL")
            continue
        key = m[3].decode("ascii")
        stamp, sn = key.split(":")
        sec, frac = stamp.split(".")
        tick, serial = int(sec)*NS + int(frac.ljust(9, "0")), int(sn)
        if span and not span[0] <= tick <= span[1]:
            continue
        f = dict(KV.findall(line))
        audit_key = f.get(b"key", b"").strip(b'"')
        if audit_key not in (b"sp110_exec", b"sp110_file"):
            require(not strict, "Invalid audit key")
            continue
        try:
            sid = int(f[b"ses"])
        except (ValueError, KeyError):
            raise ValueError("Missing audit session number") from None
        if targets is not None and sid not in targets:
            require(not strict, "Unrecognized audit session")
            continue
        nodes.add(m[1])
        if serial in serials:
            corrupt.update((sid, serials[serial]))
        serials[serial] = sid
        try:
            syscall = int(f[b"syscall"])
            execute = audit_key == b"sp110_exec"
            require(f[b"arch"] == b"c000003e" and execute == (syscall in (59, 322)), "Unsupported syscall")
            exe = token(f[b"exe"])
            require(exe.startswith("/"), "Missing absolute executable path")
            program = system_tool(exe)
            if program == "coreutils":
                program = system_tool(token(f[b"comm"]))
            success = f[b"success"] == b"yes" and (not execute or f[b"exit"] == b"0")
            grouped[sid].append(Audit(key, serial, tick, int(f[b"auid"]), int(f[b"uid"]), int(f[b"euid"]),
                                      int(f[b"pid"]), int(f[b"ppid"]), program, execute, success, syscall))
        except (KeyError, ValueError):
            corrupt.add(sid)
            grouped[sid]  # Keep malformed sessions in the coverage check.
    require(len(nodes) <= 1, "Multiple audit hosts")
    for records in grouped.values():
        records.sort(key=lambda e: e.serial)
    return grouped, corrupt


def read_execve(paths, keys):
    """Only decode argv for selected user executables. Support interleaved events."""
    args, counts, bad = defaultdict(dict), {}, set()
    for line in log_lines(paths):
        if b"type=EXECVE " not in line:
            continue
        m = EVENT.match(line)
        if not m or m[2] != b"EXECVE":
            continue
        key = m[3].decode("ascii")
        if key not in keys:
            continue
        try:
            for name, value in KV.findall(line):
                if name == b"argc":
                    require(key not in counts, "Repeated EXECVE")
                    counts[key] = int(value)
                elif re.fullmatch(rb"a\d+", name):
                    index = int(name[1:])
                    require(index not in args[key], "Duplicate argument")
                    args[key][index] = token(value)
        except ValueError:
            bad.add(key)
    return {key: [vals[i] for i in range(len(vals))] for key, vals in args.items()
            if key not in bad and counts.get(key) == len(vals) and 0 < len(vals) <= 256
            and sorted(vals) == list(range(len(vals)))}


def quality(rows, issues=None):
    issues = issues or {}
    return dict(sessions=len(rows), commands=sum(len(x["programs"]) for x in rows),
                files=sum(x["file_events"] for x in rows), auth=3*len(rows),
                rejected=sum(issues.values()), issues=[f"{k} ({n})" for k, n in sorted(issues.items())])


def linked(login, events):
    return (events and any(e.parent == login.pid for e in events)
            and all(e.login_uid == login.uid and login.accepted - NS <= e.time <= login.closed + NS for e in events))


def selected(events, login, argv, receipt=None):
    """Exclude root login setup and identify the restricted runner by ancestry."""
    uid = login.uid
    require(all(e.uid == e.euid == uid or (e.uid == e.euid == 0 and e.execute) for e in events),
            "Session privilege mismatch")
    own = [e for e in events if e.uid == uid]
    runs = [e for e in own if e.execute]
    require(runs, "Missing process evidence")
    scripted = receipt is not None or any(e.program == "python3" for e in runs)
    if scripted:
        launch = [e for e in runs if e.program == "python3" and e.success]
        require(len(launch) == 1, "Missing or ambiguous runner")
        launcher = launch[0]
        require(len(runs) >= 3 and runs[0].program in SHELLS and runs[0].success and runs[1] == launcher
                and runs[0].pid == launcher.pid and runs[0].parent == launcher.parent, "Runner chain mismatch")
        if receipt is not None:
            require(launcher.parent == receipt["parent_pid"], "Runner parent mismatch")
        else:
            script = argv.get(launcher.key, [])
            require(len(script) == 5 and script[:4] == ["/usr/bin/python3", "-I", "-B", "-S"]
                    and re.fullmatch(r"/srv/sp110-v2/app-[a-f0-9]{12}/session\.py", script[-1]),
                    "Unrecognized scripted session")
        work = [e for e in own if e.pid != launcher.pid]
        require(all(e.parent == launcher.pid and e.serial > launcher.serial for e in work), "Unmatched worker")
    else:
        # Standalone foreground utilities from an ordinary interactive SSH session.
        work = [e for e in own if e.program in TOOLS]
    commands = [e for e in work if e.execute]
    require(commands, "No supported commands")
    require(all(e.success and e.program in TOOLS for e in commands), "Unsupported or unsuccessful execution")
    require(all(login.opened - NS <= e.time <= login.closed + NS for e in work), "Execution time mismatch")
    files = Counter()
    workers = {}
    current = None
    for event in work:
        if event.execute:
            require(event.pid not in workers, "Repeated worker process")
            workers[event.pid] = event
            current = event.pid
        else:
            process = workers.get(event.pid)
            require(process and process.program == event.program and process.parent == event.parent,
                    "Unlinked file operation")
            require(event.success, "Unsuccessful file access")
            if scripted:
                require(event.pid == current and event.syscall == 257, "Unexpected workload file operation")
            files[event.pid] += 1
    vector = []
    for event in commands:
        args = argv.get(event.key)
        require(args and system_tool(args[0]) == event.program, "Missing or mismatched EXECVE")
        if scripted:
            expected = {"stat": 0, "cp": 2}.get(event.program, 1)
            require(files[event.pid] == expected, "Unexpected file-event coverage")
        vector.append(args[1:])
    return commands, vector, sum(files.values())


def read_lab(raw, execve):
    """Return unlabeled rows for a complete, receipt-backed SP-110 batch."""
    data = list(json_rows(Path(raw)/"sessions.jsonl"))
    require(data and len({r["boot"] for r in data}) == 1, "Missing or mixed boot identifiers")
    require(len({r["id"] for r in data}) == len({r["session"] for r in data}) == len(data),
            "Duplicate session or receipt")
    logins_seen, bad = logins([Path(raw)/"auth.log"], ACCOUNTS, lab=True)
    require(not bad and len(logins_seen) == len(data), "SSH coverage mismatch")
    groups, corrupt = audit_events([Path(raw)/"audit.log"], {r["session"] for r in data}, strict=True)
    require(not corrupt and len(groups) == len(data), "Invalid or missing audit evidence")
    sidecar = {}
    for row in json_rows(execve):
        key, args = row["event"], row["argv"]
        require(key not in sidecar and isinstance(args, list) and all(isinstance(x, str) for x in args),
                "Duplicate or invalid EXECVE")
        sidecar[key] = args
    used, result = set(), []
    port_index = defaultdict(list)
    for login in logins_seen:
        port_index[login.name, login.port].append(login)
    for r in data:
        sid, uid, user = r["session"], r["uid"], r["user"]
        require(re.fullmatch(r"[0-9a-f]{18}", r["id"]) and uid == r["auid"] == ACCOUNTS.get(user)
                and type(sid) is int and 0 <= sid < 4294967295,
                "Invalid account identity")
        events = groups[sid]
        options = [x for x in port_index[user, r["source_port"]] if linked(x, events)]
        require(len(options) == 1 and options[0] not in used, "Ambiguous SSH session")
        login = options[0]
        used.add(login)
        require(login.opened - 50_000_000 <= r["start_ns"] <= r["end_ns"] <= login.closed + 50_000_000,
                "Receipt outside SSH window")
        cmds, vector, nfiles = selected(events, login, sidecar, r)
        require(len(cmds) == len(r["commands"]), "Command count mismatch")
        prev = r["start_ns"]
        for e, c in zip(cmds, r["commands"]):
            require(sidecar.pop(e.key) == c["argv"] and c["argv"][0] == "/usr/bin/" + e.program,
                    "Argument mismatch")
            require(c["returncode"] == c["expected_returncode"] == 0, "Unsuccessful command")
            require(prev <= c["start_ns"] <= c["end_ns"] <= r["end_ns"]
                    and c["start_ns"] - 50_000_000 <= e.time <= c["end_ns"] + 50_000_000,
                    "Command timing mismatch")
            prev = c["end_ns"]
        result.append(dict(id=r["id"], user=user, uid=uid, session=sid, boot=r["boot"],
                           started_utc=iso(r["start_ns"]), programs=[e.program for e in cmds],
                           argv=vector, file_events=nfiles))
    require(not sidecar, "Unused EXECVE records")
    result.sort(key=lambda x: x["started_utc"])
    return result, quality(result)


def _native(auth_paths, audit_paths, accounts, targets=None, ports=None, span=None):
    require(accounts and len(set(accounts.values())) == len(accounts)
            and all(isinstance(n, str) and re.fullmatch(r"[a-z_][a-z0-9_-]*", n)
                    and type(uid) is int and 1000 <= uid < 4294967295 for n, uid in accounts.items()),
            "Provide a mapping from monitored accounts to distinct ordinary UIDs")
    auth, invalid_auth = logins(auth_paths, accounts, ports, span)
    groups, corrupt = audit_events(audit_paths, targets, span)
    users = set(accounts.values())
    if targets is None:
        groups = {sid: g for sid, g in groups.items() if any(x.login_uid in users for x in g)}
    bad = Counter()
    if targets is not None:
        missing = len(targets.difference(groups))
        if missing:
            bad["Missing target audit session"] += missing
    wanted = {e.key for events in groups.values() for e in events
              if e.uid in users and e.execute and (e.program in TOOLS or e.program == "python3")}
    args = read_execve(audit_paths, wanted)
    options = {sid: [x for x in auth if linked(x, records)] for sid, records in groups.items()}
    claimed = Counter(x for choices in options.values() for x in choices)
    rows = []
    for sid, records in groups.items():
        try:
            require(sid not in corrupt and 0 <= sid < 4294967295, "Malformed or repeated audit event")
            choices = options[sid]
            require(len(choices) == 1 and claimed[choices[0]] == 1, "Unlinked or ambiguous SSH session")
            login = choices[0]
            cmds, vector, nfiles = selected(records, login, args)
            # Native logs contain no kernel boot UUID. Use a clearly named slice identifier.
            key = f"{sid}/{login.uid}/{login.pid}/{cmds[0].key}"
            fingerprint = hashlib.sha256(key.encode()).hexdigest()
            rows.append(dict(id=fingerprint[:18], user=login.name, uid=login.uid, session=sid,
                             started_utc=iso(cmds[0].time), programs=[e.program for e in cmds],
                             argv=vector, file_events=nfiles))
        except ValueError as exc:
            bad[str(exc)] += 1
    rows.sort(key=lambda x: x["started_utc"])
    batch_id = "slice-" + hashlib.sha256(" ".join(x["id"] for x in rows).encode()).hexdigest()[:18]
    for row in rows:
        row["boot"] = batch_id
    summary = quality(rows, bad)
    summary["unused_logins"] = sum(x not in claimed for x in auth)
    summary["incomplete_logins"] = invalid_auth
    if invalid_auth:
        summary["issues"].append(f"Incomplete or mismatched SSH logins ({invalid_auth})")
    if summary["unused_logins"]:
        summary["issues"].append(f"No matching audit session ({summary['unused_logins']})")
    if not groups and not summary["issues"]:
        summary["issues"].append("No matching audit evidence")
    return rows, summary


def read_logs(auth, audit, accounts):
    """Parse complete uncompressed native logs with no experimental sidecar.

    Only the account mapping is in scope. Counts refer to matched evidence.
    Rejected audit sessions and incomplete SSH login groups are counted separately.
    """
    return _native([Path(auth)], [Path(audit)], accounts)


def collect_logs(auth_paths, audit_paths, accounts, sessions, ports, start_utc, end_utc):
    """Read a bounded set of closed sessions from current and rotated text logs.

    Pass paths from one machine and one boot, unique audited session numbers, the
    corresponding source ports, and ISO-8601 window bounds with UTC offsets.
    No system changes, credentials or network calls. Two seconds of clock slack.
    """
    auth, audit = list(map(Path, auth_paths)), list(map(Path, audit_paths))
    ids, allowed = set(sessions), set(ports)
    require(auth and audit and ids and allowed and all(type(s) is int and 0 <= s < 4294967295 for s in ids)
            and all(type(p) is int and 1 <= p <= 65535 for p in allowed), "Invalid collection scope")
    start, end = nanos(start_utc), nanos(end_utc)
    require(start < end, "Invalid time range")
    return _native(auth, audit, accounts, ids, allowed, (start - 2*NS, end + 2*NS))
