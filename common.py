"""Shared wire protocol. The target, not the gateway, is the final authority."""
from __future__ import annotations
import json, os, re, selectors, subprocess, time
from pathlib import Path

MAX_INPUT = 192 * 1024
MAX_WIRE = 512 * 1024
MAX_FILE = 64 * 1024
MAX_TEXT = 16 * 1024
MAX_ROOT_SCRIPT = 8192
ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}\Z")
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
REQUEST_ID = re.compile(r"[0-9a-f]{32}\Z")
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,100}\.service\Z")
CONTAINER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
PACKAGE = re.compile(r"[a-z0-9](?:[a-z0-9+.-]{0,78}[a-z0-9])?\Z")
TIMEZONE = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_+.-]*/)*[A-Za-z0-9][A-Za-z0-9_+.-]*\Z")
ACTIONS = {
    "restart_service": (3, "services", SERVICE),
    "reload_service": (3, "services", SERVICE),
    "restart_container": (3, "containers", CONTAINER),
    "install_package": (3, "packages", PACKAGE),
    "set_timezone": (4, "timezones", TIMEZONE),
    "reboot": (4, "allow_reboot", None),
    "root_exec": (5, "allow_root_exec_without_approval", None),
}

class Denied(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Denied(message)

def exact(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys), "Invalid request fields.")

def fields_json(raw: bytes):
    require(len(raw) <= MAX_INPUT, "Input too large.")
    try:
        def no_duplicates(items):
            out = {}
            for k, v in items:
                if k in out:
                    raise Denied("Duplicate JSON field.")
                out[k] = v
            return out
        return json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as e:
        raise Denied("Invalid JSON request.") from e

def path_parts(path, *, root_ok=False):
    require(isinstance(path, str) and len(path) <= 512, "Invalid workspace path.")
    if path == "" and root_ok:
        return []
    pieces = path.split("/")
    require(1 <= len(pieces) <= 12 and all(PART.fullmatch(x) for x in pieces),
            "Use a relative workspace path without hidden directories, traversal, or shell characters.")
    return pieces

def output(ok=True, **kwargs):
    return {"ok": ok, **kwargs}

def clean_env():
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C", "HOME": "/nonexistent"}

def bounded_exec(argv, *, data=b"", timeout=20, limit=MAX_TEXT, env=None):
    """No shell. Read/write concurrently, bound memory and wall clock, terminate process group."""
    require(len(data) <= MAX_INPUT, "Input too large.")
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env or clean_env(), start_new_session=True)
    outs = {"stdout": bytearray(), "stderr": bytearray()}
    sent = 0; timed_out = False; truncated = False
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as sel:
            for stream, name in [(proc.stdout, "stdout"), (proc.stderr, "stderr")]:
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, name)
            if data:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                proc.stdin.close()
            while sel.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                events = sel.select(remaining)
                if not events:
                    timed_out = True
                    break
                for key, _ in events:
                    if key.data == "stdin":
                        try:
                            sent += os.write(key.fd, data[sent:sent+8192])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            sent = len(data)
                        if sent == len(data):
                            sel.unregister(key.fileobj); key.fileobj.close()
                    else:
                        try:
                            chunk = os.read(key.fd, 8192)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            sel.unregister(key.fileobj)
                            continue
                        room = limit - sum(len(v) for v in outs.values())
                        outs[key.data].extend(chunk[:max(0, room)])
                        if len(chunk) > room:
                            truncated = True
                            break
                if truncated:
                    break
        if not (timed_out or truncated):
            try:
                proc.wait(timeout=max(0.001, deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        if proc.poll() is None:
            try: os.killpg(proc.pid, 9)
            except ProcessLookupError: pass
        proc.wait()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream and not stream.closed: stream.close()
    return {"ok": proc.returncode == 0 and not timed_out and not truncated,
            "returncode": proc.returncode, "timeout": timed_out, "truncated": truncated,
            **{k: bytes(v) for k,v in outs.items()}}

def text_result(result):
    return {k: v.decode("utf-8", "replace") if isinstance(v, bytes) else v for k,v in result.items()}

def command(argv, **kwargs):
    return text_result(bounded_exec(argv, **kwargs))

def decode_wire(result):
    require(result["ok"], "Remote transport failed or exceeded its deadline/output limit; inspect local logs. Do not retry an uncertain write.")
    try:
        res = json.loads(result["stdout"])
    except (UnicodeError, json.JSONDecodeError, RecursionError) as e:
        raise Denied("Invalid remote response; inspect target audit log.") from e
    require(isinstance(res, dict) and type(res.get("ok")) is bool, "Invalid remote response.")
    return res

def config_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))
