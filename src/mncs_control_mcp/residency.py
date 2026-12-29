"""Transport accounting. Aggregate limits are produced by native Control."""
from __future__ import annotations

import functools
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path

from .errors import ControlError


@functools.lru_cache(maxsize=1)
def limits():
    root = Path(__file__).with_name("resources")
    compiler = shutil.which("mncs-gen10")
    if compiler is None:
        # Installation without Gen-10 uses the packaged native constrained receipt.
        receipt = json.loads((root / "constrained.json").read_bytes())
        mode = "packaged-constrained"
    else:
        pages = os.sysconf("SC_PHYS_PAGES") if hasattr(os, "sysconf") else 0
        size = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 0
        mib = max(0, pages) * max(0, size) // 1048576
        with tempfile.TemporaryDirectory(prefix="control-admit-") as tmp:
            args = Path(tmp) / "args.json"
            args.write_text(json.dumps([{"integer": {"value": mib}}]))
            raw = subprocess.run(
                [compiler, "call", str(root / "residency.mncs"), "--module",
                 "mncs.control.residency.v1", "--function", "limits", "--args", str(args)],
                cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=30,
            ).stdout
        receipt = json.loads(raw)
        mode = "native-startup"
    call = receipt["call"]
    if (call["status"] != "returned" or receipt["status"] != "returned" or call["backend"] != "mncs-research-bytecode"
            or receipt["module"] != "mncs.control.residency.v1" or receipt["function"] != "limits"):
        raise RuntimeError("Control residency admission failed")
    result = {k: v["integer"]["value"] for k, v in call["returned"][0]["record"]["fields"]}
    if set(result) != {"responses", "response_bytes", "metadata_bytes",
                        "idle_index_bytes", "burst_ms", "outstanding"} or any(
            type(v) is not int or v < 0 for v in result.values()):
        raise RuntimeError("Invalid Control residency limits")
    if any(v == 0 for k, v in result.items() if k not in {"idle_index_bytes", "burst_ms"}):
        raise RuntimeError("empty Control residency limit")
    return dict(result, mode=mode, artifact=call["artifact_sha256"])


def charge(value):
    total = sys.getsizeof(value)
    if isinstance(value, dict):
        total += sum(charge(k) + charge(v) for k, v in value.items())
    elif isinstance(value, (tuple, frozenset, list)):
        total += sum(map(charge, value))
    return total


class Window(OrderedDict):
    """Caller holds the service lock. Charge shared values conservatively."""

    def __init__(self, budget, count):
        super().__init__()
        self.budget = budget
        self.count = count
        self.used = 0

    def __setitem__(self, key, value):
        if key in self:
            self.used -= charge(key) + charge(self.pop(key)) + 192
        size = charge(key) + charge(value) + 192
        if size > self.budget:
            return
        while self and (self.used + size > self.budget or len(self) >= self.count):
            old, item = self.popitem(last=False)
            self.used -= charge(old) + charge(item) + 192
        super().__setitem__(key, value)
        self.used += size

    def clear(self):
        super().clear()
        self.used = 0


class Replay(Window):
    def __init__(self, root):
        policy = limits()
        super().__init__(policy["response_bytes"], policy["responses"])
        self.root = root / "mutation-receipts"

    def reserve(self, request_id, principal, digest, mutation):
        # Only fixed digests are durable. A missing reply is never authority
        # to execute a mutation again, including after a provider crash.
        path = self.root / hashlib.sha256(request_id.encode()).hexdigest()
        binding = hashlib.sha256(json.dumps([principal, digest]).encode()).digest()
        try:
            if mutation:
                self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
                try:
                    _publish_marker(path, binding)
                except FileExistsError:
                    pass
                else:
                    return
            try:
                with path.open("rb") as marker:
                    prior = marker.read(33)
            except FileNotFoundError:
                if not mutation:
                    return
                raise
        except OSError as exc:
            raise ControlError("ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                               "cannot verify mutation receipt, reconcile before proceeding") from exc
        if len(prior) == 32 and prior != binding:
            raise ControlError("ENVIRONMENT_RPC_REQUEST_CONFLICT", "request identity already bound")
        raise ControlError("ENVIRONMENT_PUBLICATION_AMBIGUOUS",
                           "response unavailable, reconcile durable state before proceeding")

    def remember(self, key, principal, digest, response):
        try:
            wire = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode()
        except (TypeError, ValueError, RecursionError):
            return
        self[key] = (principal, digest, wire)

    def lookup(self, key):
        record = self.get(key)
        if record is None:
            return None
        principal, digest, wire = record
        return principal, digest, json.loads(wire)

def _publish_marker(path, binding):
    if os.name == "nt":
        # Same-volume, write-through, no replacement. Do not open an existing
        # marker for writing even when two admission processes race.
        import ctypes
        from ctypes import wintypes

        move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
        move.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
        move.restype = wintypes.BOOL
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as marker:
            pending = Path(marker.name)
        try:
            with pending.open("wb") as marker:
                marker.write(binding)
                marker.flush()
                os.fsync(marker.fileno())
            if not move(str(pending), str(path), 8):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            pending.unlink(missing_ok=True)
        return
    with path.open("xb") as marker:
        marker.write(binding)
        marker.flush()
        os.fsync(marker.fileno())
    for directory in (path.parent, path.parent.parent):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


class BurstLease:
    """One exclusive handoff slot. No continuously running expiry sweep."""

    def __init__(self, milliseconds, dispose):
        self.duration = milliseconds / 1000
        self.dispose = dispose
        self.lock = threading.Lock()
        self.slot = None
        self.closed = False

    def put(self, key, value):
        with self.lock:
            if not self.closed and self.duration and self.slot is None:
                token = object()
                timer = threading.Timer(self.duration, self._expire, (token,))
                timer.daemon = True
                self.slot = (token, time.monotonic() + self.duration, timer, key, value)
                try:
                    timer.start()
                    return
                except RuntimeError:
                    self.slot = None
        self.dispose(value)

    def _expire(self, token):
        with self.lock:
            if self.slot is None or self.slot[0] is not token:
                return
            value = self.slot[-1]
            self.slot = None
        self.dispose(value)

    def take(self, key):
        with self.lock:
            if self.slot is None:
                return None
            _, deadline, timer, prior, value = self.slot
            self.slot = None
            timer.cancel()
        if key == prior and time.monotonic() < deadline:
            return value
        self.dispose(value)
        return None

    def close(self):
        with self.lock:
            self.closed = True
            slot, self.slot = self.slot, None
        if slot is not None:
            slot[2].cancel()
            self.dispose(slot[-1])
