"""ClamAV clamd integration via pure-Python INSTREAM socket protocol (TCP or Unix socket).

Fail-closed when enabled: any scanner error or timeout returns FAILED, never CLEAN.
"""
import socket
import struct
from . import config

CHUNK_SIZE = 65536


def _connect() -> socket.socket:
    timeout = config.clamav_timeout()
    sock_path = config.clamav_socket()
    if sock_path and hasattr(socket, "AF_UNIX"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(sock_path)
        return s
    s = socket.create_connection((config.clamav_host(), config.clamav_port()), timeout=timeout)
    s.settimeout(timeout)
    return s


def ping(force: bool = False) -> tuple[bool, str]:
    """Check whether ClamAV is responding to PING (pass force=True before setting CLAMAV_ENABLED=true)."""
    if not force and not config.clamav_enabled():
        return False, "disabled"
    try:
        with _connect() as s:
            s.sendall(b"zPING\0")
            reply = s.recv(64).rstrip(b"\x00").decode("utf-8", errors="replace").strip()
            return (reply == "PONG", reply or "unexpected response")
    except OSError:
        return False, "unreachable"


def scan_bytes(data: bytes) -> tuple[str, str]:
    """Scan in-memory bytes with clamd zINSTREAM. Returns (status, detail) in {CLEAN, INFECTED, FAILED}."""
    if not config.clamav_enabled():
        return "UNSCANNED", "Scanner disabled (CLAMAV_ENABLED=false)"
    try:
        with _connect() as s:
            s.sendall(b"zINSTREAM\0")
            view = memoryview(data)
            for off in range(0, len(view), CHUNK_SIZE):
                chunk = view[off:off + CHUNK_SIZE]
                s.sendall(struct.pack("!I", len(chunk)))
                s.sendall(chunk)
            s.sendall(struct.pack("!I", 0))
            chunks = []
            while True:
                buf = s.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
                if b"\x00" in buf or b"\n" in buf:
                    break
        reply = b"".join(chunks).rstrip(b"\x00\r\n").decode("utf-8", errors="replace").strip()
    except OSError:
        return "FAILED", "Malware scanner unavailable"

    if reply.endswith("OK") and "FOUND" not in reply:
        return "CLEAN", "ClamAV: OK"
    if "FOUND" in reply:
        sig = reply.split(":", 1)[-1].replace("FOUND", "").strip() or "Malware"
        return "INFECTED", f"Threat detected: {sig[:180]}"
    return "FAILED", "Malware scan did not complete cleanly"
