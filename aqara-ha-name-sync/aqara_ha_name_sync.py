#!/usr/bin/env python3
"""Sync Aqara device names (and optionally rooms -> areas) into Home Assistant.

Uses the Home Assistant WebSocket API. Python 3.9+ standard library only.
Dry-run by default: nothing is written to Home Assistant unless --apply is given.

Usage:
  HA_TOKEN=... python3 aqara_ha_name_sync.py aqara_devices.json \
      [--rooms aqara_rooms.json] [--aliases room_aliases.json] \
      [--report plan.json] [--url http://homeassistant.local:8123] [--apply]

The Home Assistant URL may use http://, https://, ws:// or wss://.
https:// and wss:// use TLS with normal certificate verification.
"""
import argparse
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlparse

VERSION = "1.0.0"

DID_PREFIXES = ("lumi1.", "lumi3.", "lumi.", "matt.")
DEFAULT_URL = "http://homeassistant.local:8123"
MAX_MESSAGE_BYTES = 16 * 1024 * 1024  # 16 MiB cap on any single WebSocket message
MAX_HANDSHAKE_BYTES = 64 * 1024
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class SyncError(Exception):
    """A problem that should stop the run with a clear message."""


# --------------------------------------------------------------------------- #
# Identifier normalisation and matching
# --------------------------------------------------------------------------- #
def _strip_did_prefix(s):
    for p in DID_PREFIXES:
        if s.startswith(p):
            return s[len(p):]
    return s


def serial_candidates(did, serial):
    """Return the normalised identifier candidates for one Aqara device."""
    out = set()
    for raw in (serial, did):
        if raw is None:
            continue
        s = _strip_did_prefix(str(raw).strip().lower())
        if not s:
            continue
        out.add(s)
        if s.startswith("virtual."):
            out.add(s[len("virtual."):])
    return {c for c in out if c}


def ha_serials(dev):
    """Return the normalised identifier candidates for one HA device."""
    out = set()
    sn = dev.get("serial_number")
    if sn:
        s = _strip_did_prefix(str(sn).strip().lower())
        out.add(s)
        if s.startswith("virtual."):
            out.add(s[len("virtual."):])
    for ident in dev.get("identifiers") or []:
        if not isinstance(ident, (list, tuple)) or len(ident) < 2:
            continue
        val = str(ident[1]).strip().lower()
        if val.startswith("serial_"):
            val = val[len("serial_"):]
        val = _strip_did_prefix(val)
        if val:
            out.add(val)
            if val.startswith("virtual."):
                out.add(val[len("virtual."):])
    return {c for c in out if c}


def is_aqara_device(dev):
    mfr = (dev.get("manufacturer") or "").lower()
    name = (dev.get("name") or "").lower()
    model = (dev.get("model") or "").lower()
    # Manufacturer/model only: a user-given name containing "Aqara" must not pull in other brands.
    if mfr:
        return "aqara" in mfr or "lumi" in mfr or "lumi" in model
    return "aqara" in name or "lumi" in model


def _device_identity(dev, index):
    """Stable identity so the same Aqara device listed twice is not 'ambiguous'."""
    did = dev.get("did")
    if did:
        return ("did", str(did).strip().lower())
    return ("row", index)


class AqaraIndex:
    """Maps every normalised identifier to ALL Aqara devices that carry it."""

    def __init__(self, aqara_devices):
        self.by_key = {}  # key -> dict(identity -> device)
        for i, d in enumerate(aqara_devices):
            if not isinstance(d, dict):
                continue
            ident = _device_identity(d, i)
            for c in serial_candidates(d.get("did"), d.get("serial")):
                self.by_key.setdefault(c, {})[ident] = d

    def ambiguous_keys(self):
        return {k for k, v in self.by_key.items() if len(v) > 1}

    def match(self, hd):
        """Return (status, device, detail).

        status is 'matched', 'ambiguous' or 'unmatched'.
        """
        found = {}
        hit_ambiguous_key = False
        for s in ha_serials(hd):
            entries = self.by_key.get(s)
            if not entries:
                continue
            if len(entries) > 1:
                hit_ambiguous_key = True
            found.update(entries)
        if hit_ambiguous_key or len(found) > 1:
            names = sorted(str(d.get("deviceName") or d.get("did") or "?") for d in found.values())
            return "ambiguous", None, names
        if len(found) == 1:
            return "matched", next(iter(found.values())), None
        return "unmatched", None, None


# --------------------------------------------------------------------------- #
# Minimal WebSocket client (RFC 6455) with TLS, timeouts and limits
# --------------------------------------------------------------------------- #
def parse_ha_url(url):
    """Return (host, port, use_tls, path_prefix) for http/https/ws/wss URLs."""
    u = urlparse(url if "://" in url else "http://" + url)
    scheme = u.scheme.lower()
    if scheme not in ("http", "https", "ws", "wss"):
        raise SyncError(f"Unsupported URL scheme '{scheme}'. Use http://, https://, ws:// or wss://.")
    if not u.hostname:
        raise SyncError(f"Could not find a host name in URL: {url}")
    use_tls = scheme in ("https", "wss")
    try:
        port = u.port
    except ValueError:
        raise SyncError(f"Invalid port in URL: {url}")
    if port is None:
        port = 443 if use_tls else 8123
    prefix = (u.path or "").rstrip("/")
    return u.hostname, port, use_tls, prefix


class HAWebSocket:
    def __init__(self, url, token, timeout=30.0, insecure=False, ssl_context=None):
        self.timeout = timeout
        host, port, use_tls, prefix = parse_ha_url(url)
        self.host, self.port, self.tls = host, port, use_tls
        path = prefix + "/api/websocket"
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        if use_tls:
            ctx = ssl_context
            if ctx is None:
                ctx = ssl.create_default_context()
                if insecure:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
            try:
                raw = ctx.wrap_socket(raw, server_hostname=host)
            except Exception:
                raw.close()
                raise
        self.sock = raw
        self.buf = b""
        self.nxt = 1
        try:
            self._handshake(host, port, path)
            first = self._recv_message()
            if first.get("type") == "auth_required":
                self._send_json({"type": "auth", "access_token": token})
                first = self._recv_message()
            if first.get("type") != "auth_ok":
                raise SyncError("Home Assistant authentication failed (check the access token).")
        except Exception:
            self.close()
            raise

    # -- low level ---------------------------------------------------------- #
    def _recv_exact_more(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise SyncError(f"Timed out after {self.timeout:g}s waiting for Home Assistant.")
            except ssl.SSLError as e:
                if isinstance(e, ssl.SSLWantReadError):
                    continue
                raise ConnectionError(f"TLS error while reading from Home Assistant: {e}")
            if chunk == b"":
                raise ConnectionError("WebSocket connection closed unexpectedly")
            self.buf += chunk

    def _handshake(self, host, port, path):
        key = base64.b64encode(os.urandom(16)).decode()
        hosthdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        req = (
            f"GET {path} HTTP/1.1\r\nHost: {hosthdr}\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        while b"\r\n\r\n" not in self.buf:
            if len(self.buf) > MAX_HANDSHAKE_BYTES:
                raise SyncError("WebSocket handshake response too large.")
            self._recv_exact_more(len(self.buf) + 1)
        hdr, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = hdr.decode("latin1").split("\r\n")
        status = lines[0].split()
        if len(status) < 2 or status[1] != "101":
            raise SyncError(f"WebSocket handshake failed: {lines[0][:120]}")
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        if headers.get("sec-websocket-accept") != expected:
            raise SyncError("WebSocket handshake failed: bad Sec-WebSocket-Accept.")

    def _send_frame(self, opcode, payload):
        mask = os.urandom(4)
        n = len(payload)
        hdr = bytearray([0x80 | opcode])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", n))
        else:
            hdr.append(0x80 | 127)
            hdr.extend(struct.pack("!Q", n))
        hdr.extend(mask)
        self.sock.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def _send_json(self, obj):
        self._send_frame(0x1, json.dumps(obj).encode("utf-8"))

    def _read_frame(self):
        self._recv_exact_more(2)
        b0, b1 = self.buf[0], self.buf[1]
        fin = bool(b0 & 0x80)
        if b0 & 0x70:
            raise SyncError("WebSocket protocol error: reserved bits set.")
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        ln = b1 & 0x7F
        idx = 2
        if ln == 126:
            self._recv_exact_more(4)
            ln, idx = struct.unpack("!H", self.buf[2:4])[0], 4
        elif ln == 127:
            self._recv_exact_more(10)
            ln, idx = struct.unpack("!Q", self.buf[2:10])[0], 10
            if ln >> 63:
                raise SyncError("WebSocket protocol error: invalid length.")
        if ln > MAX_MESSAGE_BYTES:
            raise SyncError(f"WebSocket frame too large ({ln} bytes > {MAX_MESSAGE_BYTES}).")
        if opcode >= 0x8 and (not fin or ln > 125):
            raise SyncError("WebSocket protocol error: invalid control frame.")
        mask = b""
        if masked:
            self._recv_exact_more(idx + 4)
            mask, idx = self.buf[idx:idx + 4], idx + 4
        self._recv_exact_more(idx + ln)
        payload, self.buf = self.buf[idx:idx + ln], self.buf[idx + ln:]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    def _recv_message(self):
        """Receive the next complete text message as parsed JSON."""
        parts = []
        total = 0
        in_fragment = False
        while True:
            fin, opcode, payload = self._read_frame()
            if opcode == 0x8:
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
                reason = payload[2:].decode("utf-8", "replace") if len(payload) > 2 else ""
                try:
                    self._send_frame(0x8, payload[:2] if len(payload) >= 2 else b"")
                except OSError:
                    pass
                detail = f" (code {code}{': ' + reason if reason else ''})" if code is not None else ""
                raise ConnectionError(f"WebSocket connection closed by Home Assistant{detail}")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode == 0x1:
                if in_fragment:
                    raise SyncError("WebSocket protocol error: new message during fragmented message.")
                parts, total, in_fragment = [payload], len(payload), True
            elif opcode == 0x0:
                if not in_fragment:
                    raise SyncError("WebSocket protocol error: unexpected continuation frame.")
                parts.append(payload)
                total += len(payload)
            elif opcode == 0x2:
                # Binary messages are not used by HA; skip (including fragments).
                if not fin:
                    in_fragment = "binary"
                continue
            else:
                raise SyncError(f"WebSocket protocol error: unknown opcode {opcode}.")
            if total > MAX_MESSAGE_BYTES:
                raise SyncError(f"WebSocket message too large (> {MAX_MESSAGE_BYTES} bytes).")
            if in_fragment == "binary":
                if fin:
                    in_fragment = False
                continue
            if fin:
                try:
                    return json.loads(b"".join(parts).decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as e:
                    raise SyncError(f"Invalid JSON from Home Assistant: {e}")

    # -- high level --------------------------------------------------------- #
    def call(self, msg):
        mid = self.nxt
        self.nxt += 1
        self._send_json({**msg, "id": mid})
        deadline = time.monotonic() + self.timeout
        while True:
            r = self._recv_message()
            if isinstance(r, dict) and r.get("id") == mid and r.get("type") == "result":
                return r
            if time.monotonic() > deadline:
                raise SyncError(f"Timed out waiting for the reply to {msg.get('type')}.")

    def close(self):
        try:
            if getattr(self, "sock", None) is not None:
                try:
                    self._send_frame(0x8, struct.pack("!H", 1000))
                except OSError:
                    pass
                self.sock.close()
        finally:
            self.sock = None


def require_success(resp, what):
    if not isinstance(resp, dict) or resp.get("success") is not True:
        err = (resp or {}).get("error") if isinstance(resp, dict) else None
        raise SyncError(f"Home Assistant call '{what}' failed: {json.dumps(err) if err else 'no success response'}")
    return resp.get("result")


# --------------------------------------------------------------------------- #
# Input loading
# --------------------------------------------------------------------------- #
def load_json(path, what):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except OSError as e:
        raise SyncError(f"Cannot read {what} file {path}: {e.strerror}")
    except ValueError as e:
        raise SyncError(f"{what} file {path} is not valid JSON: {e}")


def unwrap_list(data, what):
    """Accept a plain list, or common wrappers like {"result": [...]} / {"result": {"data": [...]}}."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("result", "data", "devices", "positions"):
            if key in data:
                inner = data[key]
                if isinstance(inner, dict) and isinstance(inner.get("data"), list):
                    return inner["data"]
                if isinstance(inner, list):
                    return inner
    raise SyncError(f"{what} JSON must be a list of objects (or wrap one).")


def load_aliases(path):
    data = load_json(path, "aliases")
    if not isinstance(data, dict):
        raise SyncError("Aliases JSON must be an object: {\"aqara room\": [\"ha area\", ...]}.")
    out = {}
    for k, v in data.items():
        if isinstance(v, str):
            v = [v]
        if not isinstance(v, list):
            raise SyncError(f"Alias for '{k}' must be a string or a list of strings.")
        out[str(k).strip().lower()] = [str(x).strip().lower() for x in v]
    return out


# --------------------------------------------------------------------------- #
# Planning
# --------------------------------------------------------------------------- #
def build_plan(ha_devices, ha_areas, aqara_devices, rooms, aliases):
    rooms_by_id = {}
    for r in rooms:
        if isinstance(r, dict) and r.get("positionId") is not None:
            rooms_by_id[str(r["positionId"])] = str(r.get("positionName") or "")
    areas = {}
    for a in ha_areas:
        if a.get("name"):
            areas.setdefault(a["name"].strip().lower(), a["area_id"])
    area_names = {a.get("area_id"): a.get("name") for a in ha_areas}

    index = AqaraIndex(aqara_devices)
    rows = []
    matched_aqara = set()
    for hd in (d for d in ha_devices if is_aqara_device(d)):
        old_name = hd.get("name_by_user") or hd.get("name")
        row = {
            "ha_device_id": hd.get("id"),
            "ha_name": old_name,
            "ha_area": area_names.get(hd.get("area_id")),
        }
        status, match, detail = index.match(hd)
        if status == "unmatched":
            row["status"] = "unmatched"
            rows.append(row)
            continue
        if status == "ambiguous":
            row["status"] = "ambiguous"
            row["candidates"] = detail
            rows.append(row)
            continue
        matched_aqara.add(id(match))
        new_name = str(match.get("deviceName") or "").strip()
        pos = match.get("positionId")
        room_name = rooms_by_id.get(str(pos), "").strip().lower() if pos is not None else ""
        area_id = None
        if room_name:
            for cand in aliases.get(room_name, []) + [room_name]:
                if cand in areas:
                    area_id = areas[cand]
                    break
        changes = {}
        if new_name and hd.get("name_by_user") != new_name:
            changes["name_by_user"] = new_name
        if area_id and hd.get("area_id") != area_id:
            changes["area_id"] = area_id
        row["aqara_name"] = new_name
        row["aqara_room"] = rooms_by_id.get(str(pos)) if pos is not None else None
        row["target_area"] = area_names.get(area_id) if area_id else None
        if room_name and not area_id:
            row["note"] = f"No Home Assistant area matches Aqara room '{rooms_by_id.get(str(pos))}'"
        if changes:
            row["status"] = "proposed"
            row["changes"] = changes
        else:
            row["status"] = "up_to_date"
        rows.append(row)

    unmatched_aqara = [
        {"deviceName": d.get("deviceName"), "model": d.get("model")}
        for d in aqara_devices
        if isinstance(d, dict) and id(d) not in matched_aqara
    ]
    return rows, unmatched_aqara


def summarise(rows):
    c = {"scanned": len(rows), "proposed": 0, "applied": 0, "failed": 0,
         "up_to_date": 0, "ambiguous": 0, "unmatched": 0}
    for r in rows:
        c[r["status"]] = c.get(r["status"], 0) + 1
    return c


def print_rows(rows, apply_changes):
    for r in rows:
        st = r["status"]
        if st in ("proposed", "applied", "failed"):
            ch = r.get("changes", {})
            new_name = ch.get("name_by_user", r["ha_name"])
            area = r.get("target_area") if "area_id" in ch else "unchanged"
            label = {"proposed": "DRY-RUN", "applied": "OK", "failed": "FAIL"}[st]
            extra = f" error={r['error']}" if r.get("error") else ""
            print(f"{label}: {r['ha_name']!r} -> {new_name!r} (area={area}){extra}")
        elif st == "ambiguous":
            print(f"AMBIGUOUS (skipped): {r['ha_name']!r} matches {len(r.get('candidates') or [])} Aqara devices: "
                  + ", ".join(repr(x) for x in r.get("candidates") or []))
        if r.get("note") and st in ("proposed", "applied", "up_to_date"):
            print(f"  note: {r['ha_name']!r}: {r['note']}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="aqara_ha_name_sync.py",
        description="Sync Aqara device names and rooms into Home Assistant. Dry-run unless --apply is given.",
    )
    p.add_argument("devices", help="Aqara device list JSON (did, serial, deviceName, positionId)")
    p.add_argument("rooms_positional", nargs="?", default=None,
                   help="Optional Aqara room list JSON (same as --rooms)")
    p.add_argument("--rooms", help="Aqara room/position list JSON (positionId, positionName)")
    p.add_argument("--aliases", help="Optional JSON mapping lowercase Aqara room name -> list of HA area names")
    p.add_argument("--report", help="Write the plan/results as JSON to this file")
    p.add_argument("--apply", action="store_true", help="Actually write the changes (default: dry-run)")
    p.add_argument("--url", help=f"Home Assistant URL (overrides HA_URL; default {DEFAULT_URL})")
    p.add_argument("--token-env", default="HA_TOKEN", help="Environment variable holding the HA token (default HA_TOKEN)")
    p.add_argument("--timeout", type=float, default=30.0, help="Socket timeout in seconds (default 30)")
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS certificate verification for https/wss (self-signed LAN certificates only)")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    a = p.parse_args(argv)
    if a.rooms and a.rooms_positional:
        p.error("give the rooms file either positionally or with --rooms, not both")
    a.rooms = a.rooms or a.rooms_positional
    if a.timeout <= 0:
        p.error("--timeout must be greater than 0")
    return a


def run(argv=None, ssl_context=None, connector=None):
    a = parse_args(sys.argv[1:] if argv is None else argv)
    token = os.environ.get(a.token_env)
    if not token:
        raise SyncError(f"Set the {a.token_env} environment variable to a Home Assistant long-lived access token.")
    url = a.url or os.environ.get("HA_URL") or DEFAULT_URL

    aqara = unwrap_list(load_json(a.devices, "Aqara devices"), "Aqara devices")
    rooms = unwrap_list(load_json(a.rooms, "Aqara rooms"), "Aqara rooms") if a.rooms else []
    aliases = load_aliases(a.aliases) if a.aliases else {}

    ws = (connector or HAWebSocket)(url, token, timeout=a.timeout, insecure=a.insecure, ssl_context=ssl_context)
    try:
        areas = require_success(ws.call({"type": "config/area_registry/list"}), "config/area_registry/list")
        devices = require_success(ws.call({"type": "config/device_registry/list"}), "config/device_registry/list")
        if not isinstance(areas, list) or not isinstance(devices, list):
            raise SyncError("Unexpected registry response from Home Assistant (expected lists).")

        rows, unmatched_aqara = build_plan(devices, areas, aqara, rooms, aliases)

        if a.apply:
            for r in rows:
                if r["status"] != "proposed":
                    continue
                msg = {"type": "config/device_registry/update", "device_id": r["ha_device_id"], **r["changes"]}
                resp = ws.call(msg)
                if isinstance(resp, dict) and resp.get("success") is True:
                    r["status"] = "applied"
                else:
                    r["status"] = "failed"
                    err = resp.get("error") if isinstance(resp, dict) else None
                    r["error"] = json.dumps(err) if err else "no success response"
                time.sleep(0.05)
    finally:
        ws.close()

    counts = summarise(rows)
    mode = "apply" if a.apply else "dry-run"
    print_rows(rows, a.apply)
    print()
    print(f"Summary ({mode}{'' if a.apply else ', no changes written'}):")
    print(f"  HA Aqara devices scanned : {counts['scanned']}")
    if a.apply:
        print(f"  Applied                  : {counts['applied']}")
        print(f"  Failed                   : {counts['failed']}")
    else:
        print(f"  Proposed updates         : {counts['proposed']}")
    print(f"  Already up to date       : {counts['up_to_date']}")
    print(f"  Ambiguous (skipped)      : {counts['ambiguous']}")
    print(f"  Unmatched HA devices     : {counts['unmatched']}")
    print(f"  Aqara devices not in HA  : {len(unmatched_aqara)}")
    if not a.apply and counts["proposed"]:
        print("Review the list above, then re-run with --apply to write these changes.")

    if a.report:
        report = {
            "tool": "aqara_ha_name_sync",
            "version": VERSION,
            "mode": mode,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "summary": {**counts, "aqara_not_in_ha": len(unmatched_aqara)},
            "devices": rows,
            "aqara_devices_not_in_ha": unmatched_aqara,
        }
        blob = json.dumps(report, ensure_ascii=False, indent=2)
        if token in blob:
            raise SyncError("Refusing to write report: it would contain the access token.")
        with open(a.report, "w", encoding="utf-8") as f:
            f.write(blob + "\n")
        print(f"Report written to {a.report}")
    return 1 if counts["failed"] else 0


def main():
    try:
        sys.exit(run())
    except SyncError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    except ConnectionError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    except ssl.SSLCertVerificationError as e:
        print(f"ERROR: TLS certificate verification failed: {e.verify_message or e}. "
              "Use a trusted certificate, or --insecure only for a self-signed certificate on your own LAN.",
              file=sys.stderr)
        sys.exit(2)
    except (socket.gaierror, ConnectionRefusedError, OSError) as e:
        print(f"ERROR: Could not connect to Home Assistant: {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
