#!/usr/bin/env python3
"""Unit tests for aqara_ha_name_sync.py (standard library only).

Run:  python3 -m unittest discover -v
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import aqara_ha_name_sync as m  # noqa: E402

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TOKEN = "test-token-not-real"


# --------------------------------------------------------------------------- #
# Mock Home Assistant WebSocket server
# --------------------------------------------------------------------------- #
def server_frame(opcode, payload, fin=True):
    b0 = (0x80 if fin else 0) | opcode
    n = len(payload)
    if n < 126:
        hdr = bytes([b0, n])
    elif n < 65536:
        hdr = bytes([b0, 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([b0, 127]) + struct.pack("!Q", n)
    return hdr + payload


class MockHA:
    """Tiny HA-like WebSocket server. behaviour controls edge cases."""

    def __init__(self, areas=None, devices=None, tls_context=None, behaviour="normal",
                 update_fail_ids=(), fragment=False, send_ping=False):
        self.areas = areas or []
        self.devices = [dict(d) for d in (devices or [])]
        self.tls_context = tls_context
        self.behaviour = behaviour
        self.update_fail_ids = set(update_fail_ids)
        self.fragment = fragment
        self.send_ping = send_ping
        self.updates = []
        self.pongs = 0
        self.errors = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def stop(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _recv_frame(self, conn, buf):
        def need(n):
            while len(buf[0]) < n:
                c = conn.recv(65536)
                if not c:
                    raise EOFError
                buf[0] += c
        need(2)
        b0, b1 = buf[0][0], buf[0][1]
        op = b0 & 0x0F
        ln = b1 & 0x7F
        idx = 2
        if ln == 126:
            need(4); ln = struct.unpack("!H", buf[0][2:4])[0]; idx = 4
        elif ln == 127:
            need(10); ln = struct.unpack("!Q", buf[0][2:10])[0]; idx = 10
        masked = b1 & 0x80
        if masked:
            need(idx + 4); mask = buf[0][idx:idx + 4]; idx += 4
        need(idx + ln)
        payload = buf[0][idx:idx + ln]
        buf[0] = buf[0][idx + ln:]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return op, payload

    def _send_json(self, conn, obj):
        data = json.dumps(obj).encode()
        if self.fragment and len(data) > 4:
            mid = len(data) // 2
            conn.sendall(server_frame(0x1, data[:mid], fin=False) + server_frame(0x0, data[mid:], fin=True))
        else:
            conn.sendall(server_frame(0x1, data))

    def _handle(self, conn):
        try:
            if self.tls_context:
                conn = self.tls_context.wrap_socket(conn, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                c = conn.recv(4096)
                if not c:
                    return
                data += c
            hdr = data.split(b"\r\n\r\n", 1)[0].decode()
            key = [l.split(":", 1)[1].strip() for l in hdr.split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
            acc = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                          "Connection: Upgrade\r\nSec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
            if self.behaviour == "drop_after_handshake":
                conn.close()
                return
            self._send_json(conn, {"type": "auth_required", "ha_version": "mock"})
            buf = [b""]
            authed = False
            while True:
                op, payload = self._recv_frame(conn, buf)
                if op == 0x8:
                    return
                if op == 0xA:
                    self.pongs += 1
                    continue
                msg = json.loads(payload.decode())
                if not authed:
                    if msg.get("access_token") != TOKEN:
                        self._send_json(conn, {"type": "auth_invalid", "message": "bad"})
                        return
                    authed = True
                    self._send_json(conn, {"type": "auth_ok", "ha_version": "mock"})
                    if self.behaviour == "close_after_auth":
                        conn.sendall(server_frame(0x8, struct.pack("!H", 1001) + b"going away"))
                        time.sleep(0.2)
                        return
                    continue
                if self.send_ping:
                    conn.sendall(server_frame(0x9, b"hi"))
                t, mid = msg.get("type"), msg.get("id")
                if self.behaviour == "drop_on_request":
                    conn.close()
                    return
                if t == "config/area_registry/list":
                    if self.behaviour == "area_fail":
                        self._send_json(conn, {"id": mid, "type": "result", "success": False,
                                               "error": {"code": "unauthorized", "message": "nope"}})
                    else:
                        self._send_json(conn, {"id": mid, "type": "result", "success": True, "result": self.areas})
                elif t == "config/device_registry/list":
                    if self.behaviour == "device_fail":
                        self._send_json(conn, {"id": mid, "type": "result", "success": False,
                                               "error": {"code": "unknown_error", "message": "boom"}})
                    else:
                        self._send_json(conn, {"id": mid, "type": "result", "success": True, "result": self.devices})
                elif t == "config/device_registry/update":
                    self.updates.append(msg)
                    if msg.get("device_id") in self.update_fail_ids:
                        self._send_json(conn, {"id": mid, "type": "result", "success": False,
                                               "error": {"code": "not_found", "message": "x"}})
                    else:
                        self._send_json(conn, {"id": mid, "type": "result", "success": True, "result": {}})
                else:
                    self._send_json(conn, {"id": mid, "type": "result", "success": False, "error": {"code": "unknown_command"}})
        except (EOFError, OSError, ssl.SSLError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass


# --------------------------------------------------------------------------- #
# Synthetic fixtures
# --------------------------------------------------------------------------- #
AREAS = [
    {"area_id": "living_room", "name": "Living Room"},
    {"area_id": "kitchen", "name": "Kitchen"},
    {"area_id": "bedroom_1", "name": "Bedroom 1"},
]
AQARA = [
    {"did": "lumi.0011223344556677", "deviceName": "Living Room Motion Sensor", "positionId": "pos.1001", "model": "lumi.sensor_motion"},
    {"did": "lumi1.aabbccddeeff0011", "deviceName": "Kitchen Door Sensor", "positionId": "pos.1002", "model": "lumi.sensor_magnet"},
    {"did": "lumi3.1122334455667788", "deviceName": "Hallway Light Switch", "positionId": "pos.1003", "model": "lumi.switch"},
    {"did": "matt.ffeeddccbbaa0099", "deviceName": "Bedroom Plug", "positionId": "pos.1004", "model": "lumi.plug"},
    {"did": "virtual.9988776655443322", "deviceName": "Virtual Thermostat", "positionId": "pos.1001", "model": "virtual"},
    {"did": "lumi.5555000011112222", "serial": "SN-0001", "deviceName": "Garage Sensor", "positionId": "pos.9999", "model": "lumi.sensor"},
]
ROOMS = [
    {"positionId": "pos.1001", "positionName": "Living Room"},
    {"positionId": "pos.1002", "positionName": "Kitchen"},
    {"positionId": "pos.1003", "positionName": "Hallway"},
    {"positionId": "pos.1004", "positionName": "Master Bedroom"},
]
HA_DEVICES = [
    {"id": "ha1", "name": "Motion Sensor", "name_by_user": None, "manufacturer": "Aqara", "model": "lumi.sensor_motion",
     "serial_number": None, "identifiers": [["mqtt", "serial_0011223344556677"]], "area_id": None},
    {"id": "ha2", "name": "Door Sensor", "name_by_user": "Old Door", "manufacturer": "Aqara", "model": "x",
     "serial_number": "aabbccddeeff0011", "identifiers": [["matter", "deviceid_x"]], "area_id": "kitchen"},
    {"id": "ha3", "name": "Switch", "name_by_user": None, "manufacturer": "LUMI", "model": "lumi.switch",
     "serial_number": None, "identifiers": [["matter", "1122334455667788"]], "area_id": None},
    {"id": "ha4", "name": "Plug", "name_by_user": "Bedroom Plug", "manufacturer": "Aqara", "model": "plug",
     "serial_number": None, "identifiers": [["matter", "ffeeddccbbaa0099"]], "area_id": None},
    {"id": "ha5", "name": "Thermostat", "name_by_user": None, "manufacturer": "Aqara", "model": "t",
     "serial_number": "9988776655443322", "identifiers": [], "area_id": None},
    {"id": "ha6", "name": "Garage", "name_by_user": None, "manufacturer": "Aqara", "model": "s",
     "serial_number": "sn-0001", "identifiers": [], "area_id": None},
    {"id": "ha7", "name": "Unknown Aqara", "name_by_user": None, "manufacturer": "Aqara", "model": "s",
     "serial_number": "deadbeefdeadbeef", "identifiers": [], "area_id": None},
    {"id": "other", "name": "Not Aqara", "name_by_user": None, "manufacturer": "Other", "model": "z",
     "serial_number": "0011223344556677", "identifiers": [], "area_id": None},
]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.servers = []
        self.dev_path = self.write("devices.json", AQARA)
        self.rooms_path = self.write("rooms.json", ROOMS)

    def tearDown(self):
        for s in self.servers:
            s.stop()
        self.tmp.cleanup()

    def write(self, name, data):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return p

    def server(self, **kw):
        kw.setdefault("areas", AREAS)
        kw.setdefault("devices", HA_DEVICES)
        s = MockHA(**kw)
        self.servers.append(s)
        return s

    def run_cli(self, args, env_extra=None):
        env = dict(os.environ, HA_TOKEN=TOKEN)
        env.pop("HA_URL", None)
        env.update(env_extra or {})
        p = subprocess.run([sys.executable, os.path.join(HERE, "aqara_ha_name_sync.py")] + args,
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertNotIn(TOKEN, p.stdout + p.stderr)
        return p


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #
class TestNormalisation(unittest.TestCase):
    def test_did_prefixes(self):
        self.assertEqual(m.serial_candidates("lumi.ABC", None), {"abc"})
        self.assertEqual(m.serial_candidates("lumi1.ABC", None), {"abc"})
        self.assertEqual(m.serial_candidates("lumi3.ABC", None), {"abc"})
        self.assertEqual(m.serial_candidates("matt.ABC", None), {"abc"})

    def test_virtual(self):
        self.assertEqual(m.serial_candidates("virtual.123", None), {"virtual.123", "123"})
        self.assertEqual(m.serial_candidates("lumi.virtual.123", None), {"virtual.123", "123"})

    def test_serial_field(self):
        self.assertEqual(m.serial_candidates(None, "SN-1"), {"sn-1"})
        self.assertIn("sn-2", m.serial_candidates("lumi.x", "sn-2"))

    def test_empty(self):
        self.assertEqual(m.serial_candidates(None, None), set())
        self.assertEqual(m.serial_candidates("", ""), set())

    def test_ha_serial_prefix(self):
        self.assertEqual(m.ha_serials({"identifiers": [["mqtt", "serial_ABC"]]}), {"abc"})
        self.assertEqual(m.ha_serials({"serial_number": "AbC", "identifiers": [["matter", "lumi.DEF"]]}), {"abc", "def"})
        self.assertEqual(m.ha_serials({"identifiers": [["x"], None, "bad"]}), set())

    def test_is_aqara(self):
        self.assertTrue(m.is_aqara_device({"manufacturer": "Aqara"}))
        self.assertTrue(m.is_aqara_device({"manufacturer": "LUMI", "model": "lumi.x"}))
        self.assertFalse(m.is_aqara_device({"manufacturer": "Other", "model": "z"}))


class TestUrl(unittest.TestCase):
    def test_schemes_and_ports(self):
        self.assertEqual(m.parse_ha_url("http://homeassistant.local:8123"), ("homeassistant.local", 8123, False, ""))
        self.assertEqual(m.parse_ha_url("http://ha.example"), ("ha.example", 8123, False, ""))
        self.assertEqual(m.parse_ha_url("ws://ha.example"), ("ha.example", 8123, False, ""))
        self.assertEqual(m.parse_ha_url("https://ha.example"), ("ha.example", 443, True, ""))
        self.assertEqual(m.parse_ha_url("wss://ha.example"), ("ha.example", 443, True, ""))
        self.assertEqual(m.parse_ha_url("https://ha.example:8443/ha/"), ("ha.example", 8443, True, "/ha"))

    def test_bad_scheme(self):
        with self.assertRaises(m.SyncError):
            m.parse_ha_url("ftp://ha.example")


# --------------------------------------------------------------------------- #
# Ambiguity
# --------------------------------------------------------------------------- #
class TestAmbiguity(unittest.TestCase):
    def plan(self, aqara, ha):
        rows, _ = m.build_plan(ha, AREAS, aqara, ROOMS, {})
        return {r["ha_device_id"]: r for r in rows}

    def test_duplicate_aqara_serial_is_ambiguous(self):
        aqara = [
            {"did": "lumi.aaaa", "deviceName": "One"},
            {"did": "lumi1.aaaa", "deviceName": "Two"},
        ]
        ha = [{"id": "x", "name": "Dev", "manufacturer": "Aqara", "identifiers": [["mqtt", "serial_aaaa"]]}]
        r = self.plan(aqara, ha)["x"]
        self.assertEqual(r["status"], "ambiguous")
        self.assertNotIn("changes", r)

    def test_ha_device_matching_two_aqara_devices_is_ambiguous(self):
        aqara = [
            {"did": "lumi.aaaa", "deviceName": "One"},
            {"did": "lumi.bbbb", "deviceName": "Two"},
        ]
        ha = [{"id": "x", "name": "Dev", "manufacturer": "Aqara", "serial_number": "aaaa",
               "identifiers": [["mqtt", "serial_bbbb"]]}]
        self.assertEqual(self.plan(aqara, ha)["x"]["status"], "ambiguous")

    def test_same_device_listed_twice_is_not_ambiguous(self):
        aqara = [{"did": "lumi.aaaa", "deviceName": "One"}, {"did": "lumi.aaaa", "deviceName": "One"}]
        ha = [{"id": "x", "name": "Dev", "manufacturer": "Aqara", "identifiers": [["mqtt", "serial_aaaa"]]}]
        self.assertEqual(self.plan(aqara, ha)["x"]["status"], "proposed")

    def test_index_keeps_all(self):
        idx = m.AqaraIndex([{"did": "lumi.aaaa"}, {"did": "matt.aaaa"}])
        self.assertEqual(idx.ambiguous_keys(), {"aaaa"})

    def test_aliases(self):
        aqara = [{"did": "lumi.cccc", "deviceName": "Bed Sensor", "positionId": "pos.1004"}]
        ha = [{"id": "x", "name": "Dev", "manufacturer": "Aqara", "serial_number": "cccc", "area_id": None}]
        rows, _ = m.build_plan(ha, AREAS, aqara, ROOMS, {})
        self.assertNotIn("area_id", rows[0].get("changes", {}))
        self.assertIn("note", rows[0])
        rows, _ = m.build_plan(ha, AREAS, aqara, ROOMS, {"master bedroom": ["bedroom 1"]})
        self.assertEqual(rows[0]["changes"]["area_id"], "bedroom_1")


# --------------------------------------------------------------------------- #
# End-to-end over plain TCP
# --------------------------------------------------------------------------- #
class TestPlainWebSocket(Base):
    def test_dry_run_changes_nothing(self):
        s = self.server()
        rep = os.path.join(self.dir, "plan.json")
        p = self.run_cli([self.dev_path, "--rooms", self.rooms_path, "--report", rep,
                          "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(s.updates, [])
        self.assertIn("DRY-RUN", p.stdout)
        self.assertIn("HA Aqara devices scanned : 7", p.stdout)
        with open(rep) as f:
            report = json.load(f)
        self.assertEqual(report["mode"], "dry-run")
        by = {r["ha_device_id"]: r for r in report["devices"]}
        self.assertEqual(by["ha1"]["status"], "proposed")
        self.assertEqual(by["ha1"]["changes"], {"name_by_user": "Living Room Motion Sensor", "area_id": "living_room"})
        self.assertEqual(by["ha2"]["changes"], {"name_by_user": "Kitchen Door Sensor"})
        self.assertEqual(by["ha3"]["changes"]["name_by_user"], "Hallway Light Switch")
        self.assertEqual(by["ha4"]["status"], "up_to_date")
        self.assertEqual(by["ha5"]["changes"]["name_by_user"], "Virtual Thermostat")
        self.assertEqual(by["ha6"]["changes"]["name_by_user"], "Garage Sensor")
        self.assertEqual(by["ha7"]["status"], "unmatched")
        self.assertNotIn("other", by)
        self.assertEqual(report["summary"]["scanned"], 7)

    def test_positional_rooms(self):
        s = self.server()
        p = self.run_cli([self.dev_path, self.rooms_path, "--url", f"ws://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("area=Living Room", p.stdout)

    def test_ha_url_env(self):
        s = self.server()
        p = self.run_cli([self.dev_path], env_extra={"HA_URL": f"http://127.0.0.1:{s.port}"})
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_apply_writes_updates(self):
        s = self.server()
        rep = os.path.join(self.dir, "applied.json")
        p = self.run_cli([self.dev_path, "--rooms", self.rooms_path, "--apply", "--report", rep,
                          "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        ids = sorted(u["device_id"] for u in s.updates)
        self.assertEqual(ids, ["ha1", "ha2", "ha3", "ha5", "ha6"])
        for u in s.updates:
            self.assertEqual(u["type"], "config/device_registry/update")
            self.assertTrue(set(u) <= {"type", "id", "device_id", "name_by_user", "area_id"})
        self.assertIn("Applied                  : 5", p.stdout)
        with open(rep) as f:
            self.assertEqual(json.load(f)["summary"]["applied"], 5)

    def test_apply_failure_reported(self):
        s = self.server(update_fail_ids=["ha2"])
        p = self.run_cli([self.dev_path, "--apply", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 1)
        self.assertIn("FAIL", p.stdout)
        self.assertIn("Failed                   : 1", p.stdout)

    def test_aliases_cli(self):
        s = self.server()
        al = self.write("aliases.json", {"master bedroom": ["bedroom 1"]})
        rep = os.path.join(self.dir, "r.json")
        p = self.run_cli([self.dev_path, "--rooms", self.rooms_path, "--aliases", al, "--report", rep,
                          "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(rep, encoding="utf-8") as f:
            by = {r["ha_device_id"]: r for r in json.load(f)["devices"]}
        self.assertEqual(by["ha4"]["changes"], {"area_id": "bedroom_1"})

    def test_ambiguous_never_updated(self):
        aq = AQARA + [{"did": "matt.0011223344556677", "deviceName": "Impostor"}]
        dp = self.write("dup.json", aq)
        s = self.server()
        rep = os.path.join(self.dir, "r.json")
        p = self.run_cli([dp, "--rooms", self.rooms_path, "--apply", "--report", rep,
                          "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn("ha1", [u["device_id"] for u in s.updates])
        self.assertIn("AMBIGUOUS", p.stdout)
        with open(rep, encoding="utf-8") as f:
            by = {r["ha_device_id"]: r for r in json.load(f)["devices"]}
        self.assertEqual(by["ha1"]["status"], "ambiguous")

    def test_fragmented_and_ping(self):
        s = self.server(fragment=True, send_ping=True)
        p = self.run_cli([self.dev_path, "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        time.sleep(0.2)
        self.assertGreaterEqual(s.pongs, 1)

    def test_area_list_failure(self):
        s = self.server(behaviour="area_fail")
        p = self.run_cli([self.dev_path, "--apply", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("config/area_registry/list", p.stderr)
        self.assertEqual(s.updates, [])

    def test_device_list_failure(self):
        s = self.server(behaviour="device_fail")
        p = self.run_cli([self.dev_path, "--apply", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("config/device_registry/list", p.stderr)
        self.assertEqual(s.updates, [])

    def test_bad_token(self):
        s = self.server()
        p = self.run_cli([self.dev_path, "--url", f"http://127.0.0.1:{s.port}"], env_extra={"HA_TOKEN": "wrong"})
        self.assertEqual(p.returncode, 2)
        self.assertIn("authentication failed", p.stderr)

    def test_custom_token_env(self):
        s = self.server()
        env = dict(os.environ)
        env.pop("HA_TOKEN", None)
        env["MY_HA_TOKEN"] = TOKEN
        p = subprocess.run([sys.executable, os.path.join(HERE, "aqara_ha_name_sync.py"), self.dev_path,
                            "--token-env", "MY_HA_TOKEN", "--url", f"http://127.0.0.1:{s.port}"],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_missing_token(self):
        env = dict(os.environ)
        env.pop("HA_TOKEN", None)
        p = subprocess.run([sys.executable, os.path.join(HERE, "aqara_ha_name_sync.py"), self.dev_path],
                           capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(p.returncode, 2)
        self.assertIn("HA_TOKEN", p.stderr)

    def test_eof_after_handshake(self):
        s = self.server(behaviour="drop_after_handshake")
        t0 = time.monotonic()
        p = self.run_cli([self.dev_path, "--timeout", "5", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(p.returncode, 2)
        self.assertIn("closed unexpectedly", p.stderr)

    def test_eof_mid_session(self):
        s = self.server(behaviour="drop_on_request")
        t0 = time.monotonic()
        p = self.run_cli([self.dev_path, "--timeout", "5", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(p.returncode, 2)
        self.assertIn("closed unexpectedly", p.stderr)

    def test_close_frame(self):
        s = self.server(behaviour="close_after_auth")
        t0 = time.monotonic()
        p = self.run_cli([self.dev_path, "--timeout", "5", "--url", f"http://127.0.0.1:{s.port}"])
        self.assertLess(time.monotonic() - t0, 5)
        self.assertEqual(p.returncode, 2)
        self.assertIn("closed by Home Assistant (code 1001", p.stderr)

    def test_oversized_frame_rejected(self):
        # Server announces a frame larger than the 16 MiB cap.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            key = [l.split(":", 1)[1].strip() for l in data.decode().split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
            acc = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          "Sec-WebSocket-Accept: " + acc + "\r\n\r\n").encode())
            conn.sendall(bytes([0x81, 127]) + struct.pack("!Q", m.MAX_MESSAGE_BYTES + 1))
            time.sleep(1)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            p = self.run_cli([self.dev_path, "--timeout", "5", "--url", f"http://127.0.0.1:{port}"])
        finally:
            srv.close()
        self.assertEqual(p.returncode, 2)
        self.assertIn("too large", p.stderr)

    def test_timeout(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            time.sleep(3)
            conn.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            t0 = time.monotonic()
            p = self.run_cli([self.dev_path, "--timeout", "1", "--url", f"http://127.0.0.1:{port}"])
            self.assertLess(time.monotonic() - t0, 3)
        finally:
            srv.close()
        self.assertEqual(p.returncode, 2)
        self.assertIn("Timed out", p.stderr)


# --------------------------------------------------------------------------- #
# TLS
# --------------------------------------------------------------------------- #
def make_cert(d):
    cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return cert, ctx


class TestTLS(Base):
    @classmethod
    def setUpClass(cls):
        cls.certdir = tempfile.mkdtemp(prefix="aqara-sync-tls-", dir="/tmp")
        try:
            cls.cert, cls.sctx = make_cert(cls.certdir)
            cls.have_openssl = True
        except (OSError, subprocess.CalledProcessError):
            cls.have_openssl = False

    def setUp(self):
        super().setUp()
        if not self.have_openssl:
            self.skipTest("openssl not available")

    def test_wss_insecure_dry_run(self):
        s = self.server(tls_context=self.sctx)
        p = self.run_cli([self.dev_path, "--rooms", self.rooms_path, "--insecure", "--url", f"wss://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("Proposed updates", p.stdout)
        self.assertEqual(s.updates, [])

    def test_https_insecure_apply(self):
        s = self.server(tls_context=self.sctx)
        p = self.run_cli([self.dev_path, "--apply", "--insecure", "--url", f"https://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(s.updates), 5)

    def test_verified_with_custom_ca(self):
        s = self.server(tls_context=self.sctx)
        ctx = ssl.create_default_context(cafile=self.cert)
        old = os.environ.get("HA_TOKEN")
        os.environ["HA_TOKEN"] = TOKEN
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = m.run([self.dev_path, "--url", f"https://localhost:{s.port}"], ssl_context=ctx)
        finally:
            if old is None:
                os.environ.pop("HA_TOKEN", None)
            else:
                os.environ["HA_TOKEN"] = old
        self.assertEqual(rc, 0)
        self.assertIn("Summary (dry-run", out.getvalue())

    def test_self_signed_rejected_without_insecure(self):
        s = self.server(tls_context=self.sctx)
        p = self.run_cli([self.dev_path, "--url", f"https://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("certificate verification failed", p.stderr)
        self.assertEqual(s.updates, [])

    def test_tls_eof(self):
        s = self.server(tls_context=self.sctx, behaviour="drop_on_request")
        p = self.run_cli([self.dev_path, "--insecure", "--timeout", "5", "--url", f"wss://127.0.0.1:{s.port}"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("closed", p.stderr)


class TestExamples(unittest.TestCase):
    def test_examples_parse(self):
        ex = os.path.join(HERE, "examples")
        for n in ("aqara_devices.example.json", "aqara_rooms.example.json"):
            with open(os.path.join(ex, n)) as f:
                self.assertIsInstance(m.unwrap_list(json.load(f), n), list)
        with open(os.path.join(ex, "room_aliases.example.json")) as f:
            self.assertIsInstance(json.load(f), dict)


if __name__ == "__main__":
    unittest.main()
