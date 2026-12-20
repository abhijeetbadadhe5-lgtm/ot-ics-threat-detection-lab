"""Offline wire-protocol and tag-map tests for Milestone 5 OpenPLC baseline."""

from __future__ import annotations

import json
from pathlib import Path
import socketserver
import struct
import sys
import threading
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
OPENPLC_DIR = REPO_ROOT / "openplc"
if str(OPENPLC_DIR) not in sys.path:
    sys.path.insert(0, str(OPENPLC_DIR))

import benign_modbus_client as client  # noqa: E402


class _MockConveyorHandler(socketserver.BaseRequestHandler):
    """Minimal local loopback Modbus/TCP responder for wire-frame verification."""

    def handle(self) -> None:
        while True:
            header = self.request.recv(7)
            if len(header) < 7:
                return
            tx_id, proto_id, length, unit_id = struct.unpack(">HHHB", header)
            pdu = self.request.recv(length - 1)
            fc = pdu[0]
            if fc == 1:
                resp_pdu = struct.pack(">BBB", 1, 1, 0b00000001)
            elif fc == 3:
                resp_pdu = struct.pack(">BBH", 3, 2, 1250)
            elif fc == 4:
                resp_pdu = struct.pack(">BBHH", 4, 4, 42, 0)
            elif fc == 6:
                resp_pdu = pdu  # Echo FC 06 write request
            else:
                resp_pdu = struct.pack(">BB", fc | 0x80, 1)
            resp = struct.pack(">HHHB", tx_id, proto_id, 1 + len(resp_pdu), unit_id) + resp_pdu
            self.request.sendall(resp)


class TestOpenPlcBaseline(unittest.TestCase):
    def test_tag_map_and_st_program_match(self) -> None:
        tag_map = json.loads((OPENPLC_DIR / "tag_map.json").read_text(encoding="utf-8"))
        st_code = (OPENPLC_DIR / "conveyor_cell.st").read_text(encoding="utf-8")
        tags = {t["tag_name"]: t for t in tag_map["tags"]}
        for required_tag in (
            "conveyor_run_cmd",
            "conveyor_interlock_stop",
            "motor_running_fb",
            "speed_setpoint_rpm",
            "part_counter",
            "fault_code",
        ):
            self.assertIn(required_tag, tags)
            self.assertIn(required_tag, st_code)
            self.assertIn(tags[required_tag]["openplc_address"], st_code)

    def test_benign_client_loopback_polling_and_approved_write(self) -> None:
        server = socketserver.TCPServer(("127.0.0.1", 0), _MockConveyorHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            transcript = client.run_benign_baseline(
                host="127.0.0.1",
                port=port,
                poll_cycles=2,
                approved_setpoint=1300,
                interval_seconds=0.0,
            )
        finally:
            server.shutdown()
            server.server_close()

        # 2 poll cycles * 3 read functions (FC01, FC03, FC04) + 1 approved FC06 write = 7
        self.assertEqual(len(transcript), 7)
        self.assertEqual([t["fc"] for t in transcript], [1, 3, 4, 1, 3, 4, 6])
        self.assertEqual(transcript[-1]["value"], 1300)

    def test_overspeed_setpoint_rejected_client_side(self) -> None:
        with self.assertRaises(ValueError):
            client.encode_write_single_register(1, 1, 0, 2500)


if __name__ == "__main__":
    unittest.main()
