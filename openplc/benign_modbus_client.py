"""Benign Modbus/TCP client for the isolated OpenPLC conveyor baseline.

Uses only the Python standard library to send normal read-only polling
(FC 01, FC 03, FC 04) and an optional approved speed-setpoint write (FC 06)
to a local OpenPLC instance. Designed solely for benign baseline generation.
"""

from __future__ import annotations

import argparse
import socket
import struct
import sys
import time


def build_mbap_pdu(transaction_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Wrap a Modbus PDU inside a 7-byte Modbus/TCP MBAP header."""
    length = 1 + len(pdu)  # Unit ID (1 byte) + PDU
    return struct.pack(">HHHB", transaction_id, 0, length, unit_id) + pdu


def encode_read_request(transaction_id: int, unit_id: int, fc: int, address: int, count: int) -> bytes:
    """Encode FC 01/02/03/04 read request."""
    if fc not in (1, 2, 3, 4):
        raise ValueError(f"Unsupported read function code: {fc}")
    return build_mbap_pdu(transaction_id, unit_id, struct.pack(">BHH", fc, address, count))


def encode_write_single_register(transaction_id: int, unit_id: int, address: int, value: int) -> bytes:
    """Encode FC 06 Write Single Register request."""
    if not (0 <= value <= 2000):
        raise ValueError(f"Safe conveyor setpoint must be 0..2000 RPM, got {value}")
    return build_mbap_pdu(transaction_id, unit_id, struct.pack(">BHH", 6, address, value))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Modbus server closed connection unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def send_modbus_frame(sock: socket.socket, frame: bytes) -> tuple[int, int, bytes]:
    """Send one Modbus/TCP frame and return (transaction_id, function_code, pdu_payload)."""
    sock.sendall(frame)
    header = _recv_exact(sock, 7)
    tx_id, proto_id, length, _unit_id = struct.unpack(">HHHB", header)
    if proto_id != 0:
        raise ValueError(f"Unexpected Modbus protocol identifier: {proto_id}")
    pdu = _recv_exact(sock, length - 1)
    fc = pdu[0]
    return tx_id, fc, pdu[1:]


def run_benign_baseline(
    host: str,
    port: int,
    unit_id: int = 1,
    poll_cycles: int = 3,
    approved_setpoint: int | None = None,
    interval_seconds: float = 0.5,
) -> list[dict[str, int]]:
    """Execute expected HMI polling and an optional approved FC 06 state change."""
    tx_id = 1000
    transcript: list[dict[str, int]] = []

    with socket.create_connection((host, port), timeout=5.0) as sock:
        for _ in range(poll_cycles):
            for fc, addr, cnt in ((1, 0, 2), (3, 0, 1), (4, 0, 2)):
                tx_id += 1
                frame = encode_read_request(tx_id, unit_id, fc, addr, cnt)
                r_tx, r_fc, _payload = send_modbus_frame(sock, frame)
                transcript.append({"tx_id": r_tx, "fc": r_fc, "addr": addr})
            if interval_seconds > 0:
                time.sleep(interval_seconds)

        if approved_setpoint is not None:
            tx_id += 1
            frame = encode_write_single_register(tx_id, unit_id, 0, approved_setpoint)
            r_tx, r_fc, payload = send_modbus_frame(sock, frame)
            echoed_addr, echoed_val = struct.unpack(">HH", payload[:4])
            transcript.append(
                {
                    "tx_id": r_tx,
                    "fc": r_fc,
                    "addr": echoed_addr,
                    "value": echoed_val,
                }
            )

    return transcript


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run benign Modbus/TCP polling and approved setpoint update against OpenPLC."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1502)
    parser.add_argument("--unit-id", type=int, default=1)
    parser.add_argument("--poll-cycles", type=int, default=3)
    parser.add_argument("--approved-setpoint", type=int, default=1300)
    parser.add_argument("--interval", type=float, default=0.5)
    args = parser.parse_args(argv)

    try:
        results = run_benign_baseline(
            host=args.host,
            port=args.port,
            unit_id=args.unit_id,
            poll_cycles=args.poll_cycles,
            approved_setpoint=args.approved_setpoint,
            interval_seconds=args.interval,
        )
    except OSError as exc:
        print(f"OPENPLC CONNECTION BLOCKED ({args.host}:{args.port}): {exc}", file=sys.stderr)
        return 2

    print(f"Benign baseline complete: {len(results)} Modbus/TCP transaction(s) acknowledged.")
    for item in results:
        print(f"  tx={item['tx_id']} fc=FC{item['fc']:02d} addr={item['addr']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
