"""Convert HTTP request/response records in CSV to a verified Ethernet PCAP."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import math
import random
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from packet_engine import (
    MAX_PACKETS,
    MAX_PAYLOAD,
    SessionSpec,
    build_http_layer,
    build_packets,
    calculate_tcp_length,
    parse_host,
    write_pcap,
)
from pcap_validation import validate_pcap

__all__ = [
    "NetworkConfig", "build_http_layer", "calculate_tcp_length", "csv_to_pcap",
    "generate_tcp_stream", "parse_host", "detect_encoding", "build_parser", "main",
]
DEFAULT_CLIENT_IP = "192.168.1.100"
DEFAULT_CLIENT_MAC = "00:0c:29:aa:bb:cc"
DEFAULT_SERVER_MAC = "00:0c:29:dd:ee:ff"
csv.field_size_limit(max(csv.field_size_limit(), MAX_PAYLOAD))


@dataclass(frozen=True)
class NetworkConfig:
    client_ip: str = DEFAULT_CLIENT_IP
    client_mac: str = DEFAULT_CLIENT_MAC
    server_mac: str = DEFAULT_SERVER_MAC
    ttl: int = 64
    default_port: int = 80
    interval: float = 0.1
    server_ip: str | None = None
    capture_profile: str = "fixed"
    rtt_ms: float = 2.0
    server_delay_ms: float = 5.0
    separate_fin_acks: bool = False

    def validate(self) -> None:
        if not math.isfinite(self.interval) or self.interval < 0:
            raise ValueError("interval must be finite and non-negative")
        # Validate defaults even for a CSV with no usable rows.
        server = self.server_ip or ("2001:db8::1" if ":" in self.client_ip else "203.0.113.10")
        SessionSpec(**self.network(server, self.default_port))

    def network(self, server: str, port: int) -> dict:
        return dict(
            client_ip=self.client_ip, server_ip=server, server_port=port,
            client_mac=self.client_mac, server_mac=self.server_mac,
            ttl=self.ttl, interval=self.interval, capture_profile=self.capture_profile,
            rtt_ms=self.rtt_ms, server_delay_ms=self.server_delay_ms,
            separate_fin_acks=self.separate_fin_acks,
        )


def generate_tcp_stream(
    req_header: str, req_body: str, resp_header: str, resp_body: str, *,
    config: NetworkConfig | None = None, rng: random.Random | None = None,
    timestamp: float | None = None, seed: int | None = None,
) -> list:
    """Use the shared HTTP engine. Never resolve an untrusted Host over DNS."""
    config = config or NetworkConfig()
    config.validate()
    host, port = parse_host(req_header, config.default_port)
    try:
        server = str(ipaddress.ip_address(config.server_ip or host))
    except ValueError as exc:
        raise ValueError("Host is a domain name. Supply --server-ip for offline conversion") from exc
    if not resp_header.strip():
        raise ValueError("HTTP response headers cannot be empty")
    spec = SessionSpec(
        **config.network(server, port),
        request_headers=req_header, request_body=req_body,
        response_headers=resp_header, response_body=resp_body,
        auto_content_length=False, start_time=timestamp, seed=seed,
    )
    return build_packets(spec, rng=rng)


def detect_encoding(path: str | Path, *, strict: bool = False) -> str:
    """Validate complete text, including a possible multibyte character at a chunk boundary."""
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            with open(path, encoding=encoding) as source:
                while source.read(64 * 1024):
                    pass
            return encoding
        except UnicodeDecodeError:
            continue
    if strict:
        raise ValueError("CSV is not valid UTF-8 or GB18030. Specify --encoding explicitly")
    return "latin-1"


def _records(path: str | Path, encoding: str) -> Iterator[tuple[int, int, list[str]]]:
    with open(path, "r", encoding=encoding, newline="") as handle:
        reader = csv.reader(handle, strict=True)
        next(reader, None)
        for number in range(2, sys.maxsize):
            line = reader.line_num + 1
            row = next(reader, None)
            if row is None:
                return
            yield number, line, row


def _write_verified(staged: Path, packets: list) -> None:
    write_pcap(staged, packets)
    report = validate_pcap(staged)
    if not report["passed"] or report["packet_count"] != len(packets):
        error = next((c for c in report["checks"] if c["status"] == "failed"), {})
        raise ValueError(
            f"PCAP validation failed: packet {error.get('packet', '-')}, "
            f"{error.get('field', 'count')} {error.get('message', '')}"
        )


def csv_to_pcap(
    input_csv: str | Path, output_pcap: str | Path, *,
    config: NetworkConfig | None = None, seed: int | None = None,
    start_time: float | None = None, encoding: str | None = None,
    skip_errors: bool = False, strict_encoding: bool = False,
) -> int:
    """Convert the original four columns in order and return the number of sessions."""
    config = config or NetworkConfig()
    config.validate()
    if Path(input_csv).resolve() == Path(output_pcap).resolve():
        raise ValueError("Input and output must be different files")
    rng = random.Random(seed)
    timing = random.Random(seed)
    base_time = time.time() if start_time is None else start_time
    if not math.isfinite(base_time) or not 0 <= base_time < 2**32:
        raise ValueError("start_time must be in the PCAP timestamp range")
    packets = []
    row_count = 0
    if not encoding or encoding.lower() == "auto":
        encoding = detect_encoding(input_csv, strict=strict_encoding)
        if encoding == "latin-1":
            print("warning: using Latin-1 fallback. Verify CSV encoding or use --strict-encoding", file=sys.stderr)
    for number, physical_line, row in _records(input_csv, encoding):
        try:
            if len(row) < 4:
                raise ValueError(f"expected at least 4 columns, got {len(row)}")
            start = base_time + len(packets) * config.interval
            if config.capture_profile == "lan" and packets:
                start = float(packets[-1].time) + config.interval
            stream = generate_tcp_stream(*row[:4], config=config, rng=rng, timestamp=start,
                                         seed=timing.getrandbits(32))
            # With --skip-errors a wire error must reject only its own session.
            if skip_errors:
                with tempfile.TemporaryDirectory() as work:
                    _write_verified(Path(work) / "row.pcap", stream)
        except ValueError as exc:
            message = f"CSV line {number} (physical line {physical_line}): {exc}"
            if not skip_errors:
                raise ValueError(message) from exc
            print(f"warning: {message}", file=sys.stderr)
            continue
        if len(packets) + len(stream) > MAX_PACKETS:
            raise ValueError(f"PCAP exceeds {MAX_PACKETS} packets. Split the CSV or use Studio batch mode")
        packets.extend(stream)
        row_count += 1
    if not row_count:
        raise ValueError("CSV contains no valid HTTP sessions")
    output = Path(output_pcap)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".txt2pcap-") as work:
        staged = Path(work) / "output.pcap"
        _write_verified(staged, packets)
        staged.replace(output)
    return row_count


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Convert HTTP CSV records to a verified synthetic TCP PCAP")
    parser.add_argument("input_csv", type=Path)
    parser.add_argument("output_pcap", type=Path)
    parser.add_argument("--seed", type=int, help="reproducible ports and sequence numbers")
    parser.add_argument("--start-time", type=float, help="Unix timestamp for the first packet")
    parser.add_argument("--profile", choices=("fixed", "lan"), default="fixed", help="offline capture timing model")
    parser.add_argument("--rtt-ms", type=float, default=2.0, help="LAN round-trip time in milliseconds")
    parser.add_argument("--server-delay-ms", type=float, default=5.0, help="LAN application delay in milliseconds")
    parser.add_argument("--separate-fin-acks", action="store_true", help="use separate response and FIN acknowledgments")
    parser.add_argument("--interval", type=float, default=0.1,
                        help="seconds between packets (fixed) or CSV sessions (lan)")
    parser.add_argument("--client-ip", default=DEFAULT_CLIENT_IP)
    parser.add_argument("--server-ip", help="override the destination IP without rewriting Host or querying DNS")
    parser.add_argument("--client-mac", default=DEFAULT_CLIENT_MAC)
    parser.add_argument("--server-mac", default=DEFAULT_SERVER_MAC)
    parser.add_argument("--default-port", type=int, default=80)
    parser.add_argument("--ttl", type=int, default=64)
    parser.add_argument("--encoding", help="CSV encoding (auto-detected by default)")
    parser.add_argument("--strict-encoding", action="store_true", help="reject automatic Latin-1 fallback")
    parser.add_argument("--skip-errors", action="store_true", help="warn and skip invalid CSV records")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = NetworkConfig(
        client_ip=args.client_ip, client_mac=args.client_mac, server_mac=args.server_mac,
        ttl=args.ttl, default_port=args.default_port, interval=args.interval, server_ip=args.server_ip,
        capture_profile=args.profile, rtt_ms=args.rtt_ms, server_delay_ms=args.server_delay_ms,
        separate_fin_acks=args.separate_fin_acks,
    )
    try:
        count = csv_to_pcap(
            args.input_csv, args.output_pcap, config=config, seed=args.seed,
            start_time=args.start_time, encoding=args.encoding, skip_errors=args.skip_errors,
            strict_encoding=args.strict_encoding,
        )
    except (OSError, ValueError, LookupError, csv.Error) as exc:
        parser.error(str(exc))
    print(f"converted {count} row(s) to {args.output_pcap} (PCAP verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
