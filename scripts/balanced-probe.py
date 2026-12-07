"""Client-side balanced DoH benchmark; Python 3 standard library only."""
import argparse
import base64
import json
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.request
import urllib.error
import urllib.parse

HOSTS = ("www.baidu.com", "www.bilibili.com", "www.jd.com",
         "www.google.com", "www.youtube.com", "www.cloudflare.com")


def query(host, kind):
    ident = secrets.randbelow(65536)
    name = b"".join(bytes([len(label)]) + label.encode("ascii")
                    for label in host.split(".")) + b"\0"
    return struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + name + struct.pack("!HH", kind, 1)


def answer_addresses(data, offset, count, kind):
    addresses = []
    for _ in range(count):
        while True:
            if offset >= len(data):
                raise ValueError("truncated DNS name")
            size = data[offset]
            offset += 1
            if size & 0xc0 == 0xc0:
                if offset >= len(data):
                    raise ValueError("truncated DNS compression pointer")
                offset += 1
                break
            if size == 0:
                break
            if size > 63:
                raise ValueError("invalid DNS label")
            if offset + size > len(data):
                raise ValueError("truncated DNS label")
            offset += size
        if offset + 10 > len(data):
            raise ValueError("truncated DNS record")
        rrtype, rrclass, _, length = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if offset + length > len(data):
            raise ValueError("truncated DNS RDATA")
        if rrclass == 1 and rrtype == kind and kind in (1, 28):
            if length != (4 if kind == 1 else 16):
                raise ValueError("invalid address length")
            addresses.append(socket.inet_ntop(socket.AF_INET if kind == 1 else socket.AF_INET6,
                                             data[offset:offset+length]))
        offset += length
    return addresses


def dns_section_types(data):
    """Return RR type codes by DNS section without exposing record names or RDATA."""
    if len(data) < 12:
        raise ValueError("truncated DNS header")
    qd, an, ns, ar = struct.unpack_from("!4H", data, 4)
    offset = 12

    def skip_name(pos):
        while True:
            if pos >= len(data):
                raise ValueError("truncated DNS name")
            size = data[pos]
            pos += 1
            if size & 0xc0 == 0xc0:
                if pos >= len(data) or (((size & 0x3f) << 8) | data[pos]) >= len(data):
                    raise ValueError("invalid DNS compression pointer")
                return pos + 1
            if size & 0xc0:
                raise ValueError("invalid DNS label")
            if size == 0:
                return pos
            if pos + size > len(data):
                raise ValueError("truncated DNS label")
            pos += size

    for _ in range(qd):
        offset = skip_name(offset)
        if offset + 4 > len(data):
            raise ValueError("truncated DNS question")
        offset += 4

    sections = {}
    for name, count in (("answer", an), ("authority", ns), ("additional", ar)):
        types = []
        for _ in range(count):
            offset = skip_name(offset)
            if offset + 10 > len(data):
                raise ValueError("truncated DNS record")
            rrtype, _, _, length = struct.unpack_from("!HHIH", data, offset)
            offset += 10
            if offset + length > len(data):
                raise ValueError("truncated DNS RDATA")
            types.append(rrtype)
            offset += length
        sections[name] = types
    if offset != len(data):
        raise ValueError("trailing DNS bytes")
    return sections


def dns_outcome(flags, kind, rr_types):
    """Separate presence of a requested RR from merely receiving NOERROR."""
    rcode = flags & 15
    if flags & 0x200:
        return "truncated"
    if rcode == 3:
        return "nxdomain"
    if rcode == 2:
        return "servfail"
    if rcode:
        return "dns_error"
    if kind in rr_types["answer"]:
        return "noerror"
    # A CNAME chain plus SOA with no terminal RR is a negative-answer candidate.
    # This is a diagnostic classification, not proof of authoritative NODATA.
    if 6 in rr_types["authority"] or (not rr_types["answer"] and not rr_types["authority"]):
        return "nodata"
    return "no_requested_rr"


def dns_probe(url, host, kind, timeout, method="POST"):
    packet = query(host, kind)
    # workers.dev rejects some default library user agents before Worker execution.
    headers = {"Accept": "application/dns-message", "User-Agent": "Doh-ECH-DoH-Probe/1.0"}
    if method == "GET":
        parts = urllib.parse.urlsplit(url)
        params = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        params = [(k, v) for k, v in params if k != "dns"]
        params.append(("dns", base64.urlsafe_b64encode(packet).decode("ascii").rstrip("=")))
        url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(params)))
        req = urllib.request.Request(url, headers=headers)
    else:
        headers["Content-Type"] = "application/dns-message"
        req = urllib.request.Request(url, data=packet, headers=headers)
    start = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = response.read(65536)
        cache = response.headers.get("X-Cache")
        cache_status = response.headers.get("X-DNS-Cache-Status")
        route = response.headers.get("X-DNS-Route")
        if response.headers.get_content_type() != "application/dns-message":
            raise ValueError("unexpected content type")
    if len(data) < 12 or data[:2] != packet[:2]:
        raise ValueError("invalid DNS response")
    _, flags, qd, an, _, _ = struct.unpack("!6H", data[:12])
    rr_types = dns_section_types(data)
    if not flags & 0x8000 or (flags & 0x7800) or qd != 1 or data[12:len(packet)] != packet[12:]:
        raise ValueError("DNS question mismatch")
    # A successful HTTP request can still carry SERVFAIL, NXDOMAIN or a truncated DNS
    # reply. Preserve the actual outcome instead of counting it as a fast DNS success.
    rcode = flags & 15
    outcome = dns_outcome(flags, kind, rr_types)
    return {"ms": round((time.monotonic()-start)*1000, 2), "cache": cache,
            "route": route, "cache_status": cache_status, "outcome": outcome, "rcode_low4": rcode,
            "truncated": bool(flags & 0x200), "answers": an, "rr_types": rr_types,
            "addresses": answer_addresses(data, len(packet), an, kind) if outcome == "noerror" else []}


def https_probe(host, timeout, address=None):
    # System resolver and current network route; not attributed to the tested DoH.
    start = time.monotonic()
    with socket.create_connection((address or host, 443), timeout=timeout) as raw:
        connected = time.monotonic()
        with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
            secured = time.monotonic()
            tls.sendall(("GET / HTTP/1.1\r\nHost: " + host +
                         "\r\nConnection: close\r\n\r\n").encode("ascii"))
            # Read the HTTP status line, not just one byte: an edge 403/503
            # has a real TTFB but must not be mistaken for a successful page.
            first = tls.recv(1)
            received = time.monotonic()
            if not first:
                raise ValueError("empty HTTP response")
            status_line = bytearray(first)
            while b"\r\n" not in status_line and len(status_line) < 4096:
                chunk = tls.recv(1)
                if not chunk:
                    raise ValueError("incomplete HTTP status line")
                status_line.extend(chunk)
            status = bytes(status_line).split(b"\r\n", 1)[0].split()
            if len(status) < 2 or not status[0].startswith(b"HTTP/") or not (
                    len(status[1]) == 3 and status[1].isdigit()):
                raise ValueError("invalid HTTP status line")
            return {"http_status": int(status[1]),
                    "resolve_connect_ms": round((connected-start)*1000, 2),
                    "tls_ms": round((secured-connected)*1000, 2),
                    "ttfb_after_tls_ms": round((received-secured)*1000, 2),
                    "total_first_byte_ms": round((received-start)*1000, 2),
                    "peer": tls.getpeername()[0]}


def measure(fn, *args):
    try:
        return fn(*args)
    except urllib.error.HTTPError as exc:
        # Keep only diagnostic response headers; never record credentials or cookies.
        return {"error": str(exc), "http_status": exc.code,
                "response_headers": {k: exc.headers.get(k) for k in
                                     ("Server", "CF-Ray", "CF-Mitigated", "Content-Type")
                                     if exc.headers.get(k) is not None}}
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}


def report_dns_outcomes(rows):
    """Emit compact endpoint-level evidence without URLs, IPs or raw errors."""
    counts = {}
    for row in rows:
        if row.get("type") not in (1, 28, 65):
            continue
        endpoint = row.get("endpoint", "target")
        if "http_status" in row:
            reason = "http_" + str(row["http_status"])
        elif "error" in row:
            reason = "transport_or_parse_error"
        else:
            reason = row.get("outcome", "unknown")
            if reason == "dns_error" and "rcode_low4" in row:
                reason += "_" + str(row["rcode_low4"])
        bucket = counts.setdefault(endpoint, {})
        bucket[reason] = bucket.get(reason, 0) + 1
    print("DoH outcome counts: " + json.dumps(counts, sort_keys=True), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", choices=("GET", "POST"), default="POST")
    parser.add_argument("--baseline-url", help="Optional second DoH endpoint for interleaved comparison (no device DNS changes)")
    parser.add_argument("--hosts", default=",".join(HOSTS), help="Comma-separated domains to probe; default is the six baseline sites")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=8)
    parser.add_argument("--doh-connect", action="store_true", help="Also test TLS/TTFB using one returned address per family")
    parser.add_argument("--dns-only", action="store_true", help="Skip unrelated website TLS/TTFB probes when measuring DNS only")
    args = parser.parse_args()
    if (not args.url.startswith("https://") or
            (args.baseline_url is not None and not args.baseline_url.startswith("https://")) or
            args.rounds < 1 or args.timeout <= 0):
        parser.error("HTTPS URL, positive rounds and timeout required")
    hosts = [host.strip().lower().rstrip(".") for host in args.hosts.split(",")]
    if not hosts or any(not host or len(host) > 253 or any(
            not label or len(label) > 63 or not all(ch.isascii() and (ch.isalnum() or ch == "-") for ch in label)
            for label in host.split(".")) for host in hosts):
        parser.error("--hosts requires comma-separated DNS hostnames")
    rows = []
    endpoints = (("target", args.url), ("baseline", args.baseline_url)) if args.baseline_url else (("target", args.url),)
    for host in hosts:
        addresses = {}
        for kind in (1, 28, 65):
            for i in range(args.rounds):
                # Rotate first endpoint to avoid always favoring the same cache/warm-up order.
                ordered_endpoints = endpoints if i % 2 == 0 else endpoints[::-1]
                for endpoint, endpoint_url in ordered_endpoints:
                    sample = measure(dns_probe, endpoint_url, host, kind, args.timeout, args.method)
                    row = {"host": host, "type": kind, "round": i+1, **sample}
                    if args.baseline_url:
                        row["endpoint"] = endpoint
                    rows.append(row)
                    if sample.get("addresses"):
                        addresses.setdefault((endpoint, kind), sample["addresses"][0])
        if args.doh_connect and not args.dns_only:
            for (endpoint, kind), address in addresses.items():
                row = {"host": host, "type": "doh_https", "family": kind, "address": address,
                       **measure(https_probe, host, args.timeout, address)}
                if args.baseline_url:
                    row["endpoint"] = endpoint
                rows.append(row)
        if not args.dns_only:
            rows.append({"host": host, "type": "system_https", **measure(https_probe, host, args.timeout)})
    report_dns_outcomes(rows)
    print(json.dumps({"method": args.method, "note": "First query is not guaranteed cold; X-Cache identifies observed hits. DNS latency alone is not proof of DNS success: inspect outcome (including nodata for NOERROR with no answer), rcode_low4 and truncated, and treat missing cache/route headers as unknown rather than misses. Optional baseline queries are interleaved, not identical cache or network conditions, and may differ in ECS/ECH policy. HTTPS uses system DNS, not necessarily tested DoH. Optional doh_https connects to an address returned by each tested endpoint with original hostname/SNI and certificate verification; no ECH verification.", "samples": rows}, indent=2))


if __name__ == "__main__":
    main()
