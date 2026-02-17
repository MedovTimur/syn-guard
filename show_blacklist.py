import argparse
import json
import subprocess
import sys
import time
from datetime import datetime


def run_cmd(cmd: list[str]) -> str:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\n{p.stderr.strip()}")
    return p.stdout


def parse_hex_bytes(x) -> bytes:
    """
    bpftool -j map dump can return key/value in a few shapes:
      - "c0 a8 64 01"
      - ["c0","a8","64","01"]
      - {"data":[...]} or nested
    """
    if x is None:
        return b""

    if isinstance(x, bytes):
        return x

    if isinstance(x, str):
        s = x.replace(":", " ").strip()
        if not s:
            return b""
        parts = s.split()
        return bytes(int(p, 16) for p in parts)

    if isinstance(x, list):
        # list of hex strings or ints
        if len(x) == 0:
            return b""
        if isinstance(x[0], int):
            return bytes(x)
        return bytes(int(p, 16) for p in x)

    if isinstance(x, dict):
        # common bpftool json shape: {"data":[...]}
        if "data" in x:
            return parse_hex_bytes(x["data"])
        # fallback: try first value that looks like bytes
        for v in x.values():
            try:
                b = parse_hex_bytes(v)
                if b:
                    return b
            except Exception:
                pass
        return b""

    raise TypeError(f"Unsupported key/value type: {type(x)}")


def bytes_to_ipv4(b: bytes) -> str:
    if len(b) < 4:
        return "?.?.?.?"
    return ".".join(str(v) for v in b[:4])


def dump_blacklist(map_name: str, netns: str | None) -> set[str]:
    base = ["bpftool", "-j", "map", "dump", "name", map_name]
    cmd = (["ip", "netns", "exec", netns] + base) if netns else base
    out = run_cmd(cmd)
    data = json.loads(out)

    ips: set[str] = set()
    # data is usually a list of entries
    if isinstance(data, list):
        for entry in data:
            key_raw = entry.get("key")
            key_bytes = parse_hex_bytes(key_raw)
            ips.add(bytes_to_ipv4(key_bytes))
    else:
        # unexpected format
        raise RuntimeError(f"Unexpected bpftool JSON format: {type(data)}")

    # filter garbage placeholder
    ips.discard("?.?.?.?")
    return ips


def main():
    ap = argparse.ArgumentParser(description="Show BLACKLIST eBPF map (src IPv4 keys) via bpftool.")
    ap.add_argument("--netns", help="network namespace name (e.g. nsB). If omitted, use current netns.")
    ap.add_argument("--map", default="BLACKLIST", help="bpftool map name (default: BLACKLIST)")
    ap.add_argument("--interval", type=float, default=2.0, help="poll interval seconds (default: 2.0)")
    ap.add_argument("--once", action="store_true", help="print once and exit")
    ap.add_argument("--diff", action="store_true", help="print only newly added IPs since previous poll")
    args = ap.parse_args()

    prev: set[str] = set()

    while True:
        try:
            ips = dump_blacklist(args.map, args.netns)
        except Exception as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)

        now = datetime.now().strftime("%H:%M:%S")
        if args.diff:
            new = sorted(ips - prev, key=lambda s: tuple(int(x) for x in s.split(".")))
            if new:
                print(f"[{now}] NEW blacklisted ({len(new)}):")
                for ip in new:
                    print(f"  {ip}")
            #else:
                #print(f"[{now}] NEW blacklisted: 0")
        else:
            all_ips = sorted(ips, key=lambda s: tuple(int(x) for x in s.split(".")))
            print(f"[{now}] BLACKLIST size={len(all_ips)}")
            for ip in all_ips:
                print(ip)

        prev = ips

        if args.once:
            return
        time.sleep(max(0.1, args.interval))


if __name__ == "__main__":
    main()
