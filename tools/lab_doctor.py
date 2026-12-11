#!/usr/bin/env python3
"""
lab_doctor.py - connectivity checker for the CyberShield lab (no dependencies, Python 3.8+)

It only (a) opens a tiny HTTP listener you ask for and (b) sends plain HTTP GET requests to
URLs YOU give it. It does not scan networks or probe anything else.

Commands
  python lab_doctor.py ips   [--toward HOST]
  python lab_doctor.py listen PORT
  python lab_doctor.py check URL [URL ...]
  python lab_doctor.py diagnose --engine http://MAIN_IP:8000 [--targets http://PC2:9001,http://PC3:9001]

Typical use for the 4-5 PC demo
  On each target PC:   python lab_doctor.py listen 9001      (stop your target app first)
  On attacker PC:      python lab_doctor.py check http://<TARGET_IP>:9001
  If that fails, it is the network/firewall/IP, not your app code.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import sys
import time
import urllib.error
import urllib.request

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def route_ip(toward_host: str = "8.8.8.8", port: int = 80) -> str:
    """Local IP the OS would use to reach `toward_host` (UDP connect sends no packets)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((toward_host, port))
        return s.getsockname()[0]
    finally:
        s.close()


def classify_ip(ip: str) -> str:
    if ip.startswith("127."):
        return "LOOPBACK - other PCs cannot reach this"
    if ip.startswith("169.254."):
        return "link-local (no DHCP lease) - wrong adapter"
    if ip.startswith("192.168.56.") or ip.startswith("192.168.99."):
        return "looks like a VirtualBox/Docker host-only adapter - probably not your Wi-Fi"
    if ip.startswith("172.") and 16 <= int(ip.split(".")[1]) <= 31:
        return "172.16-31.x: could be WSL/Hyper-V/Docker or a real LAN - verify with ipconfig"
    if ip.startswith(("10.", "192.168.")):
        return "private LAN address (good candidate)"
    return "unusual address - verify with ipconfig"


def cmd_ips(a):
    print(f"Host name: {socket.gethostname()}")
    seen = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            seen.add(info[4][0])
    except Exception:
        pass
    for ip in sorted(seen):
        print(f"  candidate  {ip:16} {classify_ip(ip)}")
    toward = a.toward or "8.8.8.8"
    try:
        ip = route_ip(toward)
        print(f"\nIP this PC uses to reach {toward}: {ip}   ({classify_ip(ip)})")
        print("-> This is the address your apps should ADVERTISE. If it is wrong, pass --advertise-ip.")
    except Exception as e:
        print(f"\nCould not determine route toward {toward}: {e}")
    print("\nAlso run `ipconfig` and pick the adapter that has the default gateway of your Wi-Fi/LAN.")


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "lab_doctor": True,
            "host": socket.gethostname(),
            "you_are": self.client_address[0],
            "path": self.path,
            "time": time.time(),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(f"[{time.strftime('%H:%M:%S')}] request from {self.client_address[0]} {self.path}")

    def log_message(self, *a):
        pass


def cmd_listen(a):
    srv = ThreadingHTTPServer(("0.0.0.0", a.port), Echo)
    ips = [route_ip()]
    print(f"Listening on 0.0.0.0:{a.port}. From ANOTHER PC run:")
    for ip in ips:
        print(f"   python lab_doctor.py check http://{ip}:{a.port}")
    print("Waiting for requests (Ctrl+C to stop). If nothing arrives, a firewall or the network is blocking inbound traffic.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def http_get(url: str, timeout: float = 3.0):
    t0 = time.time()
    try:
        with _DIRECT_OPENER.open(urllib.request.Request(url), timeout=timeout) as r:
            return {
                "ok": True,
                "status": r.status,
                "body": r.read(4000).decode("utf-8", "replace"),
                "ms": int((time.time() - t0) * 1000),
            }
    except urllib.error.HTTPError as e:
        return {
            "ok": True,
            "status": e.code,
            "body": e.read(500).decode("utf-8", "replace"),
            "ms": int((time.time() - t0) * 1000),
        }
    except Exception as e:
        reason = getattr(e, "reason", e)
        return {
            "ok": False,
            "error": f"{type(reason).__name__}: {reason}",
            "ms": int((time.time() - t0) * 1000),
        }


def hint_for(url: str, err: str) -> str:
    host = url.split("//", 1)[-1].split("/", 1)[0].split(":")[0]
    e = err.lower()
    if host in ("127.0.0.1", "localhost"):
        return (
            "You used localhost/127.0.0.1. That only works when the app runs on THIS PC. "
            "For another PC use its LAN IP."
        )
    if "refused" in e or "10061" in e:
        return (
            "Connection refused: the PC is reachable but nothing listens on that port, or the app is bound "
            "to 127.0.0.1 only. Start the app with host 0.0.0.0 and check `netstat -ano | findstr :PORT`."
        )
    if "timed out" in e or "timeout" in e:
        return (
            "Timed out: usually Windows Firewall inbound rule missing on the TARGET PC, network profile set to "
            "Public, Wi-Fi client isolation, or the IP is wrong/unreachable (different subnet or VPN)."
        )
    if "name or service" in e or "getaddrinfo" in e or "11001" in e:
        return "Name not found: use the IP address instead of a hostname."
    if "unreachable" in e or "10051" in e:
        return "Network unreachable: the PCs are on different networks/VLANs or a VPN is capturing traffic."
    return "Check the IP, port, firewall and that both PCs are on the same Wi-Fi/LAN."


def cmd_check(a):
    bad = 0
    for url in a.urls:
        r = http_get(url)
        if r["ok"]:
            print(f"OK    {url}  HTTP {r['status']}  {r['ms']} ms  {r['body'][:120].strip()!r}")
        else:
            bad += 1
            print(f"FAIL  {url}  {r['error']}  ({r['ms']} ms)\n      hint: {hint_for(url, r['error'])}")
    sys.exit(1 if bad else 0)


def cmd_diagnose(a):
    eng = a.engine.rstrip("/")
    print("== Main engine ==")
    host = eng.split("//", 1)[-1].split("/", 1)[0].split(":")[0]
    try:
        print(f"This PC would reach {host} from IP {route_ip(host)}")
    except Exception as e:
        print(f"Cannot compute route to {host}: {e}")
    for path in ("/health", "/sim/ping", "/sim/state"):
        r = http_get(eng + path)
        if r["ok"]:
            print(f"OK    {path}  HTTP {r['status']}  {r['ms']} ms")
        else:
            print(f"FAIL  {path}  {r['error']}\n      hint: {hint_for(eng, r['error'])}")
    targets = [t.strip() for t in (a.targets or "").split(",") if t.strip()]
    roster = http_get(eng + "/sim/lab/roster")
    if roster["ok"] and roster["status"] == 200:
        try:
            for item in json.loads(roster["body"]):
                if item.get("url") and item["url"] not in targets:
                    targets.append(item["url"])
            print(f"Roster from engine lists {len(targets)} endpoint URL(s).")
        except Exception:
            pass
    else:
        print("(engine has no /sim/lab/roster yet - pass --targets manually)")
    print("\n== Endpoints (as seen from THIS PC) ==")
    for t in targets:
        r = http_get(t.rstrip("/") + "/status")
        if not r["ok"]:
            print(f"FAIL  {t}  {r['error']}\n      hint: {hint_for(t, r['error'])}")
            continue
        try:
            js = json.loads(r["body"])
            hs = js.get("sim_demo_victim") is True
            print(
                f"OK    {t}  id={js.get('device_id')} mode={js.get('mode')} "
                f"engine_connected={js.get('engine_connected')} "
                f"handshake={'yes' if hs else 'NO (not a lab endpoint app)'} {r['ms']} ms"
            )
            if hs and not js.get("engine_connected"):
                print(
                    "      note: this endpoint says it cannot reach the engine -> its --engine URL is wrong "
                    "or the main PC firewall blocks port 8000."
                )
        except Exception:
            print(f"WARN  {t}  HTTP {r['status']} but not the expected JSON: {r['body'][:80]!r}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("ips")
    s.add_argument("--toward")
    s.set_defaults(f=cmd_ips)

    s = sub.add_parser("listen")
    s.add_argument("port", type=int)
    s.set_defaults(f=cmd_listen)

    s = sub.add_parser("check")
    s.add_argument("urls", nargs="+")
    s.set_defaults(f=cmd_check)

    s = sub.add_parser("diagnose")
    s.add_argument("--engine", required=True)
    s.add_argument("--targets")
    s.set_defaults(f=cmd_diagnose)

    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
