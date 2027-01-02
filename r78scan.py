#!/usr/bin/env python3
"""R78 GitHub-runner port-major scanner for non-standard proxy/relay ports in operator /24s.
Env: R78_CIDR, R78_PORTS ('tierA'|'all'|<comma list>), R78_TIMEOUT, R78_CONC, R78_TAG.
Writes hits to r78/<tag>.jsonl, completed ports to r78/<tag>.state; commits/pushes periodically.
"""
import socket, sys, json, time, ipaddress, os, subprocess, threading
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
HTTP_REQ = ("GET http://57.181.38.181/ HTTP/1.1\r\nHost: weexnsk.com\r\nUser-Agent: " + UA +
            "\r\nAccept: */*\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n").encode()
TIER_A = [1080,1081,1082,1083,1084,1085,1086,1087,1088,1089,1090,
          7890,7891,7892,10808,10809,10810,10811,10812,10813,10814,10815,10816,10817,10818,10819,
          10800,10080,10086,10087,18080,18081,28080,8080,8081,8082,8083,8088,
          8888,8889,888,8899,8118,8123,3128,3129,4145,4153,4444,5555,6588,1888,
          20170,20171,20172,20443,9091,9000,9001,9050,9090,8000,8001,8008,8010,8089]
TIER_B = list(range(8000, 8091)) + list(range(9000, 9091))
ALL = []
for p in TIER_A + TIER_B:
    if p not in ALL:
        ALL.append(p)
SOCKS_PORTS = set([1080,1081,1082,1083,1084,1085,1086,1087,1088,1089,1090,7890,7891,7892,
                   10808,10809,10810,10811,10812,10813,10814,10815,10816,10817,10818,10819,
                   4145,5555,20170,20171,20172,9050,10800,10080])


def probe_http(ip, port, timeout):
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except Exception:
        return None
    s.settimeout(timeout); out = b""
    try:
        s.sendall(HTTP_REQ)
        while len(out) < 512:
            b = s.recv(512)
            if not b: break
            out += b
            if b"\r\n\r\n" in out: break
    except Exception:
        pass
    finally:
        try: s.close()
        except Exception: pass
    if out:
        first = out.split(b"\r\n", 1)[0][:140].decode("latin1", "replace")
        return {"ip": ip, "port": port, "proto": "http", "banner": first, "dt": round(time.time() - t0, 2),
                "raw": out[:200].decode("latin1", "replace")}
    return None


def probe_socks(ip, port, timeout):
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except Exception:
        return None
    s.settimeout(timeout); out = b""
    try:
        s.sendall(b"\x05\x01\x00"); out = s.recv(4)
    except Exception:
        pass
    finally:
        try: s.close()
        except Exception: pass
    if out:
        return {"ip": ip, "port": port, "proto": "socks5", "banner": out.hex(), "dt": round(time.time() - t0, 2)}
    return None


def scan_ip_port(ip, port, timeout):
    r = probe_http(ip, port, timeout)
    if r: return [r]
    if port in SOCKS_PORTS:
        s = probe_socks(ip, port, max(1.0, timeout * 0.8))
        if s: return [s]
    return []


def sh(cmd, cwd=None):
    p = subprocess.run(cmd, shell=True, cwd=cwd, capture_output=True, text=True, timeout=120)
    return p.returncode, (p.stdout + p.stderr)[-300:].replace("\n", " ")


def commit_push(tag, files, cwd):
    g = "git -c user.email=ci@example.com -c user.name=ci -c core.editor=true"
    for attempt in range(4):
        try:
            sh(g + " add " + " ".join(files), cwd)
            sh(g + " commit -m 'r78 %s' --quiet" % tag, cwd)
            sh(g + " fetch --quiet origin main", cwd)
            sh(g + " rebase --quiet FETCH_HEAD", cwd)
            rc, o = sh(g + " push --quiet origin HEAD:main", cwd)
        except Exception:
            rc = 1
        if rc == 0:
            return True
        time.sleep(4)
    return False


def main():
    cidr = os.environ.get("R78_CIDR", "").strip()
    pspec = os.environ.get("R78_PORTS", "tierA").strip()
    timeout = float(os.environ.get("R78_TIMEOUT", "1.2"))
    conc = int(os.environ.get("R78_CONC", "6"))
    tag = os.environ.get("R78_TAG", "r78")
    if pspec == "tierA": ports = TIER_A
    elif pspec == "all": ports = ALL
    else: ports = [int(x) for x in pspec.split(",") if x.strip()]
    if not cidr or not ports:
        print("usage: R78_CIDR=.. R78_PORTS=tierA|all|list R78_TAG=.."); return 1
    os.makedirs("r78", exist_ok=True)
    hitsf = "r78/%s.jsonl" % tag
    statef = "r78/%s.state" % tag
    done = set()
    if os.path.exists(statef):
        for line in open(statef):
            parts = line.strip().split()
            if len(parts) == 2 and parts[0] == cidr:
                done.add(int(parts[1]))
    ips = [str(x) for x in ipaddress.ip_network(cidr, strict=False).hosts()]
    todo = [p for p in ports if p not in done]
    print("R78SCAN %s tag=%s ports=%d todo=%d ips=%d conc=%s timeout=%s egress=%s" % (cidr, tag, len(ports), len(todo), len(ips), conc, timeout, os.environ.get("R78_EGRESS", "")), flush=True)
    t0 = time.time(); hits = 0
    with open(hitsf, "a") as fo, open(statef, "a") as fs, ThreadPoolExecutor(conc) as ex:
        for pi, port in enumerate(todo):
            futs = {ex.submit(scan_ip_port, ip, port, timeout): ip for ip in ips}
            ph = 0
            for f in as_completed(futs):
                try: res = f.result()
                except Exception: res = []
                if res:
                    for h in res:
                        h["cidr"] = cidr; h["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        fo.write(json.dumps(h, ensure_ascii=False) + "\n"); fo.flush(); hits += 1; ph += 1
                        print("HIT", json.dumps(h, ensure_ascii=False)[:400], flush=True)
            fs.write("%s %d\n" % (cidr, port)); fs.flush()
            if ph:
                commit_push(tag, [hitsf, statef], ".")
            elif pi % 5 == 4 or pi == len(todo) - 1:
                commit_push(tag, [statef], ".")
            if pi % 5 == 0:
                print("PORTDONE %s port=%d (%d/%d) elapsed=%.0fs hits=%d" % (cidr, port, pi + 1, len(todo), time.time() - t0, hits), flush=True)
    commit_push(tag, [hitsf, statef], ".")
    print("DONE78 %s ports=%d hits=%d elapsed=%.0fs" % (cidr, len(todo), hits, time.time() - t0), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
