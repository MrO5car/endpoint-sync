#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Low-noise TCP state watch + on-open HTTP fingerprint for an origin host.
Runs on a CI runner; classifies open/refused/timeout per port every ~interval s,
fingerprints open ports, commits a compact status file to the repo every few rounds
(and immediately on state change), and runs a small read-only admin-route probe set
the first time a non-80 watch port becomes open.
Env: IN_HOST IN_PORTS IN_INTERVAL IN_DURATION IN_EXTRA IN_TAG IN_HTTP_HOST IN_REPO GH_TOKEN IN_CKPT_ROUNDS
"""
import base64, errno, hashlib, json, os, re, random, socket, ssl, sys, time, urllib.parse, urllib.request, urllib.error, datetime

HOST = os.environ.get("IN_HOST", "example.com")
PORTS = [int(x) for x in os.environ.get("IN_PORTS", "80,443").split(",") if x.strip()]
INTERVAL = float(os.environ.get("IN_INTERVAL", "150"))
DURATION = float(os.environ.get("IN_DURATION", "1800"))
EXTRA = [int(x) for x in os.environ.get("IN_EXTRA", "").split(",") if x.strip()]
TAG = os.environ.get("IN_TAG", "run")
HTTP_HOST = os.environ.get("IN_HTTP_HOST", HOST)
REPO = os.environ.get("IN_REPO", "")
GH_TOKEN = os.environ.get("GH_TOKEN", "")
CKPT_ROUNDS = int(os.environ.get("IN_CKPT_ROUNDS", "4"))
BRANCH = os.environ.get("IN_BRANCH", "main")
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
LOGF = "watch_%s.jsonl" % TAG


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def P(*a):
    print("%s" % now_iso(), *a, flush=True)


def jline(rec):
    with open(LOGF, "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def classify(port, t_first=3.0, t_retry=2.0):
    """Return (state, rtt, errno). state: open|refused|timeout|error"""
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(t_first)
    try:
        e = s.connect_ex((HOST, port))
        dt = round(time.time() - t0, 3)
        if e == 0:
            return "open", dt, 0
        if e in (errno.ECONNREFUSED, 61, 111):
            return "refused", dt, e
    except Exception as ex:
        dt = round(time.time() - t0, 3)
        e = getattr(ex, "errno", None) or -1
    finally:
        try:
            s.close()
        except Exception:
            pass
    # non-refused, non-open: one short retry to separate transient from dropped
    t1 = time.time()
    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.settimeout(t_retry)
    try:
        e2 = s2.connect_ex((HOST, port))
        dt2 = round(time.time() - t1, 3)
        if e2 == 0:
            return "open", round(dt + dt2, 3), 0
        if e2 in (errno.ECONNREFUSED, 61, 111):
            return "refused", round(dt + dt2, 3), e2
        return "timeout", round(dt + dt2, 3), e2
    except Exception as ex:
        return "timeout", round(dt + round(time.time() - t1, 3), 3), (getattr(ex, "errno", None) or -1)
    finally:
        try:
            s2.close()
        except Exception:
            pass


def _read_http(s, limit=131072, timeout=6.0):
    s.settimeout(timeout)
    buf = b""
    while len(buf) < limit:
        try:
            c = s.recv(65536)
        except socket.timeout:
            break
        except Exception:
            break
        if not c:
            break
        buf += c
    return buf


def http_probe(port, path, method="GET", form=None, tls=False, timeout=6.0):
    out = {"port": port, "method": method, "path": path}
    t0 = time.time()
    s = None
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=HTTP_HOST)
            try:
                out["tls_cert_sha256"] = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()[:32]
            except Exception:
                pass
        body = b""
        hdrs = ("Host: %s\r\nUser-Agent: %s\r\nAccept: text/html,application/json;q=0.9,*/*;q=0.8\r\n"
                "Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\nConnection: close\r\n" % (HTTP_HOST, UA))
        if method == "POST":
            form = form or ""
            body = ("p=" + urllib.parse.quote(form, safe="")).encode()
            hdrs += ("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n"
                     "Origin: https://%s\r\nReferer: https://%s/\r\n" % (len(body), HTTP_HOST, HTTP_HOST))
        req = ("%s %s HTTP/1.1\r\n%s\r\n" % (method, path, hdrs)).encode() + body
        s.sendall(req)
        raw = _read_http(s, timeout=timeout)
        out["elapsed"] = round(time.time() - t0, 2)
        if not raw:
            out["error"] = "empty"
            return out
        head, sep, b = raw.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        out["status_line"] = lines[0].decode("latin1", "replace")
        out["headers"] = [l.decode("latin1", "replace")[:200] for l in lines[1:12]]
        out["body_len"] = len(b)
        out["body_md5"] = hashlib.md5(b).hexdigest()
        m = re.search(rb"<title[^>]*>(.*?)</title>", b, re.I | re.S)
        out["title"] = m.group(1).decode("utf-8", "replace")[:100] if m else None
        out["body_head"] = b[:300].decode("utf-8", "replace").replace("\n", " ").replace("\r", " ")
        if len(b) > 300:
            out["body_len_raw"] = len(raw)
    except Exception as ex:
        out["elapsed"] = round(time.time() - t0, 2)
        out["error"] = repr(ex)[:200]
    finally:
        try:
            s.close()
        except Exception:
            pass
    return out


def banner_probe(port, timeout=4.0):
    """Passive banner read (no data sent) for non-HTTP open ports."""
    out = {"port": port}
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            b = s.recv(256)
        except Exception:
            b = b""
        s.close()
        out["banner_len"] = len(b)
        out["banner_ascii"] = b.decode("latin1", "replace")[:160]
        out["banner_hex"] = b[:64].hex()
    except Exception as ex:
        out["error"] = repr(ex)[:160]
    return out


ADMIN_ROUTES = [
    ("GET", "/admin/token_info?p=%7B%22sid%22%3A%22k%22%2C%22uid%22%3A0%2C%22data%22%3A%7B%7D%7D", None),
    ("GET", "/admin/auth_router", None),
    ("POST", "/admin/explode_list", '{"sid":"k","uid":0,"data":{}}'),
    ("POST", "/admin/uauth2_list", '{"sid":"k","uid":0,"data":{"page":1,"limit":10}}'),
    ("POST", "/admin/rulelist", '{"sid":"k","uid":0,"data":{}}'),
    ("POST", "/admin/rulehandler", '{"sid":"k","uid":0,"data":{}}'),
]


def admin_probe(port, tls=False):
    """Read-only, <=8 requests, only invoked when a non-80 watch port is open."""
    res = []
    for method, path, form in ADMIN_ROUTES:
        res.append(http_probe(port, path, method=method, form=form, tls=tls, timeout=6.0))
        time.sleep(0.4)
    return res


def gh_api(method, path, data=None):
    if not (REPO and GH_TOKEN):
        return None, {}
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=json.dumps(data).encode() if data is not None else None,
        method=method,
        headers={"Authorization": "Bearer " + GH_TOKEN,
                 "Accept": "application/vnd.github+json",
                 "Content-Type": "application/json",
                 "User-Agent": "curl/8.5.0"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            b = r.read()
            return r.status, (json.loads(b) if b.strip() else {})
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"err": repr(e)[:120]}


def gh_put(path, text, message):
    if not (REPO and GH_TOKEN):
        return False
    for attempt in range(2):
        st, cur = gh_api("GET", "/repos/%s/contents/%s?ref=%s" % (REPO, path, BRANCH))
        sha = cur.get("sha") if st == 200 else None
        body = {"message": message, "content": base64.b64encode(text.encode()).decode(), "branch": BRANCH}
        if sha:
            body["sha"] = sha
        st, r = gh_api("PUT", "/repos/%s/contents/%s" % (REPO, path), body)
        if st in (200, 201):
            return True
        time.sleep(1.5)
    P("GH_PUT_FAIL", path, st, str(r)[:120])
    return False


def egress_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            return urllib.request.urlopen(url, timeout=6).read().decode("utf-8", "replace").strip()[:64]
        except Exception:
            pass
    return ""


def main():
    t_start = time.time()
    t_end = t_start + DURATION
    egress = egress_ip()
    P("START tag=%s host=%s ports=%s interval=%s duration=%s egress=%s" %
      (TAG, HOST, PORTS, INTERVAL, DURATION, egress))

    # one-time extra-port survey (e.g. debug/pprof candidates)
    extra_res = []
    if EXTRA:
        for port in EXTRA:
            st, rtt, err = classify(port, 2.5, 1.5)
            extra_res.append({"port": port, "state": st, "rtt": rtt, "errno": err})
        P("EXTRA_SURVEY", json.dumps(extra_res))
        jline({"ts": now_iso(), "type": "extra_survey", "egress": egress, "results": extra_res})

    prev = {}
    baseline = None
    events = []
    round_no = 0
    last_ckpt_round = -999
    last_ckpt_ts = 0.0
    admin_done = set()
    first_fp = None

    while time.time() < t_end:
        rnd_t0 = time.time()
        round_no += 1
        ts = now_iso()
        states = {}
        for port in PORTS:
            st, rtt, err = classify(port)
            states[port] = {"state": st, "rtt": rtt, "errno": err}
        if baseline is None:
            baseline = {str(k): v["state"] for k, v in states.items()}
            P("BASELINE", json.dumps(baseline))

        # fingerprints for open ports
        fps = []
        for port in PORTS:
            if states[port]["state"] != "open":
                continue
            tls = (port == 443)
            f = http_probe(port, "/", "GET", tls=tls, timeout=6.0)
            f["kind"] = "get_root"
            fps.append(f)
            f2 = http_probe(port, "/admin/token_info?p=%7B%22sid%22%3A%22k%22%7D", "POST", form="",
                            tls=tls, timeout=6.0)
            f2["kind"] = "post_token_info"
            fps.append(f2)
            if first_fp is None and port == 80:
                first_fp = {k: v for k, v in f.items() if k not in ("headers",)}
            # non-80 open port handling: banner + admin route probe once per run per port
            if port != 80:
                if port == 3306:
                    b = banner_probe(port)
                    b["kind"] = "banner"
                    fps.append(b)
                if port not in admin_done:
                    admin_done.add(port)
                    ap = admin_probe(port, tls=tls)
                    alert = {"ts": ts, "tag": TAG, "port": port, "state": states[port],
                             "egress": egress, "fingerprints": fps, "admin_probe": ap}
                    jline({"ts": ts, "type": "alert", "port": port, "states": states, "admin_probe": ap})
                    gh_put("status/alert-%s.json" % TAG, json.dumps(alert, ensure_ascii=False, indent=1),
                           "watch alert %s port %s" % (TAG, port))
                    P("ALERT port=%d admin_probe=%d" % (port, len(ap)))

        # events: state changes vs previous round (and vs baseline for non-80)
        if prev:
            for port in PORTS:
                if port == 80:
                    continue
                if states[port]["state"] != prev[port]["state"]:
                    ev = {"ts": ts, "round": round_no, "port": port,
                          "from": prev[port]["state"], "to": states[port]["state"],
                          "baseline": baseline.get(str(port)), "rtt": states[port]["rtt"]}
                    events.append(ev)
                    P("EVENT", json.dumps(ev))
        prev = states

        rec = {"ts": ts, "type": "round", "round": round_no, "tag": TAG, "egress": egress,
               "states": states, "fingerprint_summary": [
                   {"port": f["port"], "kind": f.get("kind"), "status_line": f.get("status_line"),
                    "body_len": f.get("body_len"), "body_md5": f.get("body_md5"),
                    "title": f.get("title"), "error": f.get("error")} for f in fps],
               "events": events[-5:]}
        jline(rec)

        # commit status periodically or immediately on event
        ev_now = any(e["ts"] == ts for e in events)
        if round_no - last_ckpt_round >= CKPT_ROUNDS or ev_now or (time.time() - last_ckpt_ts) >= 900:
            status = {"ts": ts, "tag": TAG, "round": round_no, "egress": egress,
                      "started": datetime.datetime.fromtimestamp(t_start, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "baseline": baseline,
                      "states": {str(k): v["state"] for k, v in states.items()},
                      "rtt": {str(k): v["rtt"] for k, v in states.items()},
                      "fingerprints": [{"port": f["port"], "kind": f.get("kind"),
                                        "status_line": f.get("status_line"), "body_len": f.get("body_len"),
                                        "body_md5": f.get("body_md5"), "title": f.get("title"),
                                        "error": f.get("error")} for f in fps],
                      "extra_survey": extra_res,
                      "events": events[-25:],
                      "first_80_fp": first_fp}
            ok = gh_put("status/latest.json", json.dumps(status, ensure_ascii=False, indent=1),
                        "watch status %s r%d" % (TAG, round_no))
            last_ckpt_round = round_no
            last_ckpt_ts = time.time()
            P("CKPT round=%d committed=%s states=%s" %
              (round_no, ok, {k: v["state"] for k, v in states.items()}))

        # schedule next round
        sleep_s = INTERVAL + random.uniform(-12, 12)
        nxt = rnd_t0 + sleep_s
        while True:
            rem = nxt - time.time()
            if rem <= 0 or time.time() >= t_end:
                break
            time.sleep(min(rem, 5.0))

    # final summary
    final = {"ts": now_iso(), "tag": TAG, "rounds": round_no, "egress": egress,
             "baseline": baseline, "events": events, "extra_survey": extra_res,
             "elapsed": round(time.time() - t_start, 1)}
    with open("watch_%s_final.json" % TAG, "w") as f:
        json.dump(final, f, ensure_ascii=False, indent=1)
    jline({"ts": now_iso(), "type": "final", **final})
    P("END", json.dumps(final)[:800], flush=True)


if __name__ == "__main__":
    main()
