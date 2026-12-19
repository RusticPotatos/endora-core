"""The house watch (files/watch.py): what it says, and when, as the checks come and go.

Run: python3 -I roles/endora_watch/tests/test_watch.py
"""
import contextlib
import gc
import http.client
import http.server
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import warnings
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "files"))
import watch  # noqa: E402

GRACE = 600
T0 = 1_700_000_000


def config(**overrides):
    base = {
        "alert_url": "https://ntfy.example.com/house",
        "grace_minutes": 10,
        "checks": [
            {"name": "NAS", "tcp": "192.0.2.10:22"},
            {"name": "Pi-hole", "dns": {"server": "192.0.2.2", "name": "nas.example.test",
                                        "expect": "192.0.2.10"}},
        ],
    }
    base.update(overrides)
    return base


class TheSettings(unittest.TestCase):
    def test_good_settings_load(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(config(), handle)
        try:
            loaded = watch.load_config(handle.name)
        finally:
            os.unlink(handle.name)
        self.assertEqual([c["name"] for c in loaded["checks"]], ["NAS", "Pi-hole"])

    def refused(self, settings):
        with self.assertRaises(ValueError):
            watch.check_config(settings)

    def test_no_alert_address_is_refused(self):
        self.refused(config(alert_url=""))

    def test_an_alert_address_in_the_clear_is_refused(self):
        self.refused(config(alert_url="http://ntfy.example.com/house"))

    def test_no_checks_is_refused(self):
        self.refused(config(checks=[]))

    def test_two_checks_of_one_name_are_refused(self):
        self.refused(config(checks=[{"name": "NAS", "tcp": "192.0.2.10:22"},
                                    {"name": "NAS", "tcp": "192.0.2.10:80"}]))

    def test_a_check_of_no_kind_is_refused(self):
        self.refused(config(checks=[{"name": "NAS"}]))

    def test_a_check_of_two_kinds_is_refused(self):
        self.refused(config(checks=[{"name": "NAS", "tcp": "192.0.2.10:22",
                                     "dns": {"server": "192.0.2.2", "name": "a", "expect": "b"}}]))

    def test_a_tcp_check_without_a_port_is_refused(self):
        self.refused(config(checks=[{"name": "NAS", "tcp": "192.0.2.10"}]))


class WhenItSpeaks(unittest.TestCase):
    """advance() turns a minute's results into what changed, after the grace."""

    def step(self, state, now, **results):
        return watch.advance(state, {k: (v, "refused") for k, v in results.items()}, now, GRACE)

    def test_all_well_is_silent(self):
        state, down, back = self.step({}, T0, NAS=True)
        self.assertEqual((down, back), ([], []))

    def test_a_short_outage_is_silent(self):
        # The NAS's nightly reboot takes a few minutes: no word of it.
        state, down, back = self.step({}, T0, NAS=False)
        state, down, back = self.step(state, T0 + 300, NAS=False)
        self.assertEqual(down, [])
        state, down, back = self.step(state, T0 + 360, NAS=True)
        self.assertEqual((down, back), ([], []))

    def test_an_outage_past_the_grace_is_said_once(self):
        state, down, _ = self.step({}, T0, NAS=False)
        state, down, _ = self.step(state, T0 + GRACE, NAS=False)
        self.assertEqual([d["name"] for d in down], ["NAS"])
        self.assertEqual(down[0]["since"], T0)
        self.assertEqual(down[0]["detail"], "refused")
        state, down, _ = self.step(state, T0 + GRACE + 60, NAS=False)
        self.assertEqual(down, [])

    def test_its_return_is_said_once(self):
        state, _, _ = self.step({}, T0, NAS=False)
        state, _, _ = self.step(state, T0 + GRACE, NAS=False)
        state, down, back = self.step(state, T0 + GRACE + 120, NAS=True)
        self.assertEqual(down, [])
        self.assertEqual([b["name"] for b in back], ["NAS"])
        self.assertEqual(back[0]["since"], T0)
        state, down, back = self.step(state, T0 + GRACE + 180, NAS=True)
        self.assertEqual((down, back), ([], []))

    def test_a_check_no_longer_listed_is_forgotten(self):
        state, _, _ = self.step({}, T0, NAS=False, Plex=False)
        state, _, _ = self.step(state, T0 + 60, NAS=False)
        self.assertNotIn("Plex", state)


class WhatItSays(unittest.TestCase):
    def test_nothing_changed_says_nothing(self):
        self.assertIsNone(watch.notification([], [], 0))

    def test_down_is_urgent_and_names_each(self):
        note = watch.notification(
            [{"name": "NAS", "since": T0, "detail": "timed out"},
             {"name": "Plex", "since": T0, "detail": "refused"}], [], 0)
        self.assertEqual(note["title"], "2 down: NAS, Plex")
        self.assertEqual(note["priority"], "high")
        self.assertIn("NAS: timed out", note["body"])

    def test_back_alone_is_quiet(self):
        note = watch.notification([], [{"name": "NAS", "since": T0}], 0)
        self.assertEqual(note["title"], "Back: NAS")
        self.assertEqual(note["priority"], "default")

    def test_it_says_when_it_starts(self):
        note = watch.started(5)
        self.assertEqual(note["title"], "House watch started")
        self.assertIn("5 checks", note["body"])
        self.assertEqual(note["priority"], "low")

    def test_it_is_plain_ascii(self):
        note = watch.notification([{"name": "NAS", "since": T0, "detail": "x"}],
                                  [{"name": "Plex", "since": T0}], 0)
        for value in note.values():
            value.encode("ascii")


class TheOutbox(unittest.TestCase):
    def test_what_could_not_be_sent_waits_for_the_next_minute(self):
        sent = []

        def send(note):
            if note["title"] == "b":
                raise OSError("no route")
            sent.append(note["title"])

        left = watch.deliver([{"title": "a"}, {"title": "b"}, {"title": "c"}], send)
        self.assertEqual(sent, ["a"])
        self.assertEqual([n["title"] for n in left], ["b", "c"])

    def test_the_outbox_keeps_only_the_newest(self):
        outbox = [{"title": str(i)} for i in range(watch.OUTBOX_LIMIT + 5)]

        def send(_note):
            raise OSError("offline")

        left = watch.deliver(outbox, send)
        self.assertEqual(len(left), watch.OUTBOX_LIMIT)
        self.assertEqual(left[-1]["title"], str(watch.OUTBOX_LIMIT + 4))


class TheDnsCheck(unittest.TestCase):
    def answer(self, query, addresses, rcode=0):
        qid = query[:2]
        question = query[12:]
        header = qid + struct.pack(">HHHHH", 0x8180 | rcode, 1, len(addresses), 0, 0)
        records = b""
        for address in addresses:
            records += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
        return header + question + records

    def test_the_query_asks_for_the_name(self):
        query = watch.dns_query("nas.example.test", 0x1234)
        self.assertEqual(query[:2], b"\x12\x34")
        self.assertIn(b"\x03nas\x07example\x04test\x00\x00\x01\x00\x01", query)

    def test_answers_are_read(self):
        query = watch.dns_query("nas.example.test", 7)
        self.assertEqual(watch.dns_answers(self.answer(query, ["192.0.2.10", "192.0.2.11"]), 7),
                         ["192.0.2.10", "192.0.2.11"])

    def test_another_query_s_answer_is_refused(self):
        query = watch.dns_query("nas.example.test", 7)
        with self.assertRaises(ValueError):
            watch.dns_answers(self.answer(query, ["192.0.2.10"]), 8)

    def test_a_name_error_is_an_error(self):
        query = watch.dns_query("nas.example.test", 7)
        with self.assertRaises(ValueError):
            watch.dns_answers(self.answer(query, [], rcode=3), 7)

    def test_a_live_server(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def serve():
            query, client = server.recvfrom(512)
            server.sendto(self.answer(query, ["192.0.2.10"]), client)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            ok, detail = watch.probe({"name": "Pi-hole", "dns": {
                "server": "127.0.0.1", "port": port, "name": "nas.example.test",
                "expect": "192.0.2.10"}}, 2)
        finally:
            thread.join()
            server.close()
        self.assertTrue(ok, detail)


class TheTcpCheck(unittest.TestCase):
    def test_an_open_port_is_up(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        try:
            ok, _ = watch.probe({"name": "x", "tcp": "127.0.0.1:%d" % listener.getsockname()[1]}, 2)
        finally:
            listener.close()
        self.assertTrue(ok)

    def test_a_closed_port_is_down(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()
        ok, detail = watch.probe({"name": "x", "tcp": "127.0.0.1:%d" % port}, 2)
        self.assertFalse(ok)
        self.assertTrue(detail)


class TheHttpsCheck(unittest.TestCase):
    def test_the_system_s_trust_is_strict(self):
        context = watch.tls_context(None)
        self.assertEqual(context.verify_mode, watch.ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_a_house_ca_is_trusted_without_the_strict_profile(self):
        # Python 3.13 turns on X509_STRICT by default, which refuses a home-made CA that lacks an
        # Authority Key Identifier; with the house's CA the chain and the name are still checked.
        if not shutil.which("openssl"):
            self.skipTest("openssl is not installed")
        with tempfile.TemporaryDirectory() as directory:
            ca = os.path.join(directory, "ca.pem")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=Test CA", "-keyout", os.path.join(directory, "ca.key"),
                            "-out", ca], check=True, capture_output=True)
            context = watch.tls_context(ca)
        self.assertFalse(context.verify_flags & getattr(watch.ssl, "VERIFY_X509_STRICT", 0))
        self.assertEqual(context.verify_mode, watch.ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(len(context.get_ca_certs()), 1)


class TheState(unittest.TestCase):
    def test_no_state_yet_means_just_started(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(watch.read_state(os.path.join(directory, "state.json")))

    def test_it_is_kept_between_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "state.json")
            watch.write_state(path, {"checks": {"NAS": {"failing_since": T0}}, "outbox": []})
            self.assertEqual(watch.read_state(path)["checks"]["NAS"]["failing_since"], T0)


class ARun(unittest.TestCase):
    """main(), one minute at a time, with the phone stood in for."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        self.settings = os.path.join(self.tmp.name, "watch.json")
        with open(self.settings, "w") as handle:
            json.dump(config(checks=[{"name": "Here", "tcp": "127.0.0.1:%d"
                                      % listener.getsockname()[1]}]), handle)
        self.sent, self.offline = [], False
        os.environ["RUNTIME_DIRECTORY"] = self.tmp.name

    def tearDown(self):
        del os.environ["RUNTIME_DIRECTORY"]
        self.tmp.cleanup()

    def run_once(self):
        def ntfy(_url):
            def send(note):
                if self.offline:
                    raise OSError("offline")
                self.sent.append(note["title"])
            return send
        real, watch.ntfy = watch.ntfy, ntfy
        try:
            self.assertEqual(watch.main(["watch.py", self.settings]), 0)
        finally:
            watch.ntfy = real

    def test_the_first_run_says_it_started_and_later_ones_are_quiet(self):
        self.run_once()
        self.run_once()
        self.assertEqual(self.sent, ["House watch started"])

    def test_check_reads_the_settings_and_runs_nothing(self):
        self.assertEqual(watch.main(["watch.py", "--check", self.settings]), 0)
        self.assertIsNone(watch.read_state(os.path.join(self.tmp.name, "state.json")))

    def test_what_could_not_be_sent_goes_on_the_next_run(self):
        self.offline = True
        self.run_once()
        self.offline = False
        self.run_once()
        self.assertEqual(self.sent, ["House watch started"])


SECRET = "SECRETPINGTOKEN0123456789"
AT = chr(64)  # built here, so the address below is not mistaken for a mailbox
HEARTBEAT = "https://hc.example.com/ping/" + SECRET


class TheHeartbeatSettings(unittest.TestCase):
    """heartbeat_url is optional; when given it must be one urlopen can fetch safely."""

    def accepted(self, url):
        self.assertIs(watch.check_config(config(heartbeat_url=url))["heartbeat_url"], url)

    def refused(self, url):
        with self.assertRaises(ValueError) as caught:
            watch.check_config(config(heartbeat_url=url))
        self.assertIn("heartbeat_url", str(caught.exception))
        self.assertNotIn(SECRET, str(caught.exception))

    def test_an_https_address_is_accepted(self):
        self.accepted(HEARTBEAT)
        self.accepted("https://hc.example.com:8443/ping/a-b?x=1")

    def test_no_heartbeat_means_none_is_wanted(self):
        self.assertNotIn("heartbeat_url", watch.check_config(config()))
        self.accepted("")
        self.accepted(None)

    def test_a_scheme_other_than_https_is_refused(self):
        for url in ("http://hc.example.com/ping/" + SECRET, "file:///etc/" + SECRET,
                    "ftp://hc.example.com/" + SECRET, "not-a-url-" + SECRET,
                    "//hc.example.com/" + SECRET, "hc.example.com/" + SECRET):
            with self.subTest(url=url):
                self.refused(url)

    def test_no_host_is_refused(self):
        for url in ("https://", "https:///ping/" + SECRET, "https://:443/ping/" + SECRET,
                    "https://?" + SECRET):
            with self.subTest(url=url):
                self.refused(url)

    def test_a_bad_port_is_refused(self):
        self.refused("https://hc.example.com:port/ping/" + SECRET)
        self.refused("https://hc.example.com:99999/ping/" + SECRET)

    def test_port_zero_is_refused(self):
        for port in ("0", "00"):
            with self.subTest(port=port):
                self.refused("https://hc.example.com:" + port + "/ping/" + SECRET)

    def test_the_first_and_last_ports_are_accepted(self):
        self.accepted("https://hc.example.com:1/ping/" + SECRET)
        self.accepted("https://hc.example.com:65535/ping/" + SECRET)
        self.accepted("https://hc.example.com:8443/ping/" + SECRET)

    def test_non_ascii_characters_are_refused(self):
        # http.client sends the address as ASCII, so one of these would pass --check and then
        # fail every ping. Built from escapes, so this file stays ASCII.
        for label, char in (("en dash", "\u2013"), ("right double quote", "\u201d"),
                            ("left single quote", "\u2018"), ("e acute", "\u00e9"),
                            ("cjk", "\u65e5")):
            for where, url in (("path", "https://hc.example.com/ping/" + SECRET + char + "x"),
                               ("query", "https://hc.example.com/ping/" + SECRET + "?x=" + char),
                               ("fragment", "https://hc.example.com/ping/" + SECRET + "#" + char),
                               ("host", "https://hc" + char + ".example.com/ping/" + SECRET)):
                with self.subTest(char=label, where=where):
                    self.refused(url)

    def test_a_punycode_host_is_accepted(self):
        self.accepted("https://xn--wgv71a119e.example.com/ping/" + SECRET)
        self.accepted("https://xn--caf-dma.example.com:8443/ping/" + SECRET + "?x=1")

    def test_whitespace_and_control_characters_are_refused(self):
        for url in ("https://hc.example.com/ping/ " + SECRET, " " + HEARTBEAT, HEARTBEAT + "\n",
                    "https://hc.example.com/ping/\n" + SECRET,
                    "https://hc.example.com/ping/\r\nX-Evil: 1" + SECRET,
                    "https://hc.example.com/ping/\t" + SECRET, "https://hc.example.com/\x00" + SECRET,
                    "https://hc.example.com/\x7f" + SECRET):
            with self.subTest(url=url):
                self.refused(url)

    def test_credentials_in_the_address_are_refused(self):
        for url in ("https://user:" + SECRET + "@hc.example.com/ping",
                    "https://" + SECRET + "@hc.example.com/ping",
                    "https://hc.example.com" + AT + "evil.example.net/" + SECRET,
                    "https://@hc.example.com/" + SECRET):
            with self.subTest(url=url):
                self.refused(url)

    def test_something_that_is_not_text_is_refused(self):
        for url in (123, True, ["https://hc.example.com/x"], {"url": HEARTBEAT}):
            with self.subTest(url=url):
                self.refused(url)

    def test_check_refuses_a_bad_heartbeat_before_anything_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "watch.json")
            with open(path, "w") as handle:
                json.dump(config(heartbeat_url="hc.example.com/" + SECRET), handle)
            with self.assertRaises(ValueError):
                watch.main(["watch.py", "--check", path])


class FakeResponse:
    def __init__(self, status=200):
        self.status = status
        self.closed = False

    def close(self):
        self.closed = True


class FakeOpener:
    """What watch.heartbeat_opener() returns in the tests that do not need a socket."""

    def __init__(self, open):
        self.open = open


def fake_opener(open):
    return mock.patch.object(watch, "heartbeat_opener", lambda: FakeOpener(open))


class TheHeartbeat(unittest.TestCase):
    """ping(): fetch the outside check; it never raises and never says the address."""

    def ping(self, outcome):
        calls = []

        def open(request, timeout=None):
            calls.append((request, timeout))
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        with fake_opener(open):
            return watch.ping(HEARTBEAT), calls

    def test_a_good_answer_is_up_and_closed(self):
        response = FakeResponse(200)
        (up, _detail), calls = self.ping(response)
        self.assertTrue(up)
        self.assertTrue(response.closed)
        self.assertEqual(calls[0][0], HEARTBEAT)
        self.assertEqual(calls[0][1], watch.TIMEOUT)

    def test_any_2xx_is_up(self):
        for status in (200, 201, 204):
            with self.subTest(status=status):
                self.assertTrue(self.ping(FakeResponse(status))[0][0])

    def test_a_non_2xx_answer_is_down(self):
        for status in (301, 404, 500, 503):
            with self.subTest(status=status):
                (up, detail), _ = self.ping(FakeResponse(status))
                self.assertFalse(up)
                self.assertIn(str(status), detail)

    def test_an_http_error_is_down_with_its_code(self):
        error = urllib.error.HTTPError(HEARTBEAT, 502, "Bad Gateway", {}, None)
        (up, detail), _ = self.ping(error)
        self.assertFalse(up)
        self.assertIn("502", detail)
        self.assertNotIn(SECRET, detail)

    def test_a_timeout_is_down(self):
        (up, detail), _ = self.ping(socket.timeout("timed out"))
        self.assertFalse(up)
        self.assertEqual(detail, "timed out")

    def test_a_url_error_is_down(self):
        (up, detail), _ = self.ping(urllib.error.URLError("failed to reach " + HEARTBEAT))
        self.assertFalse(up)
        self.assertNotIn(SECRET, detail)

    def test_an_os_error_is_down(self):
        for error in (OSError("boom " + HEARTBEAT), ConnectionRefusedError(HEARTBEAT),
                      ConnectionResetError(HEARTBEAT), socket.gaierror(-2, HEARTBEAT)):
            with self.subTest(error=type(error).__name__):
                (up, detail), _ = self.ping(error)
                self.assertFalse(up)
                self.assertNotIn(SECRET, detail)

    def test_a_value_error_is_down_and_does_not_raise(self):
        (up, detail), _ = self.ping(ValueError("unknown url type: " + HEARTBEAT))
        self.assertFalse(up)
        self.assertNotIn(SECRET, detail)

    def test_a_broken_http_exchange_is_down(self):
        for error in (http.client.BadStatusLine(HEARTBEAT),
                      http.client.IncompleteRead(b"x"), http.client.InvalidURL(HEARTBEAT)):
            with self.subTest(error=type(error).__name__):
                (up, detail), _ = self.ping(error)
                self.assertFalse(up)
                self.assertNotIn(SECRET, detail)

    def test_a_certificate_failure_that_names_the_host_is_not_repeated(self):
        error = urllib.error.URLError(watch.ssl.SSLCertVerificationError(
            1, "hostname 'hc.example.com' doesn't match " + SECRET))
        (up, detail), _ = self.ping(error)
        self.assertFalse(up)
        self.assertNotIn(SECRET, detail)
        self.assertNotIn("hc.example.com", detail)


class TheHeartbeatDoesNotFollowRedirects(unittest.TestCase):
    """The ping address is a secret and the answer is only 2xx or not: a redirect is never
    followed (it could downgrade to http, leave for another host, or multiply the timeout)."""

    def test_the_handler_refuses_every_redirect_status(self):
        handler = watch._NoRedirectHandler()
        self.assertIsInstance(handler, watch.urllib.request.HTTPRedirectHandler)
        request = watch.urllib.request.Request(HEARTBEAT)
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    handler.redirect_request(request, None, code, "Moved", {}, "http://x.invalid/")
                self.assertEqual(caught.exception.code, code)
                caught.exception.close()

    def test_the_opener_is_built_with_it_and_without_a_second_redirect_handler(self):
        handlers = watch.heartbeat_opener().handlers
        self.assertTrue(any(isinstance(h, watch._NoRedirectHandler) for h in handlers))
        redirecting = [h for h in handlers if type(h) is watch.urllib.request.HTTPRedirectHandler]
        self.assertEqual(redirecting, [])

    def test_the_error_is_closed_when_it_is_answered(self):
        body = io.BytesIO(b"gone")
        error = urllib.error.HTTPError(HEARTBEAT, 410, "Gone", {}, body)

        def open(_request, timeout=None):
            raise error
        with fake_opener(open):
            up, detail = watch.ping(HEARTBEAT)
        self.assertEqual((up, detail), (False, "HTTP 410"))
        self.assertTrue(body.closed)  # the error is still alive here, so this is not the collector


class TheHeartbeatOnARealSocket(unittest.TestCase):
    """ping() against real listeners on loopback: what the mocked tests cannot show."""

    def serve(self, handler):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        server.hits = []
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.addCleanup(stop)
        return server

    def target(self):
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                handler.server.hits.append(handler.path)
                handler.send_response(200)
                handler.send_header("Content-Length", "0")
                handler.end_headers()

            def log_message(handler, *args):
                pass
        return self.serve(Target)

    def redirector(self, code, location):
        class Redirect(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                handler.server.hits.append(handler.path)
                handler.send_response(code)
                handler.send_header("Location", location(handler))
                handler.send_header("Content-Length", "0")
                handler.end_headers()

            def log_message(handler, *args):
                pass
        return self.serve(Redirect)

    def ping(self, port, path="/ping/" + SECRET):
        with warnings.catch_warnings(record=True) as seen, \
                mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}):
            warnings.simplefilter("always")
            result = watch.ping("http://127.0.0.1:%d%s" % (port, path))
            gc.collect()
        self.assertEqual([w for w in seen if issubclass(w.category, ResourceWarning)], [])
        self.assertNotIn(SECRET, result[1])
        self.assertNotIn("127.0.0.1", result[1])
        return result

    def test_a_good_answer_is_up_and_the_address_arrives_whole(self):
        target = self.target()
        self.assertEqual(self.ping(target.server_address[1]), (True, "sent"))
        self.assertEqual(target.hits, ["/ping/" + SECRET])

    def test_a_redirect_to_another_listener_is_not_followed(self):
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                target = self.target()
                where = "http://127.0.0.1:%d/ping/%s" % (target.server_address[1], SECRET)
                redirect = self.redirector(code, lambda _handler, where=where: where)
                self.assertEqual(self.ping(redirect.server_address[1]), (False, "HTTP %d" % code))
                self.assertEqual(redirect.hits, ["/ping/" + SECRET])
                self.assertEqual(target.hits, [])

    def test_a_redirect_to_ftp_is_not_followed(self):
        target = self.target()
        where = "ftp://127.0.0.1:%d/ping/%s" % (target.server_address[1], SECRET)
        redirect = self.redirector(302, lambda _handler: where)
        self.assertEqual(self.ping(redirect.server_address[1]), (False, "HTTP 302"))
        self.assertEqual(target.hits, [])

    def test_a_redirect_to_itself_is_asked_once_not_ten_times(self):
        redirect = self.redirector(302, lambda handler: handler.path)
        self.assertEqual(self.ping(redirect.server_address[1]), (False, "HTTP 302"))
        self.assertEqual(len(redirect.hits), 1)

    def test_a_server_error_is_down_with_its_code(self):
        class Broken(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                handler.send_response(503)
                handler.send_header("Content-Length", "0")
                handler.end_headers()

            def log_message(handler, *args):
                pass
        self.assertEqual(self.ping(self.serve(Broken).server_address[1]), (False, "HTTP 503"))

    def test_a_closed_port_is_down_and_does_not_say_where(self):
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        up, detail = self.ping(port)
        self.assertFalse(up)
        self.assertEqual(detail, "refused")


class TheHeartbeatInARun(unittest.TestCase):
    """main() with a heartbeat: after every run, whatever the checks say, never fatal, never
    printing the address."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(64)  # nothing accepts: a full queue would make a probe wait
        self.addCleanup(listener.close)
        self.port = listener.getsockname()[1]
        os.environ["RUNTIME_DIRECTORY"] = self.tmp.name
        self.addCleanup(os.environ.pop, "RUNTIME_DIRECTORY")
        self.fetched = []

    def settings(self, port=None, **overrides):
        path = os.path.join(self.tmp.name, "watch.json")
        checks = [{"name": "Here", "tcp": "127.0.0.1:%d" % (port or self.port)}]
        with open(path, "w") as handle:
            json.dump(config(checks=checks, **overrides), handle)
        return path

    def run_main(self, path, outcome=None):
        def open(request, timeout=None):
            self.fetched.append(request)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome or FakeResponse(204)
        out, err = io.StringIO(), io.StringIO()
        with fake_opener(open), \
                mock.patch.object(watch, "ntfy", lambda _url: lambda _message: None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = watch.main(["watch.py", path])
        return status, out.getvalue(), err.getvalue()

    def test_it_is_fetched_once_after_a_run(self):
        status, out, err = self.run_main(self.settings(heartbeat_url=HEARTBEAT))
        self.assertEqual(status, 0)
        self.assertEqual(self.fetched, [HEARTBEAT])
        self.assertEqual((out, err), ("", ""))

    def test_it_is_fetched_while_checks_are_failing(self):
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        status, out, _err = self.run_main(self.settings(port=port, heartbeat_url=HEARTBEAT))
        self.assertEqual(status, 0)
        self.assertEqual(self.fetched, [HEARTBEAT])
        self.assertIn("Here:", out)

    def test_none_configured_fetches_nothing(self):
        for overrides in ({}, {"heartbeat_url": ""}, {"heartbeat_url": None}):
            with self.subTest(overrides=overrides):
                self.run_main(self.settings(**overrides))
        self.assertEqual(self.fetched, [])

    def test_a_failed_fetch_says_so_without_the_address_and_does_not_stop_the_run(self):
        outcomes = (
            urllib.error.URLError("no route to " + HEARTBEAT),
            urllib.error.HTTPError(HEARTBEAT, 500, "Internal " + SECRET, {}, None),
            OSError("boom " + HEARTBEAT), socket.timeout("timed out"),
            ValueError("unknown url type: " + HEARTBEAT),
            http.client.BadStatusLine(HEARTBEAT),
            FakeResponse(503),
        )
        for outcome in outcomes:
            with self.subTest(outcome=repr(outcome)[:40]):
                status, out, err = self.run_main(self.settings(heartbeat_url=HEARTBEAT), outcome)
                self.assertEqual(status, 0)
                self.assertIn("heartbeat: ", out)
                self.assertNotIn(SECRET, out + err)
                self.assertNotIn("hc.example.com", out + err)


class TheWatchOnlyPlaybook(unittest.TestCase):
    """deploy/ansible/watch-host.yml: the watch tasks alone, for a host that is not a Pi. Its
    behaviour on a host is tests/watch_host.sh; this reads the file itself."""

    PATH = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "watch-host.yml"))
    GUARD = "endora_watch_enabled | default(false) | bool"

    def setUp(self):
        import yaml  # ansible-core needs PyYAML, so it is on any machine that runs the checks
        with open(self.PATH) as handle:
            self.text = handle.read()
        self.plays = yaml.safe_load(self.text)

    def test_it_is_one_play_for_the_watch_group_as_root(self):
        self.assertEqual(len(self.plays), 1)
        self.assertEqual(self.plays[0]["hosts"], "endora_watch")
        self.assertIs(self.plays[0]["become"], True)

    def test_it_includes_only_the_watch_tasks_of_the_role(self):
        tasks = self.plays[0]["tasks"]
        self.assertEqual(len(tasks), 1)
        include = tasks[0]["ansible.builtin.include_role"]
        self.assertEqual(include["name"], "endora.homelab.endora_watch")
        self.assertEqual(include["tasks_from"], "watch.yml")
        self.assertNotIn("roles", self.plays[0])

    def test_nothing_runs_unless_the_watch_is_enabled_and_an_omitted_flag_is_off(self):
        play = self.plays[0]
        guarded = play["pre_tasks"] + play["tasks"]
        self.assertEqual(len(play["pre_tasks"]), 1)
        for task in guarded:
            self.assertEqual(task["when"], self.GUARD, task["name"])

    def test_the_only_other_task_makes_the_settings_folder(self):
        folder = self.plays[0]["pre_tasks"][0]["ansible.builtin.file"]
        self.assertEqual(folder["path"], "/etc/endora")
        self.assertEqual(folder["state"], "directory")
        self.assertEqual(folder["mode"], "0755")

    def test_no_pi_only_step_is_called(self):
        for word in ("firewall", "sdcard", "updates", "pihole", "main.yml", "validate.yml"):
            for task in self.plays[0]["pre_tasks"] + self.plays[0]["tasks"]:
                self.assertNotIn(word, json.dumps(task))

    def test_it_is_part_of_the_syntax_checks(self):
        check = os.path.join(HERE, "..", "..", "..", "check.sh")
        with open(check) as handle:
            text = handle.read()
        self.assertIn("../watch-host.yml", text)
        self.assertIn("roles/endora_watch/tests/watch_host.sh", text)

    def test_the_sibling_playbook_leaves_the_pi_one_alone(self):
        with open(os.path.join(os.path.dirname(self.PATH), "watch.yml")) as handle:
            pi = handle.read()
        self.assertIn("role: endora.homelab.endora_watch", pi)
        self.assertNotIn("tasks_from", pi)


if __name__ == "__main__":
    unittest.main()
