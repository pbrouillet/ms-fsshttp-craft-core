"""Run one native suite against disposable, loopback-only CellStorage endpoints."""
from collections import Counter
from contextlib import contextmanager
import csv
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs
from uuid import UUID
from xml.etree import ElementTree

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
with (FIXTURES / "transport.tsv").open() as manifest:
    CASES = {r["case"]: r for r in csv.DictReader(manifest, delimiter="\t")}
with (FIXTURES / "app-auth.tsv").open() as manifest:
    APP_CASES = {r["case"]: r for r in csv.DictReader(manifest, delimiter="\t")}
TOKEN_PATHS = {f"/{row['tenant']}/oauth2/v2.0/token": case for case, row in APP_CASES.items()}

SP = "{http://schemas.microsoft.com/sharepoint/soap/}"
SOAP = "{http://schemas.xmlsoap.org/soap/envelope/}"
ACTION = '"http://schemas.microsoft.com/sharepoint/soap/ICellStorages/ExecuteCellStorageRequest"'
TEXT = 'text/xml; charset=utf-8'
BOUNDARY = 'uuid:0ca0e16e-feb1-426c-97d8-c4508ada5e82+id=1'
ROOT = '<http://tempuri.org/0>'
MTOM = f'Multipart/Related; type="application/xop+xml"; boundary="{BOUNDARY}"; start-info="text/xml"'
CLAIMS = 'eyJhY2Nlc3NfdG9rZW4iOnsieG1zX2NjIjp7InZhbHVlcyI6WyJjcDEiXX19fQ=='
AUTH = 'authorization_uri="https://login.invalid/tenant/authorize"'
BEARER = f'bEaReR {AUTH}, error="insufficient_claims", claims="{CLAIMS}"'
LOGIN = 'https://farm.invalid/sign-in'


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def token_response(headers, body, case, origin, other):
    """Only the fake issuer should see the synthetic secret. Check form escaping too."""
    require(not headers.get_all("Authorization") and not headers.get_all("Cookie")
            and headers.get_content_type() == "application/x-www-form-urlencoded", "token headers")
    form = parse_qs(body.decode("ascii"), strict_parsing=True, keep_blank_values=True)
    require(form == {"grant_type": ["client_credentials"], "scope": [origin + "/.default"],
                     "client_id": ["22222222-2222-4222-8222-222222222222"],
                     "client_secret": ["fixture+only&= %"]}, "token form")
    content = [("Content-Type", "application/json"), ("Set-Cookie", "Issuer=only; Path=/; Secure")]
    if case == "app-invalid-secret":
        return 400, content, b'{"error":"invalid_client"}'
    if case == "app-token-redirect":
        return 307, [("Location", other + "/issuer-sink")], b""
    if case == "app-bad-json":
        return 200, content, b"{"
    if case == "app-duplicate":
        return 200, content, (b'{"token_type":"Bearer","expires_in":3600,'
                              b'"access_token":"one","access_token":"two"}')
    if case == "app-non-json":
        content = [("Content-Type", "text/html")]
    reply = {"token_type": "Bearer", "expires_in": 3600, "access_token": "mock-app-token"}
    if case == "app-missing":
        del reply["access_token"]
    elif case == "app-bad-type":
        reply["token_type"] = "Basic"
    elif case == "app-expired":
        reply["expires_in"] = 0
    elif case == "app-injection":
        reply["access_token"] = "bad\r\nX-Test: injected"
    return 200, content, json.dumps(reply).encode()


def parse_request(headers, body, site, mode):
    """Check actual HTTP, MIME and SOAP independently of the two implementations."""
    auth = {"DelegatedOAuth": ["Bearer mock-token"], "Probe": ["Bearer mock-app-token"],
            "FederatedSession": []}[mode]
    for name, value in {
        "Authorization": auth,
        "Cookie": [] if auth else ["FedAuth=mock-session"],
        "SOAPAction": [ACTION],
        "MIME-Version": ["1.0"],
    }.items():
        require(headers.get_all(name, []) == value, f"incorrect {name}")
    require(len(headers.get_all("Content-Type", [])) == 1, "Content-Type count")
    msg = BytesParser(policy=policy.default).parsebytes(
        f'Content-Type: {headers["Content-Type"]}\r\n\r\n'.encode("ascii") + body)
    require(not msg.defects and msg.get_content_type() == "multipart/related"
            and msg.get_param("type") == "application/xop+xml"
            and msg.get_param("start-info") == "text/xml", "MTOM envelope")
    parts = list(msg.iter_parts())
    require(len(parts) == 1, "unexpected request attachment")
    part = parts[0]
    require(not part.defects and part.get_content_type() == "application/xop+xml"
            and part.get_content_charset() == "utf-8" and part.get_param("type") == "text/xml"
            and part.get("Content-Transfer-Encoding") == "8bit"
            and msg.get_param("start") and part.get("Content-ID") == msg.get_param("start"),
            "incorrect MTOM root")
    xml = part.get_payload(decode=True)
    require(len(xml) <= 65536 and not any(s in xml for s in
            (b"mock-token", b"mock-session", b"mock-app-token", b"fixture", b"client_secret")),
            "invalid SOAP payload")
    envelope = ElementTree.fromstring(xml)
    collection = envelope.find(f"{SOAP}Body/{SP}RequestCollection")
    require(envelope.tag == SOAP + "Envelope" and collection is not None
            and len(collection) == 1, "expected one SOAP request")
    request = collection[0]
    require(request.tag == SP + "Request" and request.get("Url") == site + "/Shared%20Documents/plan.docx"
            and len(request) == 1 and request[0].tag == SP + "SubRequest", "wrong file or operation")
    if mode == "Probe":
        version = envelope.find(f"{SOAP}Body/{SP}RequestVersion")
        require(version is not None and version.attrib == {"Version": "2", "MinorVersion": "0"}
                and UUID(collection.attrib["CorrelationId"]).int != 0
                and request.get("RequestToken") == "1" and len(request[0]) == 0
                and request[0].attrib == {"Type": "ServerTime", "SubRequestToken": "1"}
                and len(envelope.findall(".//" + SP + "SubRequest")) == 1, "read-only probe")
        return "ServerTime", (), None
    require(request[0].get("Type") == "Coauth", "expected Coauth")
    data = request.find(f"{SP}SubRequest/{SP}SubRequestData")
    ids = UUID(data.attrib["ClientID"]), UUID(data.attrib["SchemaLockID"])
    return data.attrib["CoauthRequestType"], ids, UUID(collection.attrib["CorrelationId"])


def mtom(case, xml):
    """Include realistic WCF IDs and arbitrary octets that cannot be decoded as UTF-8."""
    content_type = MTOM if case == "no-start" else MTOM + f'; start="{ROOT}"'
    if case == "missing-boundary":
        content_type = content_type.replace(f'; boundary="{BOUNDARY}"', '')
    elif case == "duplicate-boundary":
        content_type += f'; boundary="{BOUNDARY}"'
    elif case == "missing-root":
        content_type = content_type.replace(ROOT, "<absent@mock>")
    elif case == "wrong-start-info":
        content_type = content_type.replace('text/xml', 'application/soap+xml')
    delimiter = b"--" + BOUNDARY.encode() + b"\r\n"
    if case == "oversize-root":
        xml = xml.ljust(65537, b" ")
    if case == "exact-limit":
        xml = xml.ljust(65536, b" ")
    if case == "malformed-xml":
        xml = xml[:100]
    if case == "unexpected-xop":
        xml = xml.replace(b"</SubResponse>", b'<xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" '
                                          b'href="cid:1@mock"/></SubResponse>')
    if case == "bad-utf8":
        xml = xml.replace(b"<s:Body>", b"<!--\xff--><s:Body>")
    root = (f'Content-ID: {ROOT}\r\nContent-Transfer-Encoding: 8bit\r\n'
            'Content-Type: application/xop+xml; charset="utf-8"; type="text/xml"\r\n\r\n').encode() + xml
    if case == "bad-charset":
        root = root.replace(b'utf-8', b'utf-16')
    elif case == "bad-transfer":
        root = root.replace(b'8bit', b'base64')
    elif case == "wrong-type":
        root = root.replace(b'text/xml', b'application/soap+xml')
    elif case == "large-part-header":
        root = b'X-Padding: ' + b'x' * 8192 + b'\r\n' + root

    def attachment(index, data):
        return (f'Content-ID: <{index}@mock>\r\nContent-Type: application/octet-stream\r\n'
                'Content-Transfer-Encoding: binary\r\n\r\n').encode() + data

    parts = [root]
    if case == "root-last":
        parts.insert(0, attachment(1, b'\x00\xff\xfe\r\n--' + BOUNDARY.encode() + b'--suffix\r\n'))
    elif case == "unexpected-xop":
        parts.append(attachment(1, b'unsupported binary data'))
    elif case == "premature-close":
        parts.insert(0, attachment(1, b'x') + b"\r\n" + delimiter[:-2] + b"--")
    elif case == "duplicate-id":
        parts.append(attachment(1, b"x").replace(b"<1@mock>", ROOT.encode()))
    elif case == "two-roots":
        parts.append(root.replace(ROOT.encode(), b"<other@mock>"))
    elif case == "too-many-parts":
        parts.extend(attachment(i, b"x") for i in range(16))
    elif case in ("oversize-chunked", "oversize-length"):
        parts.append(attachment(1, b"x" * 1048576))
    body = b"".join(delimiter + part + b"\r\n" for part in parts)
    if case != "truncated":
        body += delimiter[:-2] + b"--\r\n"
    return content_type, body


def response(case, operation, other):
    if case == "app-unauthorized":
        return 401, [("WWW-Authenticate", BEARER)], b""
    if case == "app-forbidden":
        return 403, [], b""
    if case == "app-unsupported":
        return 401, [("Content-Type", "text/plain")], b"Unsupported app only token."
    if case == "app-redirect":
        return 302, [("Location", other + "/probe-sink")], b""
    if case == "app-wrong-reply":
        operation = "join"
    xml = (FIXTURES / "soap" / f"{operation}.xml").read_bytes()
    redirects = {"redirect-local": (302, "/local-sink"),
                 "redirect-cross": (307, other + "/other-sink"),
                 "redirect-permanent": (308, other + "/other-sink")}
    if case in redirects:
        status, location = redirects[case]
        return status, [("Location", location)], b""
    challenges = {
        "unauthorized": [],
        "claims": [BEARER],
        "claims-change": [BEARER],
        "claims-reordered": [f'Bearer realm="a,b", claims="{CLAIMS}", {AUTH}, Error="insufficient_claims"'],
        "farm-claims": [BEARER],
        "wrong-scheme": [BEARER.replace("bEaReR", "Basic")],
        "unapproved-authority": [BEARER.replace("login.invalid", "other.invalid")],
        "invalid-claims": [BEARER.replace(CLAIMS, "invalid")],
        "missing-error": [f'Bearer {AUTH}, claims="{CLAIMS}"'],
        "duplicate-error": [BEARER + ', Error="insufficient_claims"'],
        "split-challenge": [f'Bearer {AUTH}, error="insufficient_claims"', f'Bearer claims="{CLAIMS}"'],
    }
    if case in challenges:
        return 401, [("WWW-Authenticate", value) for value in challenges[case]], b""
    forms = {"denied": [], "forms": [LOGIN], "oauth-forms": [LOGIN],
             "duplicate-login": [LOGIN, LOGIN], "unapproved-login": ["https://other.invalid/sign-in"]}
    if case in forms:
        return 403, [("X-FORMS_BASED_AUTH_REQUIRED", value) for value in forms[case]], b""
    if case in ("throttle", "unavailable", "empty"):
        return {"throttle": 429, "unavailable": 503, "empty": 204}[case], [("Retry-After", "1")], b""
    if case == "login-page":
        return 200, [("Content-Type", "text/html")], b"<html>sign in</html>"
    if case == "compressed":
        return 200, [("Content-Type", TEXT), ("Content-Encoding", "gzip")], xml
    if case == "duplicate-type":
        return 200, [("Content-Type", TEXT), ("Content-Type", TEXT)], xml
    if case == "fault":
        return 200, [("Content-Type", TEXT)], (
            f'<s:Envelope xmlns:s="{SOAP[1:-1]}"><s:Body><s:Fault/></s:Body></s:Envelope>').encode()
    kind, body = (TEXT, xml) if case == "plain" else mtom(case, xml)
    return 200, [("Content-Type", kind), ("Set-Cookie", "Untrusted=do-not-replay; Path=/; Secure")], body


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # Never echo HTTP fields or URLs to build logs.

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, ssl.SSLError):
            # A bounded reader or cancellation may close before the final byte.
            self.close_connection = True

    def parse_request(self):
        if not super().parse_request():
            return False
        self.server.requests.append(self.path)
        return True

    def do_POST(self):
        try:
            require(self.headers.get("Host") == self.server.origin.removeprefix("https://"), "wrong Host")
            length = int(self.headers["Content-Length"])
            require(0 < length < 131072, "request size")
            payload = self.rfile.read(length)
            if self.path in TOKEN_PATHS:
                case = TOKEN_PATHS[self.path]
                status, headers, body = token_response(self.headers, payload, case, self.server.origin,
                                                       self.server.other)
            else:
                case, operation = self.check_cellstorage(payload)
                status, headers, body = response(case, operation, self.server.other)
        except Exception as error:
            self.server.failures.append(type(error).__name__)
            self.send_error(400)
            return
        self.close_connection = True
        if case == "disconnect":
            return
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Connection", "close")
        chunked = case in ("chunked", "oversize-chunked")
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        elif status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if case == "slow-body":
            time.sleep(2.5)
        if chunked:
            for i in range(0, len(body), 4093):
                chunk = body[i:i + 4093]
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)

    def check_cellstorage(self, payload):
        _, prefix, case, suffix, endpoint = self.path.split("/")
        require((prefix, suffix, endpoint) == ("sites", "_vti_bin", "cellstorage.svc"),
                "wrong endpoint")
        site = f"{self.server.origin}/sites/{case}"
        if case in APP_CASES:
            require(f"/{APP_CASES[case]['tenant']}/oauth2/v2.0/token" in self.server.requests,
                    "token request missing")
            parse_request(self.headers, payload, site, "Probe")
            return case, "server-time"
        name, ids, correlation = parse_request(self.headers, payload, site, CASES[case]["mode"])
        seen = self.server.exchanges.setdefault(case, [])
        operation = ["join", "refresh", "exit"][len(seen)]
        require(name == operation.capitalize() + "Coauthoring", "incorrect operation order")
        require(all(old_ids == ids and old_id != correlation for old_ids, old_id in seen),
                "session IDs changed or correlation ID reused")
        seen.append((ids, correlation))
        return case, operation


def certificates(directory):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Craft mock CA", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
            "-keyout", "server.key", "-out", "server.csr")
    (directory / "extensions").write_text("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n"
                                          "extendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-days", "1", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial", "-extfile", "extensions", "-out", "server.pem")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "server.pem", directory / "server.key")
    return tls


@contextmanager
def listener(tls):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.origin = f"https://localhost:{server.server_port}"
        server.requests, server.failures, server.exchanges = [], [], {}
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def run_suite(*command, cwd=None):
    with tempfile.TemporaryDirectory() as work:
        tls = certificates(Path(work))
        with listener(tls) as primary, listener(tls) as sink:
            primary.other = sink.origin
            env = dict(os.environ, CRAFT_MOCK_ORIGIN=primary.origin, CRAFT_MOCK_CA=str(Path(work) / "ca.pem"),
                       no_proxy="localhost,127.0.0.1", NO_PROXY="localhost,127.0.0.1")
            result = subprocess.run(command, cwd=cwd, env=env)
        require(not sink.requests, "cross-origin redirect followed")
        require(not primary.failures, f"invalid request(s): {primary.failures}")
        result.check_returncode()
        expected = Counter({f"/sites/{name}/_vti_bin/cellstorage.svc":
                            3 if row["expected"] == "Lifecycle" else 1 for name, row in CASES.items()})
        expected.update(TOKEN_PATHS.keys())
        expected.update(f"/sites/{name}/_vti_bin/cellstorage.svc" for name, row in APP_CASES.items()
                        if row["expected"] not in ("TokenRejected", "TokenRedirect", "InvalidToken"))
        actual = Counter(primary.requests)
        require(actual == expected, f"expected {sum(expected.values())} requests, got {len(primary.requests)} or unexpected path")
        print(f"Verified {len(CASES)} delegated + {len(APP_CASES)} app mock HTTPS cases, "
              f"{len(primary.requests)} POSTs, zero redirects followed.",
              flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Pass a native test command to run against the mock server.")
    run_suite(*sys.argv[1:])
