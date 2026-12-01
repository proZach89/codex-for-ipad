#!/usr/bin/env python3
"""Verify the packaged app-server's TLS through iSH against a local fixture."""

import argparse
import base64
import http.server
import json
import pathlib
import ssl
import subprocess
import tempfile
import threading


class NoLogin(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/api/accounts/deviceauth/usercode":
            self.send_error(405)
        else:
            self.send_error(404)

    def log_message(self, *_args):
        pass


def openssl(*args, directory):
    subprocess.run(
        ["openssl", *args], cwd=directory, check=True, capture_output=True
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ish", required=True)
    parser.add_argument("--root", required=True)
    args = parser.parse_args()
    requests = [
        {"id": 1, "method": "initialize", "params": {
            "clientInfo": {"name": "codexpad_tls_regression", "version": "1"},
            "capabilities": {"experimentalApi": True},
        }},
        {"method": "initialized"},
        {"id": 2, "method": "account/login/start", "params": {"type": "chatgptDeviceCode"}},
    ]
    with tempfile.TemporaryDirectory(prefix="codexpad-tls-") as temp:
        path = pathlib.Path(temp)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=CodexPad test CA", "-keyout", "ca.key", "-out", "ca.pem",
                directory=path)
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                "-keyout", "server.key", "-out", "server.csr", directory=path)
        (path / "server.ext").write_text(
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
        )
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", "server.ext",
                "-out", "server.pem", directory=path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path / "server.pem", path / "server.key")
        ca = base64.b64encode((path / "ca.pem").read_bytes()).decode("ascii")
        with http.server.HTTPServer(("127.0.0.1", 0), NoLogin) as fixture:
            fixture.socket = context.wrap_socket(fixture.socket, server_side=True)
            thread = threading.Thread(target=fixture.serve_forever, daemon=True)
            thread.start()
            port = fixture.server_port
            guest_script = f"""
set -eu
probe=$(mktemp -d)
trap 'rm -rf "$probe"' EXIT
export HOME="$probe" CODEX_HOME="$probe"
export CODEX_CA_CERTIFICATE="$probe/ca.pem"
export CODEX_APP_SERVER_LOGIN_ISSUER=https://127.0.0.1:{port}
export CODEXPAD_FORCE_RUSTLS=1 CODEXPAD_TLS_P256=1 CODEXPAD_AUTH_DIAGNOSTICS=1
printf '%s' '{ca}' | base64 -d > "$CODEX_CA_CERTIFICATE"
cat > "$probe/request"
(cat "$probe/request"; sleep 12) | /usr/local/libexec/codexpad/codex-app-server --listen stdio://
"""
            try:
                completed = subprocess.run(
                    [args.ish, "-f", args.root, "/bin/sh", "-c", guest_script],
                    input="".join(json.dumps(request) + "\n" for request in requests),
                    capture_output=True, text=True, errors="replace", timeout=65, check=True,
                )
            finally:
                fixture.shutdown()
                thread.join()

    for line in completed.stdout.splitlines():
        try:
            reply = json.loads(line)
        except json.JSONDecodeError:
            continue
        if reply.get("id") == 2:
            error = reply.get("error", {}).get("message", "")
            if "405 Method Not Allowed" not in error:
                raise SystemExit(f"Guest TLS did not reach the fixture: {error}")
            print("PASS: packaged iSH client verified TLS and received HTTP 405")
            return
    raise SystemExit("Guest app-server did not answer the TLS request")


if __name__ == "__main__":
    main()
