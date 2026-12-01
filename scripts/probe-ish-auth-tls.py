#!/usr/bin/env python3
"""Verify the packaged app-server's TLS through iSH against a local fixture."""

import argparse
import base64
import http.server
import json
import pathlib
import queue
import ssl
import subprocess
import tempfile
import threading
import time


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
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes", "-days", "1",
                "-subj", "/CN=CodexPad test CA", "-keyout", "ca.key", "-out", "ca.pem",
                directory=path)
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-nodes", "-subj", "/CN=localhost",
                "-keyout", "server.key", "-out", "server.csr", directory=path)
        (path / "server.ext").write_text(
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
        )
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-sha384", "-extfile", "server.ext",
                "-out", "server.pem", directory=path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path / "server.pem", path / "server.key")
        # Require the iSH client to select HTTP/1.1 when HTTP/2 is offered.
        context.set_alpn_protocols(["h2", "http/1.1"])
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
export CODEXPAD_FORCE_RUSTLS=1 CODEXPAD_TLS_P256=1 CODEXPAD_HTTP1=1 CODEXPAD_AUTH_DIAGNOSTICS=1
printf '%s' '{ca}' | base64 -d > "$CODEX_CA_CERTIFICATE"
/usr/local/libexec/codexpad/codex-app-server --listen stdio://
"""
            try:
                error = read_rpc_error(args, guest_script, requests, path / "guest.log")
            finally:
                fixture.shutdown()
                thread.join()

    if "405 Method Not Allowed" not in error:
        raise SystemExit(f"Guest TLS did not reach the fixture: {error}")
    print("PASS: packaged iSH client verified TLS and received HTTP 405")


def read_rpc_error(args, guest_script, requests, guest_log):
    messages = queue.Queue()
    with guest_log.open("w+") as log, subprocess.Popen(
        [args.ish, "-f", args.root, "/bin/sh", "-c", guest_script],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
        text=True, errors="replace",
    ) as guest:
        def read_stdout():
            for line in guest.stdout:
                messages.put(line)
            messages.put(None)

        reader = threading.Thread(target=read_stdout, daemon=True)
        reader.start()
        try:
            for request in requests:
                guest.stdin.write(json.dumps(request) + "\n")
            guest.stdin.flush()
            deadline = time.monotonic() + 65
            while True:
                line = messages.get(timeout=max(0, deadline - time.monotonic()))
                if line is None:
                    log.seek(0)
                    for diagnostic in log:
                        if "illegal instruction at" in diagnostic:
                            print(diagnostic.rstrip())
                    raise SystemExit("Guest app-server exited before answering the TLS request")
                try:
                    reply = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if reply.get("id") == 2:
                    return reply.get("error", {}).get("message", "unexpected success")
        except queue.Empty:
            raise SystemExit("Guest app-server timed out during the TLS request") from None
        finally:
            guest.stdin.close()
            try:
                guest.wait(timeout=5)
            except subprocess.TimeoutExpired:
                guest.kill()
                guest.wait()
            reader.join(timeout=1)


if __name__ == "__main__":
    main()
