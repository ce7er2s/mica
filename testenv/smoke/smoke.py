#!/usr/bin/env python3
"""Smoke tests for the mica-mcp Docker Compose test environment.

Starts mica-mcp over stdio and exercises representative MCP tools against the
compose targets: target listing, key/password/static/Vault/ProxyJump auth,
exec state and sudo, interactive shell IO and sudo interception, and
SFTP/stream file transfer with compression variants.
"""
import argparse
import base64
import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time

RUNTIME_DIR = "/runtime"
DEFAULT_BIN = "/usr/local/bin/mica-mcp"
DEFAULT_SSH_CONFIG = "/runtime/ssh_config"
DEFAULT_AUTH_CONFIG = "/runtime/auth-config.yaml"
WORK_DIR = "/tmp/mica-smoke"
LOCAL_OUT = os.path.join(WORK_DIR, "out")
LOCAL_FIXTURES = os.path.join(WORK_DIR, "fixtures")
REMOTE_ROOT = "/tmp/mica-smoke-remote"

EXPECTED_ALLOWED = {
    "lab-debian",
    "rocky-strict",
    "lab-alpine",
    "alpine-strict",
    "lab-mismatch",
    "lab-static",
    "lab-vault",
    "lab-badsudo",
    "lab-plain",
    "lab-nopass",
    "lab-tty",
    "lab-dropbear",
}


def build_env():
    return os.environ.copy()


class ToolResult:
    def __init__(self, is_error, data, text):
        self.is_error = is_error
        self.data = data
        self.text = text


class MCPClient:
    def __init__(self, binary, extra_args, stderr_path, env=None):
        self.binary = binary
        self.extra_args = extra_args
        self.env = env or build_env()
        self.stderr_file = open(stderr_path, "wb")
        self.proc = subprocess.Popen(
            [binary] + extra_args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr_file,
            env=self.env,
            bufsize=0,
        )
        self.queue = queue.Queue()
        self.next_id = 1
        self.reader = threading.Thread(target=self._reader, daemon=True)
        self.reader.start()

    def _reader(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    self.queue.put(json.loads(line))
                except json.JSONDecodeError:
                    self.queue.put({"_raw": line.decode("utf-8", "replace")})
        finally:
            self.queue.put({"_eof": True})

    def request(self, method, params=None, timeout=60):
        request_id = self.next_id
        self.next_id += 1
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        self.proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise AssertionError(f"timed out waiting for {method} response")
            try:
                msg = self.queue.get(timeout=remaining)
            except queue.Empty:
                raise AssertionError(f"timed out waiting for {method} response")
            if msg.get("_eof"):
                raise AssertionError(f"mica-mcp exited while waiting for {method}")
            if msg.get("id") != request_id:
                continue
            if "error" in msg:
                raise AssertionError(f"{method} JSON-RPC error: {msg['error']}")
            return msg.get("result", {})

    def notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self.proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def initialize(self):
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "mica-testenv-smoke", "version": "1.0"},
            },
        )
        self.notify("notifications/initialized")
        return result

    def call_tool(self, name, arguments, timeout=60):
        result = self.request(
            "tools/call", {"name": name, "arguments": arguments}, timeout=timeout
        )
        content = result.get("content") or []
        text = "".join(
            block.get("text", "") for block in content if block.get("type") == "text"
        )
        try:
            data = json.loads(text) if text else {}
        except json.JSONDecodeError:
            data = {"raw": text}
        return ToolResult(bool(result.get("isError")), data, text)

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        try:
            self.stderr_file.close()
        except OSError:
            pass


def tool_ok(client, name, arguments, timeout=60):
    result = client.call_tool(name, arguments, timeout=timeout)
    if result.is_error:
        raise AssertionError(f"{name} failed: {result.text[:800]}")
    return result.data


def tool_err(client, name, arguments, timeout=60):
    result = client.call_tool(name, arguments, timeout=timeout)
    if not result.is_error:
        raise AssertionError(f"{name} expected error, got: {result.text[:500]}")
    error = result.data.get("error", result.data)
    if not isinstance(error, dict) or "code" not in error:
        raise AssertionError(f"{name} malformed error envelope: {result.text[:500]}")
    return error


def assert_eq(actual, expected, what):
    if actual != expected:
        raise AssertionError(f"{what}: expected {expected!r}, got {actual!r}")


def assert_in(needle, haystack, what):
    if needle not in haystack:
        raise AssertionError(f"{what}: expected {needle!r} in {haystack!r}")


def assert_not_in(needle, haystack, what):
    if needle in haystack:
        raise AssertionError(f"{what}: did not expect {needle!r} in {haystack!r}")


class Smoke:
    def __init__(self, binary, ssh_config, stderr_path, ttl="600s", skip_ttl=False):
        self.binary = binary
        self.ssh_config = ssh_config
        self.stderr_path = stderr_path
        self.ttl = ttl
        self.skip_ttl = skip_ttl
        self.client = None
        self.sessions = {}
        self.checks = []

    def start(self):
        runtime_dir = os.path.join(WORK_DIR, "mica-runtime")
        shutil.rmtree(runtime_dir, ignore_errors=True)
        os.makedirs(runtime_dir, exist_ok=True)
        self.client = MCPClient(
            self.binary,
            [
                "-config",
                self.ssh_config,
                "-auth-config",
                DEFAULT_AUTH_CONFIG,
                "-runtime-dir",
                runtime_dir,
                "-ttl",
                self.ttl,
                "-max-output",
                "1048576",
            ],
            self.stderr_path,
        )
        self.client.initialize()

    def stop(self):
        if self.client:
            self.client.close()
            self.client = None

    def check(self, name, fn):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - report every check
            print(f"FAIL {name}: {exc}")
            self.checks.append((name, False, str(exc)))
            return False
        print(f"PASS {name}")
        self.checks.append((name, True, ""))
        return True

    # ---- helpers ---------------------------------------------------------

    def connect(self, alias, preferred_auth=None):
        args = {"alias": alias}
        if preferred_auth:
            args["preferred_auth"] = preferred_auth
        data = tool_ok(self.client, "ssh_connect", args)
        sid = data.get("session_id")
        if not sid:
            raise AssertionError(f"ssh_connect {alias} returned no session_id: {data}")
        self.sessions[alias] = sid
        return data

    def connect_cached(self, alias):
        sid = self.sessions.get(alias)
        if not sid:
            self.connect(alias)
            sid = self.sessions[alias]
        return sid

    def exec(self, sid, command, **kwargs):
        kwargs = dict(kwargs)
        request_timeout = kwargs.pop("timeout", 60)
        args = {"session_id": sid, "command": command}
        args.update(kwargs)
        return tool_ok(self.client, "ssh_exec", args, timeout=request_timeout)

    def exec_ok(self, sid, command, **kwargs):
        result = self.exec(sid, command, **kwargs)
        if result.get("exit_code") != 0:
            raise AssertionError(
                f"exec {command!r} exit={result.get('exit_code')} stdout={result.get('stdout')!r} stderr={result.get('stderr')!r}"
            )
        return result

    def shell_command(self, shell_id, command, timeout=10):
        marker = "__MICA_CMD_DONE__"
        tool_ok(
            self.client,
            "ssh_shell_write",
            {
                "shell_id": shell_id,
                "data": command + "; printf '%s%s\\n' __MICA_ CMD_DONE__\n",
            },
        )
        data, events, last = self.shell_read_until(shell_id, marker, timeout=timeout)
        return data, events, last

    def shell_read_until(self, shell_id, needle=None, timeout=10, events_wanted=None):
        deadline = time.time() + timeout
        data = ""
        events = []
        last = None
        while time.time() < deadline:
            result = tool_ok(
                self.client,
                "ssh_shell_read",
                {"shell_id": shell_id, "timeout_ms": 300, "max_bytes": 65536},
            )
            last = result
            data += result.get("data") or ""
            events.extend(result.get("events") or [])
            if needle is not None and needle in data:
                return data, events, last
            if events_wanted is not None:
                if any(e.get("type") == events_wanted for e in events):
                    return data, events, last
            if result.get("closed") and needle is None and events_wanted is None:
                return data, events, last
        raise AssertionError(
            f"shell read timeout: needle={needle!r} events={events_wanted!r} data_tail={data[-400:]!r} events={events!r}"
        )

    def upload(self, sid, **kwargs):
        args = {"session_id": sid}
        args.update(kwargs)
        return tool_ok(self.client, "ssh_upload", args, timeout=120)

    def download(self, sid, **kwargs):
        args = {"session_id": sid}
        args.update(kwargs)
        return tool_ok(self.client, "ssh_download", args, timeout=120)

    # ---- target listing and errors --------------------------------------

    def check_list_targets(self):
        data = tool_ok(self.client, "ssh_list_targets", {})
        targets = {t["alias"]: t for t in data.get("targets", [])}
        assert_eq(set(targets), EXPECTED_ALLOWED, "listed target aliases")
        assert "hidden-target" not in targets, "hidden target must not be listed"
        assert "bastion" not in targets, "bastion must not be listed"

        deb = targets["lab-debian"]
        assert_eq(deb["hostname"], "debian-target", "lab-debian hostname")
        assert_eq(deb["user"], "keyuser", "lab-debian user")
        assert_eq(deb["port"], 22, "lab-debian port")
        assert_eq(deb["proxy_via"], "bastion", "lab-debian proxy_via")
        assert_eq(deb["host_key_verification"], "disabled", "lab-debian host key")
        assert_in("host_key_verification_disabled", deb["warnings"], "lab-debian warning")
        assert_eq(deb["transfer_mode"], "auto", "lab-debian transfer mode")
        assert_in("lab", deb["tags"], "lab-debian tags")
        assert deb.get("description"), "lab-debian description missing"

        rocky = targets["rocky-strict"]
        assert_eq(rocky["proxy_via"], "bastion", "rocky-strict proxy_via")
        assert_eq(
            rocky["host_key_verification"], "enabled", "rocky-strict host key"
        )
        assert_eq(rocky["warnings"], [], "rocky-strict warnings")

        assert_eq(
            targets["lab-static"]["auth_chain"],
            ["static-ghost", "static"],
            "lab-static auth_chain",
        )
        assert_eq(
            targets["lab-vault"]["auth_chain"],
            ["vault-ghost", "vault"],
            "lab-vault auth_chain",
        )
        assert_eq(targets["lab-alpine"]["auth_chain"], [], "lab-alpine default auth_chain")

        db = targets["lab-dropbear"]
        assert_eq(db["transfer_mode"], "stream", "lab-dropbear transfer_mode")
        assert_eq(db["host_key_verification"], "disabled", "lab-dropbear host key")
        assert_in("host_key_verification_disabled", db["warnings"], "lab-dropbear warning")
        assert_in("bmc", db["tags"], "lab-dropbear tags")

    def check_list_targets_tag_filter(self):
        data = tool_ok(self.client, "ssh_list_targets", {"tag": "lab"})
        aliases = {t["alias"] for t in data.get("targets", [])}
        assert "lab-alpine" in aliases, "tag=lab should include lab-alpine"
        assert "rocky-strict" not in aliases, "tag=lab should exclude rocky-strict"
        assert "alpine-strict" not in aliases, "tag=lab should exclude alpine-strict"
        for target in data.get("targets", []):
            assert_in("lab", target["tags"], f"{target['alias']} missing lab tag")
        empty = tool_ok(self.client, "ssh_list_targets", {"tag": "no-such-tag"})
        assert_eq(empty.get("targets"), [], "no-such-tag targets")

    def check_target_errors(self):
        err = tool_err(self.client, "ssh_connect", {"alias": "does-not-exist"})
        assert_eq(err["code"], "target_not_found", "unknown alias error")
        err = tool_err(self.client, "ssh_connect", {"alias": "hidden-target"})
        assert_eq(err["code"], "target_not_allowed", "hidden alias error")
        err = tool_err(self.client, "ssh_connect", {"alias": "-oProxyCommand=/bin/true"})
        assert_eq(err["code"], "target_not_found", "invalid alias error")
        err = tool_err(
            self.client,
            "ssh_connect",
            {"alias": "lab-alpine", "preferred_auth": "bogus"},
        )
        assert_eq(err["code"], "invalid_argument", "invalid preferred_auth error")

    # ---- connections / auth ---------------------------------------------

    def check_connect_key_direct(self):
        data = self.connect("lab-alpine")
        assert_eq(data["auth_source"], "ssh_config", "lab-alpine auth_source")
        assert_eq(data["user"], "keyuser", "lab-alpine user")
        assert_eq(data["host_key_verification"], "disabled", "lab-alpine hk")
        assert_eq(
            data["warnings"],
            ["host_key_verification_disabled"],
            "lab-alpine warnings",
        )
        info = tool_ok(
            self.client,
            "ssh_session_info",
            {"session_id": data["session_id"]},
        )
        assert_eq(info["alive"], True, "lab-alpine alive")
        assert info["is_root"] in (None, False), f"lab-alpine is_root={info['is_root']!r}"
        assert_eq(info["cwd"], None, "lab-alpine initial cwd")
        assert_eq(info["auth_source"], "ssh_config", "lab-alpine info auth")
        assert_eq(info["idle_ttl_sec"], 600, "lab-alpine idle_ttl_sec")
        out = self.exec_ok(data["session_id"], "id -un; uname -n")["stdout"]
        assert_in("keyuser", out, "lab-alpine whoami")
        assert_in("alpine-target", out, "lab-alpine uname")

    def check_connect_proxyjump(self):
        data = self.connect("lab-debian")
        assert_eq(data["auth_source"], "ssh_config", "lab-debian auth_source")
        assert_eq(data["user"], "keyuser", "lab-debian user")
        out = self.exec_ok(data["session_id"], "id -un; uname -n")["stdout"]
        assert_in("keyuser", out, "lab-debian whoami")
        assert_in("debian-target", out, "lab-debian uname via bastion")

    def check_connect_strict_hostkey(self):
        data = self.connect("alpine-strict")
        assert_eq(data["host_key_verification"], "enabled", "alpine-strict hk")
        assert_eq(data["warnings"], [], "alpine-strict warnings")
        self.exec_ok(data["session_id"], "true")
        data = self.connect("rocky-strict")
        assert_eq(data["host_key_verification"], "enabled", "rocky-strict hk")
        assert_eq(data["warnings"], [], "rocky-strict warnings")
        out = self.exec_ok(data["session_id"], "uname -n")["stdout"]
        assert_in("rocky-target", out, "rocky-strict uname")

    def check_connect_static_password(self):
        data = self.connect("lab-static")
        assert_eq(data["auth_source"], "static", "lab-static auth_source")
        assert_eq(data["user"], "pwuser", "lab-static user")
        out = self.exec_ok(data["session_id"], "id -un")["stdout"]
        assert_in("pwuser", out, "lab-static id")

    def check_connect_vault_password(self):
        data = self.connect("lab-vault")
        assert_eq(data["auth_source"], "vault", "lab-vault auth_source")
        assert_eq(data["user"], "vaultuser", "lab-vault user")
        out = self.exec_ok(data["session_id"], "id -un")["stdout"]
        assert_in("vaultuser", out, "lab-vault id")
        # Vault-provided sudo_password should be usable for sudo as well.
        self.exec_ok(data["session_id"], "sudo -k")
        res = self.exec_ok(
            data["session_id"], "id -u", handle_sudo=True
        )
        assert_eq(res["sudo_mode"], "password", "lab-vault sudo mode")
        assert_eq(res["stdout"].strip(), "0", "lab-vault sudo id")

    def check_preferred_auth_static(self):
        data = self.connect("lab-alpine", preferred_auth="static-keyuser")
        assert_eq(data["auth_source"], "static-keyuser", "preferred_auth static source")
        assert_eq(data["user"], "keyuser", "preferred_auth static user")
        out = self.exec_ok(data["session_id"], "id -un")["stdout"]
        assert_in("keyuser", out, "preferred_auth static id")
        tool_ok(
            self.client,
            "ssh_disconnect",
            {"session_id": data["session_id"]},
        )
        self.sessions.pop("lab-alpine", None)
        # reconnect default key session for later checks
        self.connect("lab-alpine")

    def check_host_key_mismatch(self):
        err = tool_err(self.client, "ssh_connect", {"alias": "lab-mismatch"})
        assert_eq(
            err["code"],
            "host_key_verification_failed",
            "mismatch error code",
        )
        details = err.get("details") or {}
        stderr = str(details.get("stderr", "")).lower()
        assert (
            "host key verification failed" in stderr
            or "remote host identification has changed" in stderr
        ), f"unexpected mismatch details: {err}"

    def check_list_sessions(self):
        data = tool_ok(self.client, "ssh_list_sessions", {})
        sessions = {s["session_id"]: s for s in data.get("sessions", [])}
        alpine_sid = self.sessions["lab-alpine"]
        assert_in(alpine_sid, sessions, "list_sessions includes lab-alpine")
        entry = sessions[alpine_sid]
        assert_eq(entry["alias"], "lab-alpine", "session alias")
        assert_eq(entry["user"], "keyuser", "session user")
        assert isinstance(entry["shell_count"], int), "session shell_count type"

    def check_disconnect_closes_shells(self):
        data = self.connect("lab-alpine")
        sid = data["session_id"]
        sh = tool_ok(
            self.client,
            "ssh_shell_open",
            {"session_id": sid, "cols": 80, "rows": 24},
        )
        shell_id = sh["shell_id"]
        res = tool_ok(self.client, "ssh_disconnect", {"session_id": sid})
        assert_eq(res["closed"], True, "disconnect closed")
        assert res["closed_shells"] >= 1, f"closed_shells={res['closed_shells']}"
        err = tool_err(self.client, "ssh_session_info", {"session_id": sid})
        assert_eq(err["code"], "session_not_found", "disconnected session info")
        err = tool_err(self.client, "ssh_shell_read", {"shell_id": shell_id})
        assert_eq(err["code"], "shell_not_found", "shell after disconnect")
        self.sessions.pop("lab-alpine", None)

    # ---- exec state and sudo --------------------------------------------

    def check_exec_state_and_io(self):
        sid = self.connect_cached("lab-alpine")
        res = self.exec_ok(sid, "pwd")
        assert_in("/home/keyuser", res["stdout"], "initial pwd")
        assert_eq(res["state_persisted"], True, "initial state_persisted")
        assert_eq(res["sudo_mode"], "none", "initial sudo_mode")

        res = self.exec_ok(sid, "cd /tmp && export MICA_SMOKE_VAR=persisted")
        assert_eq(res["state_persisted"], True, "cd/export state_persisted")
        res = self.exec_ok(sid, 'pwd; printf "%s\\n" "$MICA_SMOKE_VAR"')
        lines = res["stdout"].splitlines()
        assert_eq(lines[0], "/tmp", "persistent cwd")
        assert_eq(lines[1], "persisted", "persistent env")
        info = tool_ok(self.client, "ssh_session_info", {"session_id": sid})
        assert_eq(info["cwd"], "/tmp", "session_info cwd")

        res = self.exec_ok(
            sid,
            'printf "%s\\n" "$SMOKE_EXPLICIT"',
            env={"SMOKE_EXPLICIT": "explicit-1"},
        )
        assert_eq(res["stdout"].strip(), "explicit-1", "explicit env output")
        res = self.exec_ok(sid, 'printf "%s\\n" "$SMOKE_EXPLICIT"')
        assert_eq(res["stdout"].strip(), "explicit-1", "explicit env persisted")

        res = self.exec_ok(sid, "pwd", cwd="/")
        assert_eq(res["stdout"].strip(), "/", "per-call cwd override")
        res = self.exec_ok(sid, "pwd")
        assert_eq(res["stdout"].strip(), "/", "final cwd stored")
        self.exec_ok(sid, "cd /tmp")

    def check_exec_stdin_exit_timeout_truncation(self):
        sid = self.connect_cached("lab-alpine")
        res = self.exec_ok(sid, "cat", stdin="hello-stdin\n")
        assert_eq(res["stdout"], "hello-stdin\n", "stdin text")

        payload = b"\x00\x01\x02\xff"
        res = self.exec_ok(
            sid,
            "wc -c",
            stdin_base64=base64.b64encode(payload).decode(),
        )
        assert_eq(res["stdout"].strip(), "4", "stdin base64 length")

        res = self.exec(
            sid,
            "sh -c 'echo out; echo err >&2; exit 7'",
        )
        assert_eq(res["exit_code"], 7, "non-zero exit code")
        assert_eq(res["stdout"], "out\n", "non-zero stdout")
        assert_eq(res["stderr"], "err\n", "non-zero stderr")
        assert_eq(res["timed_out"], False, "non-zero timed_out")

        # Timeout must return after killing the local ssh process, not after
        # the remote command or the ControlMaster-held pipe ends close.
        start = time.time()
        res = self.exec(sid, "sleep 4", timeout_sec=1)
        elapsed = time.time() - start
        assert_eq(res["timed_out"], True, "timeout flag")
        assert_eq(res["exit_code"], None, "timeout exit code")
        assert_eq(res["state_persisted"], False, "timeout state_persisted")
        assert elapsed >= 0.9, f"timeout returned too early: {elapsed:.2f}s"
        assert (
            elapsed < 2.5
        ), f"timeout wall clock not bounded by local process exit: {elapsed:.2f}s"
        res = self.exec_ok(sid, "echo alive")
        assert_eq(res["stdout"], "alive\n", "session alive after timeout")

        res = self.exec(
            sid,
            "head -c 4096 /dev/zero | tr '\\0' 'x'; head -c 4096 /dev/zero | tr '\\0' 'y' >&2",
            max_output_bytes=100,
        )
        assert_eq(res["exit_code"], 0, "truncation exit")
        assert_eq(len(res["stdout"]), 100, "stdout truncation length")
        assert_eq(res["stdout_truncated"], True, "stdout_truncated flag")
        assert_eq(len(res["stderr"]), 100, "stderr truncation length")
        assert_eq(res["stderr_truncated"], True, "stderr_truncated flag")

        err = tool_err(
            self.client,
            "ssh_exec",
            {
                "session_id": sid,
                "command": "true",
                "env": {"BAD-NAME": "x"},
            },
        )
        assert_eq(err["code"], "invalid_argument", "invalid env key")

        err = tool_err(
            self.client,
            "ssh_exec",
            {
                "session_id": sid,
                "command": "cat",
                "stdin": "data",
                "handle_sudo": True,
            },
        )
        assert_eq(
            err["code"],
            "unsupported_argument_combination",
            "sudo with stdin rejected",
        )

    def check_exec_sudo_paths(self):
        sid = self.connect_cached("lab-alpine")
        self.exec_ok(sid, "sudo -k")
        res = self.exec_ok(sid, "id -u", handle_sudo=True)
        assert_eq(res["sudo_mode"], "password", "sudo password mode")
        assert_eq(res["stdout"].strip(), "0", "sudo password id")
        res = self.exec_ok(sid, "id -u", handle_sudo=True)
        assert_eq(res["sudo_mode"], "cached", "sudo cached mode")
        assert_eq(res["stdout"].strip(), "0", "sudo cached id")

        data = self.connect("lab-badsudo")
        bad_sid = data["session_id"]
        self.exec_ok(bad_sid, "sudo -k")
        err = tool_err(
            self.client,
            "ssh_exec",
            {"session_id": bad_sid, "command": "id -u", "handle_sudo": True},
        )
        assert_eq(err["code"], "sudo_auth_failed", "wrong sudo password")
        tool_ok(self.client, "ssh_disconnect", {"session_id": bad_sid})
        self.sessions.pop("lab-badsudo", None)

        plain = self.connect("lab-plain")
        err = tool_err(
            self.client,
            "ssh_exec",
            {"session_id": plain["session_id"], "command": "id -u", "handle_sudo": True},
        )
        assert_eq(
            err["code"], "sudo_credentials_unavailable", "missing sudo creds"
        )
        tool_ok(self.client, "ssh_disconnect", {"session_id": plain["session_id"]})
        self.sessions.pop("lab-plain", None)

        nopass = self.connect("lab-nopass")
        res = self.exec_ok(nopass["session_id"], "id -u", handle_sudo=True)
        assert_eq(res["sudo_mode"], "cached", "NOPASSWD sudo mode")
        assert_eq(res["stdout"].strip(), "0", "NOPASSWD sudo id")
        tool_ok(self.client, "ssh_disconnect", {"session_id": nopass["session_id"]})
        self.sessions.pop("lab-nopass", None)

        tty = self.connect("lab-tty")
        err = tool_err(
            self.client,
            "ssh_exec",
            {"session_id": tty["session_id"], "command": "id -u", "handle_sudo": True},
        )
        assert_eq(err["code"], "sudo_requires_tty", "requiretty error")
        tool_ok(self.client, "ssh_disconnect", {"session_id": tty["session_id"]})
        self.sessions.pop("lab-tty", None)

        root = self.connect("lab-dropbear")
        info = tool_ok(
            self.client, "ssh_session_info", {"session_id": root["session_id"]}
        )
        assert_eq(info["is_root"], True, "dropbear is_root")
        res = self.exec_ok(root["session_id"], "id -u", handle_sudo=True)
        assert_eq(res["sudo_mode"], "none", "root sudo_mode")
        assert_eq(res["stdout"].strip(), "0", "root id")

    # ---- interactive shell ----------------------------------------------

    def check_shell_io_resize_sudo_close(self):
        data = self.connect("lab-alpine")
        sid = data["session_id"]
        sh1 = tool_ok(
            self.client,
            "ssh_shell_open",
            {"session_id": sid, "cols": 80, "rows": 24},
        )
        sh2 = tool_ok(
            self.client,
            "ssh_shell_open",
            {"session_id": sid, "cols": 80, "rows": 24},
        )
        shell1 = sh1["shell_id"]
        shell2 = sh2["shell_id"]
        assert shell1 != shell2, "shell ids must be distinct"
        info = tool_ok(self.client, "ssh_session_info", {"session_id": sid})
        assert_eq(len(info["shells"]), 2, "two shells listed")
        for shell in info["shells"]:
            assert_eq(shell["closed"], False, "shell open not closed")

        out, _, _ = self.shell_command(shell1, "echo SHELL_READY")
        assert_in("SHELL_READY", out, "shell echo")

        self.shell_command(shell1, "cd /tmp && export SHELLVAR=one; echo STATE_OK")
        out, _, _ = self.shell_command(shell1, 'pwd; echo "VAR:$SHELLVAR"')
        assert_in("/tmp", out, "shell cwd")
        assert_in("VAR:one", out, "shell exported var")

        out2, _, _ = self.shell_command(shell2, 'pwd; echo "VAR:$SHELLVAR"')
        assert_in("/home/keyuser", out2, "second shell independent cwd")
        assert_not_in("VAR:one", out2, "second shell independent env")

        res = tool_ok(
            self.client,
            "ssh_shell_resize",
            {"shell_id": shell1, "cols": 120, "rows": 40},
        )
        assert_eq(res["ok"], True, "shell resize ok")
        out, _, _ = self.shell_command(shell1, "stty size")
        assert_in("40 120", out, "resized PTY dimensions")

        tool_ok(self.client, "ssh_shell_write", {"shell_id": shell1, "data": "sudo -k\n"})
        time.sleep(0.3)
        tool_ok(self.client, "ssh_shell_read", {"shell_id": shell1, "timeout_ms": 300})
        res = tool_ok(
            self.client,
            "ssh_shell_write",
            {"shell_id": shell1, "data": "sudo id\n", "handle_sudo": True},
        )
        assert_eq(res["sudo_armed"], True, "shell sudo armed")
        out, events, _ = self.shell_read_until(shell1, "uid=0", timeout=12)
        assert_in("uid=0", out, "shell sudo output")
        event_types = [e.get("type") for e in events]
        assert_in("sudo_password_injected", event_types, "shell sudo event")
        with open(os.path.join(RUNTIME_DIR, "passwords", "keyuser_pw"), encoding="utf-8") as f:
            secret = f.read().strip()
        assert_not_in(secret, out, "sudo password must not be echoed")

        # handle_sudo with no credentials emits a warning event and does not arm.
        bad = self.connect("lab-badsudo")
        bad_sid = bad["session_id"]
        bad_shell = tool_ok(
            self.client,
            "ssh_shell_open",
            {"session_id": bad_sid, "cols": 80, "rows": 24},
        )["shell_id"]
        tool_ok(
            self.client,
            "ssh_shell_write",
            {"shell_id": bad_shell, "data": "sudo -k\n"},
        )
        time.sleep(0.3)
        tool_ok(
            self.client,
            "ssh_shell_read",
            {"shell_id": bad_shell, "timeout_ms": 300},
        )
        res = tool_ok(
            self.client,
            "ssh_shell_write",
            {"shell_id": bad_shell, "data": "sudo id\n", "handle_sudo": True},
        )
        assert_eq(res["sudo_armed"], True, "bad sudo armed")
        out, events, _ = self.shell_read_until(
            bad_shell, timeout=12, events_wanted="sudo_auth_failed"
        )
        assert_not_in("uid=0", out, "bad shell sudo should not succeed")
        assert (
            "sudo_auth_failed" in [e.get("type") for e in events]
        ), f"missing sudo_auth_failed event: {events}"
        tool_ok(self.client, "ssh_shell_close", {"shell_id": bad_shell})
        tool_ok(self.client, "ssh_disconnect", {"session_id": bad_sid})
        self.sessions.pop("lab-badsudo", None)

        plain = self.connect("lab-plain")
        plain_sid = plain["session_id"]
        plain_shell = tool_ok(
            self.client,
            "ssh_shell_open",
            {"session_id": plain_sid, "cols": 80, "rows": 24},
        )["shell_id"]
        res = tool_ok(
            self.client,
            "ssh_shell_write",
            {"shell_id": plain_shell, "data": "sudo id\n", "handle_sudo": True},
        )
        assert_eq(res["sudo_armed"], False, "missing shell sudo creds not armed")
        _, events, _ = self.shell_read_until(
            plain_shell, timeout=8, events_wanted="sudo_credentials_unavailable"
        )
        assert (
            "sudo_credentials_unavailable" in [e.get("type") for e in events]
        ), f"missing sudo_credentials_unavailable event: {events}"
        tool_ok(self.client, "ssh_shell_close", {"shell_id": plain_shell})
        tool_ok(self.client, "ssh_disconnect", {"session_id": plain_sid})
        self.sessions.pop("lab-plain", None)

        # Closing a shell leaves the session alive and the other shell usable.
        tool_ok(self.client, "ssh_shell_close", {"shell_id": shell1})
        err = tool_err(
            self.client,
            "ssh_shell_write",
            {"shell_id": shell1, "data": "echo x\n"},
        )
        assert_eq(err["code"], "shell_closed", "write to closed shell")
        out2, _, _ = self.shell_command(shell2, "echo SECOND_ALIVE")
        assert_in("SECOND_ALIVE", out2, "second shell after first close")
        tool_ok(self.client, "ssh_shell_close", {"shell_id": shell2})
        od = self.exec_ok(sid, "echo AFTER_SHELL_CLOSE")
        assert_in("AFTER_SHELL_CLOSE", od["stdout"], "exec after shell close")
        info = tool_ok(self.client, "ssh_session_info", {"session_id": sid})
        assert_eq(info["alive"], True, "session alive after shell close")

        err = tool_err(
            self.client,
            "ssh_exec",
            {"session_id": shell1, "command": "true"},
        )
        assert_eq(err["code"], "session_not_found", "shell id rejected as session")
        err = tool_err(
            self.client,
            "ssh_shell_read",
            {"shell_id": sid},
        )
        assert_eq(err["code"], "shell_not_found", "session id rejected as shell")

    # ---- file transfer ---------------------------------------------------

    def prepare_fixtures(self):
        shutil.rmtree(LOCAL_FIXTURES, ignore_errors=True)
        shutil.rmtree(LOCAL_OUT, ignore_errors=True)
        os.makedirs(os.path.join(LOCAL_FIXTURES, "glob"), exist_ok=True)
        os.makedirs(os.path.join(LOCAL_FIXTURES, "dir1", "sub"), exist_ok=True)
        os.makedirs(os.path.join(LOCAL_FIXTURES, "multi", "subdir"), exist_ok=True)
        os.makedirs(LOCAL_OUT, exist_ok=True)
        with open(os.path.join(LOCAL_FIXTURES, "a.txt"), "wb") as f:
            f.write(b"alpha\n")
        with open(os.path.join(LOCAL_FIXTURES, "b.txt"), "wb") as f:
            f.write(b"bravo\n")
        with open(os.path.join(LOCAL_FIXTURES, "glob", "g1.txt"), "wb") as f:
            f.write(b"g1\n")
        with open(os.path.join(LOCAL_FIXTURES, "glob", "g2.txt"), "wb") as f:
            f.write(b"g2\n")
        with open(os.path.join(LOCAL_FIXTURES, "dir1", "one.txt"), "wb") as f:
            f.write(b"one\n")
        with open(os.path.join(LOCAL_FIXTURES, "dir1", "sub", "two.txt"), "wb") as f:
            f.write(b"two\n")
        with open(os.path.join(LOCAL_FIXTURES, "multi", "file.txt"), "wb") as f:
            f.write(b"file\n")
        with open(os.path.join(LOCAL_FIXTURES, "multi", "subdir", "x.txt"), "wb") as f:
            f.write(b"nested\n")

    def check_files_sftp_inline_rules(self):
        self.prepare_fixtures()
        data = self.connect("lab-alpine")
        sid = data["session_id"]
        self.exec_ok(sid, f"rm -rf {REMOTE_ROOT}")

        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/a.txt",
            content="alpha\n",
            mode="0640",
        )
        assert_eq(up["transfer"], "sftp", "inline upload transport")
        assert_eq(up["matched_count"], 1, "inline upload matched_count")
        assert_eq(up["bytes"], 6, "inline upload bytes")
        assert_eq(up["archive"], None, "inline upload archive")
        res = self.exec_ok(
            sid,
            f"cat {REMOTE_ROOT}/a.txt; echo; stat -c '%a' {REMOTE_ROOT}/a.txt",
        )
        assert_in("alpha", res["stdout"], "uploaded content")
        assert_eq(res["stdout"].splitlines()[-1], "640", "uploaded mode")

        payload = b"\x00\x01\x02\xffbinary"
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/bin.dat",
            content_base64=base64.b64encode(payload).decode(),
            transfer="stream",
        )
        assert_eq(up["transfer"], "stream", "forced stream upload")
        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/bin.dat",
        )
        assert_eq(down["transfer"], "sftp", "inline download transport")
        assert_eq(
            base64.b64decode(down["content_base64"]),
            payload,
            "binary round trip",
        )

        down = self.download(sid, remote_path=f"{REMOTE_ROOT}/a.txt")
        assert_eq(down["transfer"], "sftp", "inline download sftp")
        assert_eq(
            base64.b64decode(down["content_base64"]), b"alpha\n", "inline download"
        )
        assert_eq(down["matched_count"], 1, "inline download matched_count")
        assert_eq(down["archive"], None, "inline download archive")

        local_dest = os.path.join(LOCAL_OUT, "a.txt")
        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/a.txt",
            local_path=local_dest,
        )
        assert_eq(down["transfer"], "sftp", "download to local sftp")
        assert_eq(down["local_path"], local_dest, "download local_path")
        with open(local_dest, "rb") as f:
            assert_eq(f.read(), b"alpha\n", "downloaded local content")

        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/a.txt",
            transfer="stream",
        )
        assert_eq(down["transfer"], "stream", "forced stream download")
        assert_eq(
            base64.b64decode(down["content_base64"]),
            b"alpha\n",
            "forced stream download content",
        )

        # local wildcard -> new remote dir
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/glob",
            local_path=os.path.join(LOCAL_FIXTURES, "glob", "*.txt"),
        )
        assert_eq(up["transfer"], "sftp", "local wildcard transport")
        assert_eq(up["matched_count"], 2, "local wildcard matched_count")
        res = self.exec_ok(sid, f"cat {REMOTE_ROOT}/glob/g1.txt {REMOTE_ROOT}/glob/g2.txt")
        assert_in("g1", res["stdout"], "glob g1")
        assert_in("g2", res["stdout"], "glob g2")

        # single file into existing dir keeps basename
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/glob/",
            local_path=os.path.join(LOCAL_FIXTURES, "a.txt"),
        )
        assert_eq(up["remote_path"], f"{REMOTE_ROOT}/glob/a.txt", "trailing slash dest")

        # multi source into existing file rejected
        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/a.txt",
                "local_path": os.path.join(LOCAL_FIXTURES, "glob", "*.txt"),
            },
        )
        assert_eq(err["code"], "destination_not_directory", "multi to file")

        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/nope",
                "local_path": os.path.join(LOCAL_FIXTURES, "glob", "*.nomatch"),
            },
        )
        assert_eq(err["code"], "no_files_matched", "local wildcard no match")

        # remote wildcard -> local dir
        out_dir = os.path.join(LOCAL_OUT, "remote-glob")
        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/glob/g*.txt",
            local_path=out_dir,
        )
        assert_eq(down["matched_count"], 2, "remote wildcard matched_count")
        assert_eq(down["transfer"], "sftp", "remote wildcard transport")
        with open(os.path.join(out_dir, "g1.txt"), "rb") as f:
            assert_eq(f.read(), b"g1\n", "remote glob g1 content")
        with open(os.path.join(out_dir, "g2.txt"), "rb") as f:
            assert_eq(f.read(), b"g2\n", "remote glob g2 content")

        err = tool_err(
            self.client,
            "ssh_download",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/glob/*.nomatch",
                "local_path": os.path.join(LOCAL_OUT, "nomatch"),
            },
        )
        assert_eq(err["code"], "no_files_matched", "remote wildcard no match")

        existing_file = os.path.join(LOCAL_OUT, "a.txt")
        err = tool_err(
            self.client,
            "ssh_download",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/glob/*.txt",
                "local_path": existing_file,
            },
        )
        assert_eq(err["code"], "destination_not_directory", "remote multi to file")

        tool_ok(self.client, "ssh_disconnect", {"session_id": sid})
        self.sessions.pop("lab-alpine", None)

    def check_files_directory_compression(self):
        data = self.connect("lab-alpine")
        sid = data["session_id"]
        src_dir = os.path.join(LOCAL_FIXTURES, "dir1")
        probe = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/dir-probe.txt",
            content="probe\n",
        )
        assert_eq(probe["transfer"], "sftp", "alpine sftp probe")

        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/dir-auto",
            local_path=src_dir,
            compression="auto",
        )
        assert_eq(up["transfer"], "stream", "directory upload transport")
        assert_eq(up["archive"]["format"], "tar", "dir auto archive format")
        assert_eq(up["archive"]["compression"], "gzip", "alpine auto compression")
        out = self.exec_ok(
            sid, f"cat {REMOTE_ROOT}/dir-auto/one.txt {REMOTE_ROOT}/dir-auto/sub/two.txt"
        )["stdout"]
        assert_in("one", out, "dir auto one")
        assert_in("two", out, "dir auto two")

        self.exec_ok(sid, f"mkdir -p {REMOTE_ROOT}/dir-existing")
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/dir-existing",
            local_path=src_dir,
            compression="none",
        )
        assert_eq(up["archive"]["compression"], "none", "explicit none compression")
        assert_eq(
            up["remote_path"],
            f"{REMOTE_ROOT}/dir-existing/dir1",
            "dir into existing dir basename",
        )
        out = self.exec_ok(sid, f"cat {up['remote_path']}/sub/two.txt")["stdout"]
        assert_eq(out.strip(), "two", "dir existing contents")

        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/dir-gzip",
            local_path=src_dir,
            compression="gzip",
        )
        assert_eq(up["archive"]["compression"], "gzip", "explicit gzip compression")

        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/dir-zstd",
                "local_path": src_dir,
                "compression": "zstd",
            },
        )
        assert_eq(err["code"], "compression_unavailable", "alpine zstd upload")
        details = err.get("details") or {}
        assert_in("remote:zstd", details.get("missing", []), "zstd missing detail")

        for comp in ("auto", "none", "gzip"):
            dest = os.path.join(LOCAL_OUT, f"dir-{comp}")
            down = self.download(
                sid,
                remote_path=f"{REMOTE_ROOT}/dir-auto",
                local_path=dest,
                compression=comp,
            )
            assert_eq(down["transfer"], "stream", f"dir download {comp} transport")
            assert_eq(down["archive"]["format"], "tar", f"dir download {comp} format")
            expected_comp = "gzip" if comp in ("auto", "gzip") else "none"
            assert_eq(
                down["archive"]["compression"],
                expected_comp,
                f"dir download {comp} compression",
            )
            with open(os.path.join(dest, "one.txt"), "rb") as f:
                assert_eq(f.read(), b"one\n", f"dir download {comp} one")
            with open(os.path.join(dest, "sub", "two.txt"), "rb") as f:
                assert_eq(f.read(), b"two\n", f"dir download {comp} two")

        err = tool_err(
            self.client,
            "ssh_download",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/dir-auto",
                "local_path": os.path.join(LOCAL_OUT, "dir-zstd"),
                "compression": "zstd",
            },
        )
        assert_eq(err["code"], "compression_unavailable", "alpine zstd download")

        info = tool_ok(self.client, "ssh_session_info", {"session_id": sid})
        caps = info["capabilities"]
        assert_eq(caps["sftp"], True, "alpine capability sftp")
        assert_eq(caps["tar"], True, "alpine capability tar")
        assert_eq(caps["gzip"], True, "alpine capability gzip")
        assert_eq(caps["zstd"], False, "alpine capability zstd")

        # Known gap: multi-source directory archives are not implemented.
        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/multi",
                "local_path": os.path.join(LOCAL_FIXTURES, "multi", "*"),
            },
        )
        assert_eq(
            err["code"],
            "unsupported_argument_combination",
            "multi-source directory upload known gap",
        )

        tool_ok(self.client, "ssh_disconnect", {"session_id": sid})
        self.sessions.pop("lab-alpine", None)

    def check_files_proxyjump_and_distro_compression(self):
        data = self.connect("lab-debian")
        sid = data["session_id"]
        src_dir = os.path.join(LOCAL_FIXTURES, "dir1")
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/debian-dir",
            local_path=src_dir,
            compression="auto",
        )
        assert_eq(up["archive"]["compression"], "zstd", "debian auto compression")
        out = self.exec_ok(sid, f"cat {REMOTE_ROOT}/debian-dir/one.txt")["stdout"]
        assert_eq(out.strip(), "one", "debian dir content")
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/debian-a.txt",
            local_path=os.path.join(LOCAL_FIXTURES, "a.txt"),
        )
        assert_eq(up["transfer"], "sftp", "debian sftp upload")
        down = self.download(sid, remote_path=f"{REMOTE_ROOT}/debian-a.txt")
        assert_eq(down["transfer"], "sftp", "debian sftp download")
        assert_eq(
            base64.b64decode(down["content_base64"]), b"alpha\n", "debian download content"
        )
        zstd_dest = os.path.join(LOCAL_OUT, "debian-dir-zstd")
        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/debian-dir",
            local_path=zstd_dest,
            compression="zstd",
        )
        assert_eq(down["transfer"], "stream", "debian zstd download transport")
        assert_eq(down["archive"]["format"], "tar", "debian zstd download format")
        assert_eq(down["archive"]["compression"], "zstd", "debian zstd download comp")
        with open(os.path.join(zstd_dest, "sub", "two.txt"), "rb") as f:
            assert_eq(f.read(), b"two\n", "debian zstd download content")

        data = self.connect("rocky-strict")
        sid = data["session_id"]
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/rocky-dir",
            local_path=src_dir,
            compression="auto",
        )
        assert_eq(up["archive"]["compression"], "gzip", "rocky auto compression")
        out = self.exec_ok(sid, f"cat {REMOTE_ROOT}/rocky-dir/sub/two.txt")["stdout"]
        assert_eq(out.strip(), "two", "rocky dir content")
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/rocky-a.txt",
            local_path=os.path.join(LOCAL_FIXTURES, "a.txt"),
        )
        assert_eq(up["transfer"], "sftp", "rocky sftp upload")

    def check_files_stream_fallback_bmc(self):
        data = self.connect("lab-dropbear")
        sid = data["session_id"]
        self.exec_ok(sid, f"rm -rf {REMOTE_ROOT}")

        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/bmc.txt",
            content="bmc-inline\n",
            transfer="auto",
        )
        assert_eq(up["transfer"], "stream", "dropbear auto fallback stream")
        assert_eq(up["matched_count"], 1, "dropbear inline matched_count")
        out = self.exec_ok(sid, f"cat {REMOTE_ROOT}/bmc.txt")["stdout"]
        assert_eq(out, "bmc-inline\n", "dropbear inline content")

        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/bmc.txt",
            transfer="auto",
        )
        assert_eq(down["transfer"], "stream", "dropbear inline download stream")
        assert_eq(
            base64.b64decode(down["content_base64"]),
            b"bmc-inline\n",
            "dropbear inline round trip",
        )

        local_dest = os.path.join(LOCAL_OUT, "bmc-local.txt")
        up = self.upload(
            sid,
            remote_path=f"{REMOTE_ROOT}/bmc-local.txt",
            local_path=os.path.join(LOCAL_FIXTURES, "b.txt"),
            mode="0644",
        )
        assert_eq(up["transfer"], "stream", "dropbear local upload stream")
        down = self.download(
            sid,
            remote_path=f"{REMOTE_ROOT}/bmc-local.txt",
            local_path=local_dest,
        )
        assert_eq(down["transfer"], "stream", "dropbear local download stream")
        with open(local_dest, "rb") as f:
            assert_eq(f.read(), b"bravo\n", "dropbear downloaded content")

        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/bmc-dir",
                "local_path": os.path.join(LOCAL_FIXTURES, "dir1"),
                "compression": "none",
            },
        )
        assert_eq(err["code"], "tar_unavailable", "dropbear tar unavailable")
        details = err.get("details") or {}
        assert_in("remote:tar", details.get("missing", []), "tar missing detail")

        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/bmc-dir",
                "local_path": os.path.join(LOCAL_FIXTURES, "dir1"),
                "compression": "zstd",
            },
        )
        assert_eq(err["code"], "compression_unavailable", "dropbear zstd unavailable")

        err = tool_err(
            self.client,
            "ssh_upload",
            {
                "session_id": sid,
                "remote_path": f"{REMOTE_ROOT}/forced-sftp.txt",
                "content": "x",
                "transfer": "sftp",
            },
        )
        assert_eq(err["code"], "transfer_failed", "dropbear forced sftp fails")

        info = tool_ok(self.client, "ssh_session_info", {"session_id": sid})
        caps = info["capabilities"]
        assert_eq(caps["sftp"], False, "dropbear capability sftp")
        assert_eq(caps["tar"], False, "dropbear capability tar")
        assert_eq(caps["gzip"], True, "dropbear capability gzip")
        assert_eq(caps["zstd"], False, "dropbear capability zstd")

    def check_session_ttl_expiry(self):
        runtime_dir = os.path.join(WORK_DIR, "mica-runtime-ttl")
        shutil.rmtree(runtime_dir, ignore_errors=True)
        os.makedirs(runtime_dir, exist_ok=True)
        stderr_path = os.path.join(WORK_DIR, "mica-mcp-ttl.stderr")
        client = MCPClient(
            self.binary,
            [
                "-config",
                self.ssh_config,
                "-auth-config",
                DEFAULT_AUTH_CONFIG,
                "-runtime-dir",
                runtime_dir,
                "-ttl",
                "2s",
            ],
            stderr_path,
        )
        try:
            client.initialize()
            data = tool_ok(client, "ssh_connect", {"alias": "lab-alpine"})
            sid = data["session_id"]
            time.sleep(3.2)
            err = tool_err(client, "ssh_session_info", {"session_id": sid})
            assert_eq(err["code"], "session_expired", "session TTL expiry")
        finally:
            client.close()

    # ---- orchestration ---------------------------------------------------

    def run(self):
        self.start()
        self.prepare_fixtures()
        checks = [
            ("list_targets", self.check_list_targets),
            ("list_targets_tag_filter", self.check_list_targets_tag_filter),
            ("target_errors", self.check_target_errors),
            ("connect_key_direct", self.check_connect_key_direct),
            ("connect_proxyjump", self.check_connect_proxyjump),
            ("connect_strict_hostkey", self.check_connect_strict_hostkey),
            ("connect_static_password", self.check_connect_static_password),
            ("connect_vault_password", self.check_connect_vault_password),
            ("preferred_auth_static", self.check_preferred_auth_static),
            ("host_key_mismatch", self.check_host_key_mismatch),
            ("list_sessions", self.check_list_sessions),
            ("disconnect_closes_shells", self.check_disconnect_closes_shells),
            ("exec_state_and_io", self.check_exec_state_and_io),
            ("exec_stdin_exit_timeout_truncation", self.check_exec_stdin_exit_timeout_truncation),
            ("exec_sudo_paths", self.check_exec_sudo_paths),
            ("shell_io_resize_sudo_close", self.check_shell_io_resize_sudo_close),
            ("files_sftp_inline_rules", self.check_files_sftp_inline_rules),
            ("files_directory_compression", self.check_files_directory_compression),
            ("files_proxyjump_and_distro_compression", self.check_files_proxyjump_and_distro_compression),
            ("files_stream_fallback_bmc", self.check_files_stream_fallback_bmc),
        ]
        if not self.skip_ttl:
            checks.append(("session_ttl_expiry", self.check_session_ttl_expiry))
        for name, fn in checks:
            self.check(name, fn)
        # Best-effort session cleanup so server shutdown is quick.
        for sid in list(self.sessions.values()):
            try:
                tool_ok(self.client, "ssh_disconnect", {"session_id": sid})
            except Exception:  # noqa: BLE001
                pass
        self.sessions.clear()
        self.stop()
        return self.checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mica-bin", default=DEFAULT_BIN)
    parser.add_argument("--ssh-config", default=DEFAULT_SSH_CONFIG)
    parser.add_argument(
        "--no-ttl-check",
        action="store_true",
        help="skip the extra short-TTL server scenario",
    )
    args = parser.parse_args()

    os.makedirs(WORK_DIR, exist_ok=True)
    for name in os.listdir(WORK_DIR):
        path = os.path.join(WORK_DIR, name)
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                os.remove(path)
            except OSError:
                pass
    stderr_path = os.path.join(WORK_DIR, "mica-mcp.stderr")

    smoke = Smoke(
        args.mica_bin, args.ssh_config, stderr_path, skip_ttl=args.no_ttl_check
    )
    results = smoke.run()
    passed = sum(1 for _, ok, _ in results if ok)
    failed = len(results) - passed
    print(f"\n{passed} passed, {failed} failed, {len(results)} total")
    if failed:
        print(f"mica-mcp stderr log: {stderr_path}")
        try:
            with open(stderr_path, encoding="utf-8", errors="replace") as f:
                tail = f.read()[-4000:]
            if tail.strip():
                print("--- mica-mcp stderr tail ---")
                print(tail)
        except OSError:
            pass
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
