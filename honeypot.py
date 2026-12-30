import os
import socket
import threading
import paramiko
from dotenv import load_dotenv
from logger import log_event
from shell import FakeShellSession, run_fake_shell

# Load .env from current directory or script directory
_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_BASE_DIR, ".env"))
load_dotenv()

HOST = os.getenv("HOST", "0.0.0.0").strip()
PORT = int(os.getenv("PORT", "2222").strip())
HOST_KEY_PATH = os.getenv("HOST_KEY_PATH", "custom-ssh-honeypot/server.key").strip()
SSH_BANNER = os.getenv("SSH_BANNER", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").strip()

# Resolve relative HOST_KEY_PATH against script directory if not found in CWD
if not os.path.exists(HOST_KEY_PATH):
    _alt_key_path = os.path.join(_BASE_DIR, HOST_KEY_PATH)
    if os.path.exists(_alt_key_path):
        HOST_KEY_PATH = _alt_key_path

HOST_KEY = paramiko.RSAKey(filename=HOST_KEY_PATH)


class HoneypotSSHServer(paramiko.ServerInterface):
    """Defines fake SSH server responses for client requests."""

    def __init__(self, src_ip: str, src_port: int):
        self.src_ip = src_ip
        self.src_port = src_port
        self.username = "root"
        self.attempts = 0
        self.shell_session = FakeShellSession(username=self.username)
        self.shell_event = threading.Event()
        self._cond = threading.Condition()
        self._channel_requests: dict[int, tuple[str, str | None]] = {}

    def check_channel_request(self, kind: str, chanid: int) -> int:
        # Allow standard interactive/exec 'session' channels
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str) -> str:
        # Advertise password auth so bots try brute-forcing passwords
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        # Reject the 1st attempt to defeat accept-all honeypot checks; accept on the 2nd
        self.attempts += 1
        accepted = self.attempts >= 2
        if accepted:
            self.username = username
            self.shell_session.set_username(username)

        log_event(
            "login_attempt",
            self.src_ip,
            self.src_port,
            username=username,
            password=password,
            accepted=accepted,
        )
        return paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED

    def check_channel_pty_request(
        self, channel, term, width, height, pixelwidth, pixelheight, modes
    ) -> bool:
        # Approve pseudo-terminal allocation so interactive SSH clients work
        return True

    def check_channel_shell_request(self, channel) -> bool:
        # Signal that the client is ready for the interactive shell
        with self._cond:
            self._channel_requests[channel.get_id()] = ("shell", None)
            self.shell_event.set()
            self._cond.notify_all()
        return True

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        # Queue exec command so Paramiko sends CHANNEL_SUCCESS before we write output
        cmd_str = command.decode("utf-8", errors="ignore").strip()
        with self._cond:
            self._channel_requests[channel.get_id()] = ("exec", cmd_str)
            self._cond.notify_all()
        return True

    def wait_for_channel_request(
        self, chan_id: int, timeout: float = 10.0
    ) -> tuple[str | None, str | None]:
        """Waits for a shell or exec request on the specified channel ID."""
        with self._cond:
            if chan_id not in self._channel_requests:
                self._cond.wait_for(
                    lambda: chan_id in self._channel_requests, timeout=timeout
                )
            return self._channel_requests.pop(chan_id, (None, None))


def handle_client(client_sock: socket.socket, client_addr: tuple):
    """Handles a single attacker connection from TCP handshake to disconnect."""
    src_ip, src_port = client_addr
    log_event("connection_open", src_ip, src_port)
    transport = None

    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = SSH_BANNER
        transport.add_server_key(HOST_KEY)

        server = HoneypotSSHServer(src_ip, src_port)
        transport.start_server(server=server)

        # Allow extra time on the first channel for the 2-attempt auth flow,
        # and loop to capture follow-up Stage 2 exec channels on the same connection
        accept_timeout = 30
        while transport.is_active():
            channel = transport.accept(accept_timeout)
            if channel is None:
                break

            req_type, cmd_str = server.wait_for_channel_request(
                channel.get_id(), timeout=10.0
            )

            if req_type == "shell":
                run_fake_shell(
                    channel,
                    src_ip,
                    src_port,
                    server.username,
                    session=server.shell_session,
                )
                channel.close()
                break

            if req_type == "exec":
                cmd_text = cmd_str or ""
                log_event(
                    "exec_command",
                    src_ip,
                    src_port,
                    username=server.username,
                    command=cmd_text,
                )
                output = server.shell_session.execute(cmd_text)
                if output:
                    channel.sendall(output.encode("utf-8"))
                channel.send_exit_status(server.shell_session.last_exit_code)
                channel.close()
                accept_timeout = 10
                continue

            channel.close()
            break

    except Exception as e:
        log_event("error", src_ip, src_port, message=str(e))
    finally:
        if transport:
            transport.close()
        client_sock.close()
        log_event("connection_closed", src_ip, src_port)


def start_honeypot():
    """Binds the TCP socket and spawns a new thread for each incoming connection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(100)
    print(f"[*] Custom SSH Honeypot listening on {HOST}:{PORT}...")

    try:
        while True:
            client_sock, client_addr = sock.accept()
            t = threading.Thread(
                target=handle_client,
                args=(client_sock, client_addr),
                daemon=True,
            )
            t.start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot...")
    finally:
        sock.close()


if __name__ == "__main__":
    start_honeypot()
