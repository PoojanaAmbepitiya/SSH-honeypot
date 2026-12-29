import socket
import threading
import paramiko
from logger import log_event
from shell import run_fake_shell

HOST = "0.0.0.0"
PORT = 2222
HOST_KEY = paramiko.RSAKey(filename="custom-ssh-honeypot/server.key")
SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"

class HoneypotSSHServer(paramiko.ServerInterface):
    """Defines fake SSH server responds for client requests."""

    def __init__(self, src_ip: str, src_port: int):
        self.src_ip = src_ip
        self.src_port = src_port
        self.username = "root"
        self.shell_event = threading.Event()

    def check_channel_request(self, kind: str, chanid: int) -> int:
        #allow standard interactive 'session' channels

        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username: str) -> str:
        # Advertise password auth so bots try brute-forcing passwords
        return "password"
    
    def check_auth_password(self, username: str, password: str) -> int:
        # Log EVERY credential attempt, then let them in to trap their commands
        self.username = username
        log_event(
            "login_attempt",
            self.src_ip,
            self.src_port,
            username=username,
            password=password,
            accepted=True,
        )
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
        # Approve pseudo-terminal allocation so interactive SSH clients work 
        return True

    def check_channel_shell_request(self, channel) -> bool:
        #signal that the client is ready for the interactive shell
        self.shell_event.set()
        return True

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        # Bots often run single commands directly (e.g. `ssh root@ip "uname -a"`
        cmd_str = command.decode("utf-8", errors="ignore").strip()
        log_event(
            "exec_command",
            self.src_ip,
            self.src_port,
            username=self.username,
            command=cmd_str,
        )
        channel.sendall(b"Linux prod-web-01 5.15.0-91-generic x86_64 GNU/Linux\n")
        channel.send_exit_status(0)
        channel.close()
        return True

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

        # Wait up to 20 seconds for the attacker to open a channel after auth
        channel = transport.accept(20)
        if channel is None:
            return
        
        # Wait up to 10 seconds for a shell request
        server.shell_event.wait(10)
        if server.shell_event.is_set():
            run_fake_shell(channel, src_ip, src_port, server.username)
    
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
                daemon=True
            )
            t.start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot...")
    finally:
        sock.close()

if __name__ == "__main__":
    start_honeypot()