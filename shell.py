from logger import log_event

#fake inputs

FAKE_RESPONSES = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) group=0(root)",
    "pwd": "/root",
    "uname": "Linux",
    "uname -a": "Linux prod-web-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "ls": "backup.tar.gz deploy.sh notes.txt",
    "ls -la": (
        "total 24\r\n"
        "drwx------  3 root root 4096 Dec 10 04:12 .\r\n"
        "drwxr-xr-x 19 root root 4096 Nov 02 09:00 ..\r\n"
        "-rw-r--r--  1 root root 1024 Dec 10 04:12 backup.tar.gz\r\n"
        "-rwxr-xr-x  1 root root  412 Dec 09 18:22 deploy.sh\r\n"
        "-rw-r--r--  1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "cat notes.txt": "DB_HOST=10.0.4.12\r\nTODO: rotate prod keys before Friday",
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\r\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"
    ),
}

def run_fake_shell(channel, src_ip: str, src_port: int, username: str):
    prompt = f"{username}@prod-web-01:~#"
    channel.sendall(
        b"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
    )
    channel.sendall(prompt.encode())

    cmd_buffer = ""

    while True:
        try:
            data = channel.recv(1024)
            if not data:
                break

            text = data.decode("utf-8", errors="ignore")

            for ch in text:

                #handle enter key (\r or \n)
                if ch in ("\r", "\n"):
                    channel.sendall(b"\r\n")
                    cmd = cmd_buffer.strip()
                    cmd_buffer = ""

                    if cmd:
                        log_event("command", src_ip, src_port, username=username, command=cmd)

                        if cmd in ("logout", "quit", "exit"):
                            channel.sendall(b"logout\r\n")
                            return
                        
                        response = handle_command(cmd)
                        if response:
                            channel.sendall((response+ "\r\n").encode())
                    
                    channel.sendall(prompt.encode())

                #to handle backspace (\x7f or \X08)
                elif ch in ("\x7f", "\x08"):
                    if cmd_buffer:
                        cmd_buffer = cmd_buffer[:-1]
                        channel.sendall(b"\b \b")
                
                #Handle ctrl+C (\x03)
                elif ch == "\x03":
                    cmd_buffer = ""
                    channel.sendall(b"^C\r\n" + prompt.encode())

                #Normal printable characters to echo back to there terminal
                else:
                    cmd_buffer += ch
                    channel.sendall(ch.encode())

        except Exception:
            break

def handle_command(cmd: str) -> str:
    """Returns a fake output for common attacker recon and download commands."""
    if cmd in FAKE_RESPONSES:
        return FAKE_RESPONSES[cmd]
    if cmd.startswith(("wget ", "curl ")):
        return "Connecting... failed: Temporary failure in name resolution."
    if cmd.startswith("cd "):
        return ""
    base_cmd = cmd.split()[0]
    return f"bash: {base_cmd}: command not found"

