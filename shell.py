from logger import log_event

# Fake outputs for common attacker recon and post-exploitation commands
FAKE_RESPONSES = {
    # Identity & user recon
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "groups": "root",
    "hostname": "prod-web-01",
    "pwd": "/root",
    "w": (
        " 14:22:01 up 42 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.05\r\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\r\n"
        "root     pts/0    10.0.4.2         14:21    0.00s  0.01s  0.00s w"
    ),
    "who": "root     pts/0        2026-12-30 14:21 (10.0.4.2)",
    "last": (
        "root     pts/0        10.0.4.2         Wed Dec 30 14:21   still logged in\r\n"
        "ubuntu   pts/0        10.0.4.5         Mon Dec 28 09:14 - 10:02  (00:48)\r\n"
        "reboot   system boot  5.15.0-91-generi Tue Nov 18 08:04   still running"
    ),
    "env": (
        "SHELL=/bin/bash\r\n"
        "PWD=/root\r\n"
        "LOGNAME=root\r\n"
        "HOME=/root\r\n"
        "LANG=C.UTF-8\r\n"
        "TERM=xterm-256color\r\n"
        "USER=root\r\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ),
    "printenv": (
        "SHELL=/bin/bash\r\n"
        "PWD=/root\r\n"
        "LOGNAME=root\r\n"
        "HOME=/root\r\n"
        "USER=root\r\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ),

    # System & hardware recon
    "uname": "Linux",
    "uname -a": "Linux prod-web-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "uname -r": "5.15.0-91-generic",
    "uname -m": "x86_64",
    "arch": "x86_64",
    "uptime": " 14:22:01 up 42 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.05",
    "date": "Wed Dec 30 14:22:01 UTC 2026",
    "nproc": "4",
    "lscpu": (
        "Architecture:            x86_64\r\n"
        "  CPU op-mode(s):        32-bit, 64-bit\r\n"
        "CPU(s):                  4\r\n"
        "  Model name:            Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\r\n"
        "  Thread(s) per core:    2\r\n"
        "  Core(s) per socket:    2"
    ),
    "cat /proc/cpuinfo": (
        "processor\t: 0\r\n"
        "vendor_id\t: GenuineIntel\r\n"
        "model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\r\n"
        "cpu MHz\t\t: 2499.998\r\n"
        "cpu cores\t: 2"
    ),
    "cat /etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\r\n'
        'NAME="Ubuntu"\r\n'
        'VERSION_ID="22.04"\r\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\r\n'
        "ID=ubuntu"
    ),
    "free -h": (
        "               total        used        free      shared  buff/cache   available\r\n"
        "Mem:           7.7Gi       1.4Gi       4.2Gi        18Mi       2.1Gi       6.0Gi\r\n"
        "Swap:          2.0Gi          0B       2.0Gi"
    ),
    "free -m": (
        "               total        used        free      shared  buff/cache   available\r\n"
        "Mem:            7892        1432        4310          18        2150        6144\r\n"
        "Swap:           2048           0        2048"
    ),
    "df -h": (
        "Filesystem      Size  Used Avail Use% Mounted on\r\n"
        "/dev/sda1        50G   14G   34G  30% /\r\n"
        "tmpfs           3.9G     0  3.9G   0% /dev/shm\r\n"
        "tmpfs           790M  1.2M  789M   1% /run"
    ),

    # Network recon
    "ifconfig": (
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n"
        "        inet 10.0.4.10  netmask 255.255.255.0  broadcast 10.0.4.255\r\n"
        "        ether 02:42:0a:00:04:0a  txqueuelen 1000  (Ethernet)\r\n"
        "\r\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\r\n"
        "        inet 127.0.0.1  netmask 255.0.0.0"
    ),
    "ip a": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\r\n"
        "    inet 127.0.0.1/8 scope host lo\r\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\r\n"
        "    inet 10.0.4.10/24 brd 10.0.4.255 scope global eth0"
    ),
    "ip addr": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\r\n"
        "    inet 127.0.0.1/8 scope host lo\r\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\r\n"
        "    inet 10.0.4.10/24 brd 10.0.4.255 scope global eth0"
    ),
    "ip route": (
        "default via 10.0.4.1 dev eth0 proto static\r\n"
        "10.0.4.0/24 dev eth0 proto kernel scope link src 10.0.4.10"
    ),
    "netstat -tulnp": (
        "Active Internet connections (only servers)\r\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\r\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd: /usr/sbin\r\n"
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1044/nginx: master\r\n"
        "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1044/nginx: master"
    ),
    "ss -tulnp": (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\r\n"
        'tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))\r\n'
        'tcp   LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=1044,fd=6))\r\n'
        'tcp   LISTEN 0      511          0.0.0.0:443       0.0.0.0:*    users:(("nginx",pid=1044,fd=7))'
    ),
    "cat /etc/hosts": (
        "127.0.0.1 localhost\r\n"
        "10.0.4.10 prod-web-01\r\n"
        "10.0.4.12 db-prod-01"
    ),
    "cat /etc/resolv.conf": "nameserver 127.0.0.53\r\noptions edns0 trust-ad",

    # Processes & persistence
    "ps": (
        "    PID TTY          TIME CMD\r\n"
        "   2410 pts/0    00:00:00 bash\r\n"
        "   2428 pts/0    00:00:00 ps"
    ),
    "ps aux": (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\r\n"
        "root           1  0.0  0.1 166512 11420 ?        Ss   Nov18   0:14 /sbin/init\r\n"
        "root         812  0.0  0.1  15420  8912 ?        Ss   Nov18   0:03 sshd: /usr/sbin/sshd -D\r\n"
        "www-data    1045  0.1  0.3  56124 24800 ?        S    Nov18   4:12 nginx: worker process\r\n"
        "root        2410  0.0  0.0   9840  5120 pts/0    Ss   14:21   0:00 -bash\r\n"
        "root        2431  0.0  0.0  10612  3412 pts/0    R+   14:22   0:00 ps aux"
    ),
    "ps -ef": (
        "UID          PID    PPID  C STIME TTY          TIME CMD\r\n"
        "root           1       0  0 Nov18 ?        00:00:14 /sbin/init\r\n"
        "root         812       1  0 Nov18 ?        00:00:03 sshd: /usr/sbin/sshd -D\r\n"
        "www-data    1045    1044  0 Nov18 ?        00:04:12 nginx: worker process\r\n"
        "root        2410     812  0 14:21 pts/0    00:00:00 -bash\r\n"
        "root        2432    2410  0 14:22 pts/0    00:00:00 ps -ef"
    ),
    "crontab -l": (
        "# m h  dom mon dow   command\r\n"
        "0 3 * * * /root/deploy.sh --backup >> /var/log/backup.log 2>&1"
    ),

    # Filesystem & decoy files
    "ls": "backup.tar.gz  deploy.sh  notes.txt",
    "ls -a": ".  ..  .bash_history  .bashrc  .profile  .ssh  backup.tar.gz  deploy.sh  notes.txt",
    "ls -l": (
        "total 16\r\n"
        "-rw-r--r-- 1 root root 1024 Dec 10 04:12 backup.tar.gz\r\n"
        "-rwxr-xr-x 1 root root  412 Dec 09 18:22 deploy.sh\r\n"
        "-rw-r--r-- 1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ll": (
        "total 24\r\n"
        "drwx------  3 root root 4096 Dec 10 04:12 .\r\n"
        "drwxr-xr-x 19 root root 4096 Nov 02 09:00 ..\r\n"
        "-rw-r--r--  1 root root 1024 Dec 10 04:12 backup.tar.gz\r\n"
        "-rwxr-xr-x  1 root root  412 Dec 09 18:22 deploy.sh\r\n"
        "-rw-r--r--  1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ls -la": (
        "total 24\r\n"
        "drwx------  3 root root 4096 Dec 10 04:12 .\r\n"
        "drwxr-xr-x 19 root root 4096 Nov 02 09:00 ..\r\n"
        "-rw-------  1 root root  214 Dec 28 10:02 .bash_history\r\n"
        "drwx------  2 root root 4096 Nov 02 09:05 .ssh\r\n"
        "-rw-r--r--  1 root root 1024 Dec 10 04:12 backup.tar.gz\r\n"
        "-rwxr-xr-x  1 root root  412 Dec 09 18:22 deploy.sh\r\n"
        "-rw-r--r--  1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ls /home": "ubuntu",
    "ls /tmp": "systemd-private-8f3c1a-nginx.service-a91k2L",
    "ls /var/www": "html",
    "cat notes.txt": "DB_HOST=10.0.4.12\r\nTODO: rotate prod keys before Friday",
    "cat deploy.sh": (
        "#!/bin/bash\r\n"
        "# Production deploy helper for prod-web-01\r\n"
        "tar -czf /root/backup.tar.gz /var/www/html\r\n"
        "systemctl reload nginx"
    ),
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\r\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\r\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"
    ),
    "cat /etc/group": (
        "root:x:0:\r\n"
        "sudo:x:27:ubuntu\r\n"
        "www-data:x:33:\r\n"
        "ubuntu:x:1000:"
    ),
    "cat /etc/shadow": (
        "root:$6$9kLmPqRs$4xA1vB8nM2kL0pQ9wE5rT7yU3iO1pA2sD4fG6hJ8kL0zX2cV4bN6mQ8wE0rT2yU4iO6p:19700:0:99999:7:::\r\n"
        "ubuntu:$6$3aBcDeFg$8zX6cV4bN2mQ0wE8rT6yU4iO2pA0sD8fG6hJ4kL2zX0cV8bN6mQ4wE2rT0yU8iO6p:19680:0:99999:7:::"
    ),
    "history": (
        "    1  systemctl status nginx\r\n"
        "    2  cat notes.txt\r\n"
        "    3  ./deploy.sh\r\n"
        "    4  df -h"
    ),
    "cat .bash_history": (
        "systemctl status nginx\r\n"
        "cat notes.txt\r\n"
        "./deploy.sh\r\n"
        "df -h"
    ),
    "cat /root/.bash_history": (
        "systemctl status nginx\r\n"
        "cat notes.txt\r\n"
        "./deploy.sh\r\n"
        "df -h"
    ),

    # Common tool checks
    "which wget": "/usr/bin/wget",
    "which curl": "/usr/bin/curl",
    "which python3": "/usr/bin/python3",
    "which bash": "/usr/bin/bash",
    "which gcc": "/usr/bin/gcc",
    "clear": "\x1b[2J\x1b[H",
    "help": "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\r\nType 'exit' to log out.",
}

SILENT_COMMANDS = ("cd", "chmod", "chown", "mkdir", "touch", "rm", "mv", "cp", "export", "unset", "kill", "pkill")
DOWNLOAD_COMMANDS = ("wget ", "curl ", "tftp ", "scp ")


def run_fake_shell(channel, src_ip: str, src_port: int, username: str):
    prompt = f"{username}@prod-web-01:~# "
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

                # Handle Enter key (\r or \n)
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
                            channel.sendall((response + "\r\n").encode())

                    channel.sendall(prompt.encode())

                # Handle Backspace (\x7f or \x08)
                elif ch in ("\x7f", "\x08"):
                    if cmd_buffer:
                        cmd_buffer = cmd_buffer[:-1]
                        channel.sendall(b"\b \b")

                # Handle Ctrl+C (\x03)
                elif ch == "\x03":
                    cmd_buffer = ""
                    channel.sendall(b"^C\r\n" + prompt.encode())

                # Normal printable characters to echo back to their terminal
                else:
                    cmd_buffer += ch
                    channel.sendall(ch.encode())

        except Exception:
            break


def _handle_single_command(cmd: str) -> str:
    """Returns a fake output for a single Unix command."""
    cmd = cmd.strip()
    if not cmd:
        return ""

    if cmd.startswith("sudo "):
        cmd = cmd[5:].strip()
        if not cmd:
            return "usage: sudo command"

    if cmd in FAKE_RESPONSES:
        return FAKE_RESPONSES[cmd]

    if cmd.startswith(DOWNLOAD_COMMANDS):
        return "Connecting... failed: Temporary failure in name resolution."

    if cmd.startswith("echo "):
        return cmd[5:].strip().strip('"').strip("'")

    parts = cmd.split()
    base_cmd = parts[0]

    if base_cmd in SILENT_COMMANDS:
        return ""

    if base_cmd == "cat" and len(parts) > 1:
        return f"cat: {parts[1]}: No such file or directory"

    if base_cmd == "ls" and len(parts) > 1:
        return f"ls: cannot access '{parts[1]}': No such file or directory"

    if base_cmd == "which" and len(parts) > 1:
        return ""

    return f"bash: {base_cmd}: command not found"


def handle_command(cmd: str) -> str:
    """Handles single or chained (';' / '&&') commands."""
    # Support simple chained commands bots commonly run (e.g. `uname -a; whoami`)
    if "&&" in cmd or ";" in cmd:
        parts = [p.strip() for chunk in cmd.split(";") for p in chunk.split("&&") if p.strip()]
        outputs = [_handle_single_command(part) for part in parts]
        return "\r\n".join(out for out in outputs if out)

    return _handle_single_command(cmd)

