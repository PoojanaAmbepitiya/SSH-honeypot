import ast
import operator
import random
import re
import shlex
from logger import log_event

# Fake outputs for common attacker recon and post-exploitation commands (LF internally)
FAKE_RESPONSES = {
    # Identity & user recon
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "groups": "root",
    "hostname": "prod-web-01",
    "pwd": "/root",
    "w": (
        " 14:22:01 up 42 days,  6:18,  1 user,  load average: 0.12, 0.08, 0.05\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        "root     pts/0    10.0.4.2         14:21    0.00s  0.01s  0.00s w"
    ),
    "who": "root     pts/0        2026-12-30 14:21 (10.0.4.2)",
    "last": (
        "root     pts/0        10.0.4.2         Wed Dec 30 14:21   still logged in\n"
        "ubuntu   pts/0        10.0.4.5         Mon Dec 28 09:14 - 10:02  (00:48)\n"
        "reboot   system boot  5.15.0-91-generi Tue Nov 18 08:04   still running"
    ),
    "env": (
        "SHELL=/bin/bash\n"
        "PWD=/root\n"
        "LOGNAME=root\n"
        "HOME=/root\n"
        "LANG=C.UTF-8\n"
        "TERM=xterm-256color\n"
        "USER=root\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ),
    "printenv": (
        "SHELL=/bin/bash\n"
        "PWD=/root\n"
        "LOGNAME=root\n"
        "HOME=/root\n"
        "USER=root\n"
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
        "Architecture:            x86_64\n"
        "  CPU op-mode(s):        32-bit, 64-bit\n"
        "CPU(s):                  4\n"
        "  Model name:            Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
        "  Thread(s) per core:    2\n"
        "  Core(s) per socket:    2"
    ),
    "cat /proc/cpuinfo": (
        "processor\t: 0\n"
        "vendor_id\t: GenuineIntel\n"
        "model name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
        "cpu MHz\t\t: 2499.998\n"
        "cpu cores\t: 2"
    ),
    "cat /etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
        'NAME="Ubuntu"\n'
        'VERSION_ID="22.04"\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        "ID=ubuntu"
    ),
    "free -h": (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:           7.7Gi       1.4Gi       4.2Gi        18Mi       2.1Gi       6.0Gi\n"
        "Swap:          2.0Gi          0B       2.0Gi"
    ),
    "free -m": (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:            7892        1432        4310          18        2150        6144\n"
        "Swap:           2048           0        2048"
    ),
    "df -h": (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        50G   14G   34G  30% /\n"
        "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
        "tmpfs           790M  1.2M  789M   1% /run"
    ),

    # Network recon
    "ifconfig": (
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.4.10  netmask 255.255.255.0  broadcast 10.0.4.255\n"
        "        ether 02:42:0a:00:04:0a  txqueuelen 1000  (Ethernet)\n"
        "\n"
        "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0"
    ),
    "ip a": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
        "    inet 10.0.4.10/24 brd 10.0.4.255 scope global eth0"
    ),
    "ip addr": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n"
        "    inet 10.0.4.10/24 brd 10.0.4.255 scope global eth0"
    ),
    "ip route": (
        "default via 10.0.4.1 dev eth0 proto static\n"
        "10.0.4.0/24 dev eth0 proto kernel scope link src 10.0.4.10"
    ),
    "netstat -tulnp": (
        "Active Internet connections (only servers)\n"
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
        "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd: /usr/sbin\n"
        "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1044/nginx: master\n"
        "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1044/nginx: master"
    ),
    "ss -tulnp": (
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))\n'
        'tcp   LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=1044,fd=6))\n'
        'tcp   LISTEN 0      511          0.0.0.0:443       0.0.0.0:*    users:(("nginx",pid=1044,fd=7))'
    ),
    "cat /etc/hosts": (
        "127.0.0.1 localhost\n"
        "10.0.4.10 prod-web-01\n"
        "10.0.4.12 db-prod-01"
    ),
    "cat /etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0 trust-ad",

    # Processes & persistence
    "ps": (
        "    PID TTY          TIME CMD\n"
        "   2410 pts/0    00:00:00 bash\n"
        "   2428 pts/0    00:00:00 ps"
    ),
    "ps aux": (
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        "root           1  0.0  0.1 166512 11420 ?        Ss   Nov18   0:14 /sbin/init\n"
        "root         812  0.0  0.1  15420  8912 ?        Ss   Nov18   0:03 sshd: /usr/sbin/sshd -D\n"
        "www-data    1045  0.1  0.3  56124 24800 ?        S    Nov18   4:12 nginx: worker process\n"
        "root        2410  0.0  0.0   9840  5120 pts/0    Ss   14:21   0:00 -bash\n"
        "root        2431  0.0  0.0  10612  3412 pts/0    R+   14:22   0:00 ps aux"
    ),
    "ps -ef": (
        "UID          PID    PPID  C STIME TTY          TIME CMD\n"
        "root           1       0  0 Nov18 ?        00:00:14 /sbin/init\n"
        "root         812       1  0 Nov18 ?        00:00:03 sshd: /usr/sbin/sshd -D\n"
        "www-data    1045    1044  0 Nov18 ?        00:04:12 nginx: worker process\n"
        "root        2410     812  0 14:21 pts/0    00:00:00 -bash\n"
        "root        2432    2410  0 14:22 pts/0    00:00:00 ps -ef"
    ),
    "crontab -l": (
        "# m h  dom mon dow   command\n"
        "0 3 * * * /root/deploy.sh --backup >> /var/log/backup.log 2>&1"
    ),

    # Filesystem & decoy files
    "ls": "backup.tar.gz  deploy.sh  notes.txt",
    "ls -a": ".  ..  .bash_history  .bashrc  .profile  .ssh  backup.tar.gz  deploy.sh  notes.txt",
    "ls -l": (
        "total 16\n"
        "-rw-r--r-- 1 root root 1024 Dec 10 04:12 backup.tar.gz\n"
        "-rwxr-xr-x 1 root root  412 Dec 09 18:22 deploy.sh\n"
        "-rw-r--r-- 1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ll": (
        "total 24\n"
        "drwx------  3 root root 4096 Dec 10 04:12 .\n"
        "drwxr-xr-x 19 root root 4096 Nov 02 09:00 ..\n"
        "-rw-r--r--  1 root root 1024 Dec 10 04:12 backup.tar.gz\n"
        "-rwxr-xr-x  1 root root  412 Dec 09 18:22 deploy.sh\n"
        "-rw-r--r--  1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ls -la": (
        "total 24\n"
        "drwx------  3 root root 4096 Dec 10 04:12 .\n"
        "drwxr-xr-x 19 root root 4096 Nov 02 09:00 ..\n"
        "-rw-------  1 root root  214 Dec 28 10:02 .bash_history\n"
        "drwx------  2 root root 4096 Nov 02 09:05 .ssh\n"
        "-rw-r--r--  1 root root 1024 Dec 10 04:12 backup.tar.gz\n"
        "-rwxr-xr-x  1 root root  412 Dec 09 18:22 deploy.sh\n"
        "-rw-r--r--  1 root root   88 Dec 01 11:05 notes.txt"
    ),
    "ls /home": "ubuntu",
    "ls /tmp": "systemd-private-8f3c1a-nginx.service-a91k2L",
    "ls /var/www": "html",
    "cat notes.txt": "DB_HOST=10.0.4.12\nTODO: rotate prod keys before Friday",
    "cat deploy.sh": (
        "#!/bin/bash\n"
        "# Production deploy helper for prod-web-01\n"
        "tar -czf /root/backup.tar.gz /var/www/html\n"
        "systemctl reload nginx"
    ),
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash"
    ),
    "cat /etc/group": (
        "root:x:0:\n"
        "sudo:x:27:ubuntu\n"
        "www-data:x:33:\n"
        "ubuntu:x:1000:"
    ),
    "cat /etc/shadow": (
        "root:$6$9kLmPqRs$4xA1vB8nM2kL0pQ9wE5rT7yU3iO1pA2sD4fG6hJ8kL0zX2cV4bN6mQ8wE0rT2yU4iO6p:19700:0:99999:7:::\n"
        "ubuntu:$6$3aBcDeFg$8zX6cV4bN2mQ0wE8rT6yU4iO2pA0sD8fG6hJ4kL2zX0cV8bN6mQ4wE2rT0yU8iO6p:19680:0:99999:7:::"
    ),
    "history": (
        "    1  systemctl status nginx\n"
        "    2  cat notes.txt\n"
        "    3  ./deploy.sh\n"
        "    4  df -h"
    ),
    "cat .bash_history": (
        "systemctl status nginx\n"
        "cat notes.txt\n"
        "./deploy.sh\n"
        "df -h"
    ),
    "cat /root/.bash_history": (
        "systemctl status nginx\n"
        "cat notes.txt\n"
        "./deploy.sh\n"
        "df -h"
    ),

    # Common tool checks
    "which wget": "/usr/bin/wget",
    "which curl": "/usr/bin/curl",
    "which python3": "/usr/bin/python3",
    "which bash": "/usr/bin/bash",
    "which gcc": "/usr/bin/gcc",
    "clear": "\x1b[2J\x1b[H",
    "help": "GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nType 'exit' to log out.",
}

SILENT_COMMANDS = {
    "cd", "chmod", "chown", "mkdir", "touch", "rm", "mv", "cp",
    "export", "unset", "kill", "pkill", "true", ":", "history",
}
DOWNLOAD_COMMANDS = {"wget", "curl", "tftp", "scp"}

# Regexes for shell parsing
_FUNC_DEF_RE = re.compile(
    r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*\))?\s*\{(.*)\}\s*$",
    re.DOTALL,
)
_VAR_ASSIGN_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_PRINTF_SPEC_RE = re.compile(r"%(%|[-+ #0]*(?:\d+)?(?:\.\d+)?[sdifuxXocb])")
_STDERR_REDIR_RE = re.compile(r"\s+2>(?:/dev/null|&1)(?=\s|$)")

# Strict AST operator whitelists for safe bash arithmetic $((...))
_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
    ast.Not: lambda x: int(not x),
}
_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: lambda a, b: int(a / b) if b != 0 else 0,
    ast.FloorDiv: lambda a, b: int(a / b) if b != 0 else 0,
    ast.Mod: lambda a, b: (a - int(a / b) * b) if b != 0 else 0,
    ast.LShift: lambda a, b: a << b if 0 <= b <= 64 else 0,
    ast.RShift: lambda a, b: a >> b if 0 <= b <= 64 else 0,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
    ast.BitXor: operator.xor,
    ast.Pow: lambda a, b: int(a ** b) if 0 <= b <= 64 and abs(a) <= 10**6 else 0,
}
_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}


def _unescape_bash_escapes(text: str) -> str:
    """Interprets common POSIX printf / echo -e backslash escapes."""
    out = []
    i = 0
    n = len(text)
    simple = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "'": "'",
        "a": "\a",
        "b": "\b",
        "f": "\f",
        "v": "\v",
    }
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == "x" and i + 2 < n:
                m = re.match(r"[0-9a-fA-F]{1,2}", text[i + 2 : i + 4])
                if m:
                    out.append(chr(int(m.group(0), 16)))
                    i += 2 + len(m.group(0))
                    continue
            if nxt in "01234567":
                m = re.match(r"0?[0-7]{1,3}", text[i + 1 : i + 5])
                if m:
                    out.append(chr(int(m.group(0), 8) % 256))
                    i += 1 + len(m.group(0))
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def _split_statements(script: str) -> list[str]:
    """Splits a shell script on ';', '&&', '||', and newlines while respecting quotes and braces."""
    statements = []
    buf = []
    in_single = False
    in_double = False
    escape = False
    brace_depth = 0
    paren_depth = 0

    i = 0
    n = len(script)
    while i < n:
        ch = script[i]

        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue

        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue

        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue

        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if ch == "{":
                brace_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == "}":
                brace_depth = max(0, brace_depth - 1)
                buf.append(ch)
                i += 1
                continue
            if ch == "(":
                paren_depth += 1
                buf.append(ch)
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                buf.append(ch)
                i += 1
                continue

            if brace_depth == 0 and paren_depth == 0:
                if ch in (";", "\n"):
                    stmt = "".join(buf).strip()
                    if stmt:
                        statements.append(stmt)
                    buf = []
                    i += 1
                    continue
                if script[i : i + 2] in ("&&", "||"):
                    stmt = "".join(buf).strip()
                    if stmt:
                        statements.append(stmt)
                    buf = []
                    i += 2
                    continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


class FakeShellSession:
    """Per-connection stateful fake shell designed to pass anti-honeypot checks safely."""

    MAX_DEPTH = 8

    def __init__(self, username: str = "root"):
        self.username = username
        self.pid = random.randint(1000, 32767)
        self.arg0 = "-bash"
        self.positional_args: list[str] = []
        self.functions: dict[str, str] = {}
        self.variables: dict[str, str] = {
            "USER": username,
            "LOGNAME": username,
            "HOME": "/root" if username == "root" else f"/home/{username}",
            "PWD": "/root" if username == "root" else f"/home/{username}",
            "SHELL": "/bin/bash",
            "TERM": "xterm-256color",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        }
        self.last_exit_code = 0
        self.should_exit = False

    def set_username(self, username: str):
        self.username = username
        self.variables["USER"] = username
        self.variables["LOGNAME"] = username
        self.variables["HOME"] = "/root" if username == "root" else f"/home/{username}"
        self.variables["PWD"] = self.variables["HOME"]

    # --- Safe AST-based integer arithmetic $((...)) ---

    def _eval_ast_node(self, node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return self._eval_ast_node(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node, ast.Name):
            raw = self.variables.get(node.id, "0")
            try:
                return int(raw)
            except ValueError:
                return 0
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return int(_UNARY_OPS[type(node.op)](self._eval_ast_node(node.operand)))
        if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
            left = self._eval_ast_node(node.left)
            right = self._eval_ast_node(node.right)
            return int(_BIN_OPS[type(node.op)](left, right))
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            op_type = type(node.ops[0])
            if op_type in _CMP_OPS:
                left = self._eval_ast_node(node.left)
                right = self._eval_ast_node(node.comparators[0])
                return int(_CMP_OPS[op_type](left, right))
        raise ValueError(f"Unsupported arithmetic AST node: {type(node).__name__}")

    def eval_arithmetic(self, expr: str) -> str:
        """Safely evaluates integer bash arithmetic expressions using Python's ast module."""
        expanded = self._expand_vars_plain(expr).strip()
        if not expanded:
            return "0"
        try:
            tree = ast.parse(expanded, mode="eval")
            return str(self._eval_ast_node(tree))
        except Exception:
            return "0"

    # --- Variable & arithmetic expansion (quote-aware) ---

    def _lookup_var(self, name: str) -> str:
        if name == "$":
            return str(self.pid)
        if name == "#":
            return str(len(self.positional_args))
        if name == "?":
            return str(self.last_exit_code)
        if name == "0":
            return self.arg0
        if name in ("@", "*"):
            return " ".join(self.positional_args)
        if name.isdigit():
            idx = int(name) - 1
            return self.positional_args[idx] if 0 <= idx < len(self.positional_args) else ""
        return self.variables.get(name, "")

    def _expand_vars_plain(self, text: str) -> str:
        """Expands $var, ${var}, $$, $#, $1..$N, and $((...)) unconditionally (used inside arithmetic)."""
        out = []
        i = 0
        n = len(text)
        while i < n:
            if text[i] == "$":
                val, next_i = self._consume_dollar(text, i)
                out.append(val)
                i = next_i
            else:
                out.append(text[i])
                i += 1
        return "".join(out)

    def _consume_dollar(self, text: str, i: int) -> tuple[str, int]:
        """Consumes a single '$' expansion starting at index i and returns (value, new_index)."""
        n = len(text)
        if i + 1 >= n:
            return "$", i + 1

        # Arithmetic expansion: $(( ... ))
        if text[i : i + 3] == "$((":
            depth = 2
            j = i + 3
            while j < n and depth > 0:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth == 0 and j >= i + 5 and text[j - 2 : j] == "))":
                inner = text[i + 3 : j - 2]
                return self.eval_arithmetic(inner), j
            return "$((", i + 3

        nxt = text[i + 1]

        # Special single-char parameters: $$, $#, $?, $@, $*, $0..$9
        if nxt in ("$", "#", "?", "@", "*") or nxt.isdigit():
            return self._lookup_var(nxt), i + 2

        # Braced parameter: ${VAR} or ${10}
        if nxt == "{":
            end = text.find("}", i + 2)
            if end != -1:
                var_name = text[i + 2 : end]
                return self._lookup_var(var_name), end + 1
            return "${", i + 2

        # Standard identifier: $VAR_NAME
        if nxt.isalpha() or nxt == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            return self._lookup_var(text[i + 1 : j]), j

        return "$", i + 1

    def _expand_quote_aware(self, line: str) -> str:
        """Expands variables and $((...)) outside single quotes so shlex.split handles quoting cleanly."""
        out = []
        in_single = False
        in_double = False
        i = 0
        n = len(line)

        while i < n:
            ch = line[i]

            if ch == "\\" and not in_single and i + 1 < n:
                # Preserve escape for shlex; in double quotes bash unescapes \$ to literal $
                if line[i + 1] == "$":
                    out.append("$" if in_double else "\\$")
                    i += 2
                    continue
                out.append(ch)
                out.append(line[i + 1])
                i += 2
                continue

            if ch == "'" and not in_double:
                in_single = not in_single
                out.append(ch)
                i += 1
                continue

            if ch == '"' and not in_single:
                in_double = not in_double
                out.append(ch)
                i += 1
                continue

            if ch == "$" and not in_single:
                val, next_i = self._consume_dollar(line, i)
                if in_double:
                    # Escape double quotes and backslashes inside expanded double-quoted strings
                    safe_val = val.replace("\\", "\\\\").replace('"', '\\"')
                    out.append(safe_val)
                else:
                    out.append(val)
                i = next_i
                continue

            out.append(ch)
            i += 1

        return "".join(out)

    def _tokenize(self, line: str) -> list[str]:
        """Expands variables outside single quotes and splits using bash-style shlex quoting."""
        expanded = self._expand_quote_aware(line)
        try:
            return shlex.split(expanded, posix=True)
        except ValueError:
            return expanded.split()

    # --- Builtin implementations ---

    def _builtin_printf(self, args: list[str]) -> str:
        """Implements POSIX/bash printf format string evaluation safely."""
        if not args:
            return ""

        # Handle optional `--` separator before format string
        if args[0] == "--":
            args = args[1:]
            if not args:
                return ""

        fmt = _unescape_bash_escapes(args[0])
        values = args[1:]
        specs = list(_PRINTF_SPEC_RE.finditer(fmt))

        if not specs:
            return fmt

        output_parts = []
        val_idx = 0

        # POSIX printf repeats the format string until all arguments are consumed
        while True:
            pos = 0
            consumed_any = False

            for match in specs:
                output_parts.append(fmt[pos : match.start()])
                token = match.group(0)
                pos = match.end()

                if token == "%%":
                    output_parts.append("%")
                    continue

                consumed_any = True
                raw_arg = values[val_idx] if val_idx < len(values) else ""
                val_idx += 1
                conv = token[-1]

                if conv == "s":
                    try:
                        output_parts.append(token % raw_arg)
                    except (TypeError, ValueError):
                        output_parts.append(raw_arg)
                elif conv == "b":
                    output_parts.append(_unescape_bash_escapes(raw_arg))
                elif conv in ("d", "i", "u", "x", "X", "o"):
                    try:
                        num = int(raw_arg, 0) if raw_arg else 0
                    except ValueError:
                        num = 0
                    py_token = token[:-1] + ("d" if conv in ("i", "u") else conv)
                    try:
                        output_parts.append(py_token % num)
                    except (TypeError, ValueError):
                        output_parts.append(str(num))
                elif conv == "f":
                    try:
                        num_f = float(raw_arg) if raw_arg else 0.0
                    except ValueError:
                        num_f = 0.0
                    try:
                        output_parts.append(token % num_f)
                    except (TypeError, ValueError):
                        output_parts.append(str(num_f))
                elif conv == "c":
                    output_parts.append(raw_arg[0] if raw_arg else "")

            output_parts.append(fmt[pos:])

            if not consumed_any or val_idx >= len(values):
                break

        return "".join(output_parts)

    def _builtin_echo(self, args: list[str]) -> str:
        """Implements bash echo with -n and -e flags."""
        newline = True
        interpret_escapes = False
        idx = 0

        while idx < len(args) and re.fullmatch(r"-[neE]+", args[idx]):
            flag = args[idx][1:]
            if "n" in flag:
                newline = False
            if "e" in flag:
                interpret_escapes = True
            if "E" in flag:
                interpret_escapes = False
            idx += 1

        text = " ".join(args[idx:])
        if interpret_escapes:
            text = _unescape_bash_escapes(text)
        return text + ("\n" if newline else "")

    def _builtin_set(self, args: list[str]) -> str:
        """Implements `set -- arg1 arg2 ...` positional argument updates."""
        if "--" in args:
            sep_idx = args.index("--")
            self.positional_args = list(args[sep_idx + 1 :])
        return ""

    # --- Core command execution ---

    def _execute_single(self, raw_stmt: str, depth: int) -> str:
        stmt = raw_stmt.strip()
        if not stmt or stmt.startswith("#"):
            return ""

        # 1. Inline bash function definition: f_name() { ... }
        func_match = _FUNC_DEF_RE.match(stmt)
        if func_match and ("()" in stmt.split("{", 1)[0] or stmt.startswith("function ")):
            func_name = func_match.group(1)
            func_body = func_match.group(2).strip()
            self.functions[func_name] = func_body
            self.last_exit_code = 0
            return ""

        # 2. Strip simple stderr redirections (e.g. `2>/dev/null`, `2>&1`) outside quotes
        cleaned_stmt = _STDERR_REDIR_RE.sub("", stmt).strip()

        # 3. Simple variable assignment: VAR=value or export VAR=value
        assign_match = _VAR_ASSIGN_RE.match(cleaned_stmt)
        if assign_match and not cleaned_stmt.startswith(("echo ", "printf ", "set ")):
            var_name = assign_match.group(1)
            raw_val = assign_match.group(2).strip()
            # Ensure this isn't a command with args like `FOO=bar cmd`
            val_tokens = self._tokenize(raw_val) if raw_val else [""]
            if len(val_tokens) <= 1:
                self.variables[var_name] = val_tokens[0] if val_tokens else ""
                self.last_exit_code = 0
                return ""

        # 4. Tokenize with quote-aware expansion (shlex.split)
        tokens = self._tokenize(cleaned_stmt)
        if not tokens:
            return ""

        # Handle `sudo <cmd>`
        if tokens[0] == "sudo":
            if len(tokens) == 1:
                return "usage: sudo command\n"
            tokens = tokens[1:]
            cleaned_stmt = cleaned_stmt[4:].strip()

        base_cmd = tokens[0]
        args = tokens[1:]

        # 5. Exit commands
        if base_cmd in ("exit", "logout", "quit"):
            self.should_exit = True
            return ""

        # 6. `sh -c '...'` / `bash -c '...'` unwrapping
        if base_cmd in ("sh", "/bin/sh", "bash", "/bin/bash") and "-c" in args:
            c_idx = args.index("-c")
            if c_idx + 1 < len(args):
                inner_script = args[c_idx + 1]
                extra_args = args[c_idx + 2 :]
                old_arg0 = self.arg0
                old_pos = self.positional_args
                try:
                    if extra_args:
                        self.arg0 = extra_args[0]
                        self.positional_args = list(extra_args[1:])
                    return self.execute(inner_script, depth=depth + 1)
                finally:
                    self.arg0 = old_arg0
                    self.positional_args = old_pos
            return ""

        # 7. User-defined bash function call
        if base_cmd in self.functions:
            old_pos = self.positional_args
            try:
                self.positional_args = list(args)
                return self.execute(self.functions[base_cmd], depth=depth + 1)
            finally:
                self.positional_args = old_pos

        # 8. Builtins: set, printf, echo
        if base_cmd == "set":
            self.last_exit_code = 0
            return self._builtin_set(args)

        if base_cmd == "printf":
            self.last_exit_code = 0
            return self._builtin_printf(args)

        if base_cmd == "echo":
            self.last_exit_code = 0
            return self._builtin_echo(args)

        # 9. Reconstruct normalized command for FAKE_RESPONSES lookup
        normalized = " ".join(tokens)
        if normalized == "whoami":
            self.last_exit_code = 0
            return f"{self.username}\n"
        if normalized == "pwd":
            self.last_exit_code = 0
            return f"{self.variables['PWD']}\n"
        if normalized in FAKE_RESPONSES:
            self.last_exit_code = 0
            resp = FAKE_RESPONSES[normalized]
            return resp if normalized == "clear" else resp + "\n"

        # 10. Download command traps (wget, curl, tftp, scp)
        if base_cmd in DOWNLOAD_COMMANDS:
            self.last_exit_code = 1
            return "Connecting... failed: Temporary failure in name resolution.\n"

        # 11. Silent commands (cd, chmod, mkdir, rm, etc.)
        if base_cmd in SILENT_COMMANDS:
            self.last_exit_code = 0
            return ""

        # 12. Fallback file / tool errors
        if base_cmd == "cat" and args:
            self.last_exit_code = 1
            return f"cat: {args[0]}: No such file or directory\n"

        if base_cmd == "ls" and args:
            self.last_exit_code = 2
            return f"ls: cannot access '{args[0]}': No such file or directory\n"

        if base_cmd == "which" and args:
            self.last_exit_code = 1
            return ""

        self.last_exit_code = 127
        return f"bash: {base_cmd}: command not found\n"

    def execute(self, script: str, depth: int = 0) -> str:
        """Evaluates a single or chained bash command string in this session's state."""
        if depth > self.MAX_DEPTH or not script:
            return ""

        outputs = []
        for stmt in _split_statements(script):
            out = self._execute_single(stmt, depth)
            if out:
                outputs.append(out)
            if self.should_exit:
                break
        return "".join(outputs)


def handle_command(cmd: str, session: FakeShellSession | None = None) -> str:
    """Evaluates a command using an existing or temporary FakeShellSession."""
    active_session = session or FakeShellSession()
    return active_session.execute(cmd)


def run_fake_shell(
    channel,
    src_ip: str,
    src_port: int,
    username: str,
    session: FakeShellSession | None = None,
):
    """Runs an interactive fake SSH shell backed by a stateful FakeShellSession."""
    shell_session = session or FakeShellSession(username=username)
    shell_session.set_username(username)

    prompt = f"{username}@prod-web-01:~# "
    channel.sendall(
        b"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
    )
    channel.sendall(prompt.encode("utf-8"))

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

                        response = shell_session.execute(cmd)
                        if response:
                            pty_response = response.replace("\r\n", "\n").replace("\n", "\r\n")
                            channel.sendall(pty_response.encode("utf-8"))

                        if shell_session.should_exit:
                            channel.sendall(b"logout\r\n")
                            return

                    channel.sendall(prompt.encode("utf-8"))

                # Handle Backspace (\x7f or \x08)
                elif ch in ("\x7f", "\x08"):
                    if cmd_buffer:
                        cmd_buffer = cmd_buffer[:-1]
                        channel.sendall(b"\b \b")

                # Handle Ctrl+C (\x03)
                elif ch == "\x03":
                    cmd_buffer = ""
                    channel.sendall(b"^C\r\n" + prompt.encode("utf-8"))

                # Echo normal printable characters back to the client terminal
                else:
                    cmd_buffer += ch
                    channel.sendall(ch.encode("utf-8"))

        except Exception:
            break
