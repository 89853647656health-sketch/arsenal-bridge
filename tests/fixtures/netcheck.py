import errno
import socket


def probe(host: str, port: int) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)
    try:
        sock.connect((host, port))
    except OSError as exc:
        return exc.errno
    finally:
        sock.close()
    return 0


loopback = probe("127.0.0.1", 9)
remote = probe("8.8.8.8", 53)
print(f"{loopback} {remote}")
raise SystemExit(0 if loopback == errno.ENETUNREACH and remote == errno.ENETUNREACH else 1)
