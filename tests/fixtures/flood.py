import sys

chunk = b"x" * 4096
for _ in range(500):
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
