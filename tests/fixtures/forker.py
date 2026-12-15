import json
import os

try:
    pid = os.fork()
except OSError as exc:
    print(json.dumps({"fork": "failed", "errno": exc.errno}))
    raise SystemExit(0) from exc
if pid == 0:
    os._exit(0)
os.waitpid(pid, 0)
print(json.dumps({"fork": "ok"}))
