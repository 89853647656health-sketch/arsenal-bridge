import json
import os
import time
from pathlib import Path


def dump(name: str) -> None:
    path = Path(name)
    path.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
    fd = os.open(name, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)


child = os.fork()
if child == 0:
    os.setsid()
    grandchild = os.fork()
    if grandchild == 0:
        dump("gc.json")
        time.sleep(120)
        os._exit(0)
    dump("child.json")
    time.sleep(120)
    os._exit(0)
dump("parent.json")
for _ in range(400):
    if Path("gc.json").exists() and Path("child.json").exists():
        break
    time.sleep(0.01)
time.sleep(120)
