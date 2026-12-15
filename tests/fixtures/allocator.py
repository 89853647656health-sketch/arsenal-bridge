import sys

size = int(sys.argv[1])
print("STARTED", flush=True)
try:
    blob = bytearray(size)
except MemoryError:
    print("MEMORY_ERROR", flush=True)
    raise SystemExit(1) from None
print(f"ALLOCATED {len(blob)}", flush=True)
