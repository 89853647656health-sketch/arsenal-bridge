from pathlib import Path

path = Path("blob.bin")
try:
    path.write_bytes(b"y" * 1_000_000)
except OSError:
    size = path.stat().st_size if path.exists() else 0
    print(f"FAILED {size}", flush=True)
    raise SystemExit(1) from None
print(f"WROTE {path.stat().st_size}", flush=True)
