from pathlib import Path

paths = [
    Path(r"C:\Projects\aegis\aegis-catalog\demo-uc4\first.txt"),
    Path(r"C:\Projects\aegis\aegis-catalog\demo-uc4\second.txt"),
    Path(r"C:\Projects\aegis\aegis-catalog\demo-uc4-Copy\first.txt"),
    Path(r"C:\Projects\aegis\aegis-catalog\demo-uc4-Copy\second.txt"),
    Path(r"C:\Projects\aegis-workspace\demo_no_tests\first.txt"),
    Path(r"C:\Projects\aegis-workspace\demo_no_tests\second.txt"),
]

for p in paths:
    if "first" in p.name:
        p.write_bytes(b"hello\n")
    else:
        p.write_bytes(b"world\n")
    print(f"Wrote {p}: {p.stat().st_size} bytes -> {p.read_bytes()}")
