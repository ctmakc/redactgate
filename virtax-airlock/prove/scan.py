"""Counts, in all of a machine's RAM, each value named on the command line (written backwards).

Reads /proc/kcore, so it sees freed pages too. The patterns are built so that this program's
own memory does not hold what it looks for: every byte is a class of its own.
"""

import json
import re
import struct
import sys

patterns = [re.compile(b"".join(b"[\\x%02x]" % b for b in reversed(v.encode()))) for v in sys.argv[1:]]
core = open("/proc/kcore", "rb", buffering=0)
head = core.read(64)
start, count = struct.unpack_from("<Q", head, 32)[0], struct.unpack_from("<H", head, 56)[0]
core.seek(start)
table = core.read(56 * count)
ram = []
for line in open("/proc/iomem"):
    if line[0] != " " and line.rstrip().endswith("System RAM"):
        low, high = line.split(" : ")[0].split("-")
        ram.append((int(low, 16), int(high, 16) + 1))
loads = [struct.unpack_from("<IIQQQQQQ", table, i * 56) for i in range(count)]
loads = sorted((x for x in loads if x[0] == 1 and x[4] != 2**64 - 1), key=lambda x: -x[5])
hits, seen, taken = [0] * len(patterns), 0, []
for _, _, offset, _, physical, size, _, _ in loads:
    for low, high in ram:
        a, b = max(physical, low), min(physical + size, high)
        if a >= b or any(a < y and x < b for x, y in taken):
            continue
        taken.append((a, b))
        core.seek(offset + a - physical)
        left, tail = b - a, b""
        while left > 0:
            try:
                piece = core.read(min(left, 1 << 20))
            except OSError:
                break
            if not piece:
                break
            left -= len(piece)
            seen += len(piece)
            whole = tail + piece
            tail = whole[-300:]
            if whole.count(0) == len(whole):
                continue
            for n, pattern in enumerate(patterns):
                hits[n] += sum(m.end() > len(whole) - len(piece) for m in pattern.finditer(whole))
print(json.dumps({"ram_mb": seen >> 20, "hits": hits}))
