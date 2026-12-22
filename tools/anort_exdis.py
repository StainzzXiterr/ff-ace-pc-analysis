import struct, sys, os
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

# usage: python anort_exdis.py <libanort.so> <out_disasm.txt>
p = sys.argv[1] if len(sys.argv) > 1 else "libanort.so"
out_path = sys.argv[2] if len(sys.argv) > 2 else "anort_exports_disasm.txt"
d = open(p, "rb").read()
e_shoff = struct.unpack_from("<I", d, 0x20)[0]
es, en, si = struct.unpack_from("<HHH", d, 0x2e)
secs = [struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * es) for i in range(en)]
sh = secs[si]
def cstr(off, base):
    return d[base + off:d.index(b"\0", base + off)].decode("latin1")
names = {cstr(s[0], sh[4]): s for s in secs}

def v2o(va):
    for s in secs:
        if s[3] <= va < s[3] + s[5] and s[1] != 8:
            return s[4] + (va - s[3])
    return None

dynsym = names[".dynsym"]
strsec = secs[dynsym[6]]
strs = d[strsec[4]:strsec[4] + strsec[5]]
exports = []
for k in range(dynsym[5] // 16):
    st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", d, dynsym[4] + k * 16)
    if not st_name or st_shndx == 0:
        continue
    nm = strs[st_name:strs.find(b"\0", st_name)].decode("latin1")
    if (st_info & 0xf) == 2:
        exports.append((nm, st_value, st_size))

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
out = []
for nm, va, size in sorted(exports, key=lambda x: x[1]):
    if nm in ("g_acf_array", "g_aco_array"):
        continue
    start = va & ~1
    off = v2o(start)
    out.append(f"\n==== {nm} @ {start:#x} (dynsym {va:#x}) size {size} fileoff {off:#x} ====")
    code = d[off:off + (size if size else 0x60)]
    n = 0
    for ins in md.disasm(code, start):
        out.append(f"{ins.address:08x}: {ins.bytes.hex():16} {ins.mnemonic:8} {ins.op_str}")
        n += 1
        if size == 0 and n > 24:
            break
open(out_path, "w").write("\n".join(out))
print("wrote", len(out), "lines ->", out_path)
