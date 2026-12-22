import struct, sys

# usage: python svc_scan2.py <anogs_text_off_hex> <anogs_text_size_hex> <anogs.so> <anort.so>
# Defaults are the offsets/sizes from analysis/evidence/libanort/elf_sections.txt for this build.
toff_anogs = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0xd55e0
tsz_anogs = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x2c3484
anogs_path = sys.argv[3] if len(sys.argv) > 3 else "libanogs.so"
anort_path = sys.argv[4] if len(sys.argv) > 4 else "libanort.so"
toff_anort, tsz_anort = 0xf490, 0x12ac30

for name, path, toff, tsz in (
    ("libanogs.so", anogs_path, toff_anogs, tsz_anogs),
    ("libanort.so", anort_path, toff_anort, tsz_anort),
):
    data = open(path, "rb").read()
    thr = []
    for off in range(toff, toff + tsz - 1, 2):
        h = struct.unpack_from("<H", data, off)[0]
        if (h & 0xff00) == 0xdf00:
            thr.append((off, h & 0xff))
    arm = []
    for off in range(toff, toff + tsz - 3, 4):
        w = struct.unpack_from("<I", data, off)[0]
        if (w & 0xff000000) == 0xdf000000:
            arm.append((off, w))
    print(name, "text Thumb 0xDFxx halfwords:", len(thr), "ARM 0xDFxxxxxx words:", len(arm))
    for off, imm in thr:
        print("  T off=0x%06x imm=0x%02x" % (off, imm))
    for off, w in arm:
        print("  A off=0x%06x word=0x%08x" % (off, w))
