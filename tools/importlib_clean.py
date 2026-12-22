import re, sys
p = sys.argv[1]
want = sys.argv[2:]
txt = open(p, encoding='utf-8', errors='replace').read().splitlines()
out = []
keep = False
for l in txt:
    m = re.match(r'^FUNCTION (?:G=)?(\S+)\s+(\S+)', l)
    if m:
        keep = (not want) or any(m.group(1).startswith(w) or m.group(2).startswith(w) for w in want)
        if keep:
            out.append(l)
        continue
    if 'WARNING: Removing unreachable' in l:
        continue
    if keep:
        out.append(l)
print('\n'.join(out))
