#!/usr/bin/env python3
"""The makers of network cards by MAC address prefix, for the web interface
(docs/web-ui.md, web/src/lib/makers.tsx).

  scripts/makers-table.py DIR > kernel/src/net/makers.txt

DIR holds the IEEE's three public lists, which it updates daily (IEEE claims
no copyright in them, says Debian's ieee-data package):
  https://standards-oui.ieee.org/{oui/oui,oui28/mam,oui36/oui36}.csv

A line per maker: name TAB prefixes of 24 bits TAB of 28 TAB of 36, each list
sorted, in hex, each number less the one before.
"""
import collections, csv, re, sys

LISTS = {"oui.csv": 6, "mam.csv": 7, "oui36.csv": 9}
# The IEEE itself: the block is divided further, in the other two lists.
NOBODY = {"private", "ieee registration authority", ""}
FORM = re.compile(r"[\s,.]+(co|ltd|inc|llc|corp|corporation|company|limited|gmbh|ag|sa|s\.a|srl|s\.r\.l|spa|s\.p\.a|bv|b\.v|ab|oy|as|a/s|kg|plc|pte|pty"
                  r"|kk|k\.k|sas|incorporated|international|co\.,?ltd|technologies|technology|electronics|communications?|systems|group|\(.*\))\.?$", re.I)


def short(name):
    """Without its legal form and the like, at most 32 characters."""
    name = re.sub(r"\s+", " ", name.replace("，", ", ")).strip()
    while (cut := FORM.sub("", name)) != name and len(cut) >= 2:
        name = cut
    name = name.strip(" ,.")
    if name.isupper() and len(name) > 4:
        name = name.title()
    return name[:32].strip(" ,.")


names, blocks = {}, collections.defaultdict(lambda: collections.defaultdict(set))
for file, digits in LISTS.items():
    with open(f"{sys.argv[1]}/{file}", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            prefix, name = row["Assignment"], short(row["Organization Name"])
            assert re.fullmatch(rf"[0-9A-F]{{{digits}}}", prefix), (file, row)
            if name.lower() not in NOBODY:
                names.setdefault(name.lower(), name)
                blocks[name.lower()][digits].add(int(prefix, 16))
assert sum(len(b[6]) for b in blocks.values()) > 30000, "lists cut short?"
for key in sorted(names):
    lists = []
    for digits in LISTS.values():
        sizes = sorted(blocks[key][digits])
        lists.append(" ".join(format(b - a, "x") for a, b in zip([0, *sizes], sizes)))
    print("\t".join([names[key], *lists]).rstrip("\t"))
