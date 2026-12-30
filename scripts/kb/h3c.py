#!/usr/bin/env python3
"""Extract log formats from H3C's official System Log Messages Reference pages and output library JSON.

Usage: h3c.py OUT.json  NAME=URL=FILE [NAME=URL=FILE ...]
  FILE is the downloaded full-document HTML (this script does not use the network).

Only factual fields are extracted: module, severity, mnemonic, message template, example, and source.
Explanations and recommended actions in the vendor manual are copyrighted text and are not copied; our own notes are written by us (see kb/notes).
"""
import html, json, re, sys
from html.parser import HTMLParser


class Lines(HTMLParser):
    BLOCK = {"p", "td", "th", "tr", "li", "h1", "h2", "h3", "h4", "div", "br", "table"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.cur, self.skip = [], [], 0

    def handle_starttag(self, t, a):
        if t in ("script", "style"):
            self.skip += 1
        if t in self.BLOCK:
            self.flush()

    def handle_endtag(self, t):
        if t in ("script", "style"):
            self.skip -= 1
        if t in self.BLOCK:
            self.flush()

    def handle_data(self, d):
        if not self.skip:
            self.cur.append(d)

    def flush(self):
        s = re.sub(r"\s+", " ", "".join(self.cur)).strip()
        if s:
            self.out.append(s)
        self.cur = []


def lines_of(path):
    p = Lines()
    p.feed(open(path, encoding="utf-8", errors="replace").read())
    p.flush()
    return p.out


def normalize(text):
    """Manual typography to the plain form devices emit: curly quotes, fullwidth colon."""
    return (text.replace("\u2019", "'").replace("\u2018", "'")
            .replace("\u201c", '"').replace("\u201d", '"')
            .replace("\uff1a", ":").replace("\u00b7", " "))


def templates_of(text):
    """One template per alternative. The manual packs alternatives into one
    Message text: "Pattern 1: ... Pattern 2: ..." or the same opening
    sentence repeated with a different tail. Kept packed, no real line
    matches, because a line carries only one alternative."""
    text = normalize(text)
    text = re.sub(r"<(\[[A-Za-z0-9_]+\])>", r"\1", text)          # <[UINT]> -> [UINT]
    text = re.sub(r"\[\s*\$?\d+\s*\]|\$\d+|\[%s\]", "[STRING]", text)  # [$1], $1, [%s]
    text = re.sub(r"\[\s+([A-Za-z0-9_|./:-]+)\s*\]", r"[\1]", text)      # [ STRING]
    text = re.sub(r"\[\s*([A-Za-z0-9_|./:-]+)\s+\]", r"[\1]", text)      # [STRING ]
    text = text.replace("[[STRING]", "[STRING]")
    parts = [p.strip() for p in re.split(r"Pattern \d+:\s*", text) if p.strip()]
    out = []
    for part in parts:
        sents = re.split(r"(?<=\.)\s+", part)
        def key(sent):
            return " ".join(re.findall(r"[A-Za-z]+", sent.lower())[:4])
        groups = [[sents[0]]]
        for sent in sents[1:]:
            if key(sent) and key(sent) == key(sents[0]):
                groups.append([sent])
            else:
                groups[-1].append(sent)
        for g in groups:
            t = " ".join(g).strip()
            if t and t not in out:
                out.append(t)
    return out


LABELS = ["Message text", "Variable fields", "Severity level", "Example", "Explanation", "Impact", "Cause", "Recommended action"]
EX = re.compile(r"^%?(?:\w{3} +\d+ +[\d:.]+ +(?:\d{4} +)?\S+ +)?%{0,2}(?:\d+)?([A-Z][A-Z0-9_]*)/(\d)/([A-Z][A-Z0-9_]*):\s*(.*)$")
MN = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")


def parse(lines):
    """State machine: mnemonic line -> Message text -> ... -> Example. The MODULE/severity/mnemonic in the Example is authoritative."""
    res, i, n = [], 0, len(lines)
    while i < n:
        if lines[i] == "Message text" and i > 0 and MN.match(lines[i - 1]):
            mn, cur, sect, sec = lines[i - 1], None, "Message text", {l: [] for l in LABELS}
            i += 1
            while i < n:
                ln = lines[i]
                if ln == "Message text" and MN.match(lines[i - 1]):
                    break  # next message
                elif ln in LABELS and ln != sect:
                    sect = ln
                else:
                    sec[sect].append(ln)
                i += 1
            # The next message's mnemonic line was taken as content of the previous last section; drop it
            last = sec["Recommended action"] or sec["Cause"] or sec["Explanation"]
            if last and MN.match(last[-1]):
                last.pop()
            res.append((mn, sec))
            continue
        i += 1
    return res


def entries(doc, lines):
    out = []
    for mn, sec in parse(lines):
        tmpl = " ".join(sec["Message text"]).strip()
        # The example may wrap: its body can sit on the lines after the
        # MODULE/severity/mnemonic line. Join them, or the entry is left
        # with a bare header as its example.
        ex, started = "", False
        for x in sec["Example"]:
            if EX.match(x):
                ex, started = x, True
            elif started:
                ex += " " + x
        ex = normalize(ex).strip()
        m = EX.match(ex)
        if not m:
            continue  # entries without a standard example (missing/incomplete) are not kept; better none than bad ones
        module, lvl, mn2, _ = m.groups()
        if mn2 != mn:
            continue
        sv = (re.match(r"\d", "".join(sec["Severity level"]).strip()) or [""])[0]
        if not sv.isdigit() or int(sv) != int(lvl):
            continue  # severity disagrees with the example: the manual contradicts itself, do not keep
        out.append({"module": module, "mnemonic": mn, "severity": int(lvl), "templates": templates_of(tmpl),
                    "example": ex.lstrip("%")})
    return out


def main():
    outp, docs = sys.argv[1], sys.argv[2:]
    kb = {}
    meta = []
    for spec in docs:
        name, url, path = spec.split("=", 2)
        ls = lines_of(path)
        title = next((l for l in ls if "Log Messages" in l or "Log Message" in l), name)
        es = entries(name, ls)
        meta.append({"id": name, "url": url, "title": title, "entries": len(es)})
        for e in es:
            k = (e["module"], e["mnemonic"])
            d = kb.setdefault(k, {"vendor": "h3c", "module": e["module"], "mnemonic": e["mnemonic"],
                                  "severity": e["severity"], "templates": [], "example": e["example"], "docs": []})
            for t in e["templates"]:
                if t not in d["templates"]:
                    d["templates"].append(t)
            if name not in d["docs"]:
                d["docs"].append(name)
    items = sorted(kb.values(), key=lambda d: (d["module"], d["mnemonic"]))
    with open(outp, "w") as f:  # one entry per line, so git diff reads well
        f.write('{"vendor":"h3c","sources":' + json.dumps(meta, ensure_ascii=False) + ',"messages":[\n')
        f.write(",\n".join(json.dumps(d, ensure_ascii=False, separators=(",", ":")) for d in items))
        f.write("\n]}\n")
    print(f"{len(items)} entries (after dedup)", [(m["id"], m["entries"]) for m in meta])


if __name__ == "__main__":
    main()
