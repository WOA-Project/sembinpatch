"""
graphid - build-independent identities of data objects (and of addresses
inside them) from the pointer graph of a PE image.

    record = build_record(an, rvas)          # on the original, at patch generation
    r = Resolver(record, target_an)          # on the build being patched
    r.resolve(original_rva) -> target RVA or None        (never guesses)
    r.explain(original_rva) -> str
    r.evidence(original_rva)-> identities that voted (diagnostics)
A record is JSON serializable and tied to VERSION / K / SEEN_ROUND.

`an` is an Analysis-like object.  Attributes used:
    an.image.sections        name -> {virtual_address, virtual_size, raw_size, raw_offset, characteristics}
    an.image.data            file bytes
    an.image.reloc_slots     RVAs of DIR64 pointer slots
    an.image.pointer_at(rva) pointee RVA
    an.image.imports         IAT slot RVA -> (dll, name)
    an.pointer_targets       pointee RVAs
    an.function_at(rva)      dict with "start", "semantic_fingerprint", or None
    an.code_refs             data RVA -> referencing instructions (only the keys are used)
Standard library only.

MODEL
  Objects      data sections are cut at every pointee of a relocated (DIR64)
               pointer and at section starts.  Code references do not cut.
               An object that no pointer references is therefore glued to the
               end of the previous one, which becomes "fat".  Which object is
               fat differs from build to build: nothing may rely on where an
               object ends.
  Leaves       a pointer-free object starting with a NUL terminated printable
               text (2+ chars in a read-only section, 4+ in a writable one) is
               a *string*: its colour is its text, for ever; nothing flows
               through a string from one user to another.  Pointers to import
               slots are coloured (dll, name); pointers to code "function
               start" / "code" (plus the semantic fingerprint in the strict
               families only).
  Round 0      loose base  N: (section name, what the pointer at offset 0, if
                              any, leads to).  No content.
               strict base C: (section name, hash of the bytes with pointer
                              slots zeroed and trailing zeros removed).
  Refinement   rounds 1..K
                 NF  chain over the slots, in order, of (offset, child colour).
                     The chain value after the m-th slot is the colour the
                     object would have if it ended there (*prefix colour*).
                 NR  the same, but a child is seen only up to the end of its
                     first run of contiguous pointers.
                 NB  own + sorted [(parent colour, offset in parent, layout of
                     the parent's slots up to that offset)]
                 NW  own + children + parents
                 CF, CB, CW  the same three on the strict base
  Identity     N, C, NB, NW, CF, CB, CW: a (family, round, colour) carried by
               exactly one object.
               NF, NR: a set of *hypotheses*, one per possible extent of the
               object (all its slots, or only its first m): the chain colour
               of that extent, kept only when no other object of the image
               carries it, neither as its colour nor as a prefix colour.  No
               hypothesis at all is kept when one of the object's prefixes is
               another complete object (this one then looks like that object
               plus glued data).
  Weak         every family except N and NB sees the end of the object, where
               glued data may sit.  Its identity is *weak* at a round where
               the object shares an extent with another object: one of its
               prefixes is the other's colour or one of the other's prefixes,
               or its colour is one of the other's prefixes.  The two then
               differ, as far as that round sees, only by what follows the
               shared part, which may be glue that can move from one to the
               other.  The first round that is unique and not weak is stored,
               else the first unique one, marked weak.  build_record adds up
               to AUX_PARENTS parents (with an identity that is not weak) of
               an object with weak identities when the record holds none, so
               that a weak answer can be confirmed.

OBJECT RESOLUTION
  A family votes for a target object when the stored colours designate
  exactly one object of the target (for NF / NR: the union over the
  hypotheses of the objects carrying the colour as their colour or as a
  prefix colour).  An answer needs all of:
    * at least one vote, all votes on the same object;
    * if all votes are weak: a parent among the objects of the record,
      itself resolved, must point to the answer;
    * if only parent based families voted (position only): no sibling of the
      object (other child of one of its parents) may look the same two levels
      down, in the original or in the target (the position would be a mere
      array index); the object found must look the same two levels down (NR
      round 2); when it has no pointer, a strict family must have voted and
      the object must have real content (MIN_CONTENT bytes);
    * no other original object of the record claims the same target object;
    * every pointer between two objects of the record exists between their
      answers.

ADDRESS RESOLUTION (offset inside the object)
  Offset 0 is the object.  Import slots are resolved by (dll, name).  Any
  other address needs one of the two following proofs; when both give an
  answer they must agree.
    S  (from the object start)  the object is resolved, and in the target
       object: the slots before the end E of the checked span are at the same
       offsets with the same children (seen SEEN_ROUND levels down), and the
       bytes from the last slot at or before the address up to E are
       identical (pointers masked).  E reaches the first pointer or non-zero
       byte at or after the address, and at least 8 bytes past it.  If
       nothing but zeros follows the address, the whole object must have the
       same slots and the same size and no code reference may point inside
       either object.
    A  (from a name)  the nearest slot before the address (at most ANCHOR_MAX
       bytes) that points to a string: (text, bytes and slots from that slot
       up to E) occurs exactly once in the original and exactly once in the
       target.  Independent of how objects are delimited; used alone only
       when the object itself has no identity (never when identities
       conflict), and its answer must lie in the resolved object if there is
       one.
"""

import bisect
import hashlib

VERSION = 1
K = 6                       # refinement rounds
SEEN_ROUND = 2              # depth at which children are seen by the address proofs
PREFIX_HEAD = 16            # prefix hypotheses stored: the first PREFIX_HEAD ...
PREFIX_TAIL = 8             # ... and the last PREFIX_TAIL extents
MIN_CONTENT = 8             # bytes of content an object needs for a content-only identity
ANCHOR_MAX = 0x200          # farthest name slot usable as an anchor
ANCHOR_TEXT = 4             # shortest text of an anchor name
AUX_PARENTS = 3             # parents added to the record for an object with weak identities
PREFIXED = ("NF", "NR")
EXACT = ("NB", "NW", "CF", "CB", "CW")
FAMILIES = ("N", "C") + PREFIXED + EXACT      # identities offered (ablation knob)
FORWARD = ("N", "C", "NF", "NR", "CF")        # the object identifies itself

_SCN_CODE = 0x00000020
_SCN_EXEC = 0x20000000
_SCN_WRITE = 0x80000000
_PRINT = frozenset(range(0x20, 0x7f)) | {9, 10, 13}
_blake = hashlib.blake2b


def _h(*parts):
    return _blake(repr(parts).encode("utf-8", "backslashreplace"), digest_size=10).hexdigest()


def _hs(s):
    return _blake(s.encode("ascii"), digest_size=10).hexdigest()


class _Graph:
    """Objects, edges and colours of one image."""

    def __init__(self, an):
        im = an.image
        self.an = an
        self.im = im
        data = im.data

        secs = []
        for name, s in im.sections.items():
            va = s["virtual_address"]
            size = max(s.get("virtual_size", 0), s["raw_size"])
            ch = s["characteristics"]
            secs.append((va, va + size, name,
                         bool(ch & (_SCN_CODE | _SCN_EXEC)),
                         s["raw_offset"], s["raw_size"], bool(ch & _SCN_WRITE)))
        secs.sort()
        self.secs = secs
        sec_va = [s[0] for s in secs]

        def sec_of(rva):
            i = bisect.bisect_right(sec_va, rva) - 1
            if i >= 0 and rva < secs[i][1]:
                return secs[i]
            return None
        self.sec_of = sec_of

        # ---- objects -------------------------------------------------
        slots = im.reloc_slots
        starts = set()
        for t in an.pointer_targets:
            s = sec_of(t)
            if s is not None and not s[3]:
                starts.add(t)
        used = set()
        for r in slots:
            s = sec_of(r)
            if s is not None and not s[3]:
                used.add(s[0])
        for t in starts:
            used.add(sec_of(t)[0])
        ostart, oend, osec = [], [], []
        for s in secs:
            if s[3] or s[0] not in used:
                continue
            ss = sorted(x for x in starts if s[0] <= x < s[1])
            if not ss or ss[0] != s[0]:
                ss.insert(0, s[0])
            for i, x in enumerate(ss):
                ostart.append(x)
                oend.append(ss[i + 1] if i + 1 < len(ss) else s[1])
                osec.append(s)
        self.start, self.end, self.osec = ostart, oend, osec
        n = len(ostart)
        self.n = n
        self.index = {x: i for i, x in enumerate(ostart)}

        # ---- slots, edges, leaves -------------------------------------
        self.slots = [[] for _ in range(n)]     # (offset, child index or None, (loose, strict) leaf colour or None)
        self.parents = [[] for _ in range(n)]   # (parent index, offset in parent, slot number in parent)
        imports = im.imports
        index = self.index
        leaves = {}
        for r in slots:
            i = bisect.bisect_right(ostart, r) - 1
            if i < 0 or r >= oend[i]:
                continue
            t = im.pointer_at(r)
            off = r - ostart[i]
            j = index.get(t) if t is not None else None
            if j is not None and t not in imports:
                self.parents[j].append((i, off, len(self.slots[i])))
                self.slots[i].append((off, j, None))
            else:
                lf = self._leaf(t)
                hl = leaves.get(lf)
                if hl is None:
                    hl = leaves[lf] = (_h(*lf[0]), _h(*lf[1]))
                self.slots[i].append((off, None, hl))
        self.soff = [[x[0] for x in sl] for sl in self.slots]
        # number of slots in the first run of contiguous pointers
        self.run = []
        for sl in self.slots:
            m = 0
            while m < len(sl) and sl[m][0] == sl[0][0] + 8 * m:
                m += 1
            self.run.append(m)

        # ---- own content ----------------------------------------------
        self._mask = {}
        self.text = [None] * n       # string colour or None
        self.clen = [0] * n          # length of content without trailing zeros
        chash = [None] * n
        for i in range(n):
            s = osec[i]
            a = ostart[i] - s[0]
            b = min(oend[i] - s[0], s[5])
            raw = data[s[4] + a:s[4] + b] if b > a else b""
            if self.slots[i]:
                raw = bytearray(raw)
                for off, _, _ in self.slots[i]:
                    raw[off:off + 8] = b"\0" * 8
                raw = bytes(raw)
            else:
                self.text[i] = self._string(raw, 4 if s[6] else 2)
            raw = raw.rstrip(b"\0")
            self.clen[i] = len(raw)
            chash[i] = _blake(raw, digest_size=10).hexdigest()

        # ---- round 0 ---------------------------------------------------
        const = [None] * n           # colour of objects that are values; never refined for others
        for i in range(n):
            if ostart[i] in imports:
                d, nm = imports[ostart[i]]
                const[i] = _h("I", d.lower(), nm)
            elif self.text[i] is not None:
                const[i] = _h("S", self.text[i])
        self.const = const
        baseN, baseC = [], []
        for i in range(n):
            if const[i]:
                baseN.append(const[i])
                baseC.append(const[i])
                continue
            head = None
            sl = self.slots[i]
            if sl and sl[0][0] == 0:
                _, j, leaf = sl[0]
                head = leaf[0] if j is None else (const[j] or "p")
            baseN.append(_h("O", osec[i][2], head))
            baseC.append(_h("O", osec[i][2], chash[i]))
        self.baseN, self.baseC = baseN, baseC

        # ---- refinement state (rounds are computed on demand) ----------
        self._col = {("N", 0): baseN, ("C", 0): baseC}   # (family, round) -> [colour]
        self._chain = {}                                  # (NF|NR, round) -> [[chain colour after slot m]]
        self._seen = {("NF", 0): baseN, ("NR", 0): baseN}  # (NF|NR, round) -> [colour shown to parents]
        self._done = {f: 0 for f in PREFIXED + EXACT}
        self._classes = {}
        self._pclasses = {}
        self._strslots = None
        self._coderefs = sorted(getattr(an, "code_refs", None) or ())

    # ------------------------------------------------------------------
    def _leaf(self, t):
        """(loose colour, strict colour) of a pointee that is not a data object."""
        if t is None:
            return ("X", "?"), ("X", "?")
        imp = self.im.imports.get(t)
        if imp is not None:
            c = ("I", imp[0].lower(), imp[1])
            return c, c
        s = self.sec_of(t)
        if s is None:
            return ("X", "-"), ("X", "-")
        if s[3]:
            f = self.an.function_at(t)
            if f is not None and f["start"] == t:
                return ("F",), ("F", f.get("semantic_fingerprint"))
            return ("K", s[2]), ("K", s[2])
        return ("X", s[2]), ("X", s[2])

    @staticmethod
    def _string(raw, minlen):
        if not raw:
            return None
        z = raw.find(b"\0")
        if z > 0:
            body = raw[:z]
            if z >= minlen and all(c in _PRINT for c in body):
                return "A:" + body.decode("ascii")
            if z > 1:
                return None
        # UTF-16LE
        chars = []
        p = 0
        while p + 1 < len(raw):
            c = raw[p] | (raw[p + 1] << 8)
            if c == 0:
                break
            if c not in _PRINT:
                return None
            chars.append(chr(c))
            p += 2
        else:
            return None
        if len(chars) >= minlen:
            return "W:" + "".join(chars)
        return None

    def _step_prefixed(self, fam):
        k = self._done[fam]
        seen = self._seen[(fam, k)]
        cut = fam == "NR"
        const = self.const
        run = self.run
        baseN = self.baseN
        full, chains, nseen = [], [], []
        for i in range(self.n):
            sl = self.slots[i]
            c = baseN[i]
            if not sl:
                full.append(c)
                chains.append(())
                nseen.append(c)
                continue
            ch = []
            for off, j, leaf in sl:
                c = _hs("%s%x/%s" % (c, off, (const[j] or seen[j]) if j is not None else leaf[0]))
                ch.append(c)
            full.append(c)
            chains.append(ch)
            nseen.append(ch[run[i] - 1] if cut and 0 < run[i] < len(sl) else c)
        self._done[fam] = k + 1
        self._col[(fam, k + 1)] = full
        self._chain[(fam, k + 1)] = chains
        self._seen[(fam, k + 1)] = nseen

    def _step_exact(self, fam):
        k = self._done[fam]
        prev = self._col[(fam[0], 0)] if k == 0 else self._col[(fam, k)]
        mode = fam[1]
        const = self.const
        lay = self.chains("NF", 1)
        out = []
        fwd = mode in ("F", "W")
        bwd = mode in ("B", "W")
        li = 1 if fam[0] == "C" else 0
        slots = self.slots
        parents = self.parents
        for i in range(self.n):
            parts = [mode, prev[i]]
            if fwd:
                for off, j, leaf in slots[i]:
                    parts.append("%x/%s" % (off, (const[j] or prev[j]) if j is not None else leaf[li]))
            if bwd and parents[i]:
                parts.append("^")
                parts.extend(sorted(["%s:%x:%s" % (prev[p], off, lay[p][m]) for p, off, m in parents[i]]))
            out.append(_hs(",".join(parts)))
        self._done[fam] = k + 1
        self._col[(fam, k + 1)] = out

    def colours(self, fam, k):
        key = (fam, k)
        while key not in self._col:
            if fam in PREFIXED:
                self._step_prefixed(fam)
            else:
                self._step_exact(fam)
        return self._col[key]

    def chains(self, fam, k):
        self.colours(fam, k)
        return self._chain[(fam, k)]

    def seen(self, fam, k):
        if k:
            self.colours(fam, k)
        return self._seen[(fam, k)]

    # ------------------------------------------------------------------
    def classes(self, fam, k):
        key = (fam, k)
        d = self._classes.get(key)
        if d is None:
            d = {}
            for i, c in enumerate(self.colours(fam, k)):
                d.setdefault(c, []).append(i)
            self._classes[key] = d
        return d

    def pclasses(self, fam, k):
        """proper prefix colour of round k -> [object]"""
        key = (fam, k)
        d = self._pclasses.get(key)
        if d is None:
            d = {}
            for i, ch in enumerate(self.chains(fam, k)):
                for c in ch[:-1]:
                    d.setdefault(c, []).append(i)
            self._pclasses[key] = d
        return d

    def unique(self, fam, i, k):
        return len(self.classes(fam, k)[self.colours(fam, k)[i]]) == 1

    def glue_suspect(self, i, k):
        """seen k levels down, does object i share an extent with another
        object: one of its proper prefixes is the other's colour or one of the
        other's prefixes, or its colour is one of the other's prefixes.  What
        tells the two apart then lies behind the shared part and may be glued
        data that can move from one to the other."""
        full = self.classes("NF", k)
        pre = self.pclasses("NF", k)
        if self.colours("NF", k)[i] in pre:
            return True
        return any(p in full or len(pre[p]) > 1 for p in self.chains("NF", k)[i][:-1])

    def hypotheses(self, fam, i, k):
        """[colour] : chain colours of the possible extents of object i that no
        other object carries (as its colour or as a prefix colour); the full
        extent first.  Empty unless the full extent qualifies."""
        full = self.classes(fam, k)
        pre = self.pclasses(fam, k)
        c = self.colours(fam, k)[i]
        if len(full[c]) != 1 or c in pre:
            return []
        ch = self.chains(fam, k)[i]
        if any(p in full for p in ch[:-1]):
            return []                       # looks like another complete object plus glued data
        out = [c]
        ns = len(ch)
        for m in range(1, ns):
            if m > PREFIX_HEAD and m < ns - PREFIX_TAIL:
                continue
            p = ch[m - 1]
            if len(pre[p]) == 1:
                out.append(p)
        return out

    def like(self, fam, k, colour):
        """objects whose colour, or one of whose prefix colours, is `colour`"""
        out = set(self.classes(fam, k).get(colour, ()))
        if fam in PREFIXED:
            out.update(self.pclasses(fam, k).get(colour, ()))
        return out

    # ------------------------------------------------------------------
    def twin_sibling(self, i):
        """has object i a sibling (another child of one of its parents) that
        looks the same two levels down: its place among them is then only an
        index in an array"""
        r2 = self.colours("NR", 2)
        c = r2[i]
        for p, _, _ in self.parents[i]:
            for _, j, _ in self.slots[p]:
                if j is not None and j != i and r2[j] == c:
                    return True
        return False

    def code_inside(self, i):
        """does code take the address of something strictly inside object i"""
        cr = self._coderefs
        k = bisect.bisect_right(cr, self.start[i])
        return k < len(cr) and cr[k] < self.end[i]

    def locate(self, rva):
        i = bisect.bisect_right(self.start, rva) - 1
        if i < 0 or rva >= self.end[i]:
            return None
        return i, rva - self.start[i]

    def masked(self, i):
        """bytes of object i present in the file, pointer slots zeroed"""
        raw = self._mask.get(i)
        if raw is None:
            s = self.osec[i]
            a = self.start[i] - s[0]
            b = min(self.end[i] - s[0], s[5])
            raw = bytearray(self.im.data[s[4] + a:s[4] + b] if b > a else b"")
            for off, _, _ in self.slots[i]:
                raw[off:off + 8] = b"\0" * 8
            raw = self._mask[i] = bytes(raw)
        return raw

    def span_end(self, i, off):
        """(E, tail): end of the span that proves an address at `off` of object
        i: it reaches the first pointer slot or non-zero byte at or after off
        and at least 8 bytes past off.  tail: only zeros follow off."""
        size = self.end[i] - self.start[i]
        raw = self.masked(i)
        e = None
        if off < len(raw):
            rest = len(raw[off:].lstrip(b"\0"))
            if rest:
                e = len(raw) - rest + 1
        so = self.soff[i]
        q = bisect.bisect_right(so, off - 8)      # first slot that ends after off
        if q < len(so) and (e is None or so[q] < e):
            e = so[q] + 8
        if e is None:
            return size, True
        return min(max(e, off + 8), size), False

    def span_bytes(self, i, a, e):
        raw = self.masked(i)[a:e]
        return _blake(raw + b"\0" * (e - a - len(raw)), digest_size=10).hexdigest()

    def slot_number(self, i, off):
        """number of slots of object i that start before off"""
        return bisect.bisect_left(self.soff[i], off)

    def proof_s(self, i, off):
        """[slots before E, their layout colour, A, E, bytes of A..E, tail]"""
        e, tail = self.span_end(i, off)
        sl = self.slots[i]
        nl = self.slot_number(i, e)
        m = self.slot_number(i, off + 1)
        a = sl[m - 1][0] if m else 0
        lay = self.chains("NR", SEEN_ROUND + 1)[i][nl - 1] if nl else ""
        return [nl, lay, a, e, self.span_bytes(i, a, e), int(tail)]

    def check_s(self, j, p, ns, sz, ci):
        """does target object j satisfy the stored proof p"""
        nl, lay, a, e, hb, tail = p
        if self.end[j] - self.start[j] < e:
            return False
        sl = self.slots[j]
        if len(sl) < nl or (len(sl) > nl and sl[nl][0] < e):
            return False
        if nl and self.chains("NR", SEEN_ROUND + 1)[j][nl - 1] != lay:
            return False
        if self.span_bytes(j, a, e) != hb:
            return False
        if tail and (len(sl) != ns or self.end[j] - self.start[j] != sz or ci or self.code_inside(j)):
            return False
        return True

    # ---- name anchors -------------------------------------------------
    def string_slots(self):
        """text colour -> [(object, slot number)] over all slots pointing to a string"""
        d = self._strslots
        if d is None:
            d = self._strslots = {}
            text = self.text
            const = self.const
            for i, sl in enumerate(self.slots):
                for m, (off, j, _) in enumerate(sl):
                    if j is not None and text[j] is not None and len(text[j]) >= 2 + ANCHOR_TEXT:
                        d.setdefault(const[j], []).append((i, m))
        return d

    def span_colour(self, i, a, e):
        """bytes and slots (with children seen SEEN_ROUND levels down) of [a, e) of object i"""
        seen = self.seen("NR", SEEN_ROUND)
        const = self.const
        sl = self.slots[i]
        parts = [self.span_bytes(i, a, e)]
        for q in range(self.slot_number(i, a), len(sl)):
            off, j, leaf = sl[q]
            if off >= e:
                break
            parts.append("%x/%s" % (off - a, (const[j] or seen[j]) if j is not None else leaf[0]))
        return _hs(",".join(parts))

    def anchor_matches(self, tc, length, colour):
        """slots (object, offset) pointing to the text tc whose following span has that colour"""
        out = []
        for i, m in self.string_slots().get(tc, ()):
            a = self.slots[i][m][0]
            if a + length <= self.end[i] - self.start[i] and self.span_colour(i, a, a + length) == colour:
                out.append((i, a))
        return out

    def proof_a(self, i, off):
        """[text colour, offset from the anchor, span length, span colour] or None"""
        e, tail = self.span_end(i, off)
        if tail:
            return None
        sl = self.slots[i]
        for q in range(self.slot_number(i, off + 1) - 1, -1, -1):
            a, j, _ = sl[q]
            if off - a > ANCHOR_MAX:
                break
            if j is not None and self.text[j] is not None and len(self.text[j]) >= 2 + ANCHOR_TEXT:
                tc = self.const[j]
                col = self.span_colour(i, a, e)
                if len(self.anchor_matches(tc, e - a, col)) == 1:
                    return [tc, off - a, e - a, col]
                return None             # nearest name only
        return None

    def describe(self, i, depth=1):
        if self.text[i] is not None:
            return '"%s"' % self.text[i][2:]
        names = []
        for off, j, leaf in self.slots[i]:
            if j is not None and self.text[j] is not None:
                names.append('+%#x->"%s"' % (off, self.text[j][2:]))
        s = "obj@%#x[%#x]" % (self.start[i], self.end[i] - self.start[i])
        if names:
            s += "{" + ",".join(names[:3]) + ("..." if len(names) > 3 else "") + "}"
        if depth > 0:
            s += " <- " + (" & ".join("%s+%#x" % (self.describe(p, depth - 1), off)
                                      for p, off, _ in self.parents[i][:3]) or "-")
            if not names:
                s += " -> " + (",".join("+%#x:%s" % (off, self.describe(j, depth - 1))
                                        for off, j, leaf in self.slots[i][:4] if j is not None) or "-")
        return s


def _graph(an):
    g = getattr(an, "_graphid_graph", None)
    if g is None:
        g = _Graph(an)
        try:
            an._graphid_graph = g
        except Exception:
            pass
    return g


def _import_count(an):
    d = {}
    for rva, (dll, name) in an.image.imports.items():
        d.setdefault((dll.lower(), name), []).append(rva)
    return d


def _entry(g, i):
    """record entry of object i: its identities and what the checks need"""
    ids = {}
    for fam in FAMILIES:
        if len(fam) == 1:
            if g.unique(fam, i, 0) and (fam == "N" or g.const[i] or g.clen[i] >= MIN_CONTENT):
                ids[fam] = [0, [g.colours(fam, 0)[i]]]
                if fam == "C" and not g.const[i] and g.glue_suspect(i, 1):
                    ids[fam].append(1)
            continue
        weak = None
        for k in range(1, K + 1):
            if fam in PREFIXED:
                hyp = g.hypotheses(fam, i, k)
                if hyp:
                    ids[fam] = [k, hyp, 1] if g.glue_suspect(i, k) else [k, hyp]
                    break
            elif g.unique(fam, i, k):
                if fam == "NB" or not g.glue_suspect(i, k):
                    ids[fam] = [k, [g.colours(fam, k)[i]]]
                    break
                if weak is None:
                    weak = [k, [g.colours(fam, k)[i]], 1]
        else:
            if weak is not None:
                ids[fam] = weak             # could be unique thanks to glued data only
    return {
        "ids": ids,                             # family -> [round, colours(, 1 = weak)]
        "ns": len(g.slots[i]),                  # number of pointer slots
        "cl": g.clen[i],                        # length of the non-zero content
        "sz": g.end[i] - g.start[i],            # size as delimited
        "ci": int(g.code_inside(i)),            # code reference into the object
        "r2": g.colours("NR", 2)[i],            # look two levels down
        "tw": int(g.twin_sibling(i)),           # a sibling looks the same
    }


def build_record(an, rvas):
    """What must be stored in the patch file to find `rvas` again in another
    build (JSON serializable)."""
    g = _graph(an)
    imports = an.image.imports
    icount = None
    objs = {}
    where = {}
    for rva in sorted(set(rvas)):
        if rva in imports:
            if icount is None:
                icount = _import_count(an)
            dll, name = imports[rva]
            where["%x" % rva] = ["i", dll.lower(), name] if len(icount[(dll.lower(), name)]) == 1 else None
            continue
        loc = g.locate(rva)
        if loc is None:
            where["%x" % rva] = None
            continue
        i, off = loc
        key = "%x" % g.start[i]
        w = ["o", key, off]
        if off:
            w.append(g.proof_s(i, off))
            w.append(g.proof_a(i, off))
        where["%x" % rva] = w
        if key not in objs:
            objs[key] = _entry(g, i)
    # an object with weak identities may need a parent to confirm its answer:
    # make sure the record holds some parents with an identity that is not weak
    for key in sorted(objs):
        o = objs[key]
        if not any(len(v) > 2 for v in o["ids"].values()):
            continue
        i = g.index[int(key, 16)]
        pars = sorted({p for p, _, _ in g.parents[i] if p != i})
        if any("%x" % g.start[p] in objs for p in pars):
            continue
        added = 0
        for p in pars:
            e = _entry(g, p)
            if any(len(v) < 3 for v in e["ids"].values()):
                e["aux"] = 1
                objs["%x" % g.start[p]] = e
                added += 1
                if added == AUX_PARENTS:
                    break
    # pointers between recorded objects: checked again in the target
    for key, o in objs.items():
        i = g.index[int(key, 16)]
        ch = [[off, "%x" % g.start[j]] for off, j, _ in g.slots[i]
              if j is not None and "%x" % g.start[j] in objs]
        if ch:
            o["ch"] = ch
    return {"graphid": VERSION, "rounds": K, "seen": SEEN_ROUND, "objects": objs, "rvas": where}


class Resolver:

    def __init__(self, record, target_an):
        if (record.get("graphid") != VERSION or record.get("rounds") != K
                or record.get("seen") != SEEN_ROUND):
            raise ValueError("graphid record version mismatch")
        self.record = record
        self.an = target_an
        self.g = g = _graph(target_an)
        self._icount = None
        self._obj = {}          # original object key -> (target index or None, votes, note, conflict)
        for key, o in record["objects"].items():
            self._obj[key] = self._match(o)
        # answers resting only on weak identities need a resolved parent that
        # points to them
        parents = {}
        for key, o in record["objects"].items():
            for off, ckey in o.get("ch", ()):
                parents.setdefault(ckey, []).append(key)
        weak = [key for key, r in self._obj.items() if r[0] is not None and all(v[3] for v in r[1])]
        self._confirm(weak, parents)
        claimed = {}
        for key, r in self._obj.items():
            if r[0] is not None:
                claimed.setdefault(r[0], []).append(key)
        for j, keys in claimed.items():
            if len(keys) > 1:
                for key in keys:
                    self._fail(key, "target object %#x claimed by %d original objects (%s)"
                               % (g.start[j], len(keys), ",".join(keys)))
        # the answers must preserve the pointers between recorded objects
        bad = {}
        for key, o in record["objects"].items():
            j = self._obj[key][0]
            if j is None or "ch" not in o:
                continue
            tslots = {off: c for off, c, _ in g.slots[j]}
            tchild = set(tslots.values())
            for off, ckey in o["ch"]:
                d = self._obj[ckey][0]
                # same slot; or, when the layout of the parent changed, any slot
                if d is not None and tslots.get(off) != d and d not in tchild:
                    note = "pointer %s+%#x -> %s is not preserved by the answers" % (key, off, ckey)
                    bad[key] = note
                    bad[ckey] = note
        for key, note in bad.items():
            self._fail(key, note)
        self._confirm(weak, parents)        # again: a confirming parent may have been dropped
        self.weak = {key for key in weak if self._obj[key][0] is not None}

    def _confirm(self, weak, parents):
        """drop the answers of `weak` objects that no resolved parent (one that
        is not weak, or is confirmed itself) points to"""
        g = self.g
        obj = self._obj
        todo = [key for key in weak if obj[key][0] is not None]
        unsure = set(todo)
        while True:
            ok = set()
            for key in todo:
                j = obj[key][0]
                for pk in parents.get(key, ()):
                    pj = obj[pk][0]
                    if pj is not None and pk not in unsure and any(c == j for _, c, _ in g.slots[pj]):
                        ok.add(key)
                        break
            if unsure & ok:
                unsure -= ok                # confirmed: may now confirm others
                continue
            lost = [key for key in todo if key not in ok]
            for key in lost:
                self._fail(key, "identity could be due to glued data and no resolved parent points to the answer")
            todo = [key for key in todo if key in ok]
            if not lost:
                return

    def _fail(self, key, note):
        self._obj[key] = (None, self._obj[key][1], note, True)

    def _match(self, o):
        """(target object or None, votes, note, conflict)"""
        g = self.g
        votes = []              # (family, round, target index, weak)
        for fam, ident in o["ids"].items():
            k, cols = ident[0], ident[1]
            cand = set()
            for c in cols:
                cand |= g.like(fam, k, c)
                if len(cand) > 1:
                    break
            if len(cand) == 1:
                votes.append((fam, k, next(iter(cand)), len(ident) > 2))
        if not o["ids"]:
            return None, votes, "not unique in the original", False
        if not votes:
            return None, votes, "no identity found exactly once in the target", False
        if len({v[2] for v in votes}) > 1:
            return None, votes, "identities disagree", True
        j = votes[0][2]
        if not any(v[0] in FORWARD for v in votes):
            # found only through its position (who points to it): the place
            # must not be an index among look-alike siblings, and the object
            # found there must look the same
            if o["tw"] or g.twin_sibling(j):
                return None, votes, "position only, among siblings that look the same", True
            if o["ns"] == 0:
                if o["cl"] < MIN_CONTENT or not any(v[0][0] == "C" for v in votes):
                    return None, votes, "position only, no pointer of its own and content not confirmed", True
            elif j not in g.like("NR", 2, o["r2"]):
                return None, votes, "position only and the object at that position differs within 2 levels", True
        return j, votes, "ok", False

    # ------------------------------------------------------------------
    def _where(self, o_rva):
        return self.record["rvas"].get("%x" % o_rva)

    def _import(self, w):
        if self._icount is None:
            self._icount = _import_count(self.an)
        c = self._icount.get((w[1], w[2]), ())
        return c[0] if len(c) == 1 else None

    def _address(self, w):
        """(answer or None, note) for an address inside an object"""
        g = self.g
        key, off, ps, pa = w[1], w[2], w[3], w[4]
        o = self.record["objects"][key]
        j, votes, note, conflict = self._obj[key]
        if conflict:
            return None, "object: " + note
        s = None
        if j is not None and g.check_s(j, ps, o["ns"], o["sz"], o["ci"]):
            s = g.start[j] + off
        a = None
        anote = "no name anchor"
        if pa is not None:
            m = g.anchor_matches(pa[0], pa[2], pa[3])
            if len(m) == 1:
                a = g.start[m[0][0]] + m[0][1] + pa[1]
                anote = "name anchor -> %#x" % a
                if j is not None and not g.start[j] <= a < g.end[j]:
                    return None, anote + " lies outside the resolved object %#x" % g.start[j]
            else:
                anote = "name anchor found %d times" % len(m)
        if s is not None and a is not None and s != a:
            return None, "object + offset (%#x) and %s disagree" % (s, anote)
        if s is not None:
            return s, "object + offset verified" + ("; " + anote if a is not None else "")
        if a is not None:
            return a, anote + ("; object resolved but its layout before the address differs"
                               if j is not None else "; object: " + note)
        if j is not None:
            return None, "object %#x found but the address is not verifiable (%s)" % (g.start[j], anote)
        return None, "object: " + note + "; " + anote

    def resolve(self, o_rva):
        w = self._where(o_rva)
        if not w:
            return None
        if w[0] == "i":
            return self._import(w)
        if w[2] == 0:
            j = self._obj[w[1]][0]
            return self.g.start[j] if j is not None else None
        return self._address(w)[0]

    def evidence(self, o_rva):
        """identities that voted for o_rva: families of its object, plus "S" /
        "A" for the address proofs"""
        w = self._where(o_rva)
        if not w:
            return ()
        if w[0] == "i":
            return ("import",) if self._import(w) is not None else ()
        j, votes = self._obj[w[1]][:2]
        ev = sorted(v[0] for v in votes) if j is not None else []
        if w[2]:
            r, note = self._address(w)
            if r is None:
                return ()
            if "verified" in note:
                ev.append("S")
            if "name anchor ->" in note:
                ev.append("A")
        return tuple(ev)

    def explain(self, o_rva):
        w = self._where(o_rva)
        if not w:
            return "%#x: not in a data object of the original, or not unique there" % o_rva
        if w[0] == "i":
            r = self._import(w)
            return "%#x = import %s!%s -> %s" % (o_rva, w[1], w[2], "%#x" % r if r is not None else
                                                 "not found exactly once in the target")
        key, off = w[1], w[2]
        j, votes, note, conflict = self._obj[key]
        o = self.record["objects"][key]
        g = self.g
        s = "%#x = object %s + %#x; unique in original by %s; votes %s; %s" % (
            o_rva, key, off,
            ",".join("%s%d" % (f, v[0]) for f, v in o["ids"].items()) or "nothing",
            ",".join("%s%d%s->%#x" % (f, k, "(weak)" if wk else "", g.start[x]) for f, k, x, wk in votes) or "none", note)
        if off:
            r, anote = self._address(w)
            s += "; address: %s" % anote
        else:
            r = g.start[j] if j is not None else None
        s += "; target %s" % ("%#x" % r if r is not None else "none")
        if j is not None:
            s += " [" + g.describe(j) + "]"
        return s
