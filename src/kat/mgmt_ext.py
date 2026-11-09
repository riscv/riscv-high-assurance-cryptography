"""Extension of the management model: serialized image and memory instructions, KLIOBUF, kl.exec windows,
kl.derive, checkpointable operation, system-specific import, reset, instruction encodings.
Toy kl.exec: M_ENC State 2 Form A, 16-byte blocks, out = in xor key (granularity 16)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from mgmt_model import *

PAGE = 4096
LR_STEPS = 5        # steps of the toy checkpointable operation (M_SIG State 3)

class Mem:
    """Byte memory with page faults and non-idempotent regions; log lists the byte addresses touched."""
    def __init__(s, size=1 << 16): s.b = bytearray(size); s.fault = set(); s.nonidem = set(); s.log = []
    def check(s, a, store):
        if a // PAGE in s.nonidem: raise Trap('store_access_fault' if store else 'load_access_fault')
        if a // PAGE in s.fault: raise Trap('store_page_fault' if store else 'load_page_fault')

def ks_block(content, j): return v2b(content ^ ((j + 1) * 0x0101010101010101), 16)      # toy keystream block j

class KLE2(KLE):
    def __init__(s, *a, **kw):
        KLE.__init__(s, *a, **kw)
        s._zklio = False; s.kliobuflen = 0; s.kliobuftop = 0; s.iobuf = bytearray(256)
        s.siv = s.impqual = s.siv2 = 0; s.fmt_min_prot = 0; s.vext = True; s.csk_hardwired = s.csk_method in (3, 4); s.debug = False; s.debug_auth = False; s.rbg_dead = False; s.rbg_slow = False; s.persist = False; s.uses_rbg = True
        s.kls = 1; s.priv = 'M'; s.stateen = True; s.fatal = False; s.lstat = [1] * len(s.L) + [0] * (32 - len(s.L)); s.kleemu = False; s.emulated_machines = set()
        s.maxiobuf_reset = 256; s.maxiobuf = 0
    @property
    def zklio(s): return s._zklio
    @zklio.setter
    def zklio(s, v):
        s._zklio = v
        if v and hasattr(s, 'maxiobuf') and s.maxiobuf == 0: s.maxiobuf = s.maxiobuf_reset
    # ---- privileged gates (<<KLE-KLS-field-in-mstatus>>, <<KLE-CSR-llockerstatus>>, <<KLE-exception-codes>>)
    def _pre1(s):
        if s.kls == 0 or (s.priv != 'M' and not s.stateen): raise IllegalInstruction('first group: KLS Off or stateen denial')
        if s.fatal: raise Trap('fatal')
    def common(s):
        s._pre1(); KLE.common(s)
    def tgt(s, kd, r):
        k = KLE.tgt(s, kd, r)
        if k is not None: s._off(k)
        return k
    def _off(s, k):
        s.check_lockers(k)
        if s.priv != 'M' and s.lstat[k] == 0: raise Trap('locker_off')
    def getmd(s, kd, r=0, part='md'): s._pre1(); return KLE.getmd(s, kd, r, part)
    def exec(s, kd, r=0): s.common(); return KLE.exec(s, kd, r)
    def getst(s, kd, r=0): s._pre1(); return KLE.getst(s, kd, r)
    def getstx(s, kd, r=0): s._pre1(); return KLE.getstx(s, kd, r)
    def setnl(s, v): s._pre1(); KLE.setnl(s, v)
    # getters/setters of <<KLE-instruction-getter-setter>>: the iob ones are reserved without Zklio; the privilege of the M-mode CSR is not checked
    def getnl(s): s._pre1(); return s.nl
    def getks(s): s._pre1(); return s.start
    def setks(s, v): s._pre1(); s.start = v
    def _iob(s):
        s._pre1()
        if not s.zklio: raise IllegalInstruction('R2: Zklio')
    def getbl(s): s._iob(); return s.kliobuflen
    def getbt(s): s._iob(); return s.kliobuftop
    def setbl(s, v): s._iob(); s.w_kliobuflen(v)
    def setbt(s, v): s._iob(); s.w_kliobuftop(v)
    def mgmt(s, kd, immed, r=0, form='C', md=0): return KLE2._mgmt(s, kd, immed, r, form, md)
    def clearall(s):            # accesses every locker: an Off field raises locker-Off, never becomes Dirty
        s.common()
        for k in range(len(s.L)): s._off(k)
        return KLE.clearall(s)
    def clone(s, d, src):
        d, src = s._two(d, src)
        if d != src and d != NONE and src != NONE: s._off(src); s._off(d)      # neither access exempt: trap before clearing Kd
        return KLE2._clone(s, d, src)
    def rename(s, d, src):
        d, src = s._two(d, src)
        if d != src and d != NONE and src != NONE: s._off(src); s._off(d)      # neither access exempt: trap before discarding Kd
        return KLE.rename(s, d, src)
    def swap(s, d, src):
        d, src = s._two(d, src)
        if d != src and d != NONE and src != NONE: s._off(src); s._off(d)
        return KLE.swap(s, d, src)
    def snap(s): return (tuple((l.mdh, l.content) for l in s.L), s.nl, s.start, s.kliobuflen, s.kliobuftop, bytes(s.iobuf))
    def run(s, fn, *a, **kw):
        """Run an instruction; a changed KLE state sets KLS to Dirty (3) when it is not Off."""
        b = s.snap(); lb = [(l.mdh, l.content) for l in s.L]
        try: return fn(*a, **kw)
        finally:
            if s.kls and s.snap() != b: s.kls = 3
            if s.priv != 'M':       # <<KLE-CSR-llockerstatus>>: an instruction that modifies K(i) sets the field to Dirty
                for i, l in enumerate(s.L):
                    if (l.mdh, l.content) != lb[i] and s.lstat[i]: s.lstat[i] = 3
    # ---- CSR writes (<<KLE-CSR-kliobuflen>>, <<KLE-CSR-kliobuftop>>, <<KLE-CSR-mklmaxiobuflen>>)
    def w_kliobuflen(s, v):
        if not s.zklio: raise IllegalInstruction('m9: kliobuflen does not exist without Zklio')
        v = min(v, s.maxiobuf); s.iobuf[:v] = bytes(v); s.kliobuflen = v; s.kliobuftop = v
    def w_kliobuftop(s, v):
        if not s.zklio: raise IllegalInstruction('m9: kliobuftop does not exist without Zklio')
        s.kliobuftop = min(v, s.kliobuflen)
    def w_maxiobuflen(s, v):
        s.maxiobuf = 0 if not s.zklio and v == 0 else max(16, min(v, s.maxiobuf_reset))
        if s.kliobuflen > s.maxiobuf: s.kliobuflen = s.kliobuftop = 0; s.iobuf = bytearray(len(s.iobuf))
    def r_maxiobuflen(s): return s.maxiobuf
    def r_klmaxiobuflen(s): return s.maxiobuf
    def w_klmaxiobuflen(s, v): raise IllegalInstruction('klmaxiobuflen is URO')
    # ---- serialized image
    def img(s, k):
        l = s.L[k]
        if getattr(l, 'img', None) is None: l.img = bytearray(s.image_end(k))
        return l.img
    def image_end(s, k): return size_of(s.md(k)) - 16
    def offset(s, md):
        if mdh_get(md, 'Version') == 3: return 0
        st = mdh_get(md, 'State')
        return 0 if st in PI_STATES else (48 if mdh_get(md, 'AuxDataLen') >= 2 else 16)
    def _export_open(s, k):
        nested = s.config(s.md(k))
        # <<KLE-GR-skid-field>>: the source failed before it supplied the mask-seed bits
        KLE._export_open(s, k)
        l = s.L[k]; md = l.mdh
        if mdh_get(md, 'State') in (57, 59) and getattr(l, 'img', None) is None:
            im = bytearray(s.image_end(k)); o = s.offset(md); c1 = CONTENT[mdh_get(md, 'Machine')]
            if mdh_get(md, 'Version') != 3: im[o:o + c1] = v2b(getattr(l, 'skid', None) if mdh_get(md, 'KeyType') == 1 else l.content, c1)
            if mdh_get(md, 'KeyType') == 1 and not nested:      # <<KLE-GR-skid-field>>: a fresh mask seed per Valid-State export, held ready (no draw)
                im[o + c1:o + c1 + 16] = os.urandom(16)      # shortcut: the toy content has no masked field, so only the seed is modelled
            l.img = im; s.siv = toy_tag(l.content)
    def _mgmt(s, kd, immed, r=0, form='C', md=0):
        short = form != 'A' and mdh_get(md, 'State') == 0 and 1 <= mdh_get(md, 'StateExtension') <= 6
        if immed == 58 and form != 'B' and not short:
            s.common(); k = s.tgt(kd, r)
            if k is not None: s.siv = s.impqual = s.siv2 = 0       # <<KLE-GR-exception-state-change>> zeroization
        return KLE.mgmt(s, kd, immed, r, form, md)
    def usage_gate(s, k):
        if s.debug:      # <<KLE-UsagePolicy>>: Debug needs bit 4 and, outside authenticated Debug, the bits of the debug access privilege (s.mode) and of every mode below it
            up = mdh_get(s.md(k), 'UsagePolicy')
            if not (up >> 4 & 1) or not (s.debug_auth or up & ((2 << s.mode) - 1) == (2 << s.mode) - 1): raise Trap('privilege_violation')
            return True       # shortcut: ExpirationDate is not evaluated under Debug in this model
        return KLE.usage_gate(s, k)
    def _complete(s, k, ml):
        l = s.L[k]; st = mdh_get(l.mdh, 'State')
        if st == 56 and mdh_get(l.mdh, 'KeyType') == 2 and s.rbg_dead and mdh_get(ml, 'State') in (56, 59, 60):
            s.start = 0; s.err(k, SE_INVALID); return
        if st in (58, 60) and getattr(l, 'img', None) is not None and mdh_get(l.mdh, 'Version') != 3:
            o = s.offset(l.mdh); c1 = CONTENT[mdh_get(l.mdh, 'Machine')]
            l.content = int.from_bytes(l.img[o:o + c1], 'little'); l.tag = s.siv
        if st == 56 and getattr(l, 'img', None) is not None:
            l.content = int.from_bytes(l.img[:CONTENT[mdh_get(l.mdh, 'Machine')]], 'little')
        r = KLE._complete(s, k, ml)
        m = s.md(k)
        if st in (56, 58) and 1 <= mdh_get(m, 'State') <= 55 and mdh_get(m, 'KeyType') == 1: s._resolve(k)
        if not s.config(s.md(k)) : s.L[k].img = None
        return r
    def _resolve(s, k):
        """<<KLE-GR-skid-resolution>>, <<KLE-GR-skid-policies>>: the key field holds the SKID until resolved."""
        l = s.L[k]; m = l.mdh; skid = l.content & mask(64); ent = s.sks.get(skid)
        if ent is None or mdh_get(m, 'Machine') not in ent['machines'] or mdh_get(m, 'MachinePolicy') & ~ent['pol']:
            s.err(k, SE_INVALID); return
        req = mdh_put(mdh_put(0, 'Locality', ent['loc']), 'UsagePolicy', ent.get('up', 0x1F))
        nm = narrow(m, req)
        if nm is None or not sc_includes(mdh_get(m, 'SCProtection'), ent.get('minprot', 0)): s.err(k, SE_PRIV_VIOLATION); return
        l.mdh = nm; l.skid = skid; l.content = ent['key']
    def _sysfmt_complete(s, k):
        """Toy R47: S = tag(8) || payload; payload[:c1] is the key."""
        l = s.L[k]; im = bytes(s.img(k)); m = l.mdh; c1 = CONTENT[mdh_get(m, 'Machine')]
        pay = int.from_bytes(im[8:], 'little')
        if int.from_bytes(im[:8], 'little') != toy_tag(pay): s.err(k, SE_MGMT_AUTH); return
        if not sc_includes(mdh_get(m, 'SCProtection'), s.fmt_min_prot): s.err(k, SE_PRIV_VIOLATION); return
        l.content = int.from_bytes(im[8:8 + c1], 'little')
        for n in ('Version', 'AuxDataLen'): m = mdh_put(m, n, 0)
        m = mdh_put(mdh_put(mdh_put(m, 'State', 1), 'MachineProgress', 0), 'MachineParams', 0)   # no parameters in the toy Machines
        l.mdh = m; l.img = None
    def size(s, kd=0, r=0, form='A', md=0):
        s._pre1()
        if form != 'A' and s.kleemu:
            m = md & (mask(64) if form == 'B' else mask(128)); st, se = mdh_get(m, 'State'), mdh_get(m, 'StateExtension')
            early = st >= 61 or (st == 0 and se) or mdh_get(m, 'Version') in (1, 2) or mdh_get(m, 'Reserved18') or mdh_get(m, 'KeyType') == 3
            if not early and mdh_get(m, 'Machine') not in CONTENT: raise IllegalInstruction('kleemulation')
        return KLE.size(s, kd, r, form, md)
    def avail(s, kd=0, r=0, form='A', md=0):
        s._pre1()
        if form == 'A':
            k = s.tgt(kd, r)
            if k is None or mdh_get(s.md(k), 'State') == 0: return 0
            m = s.md(k)
        else:
            m = md & (mask(64) if form == 'B' else mask(128))
            early = mdh_get(m, 'Version') in (1, 2) or mdh_get(m, 'Reserved18') or mdh_get(m, 'KeyType') == 3
            if early: return 0
        if s.kleemu and mdh_get(m, 'Machine') not in CONTENT:
            return 2 if mdh_get(m, 'Machine') in s.emulated_machines else 0
        return KLE.avail(s, kd, r, form, md)
    # ---- Locker checks of mv / load / store (<<KLE-mv-locker-checks>>)
    def _lock(s, inbound):
        k = None if s.nl == NONE else s.nl
        if k is not None: s._off(k)
        if k is None or mdh_get(s.md(k), 'State') == 0: return None
        if mdh_get(s.md(k), 'State') not in ((56, 58, 60) if inbound else (57, 59)) or s.start % 16: raise IllegalInstruction('locker checks')
        return k
    def _vec(s, vl, sew, vstart):
        if not s.vext or (vl * sew // 8) % 16 or (vstart * sew // 8) % 16: raise IllegalInstruction('vector operand')
    def _blk_in(s, k, data):
        e = s.image_end(k)
        if s.start < e: s.img(k)[s.start:s.start + 16] = data; s.start += 16
    def _blk_out(s, k):
        e = s.image_end(k)
        if s.start < e: b = bytes(s.img(k)[s.start:s.start + 16]); s.start += 16; return b
        return bytes(16)
    def gpr_in(s, v):
        s.common(); k = s._lock(True)
        if k is not None: s._blk_in(k, v2b(v, 16))
    def gpr_out(s):
        s.common(); k = s._lock(False)
        return 0 if k is None else int.from_bytes(s._blk_out(k), 'little')
    def vec_in(s, data, sew=32, vstart=0):
        vl = len(data) * 8 // sew; s._pre1(); s._vec(vl, sew, vstart); s.common(); k = s._lock(True)
        if k is None or vstart >= vl: return vstart
        while vstart < vl:
            s._blk_in(k, data[vstart * sew // 8:vstart * sew // 8 + 16]); vstart += 128 // sew
        return vstart
    def vec_out(s, vl, sew=32, vstart=0):
        s._pre1(); s._vec(vl, sew, vstart); s.common(); k = s._lock(False)
        n = (vl - vstart) * sew // 8
        if k is None or vstart >= vl: return bytes(max(n, 0))
        return b''.join(s._blk_out(k) for _ in range(n // 16))
    def _top(s):  # second group, like the vector alignment check (<<KLE-second-group-ILL-grounds>>)
        if s.kliobuftop % 16: raise IllegalInstruction('kliobuftop not a multiple of 16')
    def _buf(s):
        if not s.zklio or s.kliobuflen == 0: raise IllegalInstruction('KLIOBUF')
    def buf_in(s):
        s._pre1(); s._top(); s.common(); k = s._lock(True)
        if k is None: return
        s._buf()
        for j in range(0, s.kliobuftop, 16): s._blk_in(k, bytes(s.iobuf[j:j + 16]))
    def buf_out(s):
        s._pre1(); s._top(); s.common(); k = s._lock(False)
        if k is None:
            if s.zklio and s.kliobuflen: s.iobuf[:s.kliobuftop] = bytes(s.kliobuftop)
            return
        s._buf()
        for j in range(0, s.kliobuftop, 16): s.iobuf[j:j + 16] = s._blk_out(k)
    # ---- memory instructions
    def _mem_pre(s, mem, addr, xl, store):
        s.common()
        s.check_lockers(s.nl)
        if s.nl != NONE and xl: raise IllegalInstruction('Xl != 0 with a locker')
        if s.nl == NONE: return
        s._off(s.nl)                                       # R33 item 6 precedes item 8
        md = s.md(s.nl)                                    # item 8: only if an access is performed (R28)
        if mdh_get(md, 'State') != 0 and s.start < size_of(md) - 16 and addr % 16:
            raise Trap('store_misaligned' if store else 'load_misaligned')
    def load(s, mem, addr, xl=0):
        s._mem_pre(mem, addr, xl, False)
        if s.nl == NONE:
            if xl == 0: s.start = 0; return
            s._iobuf_xfer(mem, addr, xl, False); return
        k = s._lock(True)
        if k is None: s.start = 0; return
        e = s.image_end(k)
        while s.start < e:
            for j in range(16): mem.check(addr + s.start + j, False)
            s.img(k)[s.start:s.start + 16] = mem.b[addr + s.start:addr + s.start + 16]; s.start += 16
        s.start = 0
    def store(s, mem, addr, xl=0):
        s._mem_pre(mem, addr, xl, True)
        if s.nl == NONE:
            if xl == 0: s.start = 0; return
            s._iobuf_xfer(mem, addr, xl, True); return
        k = s._lock(False)
        if k is None: s.start = 0; return
        e = s.image_end(k)
        while s.start < e:
            for j in range(16): mem.check(addr + s.start + j, True)
            mem.b[addr + s.start:addr + s.start + 16] = s.img(k)[s.start:s.start + 16]; s.start += 16
        s.start = 0
    def _iobuf_xfer(s, mem, addr, xl, store):
        if not s.zklio or s.kliobuflen == 0: raise IllegalInstruction('KLIOBUF unconfigured')
        n = min(xl, s.kliobuftop)
        for j in range(s.start, n):
            mem.check(addr + j, store)
            if store: mem.b[addr + j] = s.iobuf[j]
            else: s.iobuf[j] = mem.b[addr + j]
        s.start = 0
    # ---- kl.exec with transfer window (R6-16, R13.5, R17)
    def execw(s, kd=0, r=0, form='A', data=None, halt_after=None):
        res = s._execw(kd, r, form, data, halt_after)
        if res in ('invalid', 'inert') or (isinstance(res, bytes) and False):   # R36: zero the unwritten output window
            if form == 'D' and s.zklio and s.kliobuflen: s.iobuf[s.start:s.kliobuftop] = bytes(max(s.kliobuftop - s.start, 0))
            s.vout = bytes(len(data)) if data is not None else None
        return res
    def _execw(s, kd=0, r=0, form='A', data=None, halt_after=None):
        """data: Form A vector input (bytes).  Form D = substitution using the KLIOBUF [klstart, kliobuftop).
        Returns the output bytes (Form A) or 'ok', 'inert', 'invalid', 'halted'."""
        s.common(); k = s.tgt(kd, r)
        if k is None or mdh_get(s.md(k), 'State') == 0:
            s.start = 0; return bytes(len(data)) if data is not None and form == 'A' else 'inert'
        m = s.md(k)
        if s.config(m): raise Trap('privilege_violation')
        subst = form == 'D'
        if subst and s.zklio and s.kliobuflen == 0: raise IllegalInstruction('R13.5 item 1')
        if not s.usage_gate(k): return 'expired'
        if mdh_get(m, 'State') != 2 or not s.machine_admits(k, None) or form not in ('A', 'D') or (subst and not s.zklio):
            s.err(k, SE_INVALID); return 'invalid'
        win = bytearray(s.iobuf[:s.kliobuftop]) if subst else bytearray(data)
        n = len(win)
        if s.start >= n: s.start = 0; return bytes(0) if subst else bytes(n)                                   # R17 item 1
        if n % 16: s.err(k, SE_INVALID); return 'invalid'   # R17, R17 item 2
        if s.start % 16: s.err(k, SE_INVALID); return 'invalid'                                                  # R17 item 3
        key = v2b(s.L[k].content, 16); out = bytearray(win); blocks = 0; j = s.start
        while j < n:
            if halt_after is not None and blocks == halt_after:
                s.start = j; r = bytes(out)
                if subst: s.iobuf[:n] = out
                return 'halted' if subst else ('halted', r)
            out[j:j + 16] = bytes(a ^ b for a, b in zip(win[j:j + 16], key)); j += 16; blocks += 1
        s.start = 0
        if subst: s.iobuf[:n] = out; return 'ok'
        return bytes(out)
    def execv(s, kd, tag):
        """Toy VERIFY Machine M_VER, State 2: a kl.exec compares tag (16 bytes) with the key in constant time; Success (54) or
        Failure (55), an outcome and not an error (<<KLE-MGR-config-data-error>>).  Returns the new State."""
        r = s.usage(kd, 0, None)
        if r != 'ok': return r
        l = s.L[kd]; ok = v2b(l.content, 16) == bytes(tag)
        l.mdh = mdh_put(l.mdh, 'State', 54 if ok else 55); return mdh_get(l.mdh, 'State')
    # ---- checkpointable operation (R24-58): M_SIG State 3
    def lr(s, kd=0, budget=2):
        r = s.usage(kd, 0, None)
        if r != 'ok' or mdh_get(s.md(kd), 'State') != 3 or mdh_get(s.md(kd), 'Machine') != M_SIG: return r
        l = s.L[kd]; l.steps = getattr(l, 'steps', 0) + budget
        if l.steps >= LR_STEPS: l.steps = 0; l.mdh = mdh_put(l.mdh, 'MachineProgress', 0); return 'done'
        l.mdh = mdh_put(l.mdh, 'MachineProgress', l.steps); return 'halted'
    def usage(s, kd, r, target):
        res = KLE.usage(s, kd, r, target)
        if res == 'ok' and target is not None:
            l = s.L[s.tgt(kd, r)]; l.steps = 0
            if mdh_get(l.mdh, 'Machine') == M_SIG: l.mdh = mdh_put(l.mdh, 'MachineProgress', 0)
        return res
    def clearads(s, kd, r=0, form='A'):
        KLE.clearads(s, kd, r, form)
        k = s.tgt(kd, r)
        if k is not None and mdh_get(s.md(k), 'Machine') == M_SIG and mdh_get(s.md(k), 'State') in (2, 3): s.L[k].steps = 0
    def _clone(s, d, src):
        KLE.clone(s, d, src)
        d, src = (s.nl if d == 'NL' else d), (s.nl if src == 'NL' else src)
        if d != src and d != NONE and mdh_get(s.md(d), 'Machine') == M_SIG and mdh_get(s.md(d), 'State') in (2, 3):
            s.L[d].steps = 0; s.L[d].mdh = mdh_put(s.md(d), 'MachineProgress', 0)
    # ---- kl.derive (R8-R12.2)
    def derive(s, d, src, length):
        one_nl = (d == 'NL') != (src == 'NL')
        d, src = s._two(d, src)
        if d == src and d != NONE and not one_nl: raise IllegalInstruction('same locker')      # R33 item 3
        if d != NONE and src != NONE: s._off(src); s._off(d)                                    # item 6, as for kl.clone
        if d == src and d != NONE: raise IllegalInstruction('KLNL names the other locker')      # item 7
        if d == NONE or src == NONE: return 'inert'
        ms, md_ = s.md(src), s.md(d)
        if mdh_get(ms, 'State') == 0 or mdh_get(md_, 'State') == 0: return 'inert'
        for k in (src, d):                                    # R8: State class, source first
            if s.config(s.md(k)): raise Trap('privilege_violation')
        for k in (src, d):
            if not (mdh_get(s.md(k), 'UsagePolicy') >> s.mode & 1): raise Trap('privilege_violation')
        for k in (src, d):
            if s.zk and mdh_get(s.md(k), 'ExpirationDate'):
                if s.clock is None: raise Trap('clock_unavailable')
                if min(max(s.clock, 0), mask(20)) >= mdh_get(s.md(k), 'ExpirationDate'): s.err(k, SE_EXPIRED); return 'expired'
        sm, dm = mdh_get(ms, 'Machine'), mdh_get(md_, 'Machine')
        sst, dst = mdh_get(ms, 'State'), mdh_get(md_, 'State')
        if s.start != 0: s.err(d, SE_INVALID); return 'invalid'   # R9 1: klstart = 0
        # 2: source endpoint
        if not (sst == 2 and sm in (M_KEM, M_ENC)) or mdh_get(ms, 'KeyType') == 1 and False:
            s.err(src, SE_INVALID); return 'invalid'
        # 3: destination endpoint (key field in Ready, never SKID; hash input in State 2)
        keyf = dst == 1 and dm in (M_ENC, M_KEY, M_KEY32) and mdh_get(md_, 'KeyType') != 1
        hin = dst == 2 and dm == M_HASH
        if not (keyf or hin): s.err(d, SE_INVALID); return 'invalid'
        # 4: admitted pair (R12.1 secret -> key field or hash input, restricted; R12.2 cipher output -> key field, unrestricted)
        sealed = sm == M_KEM and mdh_get(ms, 'MachineExtension') == 1      # toy sealed variant (R12.3)
        if sm == M_ENC and not keyf or sealed and dm == M_ENC:            # R12.3: M_ENC's output is a source, as keystream's
            s.err(d, SE_INVALID); s.err(src, SE_INVALID); return 'invalid'
        restricted = sm == M_KEM
        dl = CONTENT[dm] if keyf else None
        eff = min(length, dl) if keyf else length
        # 5: effective length meets the destination constraints
        if hin and eff % 16: s.err(d, SE_INVALID); return 'invalid'
        # 6: whole-value destinations
        if keyf and (length < dl or (sm == M_KEM and CONTENT[M_KEM] < dl)): s.err(d, SE_INVALID); return 'invalid'
        if hin and sm == M_KEM and length != CONTENT[M_KEM]: s.err(d, SE_INVALID); return 'invalid'
        # 7: source supplies the bytes: both toy sources supply any length; a sealed one moves >= 16 bytes
        if sealed and eff < 16: s.err(src, SE_INVALID); return 'invalid'
        if restricted and eff:                                # R10
            if not sc_includes(mdh_get(md_, 'SCProtection'), mdh_get(ms, 'SCProtection')) or transparent_leak(md_, ms): s.err(d, SE_PRIV_VIOLATION); return 'pv'
            nm = narrow(md_, ms)
            if nm is None: s.err(d, SE_PRIV_VIOLATION); return 'pv'
            md_ = nm
        if sm == M_KEM: val = v2b(s.L[src].content, 32)
        else: val = b''.join(ks_block(s.L[src].content, j) for j in range((eff + 15) // 16))
        val = val[:eff]
        if keyf: s.L[d].content = int.from_bytes(val + bytes(dl - len(val)), 'little')
        else: s.L[d].content = int.from_bytes(val, 'little')
        if sealed and hin: md_ = mdh_put(md_, 'StateExtension', mdh_get(md_, 'StateExtension') | 2)   # Sealed
        s.L[d].mdh = md_
        if sm == M_KEM and eff:                               # R11: a field is the source of one kl.derive; sharedkey_Output -> Ready
            s.L[src].mdh = mdh_put(s.md(src), 'State', 1); s.L[src].content = 0
        return 'ok'
    # ---- reset (<<KLE-out-of-reset-unpriv>>)
    def reset(s, unit=True):     # unit: KLE unit reset; else a hart KLE state reset only (<<KLE-reset-and-m-mode-only>>)
        for k in range(len(s.L)): s.free(k)
        s.pool = []; s.nl = NONE; s.start = 0; s.slots = s.slots + 0
        s.kliobuflen = s.kliobuftop = 0; s.iobuf = bytearray(len(s.iobuf)); s.siv = s.impqual = s.siv2 = 0
        if not s.csk_hardwired: s.csk = False; s.csk_levels.clear()
        if s.csk_method in (1, 2): s.csk_sel = 0
        if s.csk_method == 1: s.csk_partial.clear()
        # <<KLE-GR-rbg-failure>>: source tested only at a KLE unit reset; a slow source is treated as dead: the unit does not become active
        if unit: s.persist = (s.rbg_dead or s.rbg_slow) and (s.uses_rbg or s.csk_method == 4)   # fourth way: boot-generated CSKs draw
        s.fatal = s.persist
    def fatal_cond(s, unit):     # <<KLE-error-architecture>>: unit-internal corruption causes a KLE unit reset, hart-side a hart KLE state reset
        s.reset(unit=unit); s.fatal = True

# ---- encodings (<<KLE-instruction-exec>>, <<KLE-instruction-mv>>, <<KLE-instruction-derive>>, <<KLE-instruction-clone>>)
def enc_rtype(rd, rs1, rs2, b25=0, r=0, b27=0, form=0, f2=0):
    return 0x0F | rd << 7 | 4 << 12 | rs1 << 15 | rs2 << 20 | b25 << 25 | r << 26 | b27 << 27 | form << 28 | f2 << 30
def decode(w, xlen=64):
    """Decode a funct3=4 MISC-MEM word with funct2 in {0, 2}.  Returns (name, fields) or raises IllegalInstruction."""
    if w & 127 != 0x0F or (w >> 12) & 7 != 4: raise IllegalInstruction('not a KLE word')
    rd, rs1, rs2 = w >> 7 & 31, w >> 15 & 31, w >> 20 & 31
    f2, form = w >> 30 & 3, w >> 28 & 3
    if f2 == 0:
        if w >> 27 & 1: raise NotImplementedError('size/avail')
        if w >> 25 & 1: raise IllegalInstruction('bit 25 reserved')
        r = w >> 26 & 1
        if form == 3 and rd:                       # kl.mvin / kl.mvout
            if r: raise IllegalInstruction('r != 0 in mv')
            ok = {1: (0, None), 2: (0, None), 3: (0, 0), 5: (None, 0), 6: (None, 0), 7: (0, 0)}
            if rd not in ok: raise IllegalInstruction('reserved rd')
            a, b = ok[rd]
            if (a is not None and rs1 != a) or (b is not None and rs2 != b): raise IllegalInstruction('reserved rs')
            if rd == 1 and rs2 % (2 if xlen == 64 else 4): raise IllegalInstruction('R3 pair/quartet')
            if rd == 5 and rs1 % (2 if xlen == 64 else 4): raise IllegalInstruction('R3 pair/quartet')
            return ({1: 'mvin_x', 2: 'mvin_v', 3: 'mvin_buf', 5: 'mvout_x', 6: 'mvout_v', 7: 'mvout_buf'}[rd], dict(rs1=rs1, rs2=rs2))
        if (form == 1 and rd) or (form == 2 and rs2) or (form == 3 and (rd or rs2)): raise IllegalInstruction('unused field')
        return ('exec', dict(form='ABCD'[form], rd=rd, kn=rs1, rs2=rs2, r=r))
    if f2 == 2:
        R, T = w >> 25 & 3, w >> 27 & 3
        if R == 3: raise IllegalInstruction('R = 11')
        return (['clone', 'rename', 'swap', 'derive'][T], dict(kd=rd, ks=rs1, rs2=rs2, R=R))
    raise NotImplementedError('funct2 %d' % f2)

def vec_mdh_ok(instr, vl, sew, vstart):
    """R5, R5 for the vector MDH operand."""
    if vl * sew < 128: raise IllegalInstruction('R5')
    if vstart != 0 and instr in ('getmdv', 'rstrv', 'size_C', 'avail_C', 'setst_C', 'mgmt_C'): raise IllegalInstruction('R5')
