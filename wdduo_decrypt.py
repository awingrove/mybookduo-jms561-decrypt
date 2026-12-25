#!/usr/bin/env python3
"""
wdduo_decrypt.py — standalone decryptor for WD My Book Duo disks
(JMicron JMS561 bridge, firmware family CFU-10xx).

How the encryption works (reverse-engineered from the bridge firmware —
see REVERSE_ENGINEERING.md):

  1. The wrapped key record lives in the drive's own ATA General Purpose
     log 0x9F, page 1 ("IVP0" record): a 96-byte blob at page offset 0x10.
     (A byte-identical redundant copy exists at log 0x80, page 1.)
  2. Unwrap: AES-256-CBC-DECRYPT, IV = 0, keyed by the factory no-password
     KEK embedded in the bridge firmware (published constant below; its
     first 16 bytes are the digits of pi).
  3. The result is a "DEK2" record. Its 32 bytes at offset 32 are the
     data key (DEK).
  4. Platter data is AES-256-ECB over byte-reversed 16-byte blocks with a
     byte-reversed key:

        plaintext = rev16( AES-256-ENC( rev32(DEK), rev16(ciphertext) ) )

     which, because ECB is position-independent, is implemented as two
     whole-buffer reversals around one AES pass.

Everything is derived from your own drive at runtime — no per-user key
material is built into this tool.

Requirements: python3; pycryptodome (else it falls back to the openssl
CLI); sg3-utils for the SAT log read. Run under sudo: the SAT pass-through
opens the device read-write by design.

Usage:
  sudo python3 wdduo_decrypt.py --verify /dev/sdX          # key + MBR check
  sudo python3 wdduo_decrypt.py /dev/sdX out.img          # whole disk
  sudo python3 wdduo_decrypt.py /dev/sdX out.img 2048 8192   # LBA range
  python3 wdduo_decrypt.py --verify disk.img --log-dump page1.txt
      # verify a saved image from a saved log-page dump (no drive needed)

Safety: the source device is only ever READ. The output image can be
loop-mounted (or the partition mounted directly if written to a disk).
Keep the recovered key private — anyone holding it can read your data.
"""

import sys, os, json, time, re, stat as statmod, argparse, subprocess

# The factory no-password KEK, a constant of the product line's firmware
# (CFU-1033, runtime address 0xD119). Second half = bitwise complement of
# the first half. If re-deriving it: a near-miss constant fails SILENTLY —
# always validate against the DEK2 magic as this tool does.
FACTORY_KEK = bytes.fromhex(
    '03141592653589793238462643383279'
    'fcebea6d9aca7686cdc7b9d9bcc7cd86')
# Transcription tripwire: the second half is the exact bitwise complement
# of the first (verified against the firmware image). A one-byte typo in
# either half violates this and fails loudly here - instead of silently
# producing garbage at unwrap time.
assert FACTORY_KEK[16:32] == bytes(b ^ 0xFF for b in FACTORY_KEK[:16]), \
    'FACTORY_KEK transcription error (complement invariant violated)'

DUO_SECTORS = 3906967552   # capacity the Duo exposes (hidden ~30MB VCD tail)
CHUNK_DEFAULT = 16         # MiB per chunk

try:
    from Crypto.Cipher import AES
    _FACTORY_ENC = AES.new(FACTORY_KEK, AES.MODE_ECB)
    _FACTORY_DEC = AES.new(FACTORY_KEK, AES.MODE_ECB)
    BACKEND = 'pycryptodome'
except ImportError:
    BACKEND = 'openssl'


def aes256_ecb(buf, encrypt, key=None):
    """AES-256-ECB over a 16-multiple buffer (default key: factory KEK)."""
    if key is None or key == FACTORY_KEK:
        if BACKEND == 'pycryptodome':
            return _FACTORY_ENC.encrypt(buf) if encrypt else _FACTORY_DEC.decrypt(buf)
        cmd = ['openssl', 'enc'] + ([] if encrypt else ['-d']) + \
              ['-aes-256-ecb', '-K', FACTORY_KEK.hex(), '-nopad', '-nosalt']
    elif BACKEND == 'pycryptodome':
        return AES.new(key, AES.MODE_ECB).encrypt(buf) if encrypt \
            else AES.new(key, AES.MODE_ECB).decrypt(buf)
    else:
        cmd = ['openssl', 'enc'] + ([] if encrypt else ['-d']) + \
              ['-aes-256-ecb', '-K', key.hex(), '-nopad', '-nosalt']
    r = subprocess.run(cmd, input=buf, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError('openssl failed: ' + r.stderr.decode(errors='replace'))
    return r.stdout


def unwrap_blob(blob, key=None):
    """AES-256-CBC-decrypt, IV=0 -> the 96-byte DEK2 record."""
    if len(blob) != 96 or len(blob) % 16:
        raise ValueError('blob must be 96 bytes')
    out, prev = b'', bytes(16)
    for i in range(0, len(blob), 16):
        out += bytes(a ^ b for a, b in zip(aes256_ecb(blob[i:i + 16], False, key), prev))
        prev = blob[i:i + 16]
    return out


def decrypt_buffer(buf, key):
    """pt = reverse(ENC(reverse(ct))) over a whole 16-multiple buffer."""
    return aes256_ecb(buf[::-1], True, key)[::-1]


# ---------------------------------------------------------------- log read

HEXDUMP_LINE = re.compile(r'\s*([0-9a-f]{2,3})\s+((?:[0-9a-f]{2,4}\s+){4,})')


def parse_hexdump(text):
    """Parse an sg_sat_read_gplog dump into a 512-byte page.
    Handles both output forms: plain bytes (-H: '49 56 50 30 ...') and
    16-bit words (default: '5649 3050 ...' - each 4-digit token carries the
    two bytes swapped, little-endian)."""
    page = bytearray(512)
    for line in text.splitlines():
        m = HEXDUMP_LINE.match(line)
        if not m:
            continue
        off = int(m.group(1), 16)
        toks = m.group(2).split()
        if toks and all(len(t) == 4 for t in toks):      # word format
            pairs = []
            for t in toks:
                pairs.extend([t[2:4], t[0:2]])
        else:                                            # byte format
            pairs = toks
        if len(pairs) != 16:
            continue
        page[off:off + 16] = bytes.fromhex(''.join(pairs))
    return bytes(page)


def ivp0_blob_from_page(page):
    if page[0:4] != b'IVP0':
        raise ValueError('no IVP0 record in this log page')
    # header: 'IVP0' | len (counts from the len field itself, NOT the blob
    # size) | tag | flags. The wrapped key is precisely page[0x10:0x70].
    return page[0x10:0x70]


def read_gplog(device, log_addr):
    cmd = ['sg_sat_read_gplog', '--log=%#x' % log_addr, '--page=1', '-H', device]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError('sg_sat_read_gplog failed: '
                           + r.stderr.decode(errors='replace'))
    return parse_hexdump(r.stdout.decode(errors='replace'))


def scsi_siblings(node):
    """If node is a block device (/dev/sdX), return its SCSI generic
    siblings (/dev/sgN) - SAT passthrough often behaves differently on
    the two node types, so both are worth trying."""
    name = os.path.basename(node)
    base = f'/sys/class/block/{name}/device/scsi_generic'
    try:
        return [os.path.join('/dev', e) for e in os.listdir(base)]
    except OSError:
        return []


def get_ivp0_blob(device=None, log_dump=None):
    """Fetch the 96-byte wrapped key blob from a live device or a dump."""
    if log_dump:
        return ivp0_blob_from_page(parse_hexdump(open(log_dump).read()))
    # try the given node first, then its SCSI-generic siblings: block and
    # sg nodes differ in what passthrough they support per bridge.
    candidates = [device]
    for s in scsi_siblings(device):
        if s not in candidates:
            candidates.append(s)
    errors = []
    for dev in candidates:
        for addr in (0x9F, 0x80):      # 0x80 is the verified redundant copy
            try:
                return ivp0_blob_from_page(read_gplog(dev, addr))
            except (ValueError, RuntimeError) as e:
                errors.append(f'{dev} log %#x: %s' % (addr, e))
    raise RuntimeError(
        'No IVP0 record readable via SAT:\n  ' + '\n  '.join(errors) +
        '\nSome cheap USB-SATA bridges drop or mangle READ LOG EXT '
        'passthrough - try another adapter before concluding anything '
        'about the drive.')


# ------------------------------------------------------------------ record

def parse_dek2_record(rec):
    if rec[0:4] != b'DEK2':
        raise ValueError('unwrap failed the DEK2 magic check - the record '
                         'is not what the factory KEK expects (wrong '
                         'constant, password-set Duo, or new firmware).')
    return {
        'checksum': rec[4:6].hex(),          # algorithm unverified
        'key1': rec[12:28].hex(),             # purpose unknown (open question)
        'dek': rec[32:64],                    # the platter data key
    }


def block_sibling(node):
    """Map a SCSI generic node (/dev/sgN, char device, not seekable) to its
    block sibling (/dev/sdX) via sysfs."""
    name = os.path.basename(node)
    base = f'/sys/class/scsi_generic/{name}/device/block'
    try:
        entries = os.listdir(base)
        if entries:
            return os.path.join('/dev', entries[0])
    except OSError:
        pass
    raise RuntimeError(
        f'{node} is a character device (not seekable) and no block sibling '
        f'was found - pass the /dev/sdX node for sector access '
        f'(chmod 666 /dev/sdX {node})')


def sector_source(src_path):
    """Return a path usable for seekable sector reads."""
    try:
        st = os.stat(src_path)
    except OSError:
        return src_path                      # may not exist yet (dst checks)
    if statmod.S_ISCHR(st.st_mode):
        blk = block_sibling(src_path)
        print(f'(log record via {src_path}; sector reads via {blk})')
        return blk
    return src_path


# --------------------------------------------------------------- self-test

def verify_lba0(src_fh, key, verbose=True):
    src_fh.seek(0)
    lba0 = decrypt_buffer(src_fh.read(512), key)
    ok = lba0[510:512] == b'\x55\xaa'
    if not verbose:
        return ok, lba0
    print('  LBA 0 boot signature 55 AA :', 'OK' if ok else 'FAILED')
    if ok:
        part = lba0[0x1BE:0x1CE]
        ptype = part[4]
        start = int.from_bytes(part[8:12], 'little')
        size = int.from_bytes(part[12:16], 'little')
        print(f'  partition type {ptype:#04x}: start LBA {start}, '
              f'{size} sectors ({size / (1 << 21):.2f} GiB)')
        if ptype == 0x07:
            src_fh.seek(512 * start)
            bs = decrypt_buffer(src_fh.read(512), key)
            if bs[3:11] == b'NTFS    ':
                print(f'  NTFS boot sector at LBA {start}: '
                      f'OK (sec/cluster {bs[13]}, MFT at LBA '
                      f'{int.from_bytes(bs[0x30:0x38], "little")})')
            else:
                print(f'  LBA {start} is not an NTFS boot sector')
        else:
            src_fh.seek(512)
            lba1 = decrypt_buffer(src_fh.read(512), key)
            if lba1[0:8] == b'EFI PART':
                print('  GPT header at LBA 1: OK')
            else:
                print('  note: no EFI PART at LBA 1 (expected for <2TB '
                      'MBR volumes - not a failure)')
    return ok, lba0


# ------------------------------------------------------------- bulk stream

def read_retry(fh, n, tries=5, wait=2):
    buf = fh.read(n)
    for _ in range(tries - 1):
        if len(buf) == n:
            break
        time.sleep(wait)
        buf += fh.read(n - len(buf))
    return buf


class Progress:
    def __init__(self, path):
        self.path, self.lba, self.bad = path, 0, []
        if path and os.path.exists(path):
            try:
                d = json.load(open(path))
                self.lba, self.bad = d.get('lba', 0), [tuple(x) for x in d.get('bad', [])]
            except Exception:
                pass

    def save(self, lba, bad):
        if self.path:
            tmp = self.path + '.tmp'
            json.dump({'lba': lba, 'bad': [list(x) for x in bad]}, open(tmp, 'w'))
            os.replace(tmp, self.path)


def decrypt_stream(src, dst, key, start_lba, count, chunk, prog, args_start):
    total = count * 512
    done = 0
    t0 = time.time()
    src.seek(start_lba * 512)   # explicit source position (verify may have
    while done < total:         # left the handle elsewhere)
        n = min(chunk, total - done)
        ct = read_retry(src, n)
        if len(ct) < n:
            prog.bad = [b for b in prog.bad if b != (start_lba + done // 512, n // 512)]
            prog.bad.append((start_lba + done // 512, n // 512))
            ct = ct + bytes(n - len(ct))
            sys.stderr.write(f'\n  !! read failure at LBA {start_lba + done // 512}'
                             ', zero-filled\n')
        dst.seek(start_lba * 512 + done)
        dst.write(decrypt_buffer(ct, key))
        done += n
        lba_done = start_lba - args_start + done // 512
        prog.lba = max(prog.lba, lba_done)
        prog.save(prog.lba, prog.bad)
        rate = (done / (1 << 20)) / max(time.time() - t0, 1e-9)
        eta = ((total - done) / (1 << 20)) / max(rate, 1e-9) / 60
        sys.stderr.write(f'\r  LBA {start_lba + done // 512:>10}  '
                         f'{done / (1 << 30):6.2f}/{total / (1 << 30):6.2f} GiB  '
                         f'{rate:5.0f} MiB/s  ETA {eta:4.0f} min   ')
        sys.stderr.flush()
    sys.stderr.write('\n')


# -------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src', help='encrypted device or image (read-only)')
    ap.add_argument('dst', nargs='?', help='output image (created/appended)')
    ap.add_argument('start_lba', nargs='?', type=int, default=0)
    ap.add_argument('count', nargs='?', type=int, default=DUO_SECTORS,
                    help='sectors (default: Duo-exposed capacity)')
    ap.add_argument('--verify', action='store_true', help='key + LBA0 check only')
    ap.add_argument('--log-dump', metavar='FILE',
                    help='saved log-page hexdump instead of a live SAT read')
    ap.add_argument('--chunk', type=int, default=CHUNK_DEFAULT, help='MiB')
    ap.add_argument('--progress', help='checkpoint file (default: <dst>.progress)')
    args = ap.parse_args()

    print(f'backend: {BACKEND}')
    blob = get_ivp0_blob(device=args.src if not args.log_dump else None,
                         log_dump=args.log_dump)
    rec = unwrap_blob(blob)
    fields = parse_dek2_record(rec)
    print('DEK2 record: magic OK, checksum %s, key1 %s (unknown purpose)'
          % (fields['checksum'], fields['key1']))
    dek = fields['dek']
    key = dek[::-1]
    print('DEK : ' + dek.hex())
    print('     (keep this private - anyone holding it can read your data)')

    src_path = sector_source(args.src)
    with open(src_path, 'rb') as src:
        ok, _ = verify_lba0(src, key)
        if args.verify:
            print('VERDICT:', 'PASS - this is a decryptable Duo disk'
                  if ok else 'FAIL - see messages above')
            sys.exit(0 if ok else 1)
        if not ok:
            print('refusing to bulk-decrypt: LBA 0 did not verify '
                  '(wrong disk? wrong key record?)')
            sys.exit(1)

        if not args.dst:
            ap.error('output image required')

        prog_path = args.progress or (args.dst + '.progress')
        prog = Progress(prog_path)
        if prog.lba > args.start_lba:
            print(f'RESUMING at LBA {args.start_lba + prog.lba}')
        args.count = min(args.count, DUO_SECTORS - args.start_lba - prog.lba)
        dst_mode = 'r+b' if os.path.exists(args.dst) else 'w+b'
        with open(args.dst, dst_mode) as dst:
            print(f'decrypting LBA {args.start_lba + prog.lba}..'
                  f'{args.start_lba + prog.lba + args.count} -> {args.dst}')
            decrypt_stream(src, dst, key, args.start_lba + prog.lba,
                           args.count, args.chunk << 20, prog, args.start_lba)
        print('done.')
        if prog.bad:
            print(f'WARNING: {len(prog.bad)} unreadable area(s) zero-filled:')
            for lba, cnt in sorted(prog.bad)[:20]:
                print(f'  LBA {lba}, {cnt} sectors')
            print('rerun with a better cable/port to retry those ranges '
                  '(edit the .progress file or drop the bad list first)')


if __name__ == '__main__':
    main()
