#!/usr/bin/env python3
"""
Generate a fully synthetic My Book Duo "disk" for offline end-to-end
testing of wdduo_decrypt.py - no real drive data involved.

Emits:
  testdisk.img              2 MiB: MBR at LBA 0 (55 AA, type-07 partition
                            at LBA 2048), zeros LBA 1..2047, NTFS boot
                            sector at LBA 2048 - all properly encrypted
                            with an invented DEK.
  synthetic_log_page.txt    the matching fake ATA GP log 0x9F page 1
                            (IVP0 record wrapping the invented DEK with
                            the factory KEK), in sg_sat_read_gplog hexdump
                            format.

Then run:
  python3 wdduo_decrypt.py --verify testdisk.img --log-dump synthetic_log_page.txt
"""

import random
from wdduo_decrypt import FACTORY_KEK, aes256_ecb

SEED = 424242


def rev_blocks(b):
    return b''.join(b[i:i + 16][::-1] for i in range(0, len(b), 16))


def cbc_encrypt(record):
    out, prev = b'', bytes(16)
    for i in range(0, len(record), 16):
        c = aes256_ecb(bytes(a ^ b for a, b in zip(record[i:i + 16], prev)), True)
        out += c
        prev = c
    return out


def encrypt_buffer(pt, key):
    """Inverse of the tool's data path: stored = rev(DEC(rev(pt)))."""
    return rev_blocks(aes256_ecb(rev_blocks(pt), False, key))


def main():
    rng = random.Random(SEED)
    dek = rng.randbytes(32)
    key = dek[::-1]

    # fake DEK2 record, wrapped exactly as the firmware wraps it
    rec = (b'DEK2' + rng.randbytes(2) + b'\x00\x00' + rng.randbytes(4) +
           rng.randbytes(16) + rng.randbytes(4) + dek + bytes(32))
    blob = cbc_encrypt(rec)

    # fake 512-byte log page: real-observed IVP0 header layout, blob at 0x10
    page = bytearray(512)
    page[0:8] = b'IVP0' + bytes([0x00, 0x00, 0x00, 0x6c])
    page[8:12] = bytes([0x0d, 0x06, 0x71, 0xfe])       # tag, mimics layout
    page[12:16] = bytes([0x00, 0x20, 0x00, 0x00])
    page[0x10:0x70] = blob
    with open('synthetic_log_page.txt', 'w') as f:
        for off in range(0, 512, 16):
            hexs = ' '.join(f'{b:02x}' for b in page[off:off + 8])
            hexs2 = ' '.join(f'{b:02x}' for b in page[off + 8:off + 16])
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in page[off:off + 16])
            f.write(f' {off:02x}    {hexs}  {hexs2}    {asc}\n')

    # fake disk: MBR, zero gap, NTFS boot sector
    lba0 = bytearray(512)
    part = bytearray(16)
    part[0:3] = bytes([0x20, 0x21, 0x00])               # CHS start
    part[4] = 0x07                                       # NTFS
    part[5:8] = bytes([0xfe, 0xff, 0xff])                # CHS end
    part[8:12] = (2048).to_bytes(4, 'little')
    part[12:16] = (2048).to_bytes(4, 'little')
    lba0[0x1BE:0x1CE] = part
    lba0[510:512] = b'\x55\xaa'

    bs = bytearray(512)
    bs[0:3] = bytes([0xeb, 0x52, 0x90])
    bs[3:11] = b'NTFS    '
    bs[11:13] = (512).to_bytes(2, 'little')
    bs[13] = 8                                           # 8 sectors/cluster
    bs[0x1c:0x20] = (2048).to_bytes(4, 'little')         # hidden sectors
    bs[0x30:0x38] = (786432).to_bytes(8, 'little')       # MFT LBA
    bs[510:512] = b'\x55\xaa'

    img = bytearray()
    img += encrypt_buffer(bytes(lba0), key)
    img += encrypt_buffer(bytes(512 * 2047), key)
    img += encrypt_buffer(bytes(bs), key)
    with open('testdisk.img', 'wb') as f:
        f.write(img)

    print('wrote testdisk.img (2 MiB, 4096 sectors) and synthetic_log_page.txt')
    print('invented DEK:', dek.hex())


if __name__ == '__main__':
    main()
