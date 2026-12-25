#!/usr/bin/env python3
"""
Generate synthetic, self-contained test vectors for the WD My Book Duo
(JMS561) unwrap + data-cipher algorithms.

Everything here is INVENTED (seeded RNG) - no real drive data, no firmware
content. Anyone can verify a port of wdduo_decrypt.py against the emitted
test_vectors.json with verify_test_vectors.py, and regenerate the file
with a different seed via --seed.

The only non-invented datum is the factory KEK - deliberately: it is the
published product-line constant, and the vectors exist precisely to check
that a port uses it correctly (including the transcription guard, which
proves a one-byte-off KEK fails the DEK2 magic check).
"""

import json, random, argparse
from wdduo_decrypt import FACTORY_KEK, aes256_ecb, unwrap_blob, decrypt_buffer

OUT = 'test_vectors.json'


def rev_blocks(b):
    return b''.join(b[i:i + 16][::-1] for i in range(0, len(b), 16))


def cbc_encrypt(record):
    """The firmware's wrap direction: AES-256-CBC-encrypt, IV=0."""
    out, prev = b'', bytes(16)
    for i in range(0, len(record), 16):
        c = aes256_ecb(bytes(a ^ b for a, b in zip(record[i:i + 16], prev)), True)
        out += c
        prev = c
    return out


def encrypt_sector(pt, key):
    """The stored form: ct = rev16( AES-256-DEC(key, rev16(pt)) )."""
    return rev_blocks(aes256_ecb(rev_blocks(pt), False, key))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--seed', type=int, default=20261220)
    ap.add_argument('--out', default=OUT)
    args = ap.parse_args()
    rng = random.Random(args.seed)

    # ---- invented DEK2 record --------------------------------------
    dek = rng.randbytes(32)
    rec = (b'DEK2' + rng.randbytes(2) + b'\x00\x00' + rng.randbytes(4) +
           rng.randbytes(16) + rng.randbytes(4) + dek + bytes(32))
    assert len(rec) == 96
    blob = cbc_encrypt(rec)
    assert unwrap_blob(blob) == rec, 'roundtrip failed'

    # ---- invented sector -------------------------------------------
    pt = rng.randbytes(32)
    key = dek[::-1]
    ct = encrypt_sector(pt, key)
    assert decrypt_buffer(ct, key) == pt, 'sector roundtrip failed'

    # ---- transcription guard: the historically plausible near-miss ---
    # (the bc -> dc typo that crept into early write-ups of this constant)
    wrong_kek = bytes.fromhex(
        '03141592653589793238462643383279'
        'fcebea6d9aca7686cdc7b9d9dcc7cd86')
    bad = unwrap_blob(blob, wrong_kek)
    assert bad[:4] != b'DEK2', 'transcription guard failed to fail!'

    vectors = {
        'seed': args.seed,
        'factory_kek_hex': FACTORY_KEK.hex(),
        'note': 'All key material below is invented (seeded RNG). '
                'The factory KEK is the published product-line constant; '
                'a correct port must reproduce every expected value.',
        'cases': [
            {
                'name': 'ivp0_unwrap',
                'ivp0_blob_hex': blob.hex(),
                'expected_record_hex': rec.hex(),
                'expected_dek_hex': dek.hex(),
            },
            {
                'name': 'sector_roundtrip',
                'dek_hex': dek.hex(),
                'stored_ciphertext_hex': ct.hex(),
                'expected_plaintext_hex': pt.hex(),
            },
            {
                'name': 'transcription_guard',
                'wrong_kek_hex': wrong_kek.hex(),
                'ivp0_blob_hex': blob.hex(),
                'expected': 'unwrap must FAIL the DEK2 magic check with this KEK',
            },
        ],
    }
    with open(args.out, 'w') as f:
        json.dump(vectors, f, indent=2)
    print(f'wrote {args.out} (seed {args.seed})')


if __name__ == '__main__':
    main()
