#!/usr/bin/env python3
"""
Verify a wdduo_decrypt implementation against test_vectors.json.

All vectors are synthetic (see make_test_vectors.py) - this checks the
ALGORITHM and the KEK transcription, without any real drive or firmware
data. Exits non-zero on any failure.
"""

import json, sys
from wdduo_decrypt import FACTORY_KEK, unwrap_blob, decrypt_buffer, parse_dek2_record

def main():
    vecs = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'test_vectors.json'))
    failures = []

    assert vecs['factory_kek_hex'] == FACTORY_KEK.hex(), \
        'factory KEK transcription mismatch in the implementation under test!'

    for case in vecs['cases']:
        name = case['name']
        if name == 'ivp0_unwrap':
            blob = bytes.fromhex(case['ivp0_blob_hex'])
            rec = unwrap_blob(blob)
            ok = rec == bytes.fromhex(case['expected_record_hex'])
            print(f'[{name}] unwrap -> DEK2 record :', 'PASS' if ok else 'FAIL')
            if ok:
                dek = parse_dek2_record(rec)['dek']
                ok2 = dek.hex() == case['expected_dek_hex']
                print(f'[{name}] DEK at offset 32    :', 'PASS' if ok2 else 'FAIL')
                ok = ok and ok2
        elif name == 'sector_roundtrip':
            key = bytes.fromhex(case['dek_hex'])[::-1]
            pt = decrypt_buffer(bytes.fromhex(case['stored_ciphertext_hex']), key)
            ok = pt == bytes.fromhex(case['expected_plaintext_hex'])
            print(f'[{name}] stored -> plaintext  :', 'PASS' if ok else 'FAIL')
        elif name == 'transcription_guard':
            bad = unwrap_blob(bytes.fromhex(case['ivp0_blob_hex']),
                              bytes.fromhex(case['wrong_kek_hex']))
            ok = bad[:4] != b'DEK2'
            print(f'[{name}] near-miss KEK fails :', 'PASS' if ok else 'FAIL')
        else:
            ok = False
            print(f'[{name}] unknown case         : FAIL')
        if not ok:
            failures.append(name)

    print()
    if failures:
        print('FAILURES:', ', '.join(failures))
        sys.exit(1)
    print('ALL VECTORS PASS')

if __name__ == '__main__':
    main()
