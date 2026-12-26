# wdduo-jms561 — decrypt a WD My Book Duo without its enclosure

Standalone tools to decrypt **WD My Book Duo** disks (JMicron **JMS561**
bridge, firmware family CFU-10xx) straight from a bare drive — the dead
enclosure is not needed. Works for Duo units in the **factory (no
password) state**, which is the state a dead enclosure leaves you with.

Full reverse-engineering write-up: [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).
The write-up (and this tool) were validated by blind reproduction: a
reader given only the write-up, a raw log-page dump and an encrypted head
image recovered the key and passed all self-tests on the first attempt.

## The short version

The Duo's bridge stores the wrapped disk key in the **drive's own ATA
General Purpose logs** (log 0x9F page 1, "IVP0" record; a redundant copy
sits at log 0x80 page 1), so the key travels with the disk. Unwrapping is
AES-256-CBC-decrypt (IV=0) with a factory constant embedded in the bridge
firmware. The result is a `DEK2` record; its 32 bytes at offset 32 are the
disk's data key. Sectors are AES-256-ECB over byte-reversed 16-byte blocks
with a byte-reversed key. This tool performs every step from your own
drive — nothing per-user is built in.

## Usage

```bash
# requirements: python3, pycryptodome (or openssl CLI), sg3-utils
sudo python3 wdduo_decrypt.py --verify /dev/sg1     # recover key, check MBR
sudo python3 wdduo_decrypt.py /dev/sg1 out.img      # whole disk -> image
sudo python3 wdduo_decrypt.py /dev/sg1 out.img 2048 4096   # an LBA range
```

Notes:

* The tool automatically tries both the block (`/dev/sdX`) and SCSI
  generic (`/dev/sgN`) nodes for the log read — SAT passthrough behaves
  differently on the two node types. Measured, first-hand:
  * ASMedia ASM1153E ("ASMT 2105"; our unit is retail-badged
    **StarTech.com**): READ LOG EXT works, but **only via the sg node** —
    the block node rejects the same command.
  * NORELSYS 106X (our unit is retail-badged **Novatech**): ATA IDENTIFY
    passthrough works, but READ LOG EXT (0x2F) and READ LOG DMA EXT
    (0x47) are rejected with Illegal Request on **both** node types and
    in all CDB forms (12/16/32 bytes). Bulk reads are unaffected, so the
    disk copies fine — but the IVP0 log needs a different adapter (or a
    previously saved `--log-dump`).
  * Retail badges can change bridge internals between batches — identify
    by what `lsscsi -g` prints, not by the brand on the box.
  If the SAT log read still fails on both node types, try a different
  USB-SATA adapter before concluding anything about the drive.
* RAID-1 ("Mirror") Duos: either member disk alone contains everything.
* RAID-0 (the factory default): you need **both** member disks; decrypt
  each, then reassemble the stripe (`dm` linear/striped tooling).
* The output image can be loop-mounted read-only:
  `sudo mount -t ntfs3 -o ro,loop,offset=$((2048*512)) out.img /mnt/duo`.
* **Keep the recovered key private** — anyone holding it can read your data.

## Testing without a drive (fully synthetic)

```bash
python3 make_test_vectors.py && python3 verify_test_vectors.py
python3 make_test_disk.py
python3 wdduo_decrypt.py --verify testdisk.img --log-dump synthetic_log_page.txt
```

All test material is invented (seeded RNG) — no real keys, no firmware
content. The vector suite includes a **transcription guard**: a one-byte
near-miss of the factory constant must fail the `DEK2` magic check (AES
fails silently on a wrong key, so this guard is the only thing standing
between a typo and a tool that confidently outputs garbage).

## Files

| File | Purpose |
|---|---|
| `wdduo_decrypt.py` | the tool (also usable as a Python module) |
| `REVERSE_ENGINEERING.md` | the full write-up |
| `make_test_vectors.py` / `test_vectors.json` | synthetic algorithm vectors |
| `verify_test_vectors.py` | checks a port against the vectors |
| `make_test_disk.py` → `testdisk.img`, `synthetic_log_page.txt` | offline end-to-end test fixture |

## Known limitations

* No-password Duos only. A password-set unit wraps its record with a
  password-derived key instead — not covered (and unaffected by the
  published factory constant).
* Verified against CFU-1033-era My Book Duo firmware. Other JMicron
  products (JMS567/JMS579 "WDv2" records) look architecturally similar
  but need their own pass.

## License

MIT — see [LICENSE](LICENSE).
