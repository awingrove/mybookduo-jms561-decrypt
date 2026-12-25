# My Book Duo (JMicron JMS561) — encryption fully reversed: keys are in the drive's own ATA GP logs

## 1. The one-paragraph summary for the issue tracker

> WD My Book Duo (JMicron JMS561 bridge, firmware family CFU-10xx) does **not**
> store its encryption key on the platters, unlike the Oxford/Initio My Books
> reallymine already supports. The wrapped key record lives in the **drive's own
> ATA General Purpose log 0x9F, page 1** (`IVP0` record, 96-byte blob at page
> offset 0x10). It unwraps with a plain **AES-256-CBC-decrypt, IV=0**, keyed by a
> factory KEK that is a constant in the bridge firmware — the first 16 bytes of
> which are literally the digits of π. The result is a `DEK2` record; its 32
> bytes at offset 32 are the data key. The platter cipher itself is unmodified
> **AES-256-ECB**, applied to **byte-reversed 16-byte blocks with a
> byte-reversed key**, i.e. `pt = rev16(ENC(rev32(DEK), rev16(ct)))` — which
> reduces to two whole-buffer reversals around one AES pass. With just the
> attached drive and one published constant, any Duo owner in the factory
> (no-password) state can decrypt their disk. Reference code and synthetic test
> vectors below.

---

## 3. The technical disclosure (publishable form)

### 3.1 Where the key lives — a new mechanism

Older reallymine-supported My Books keep the DEK (wrapped) in **sectors on the
platters** (sector-table + key-sector carving). The Duo/JMS561 moved it: the
bridge writes host-specific records into the **disk's own ATA General Purpose
logs** (`READ LOG EXT`, log address 0x9F) so the key record travels with the
bare drive, not with the enclosure:

* **Log 0x9F page 0 — `IRP1`**: identity records for both RAID-1 members
  (model, serial). *Privacy note: contains serials — redact before posting
  dumps.*
* **Log 0x9F page 1 — `IVP0`**: header `IVP0 | len 0x6c | …` followed by the
  **96-byte wrapped key blob at page offset 0x10**. On a RAID-1 Duo this
  record is **byte-identical on both member disks** — either member alone
  suffices to decrypt.
* **Log 0x9F page 2 — `IOP0`**: short configuration record (see §3.6 for the
  likely RAID-mode field).
* **Log 0x80 page 1 — redundant copy of `IVP0`**: byte-identical to the
  0x9F page 1 record on our disks — a useful fallback if a bridge fails
  `READ LOG EXT` on one log address but not the other.
* **Log 0xB2 — `SAL0`**: a 48-byte per-disk blob; **not** the shared key
  (zeroed on our second member). Don't chase it.

This corroborates what UFS Explorer's "double-click JMS561 decryption"
implicitly does (it saves "Host Specific" ATA log pages into its images).

Reading it needs only standard SAT: `sg_sat_read_gplog` (sg3-utils) with log
address 0x9F, page 1 — or any SAT `READ LOG EXT` passthrough.

### 3.2 The unwrap

```
KEK  = 03141592653589793238462643383279 fcebea6d9aca7686cdc7b9d9bcc7cd86
blob = IVP0[0x10 : 0x70]                       # 96 bytes = 6 AES blocks
rec  = AES-256-CBC-Decrypt(KEK, blob, IV = 0)   # six blocks, chained
```

That is the whole unwrap. The firmware's own boot path confirms it: the
wrap routine is CBC-**encrypt** (`B4F2`, forward S-box); the sibling
CBC-**decrypt** path (`0x98F8 → 0xAABD → 0xB34B`, with InvShiftRows `0xBE15`,
InvSubBytes `0xDA5B`, InvMixColumns `0xE7D1`, round keys consumed in reverse
order) is what the bridge runs at power-on to recover the DEK from the record
staged in the per-port slot (XDATA `0x4088 + port*0x60`).

### 3.3 The `DEK2` record

```
off  size  content
 0     4   magic "DEK2"
 4     2   checksum (2 bytes; algorithm unverified — plain 16-bit sums and the
             common CRC-16 variants over the obvious ranges were all tested
             and excluded)
 6     2   zero
 8     4   random
12    16   key1 — purpose unknown. Candidate for an AES-128 mode slot (the
             firmware also stages a 128-bit π-KEK at runtime 0xD139), but on
             our AES-256 Duo it fails the data-cipher oracle. Open question;
             it will take an AES-128-configured Duo to settle.
28     4   random
32    32   *** the DEK used for platter data ***
64    32   zero padding
```

The firmware's post-unwrap step (`0x9703`) checks the `DEK2` magic and copies
exactly the 32 bytes at offset 32 to the key staging area at XDATA `0x4F00`,
from where it is compared/installed into the per-port crypto engine slot
(`0x4148 + port*0x20`, via `0xC6C8`). So offset 32 is not a guess — it is what
the bridge itself uses.

### 3.4 The platter cipher

Unmodified AES-256 (verified: the firmware's round function at `AC43` is
byte-exact FIPS-197 — passes the FIPS C.3 KAT and the canonical MixColumns
vector — implemented over a hardware S-box window at `0x2004→0x2007`, inverse
window `0x2006→0x2005`). ECB, no IV/tweak (identical plaintext at opposite
ends of the disk → identical ciphertext; cf. piperov's observations in
reallymine #15).

The only quirk is byte order. Per 16-byte block, and for the key:

```
key = rev32(DEK)                       # whole 32-byte reversal
pt  = rev16( AES-256-ENC-ECB(key, rev16(ct)) )
```

Equivalently (implementers' form): with ECB position-independence, the
per-block reversal is exactly two whole-buffer reversals —

```
pt_buffer = reverse( AES-256-ENC-ECB(key, reverse(ct_buffer)) )
```

— where `reverse()` is a plain bytewise `::-1]`, and `len(ct_buffer)` must be
a **multiple of 16** (reversal keeps 16-byte block boundaries intact and
swaps block order, which the outer reversal undoes). Note the cipher call is
**ENCRYPT**, not decrypt — the stored form is `rev16(AES-DEC(key, pt))`, so
recovery runs the forward cipher. This yields a cheap self-test: on a
factory Duo the *ciphertext* of LBA 1..~4095 is overwhelmingly a single
repeated 16-byte block (`rev16(AES-DEC(key, 0))`) which decrypts to all
zeros, and LBA 0 decrypts to an MBR ending in `55 AA`. For >2 TB GPT Duo
volumes the protective MBR still ends `55 AA`, and LBA 1 decrypts to an
`EFI PART` header.

### 3.5 The factory KEK and its provenance (why publishing it is fine)

* It is the **no-password factory default** for the product line, present in
  the firmware update image (`Release-CFU-1033-20160714.bin`, bank 2, runtime
  address `0xD119`; a 128-bit sibling sits at `0xD139`). WD served these images
  publicly from its own update servers — the discovery path (obfuscated
  `DeviceTable_e.xml`/`WinPidTable_e.xml` → update URL table → image download)
  is documented in the write-up so anyone can verify the constant's
  provenance from WD's own distribution, no binary reposted.
* Its first 16 bytes are the **digits of π**: `03 14 15 92 65 35 89 79 32 38
  46 26 43 38 32 79`, and its second 16 bytes are the **exact bitwise
  complement** of the first (verified against the firmware image). A
  factory-default constant chosen from π is about as far from a user secret
  as it gets.
* **Transcription warning for anyone re-deriving it:** a near-miss KEK
  (even one byte off, e.g. `dc` where the image says `bc`) silently
  decrypts to garbage — AES gives no wrong-key error. Always validate a
  re-derived constant by unwrapping an `IVP0` record and checking for the
  `DEK2` magic before trusting it.
* It does not defeat anyone's chosen protection: if the owner set a Duo
  password, the record is wrapped with a password-derived KEK instead, and
  publishing the factory constant reveals nothing about that case. This is
  the same category as the published HDD ATA master-password lists.
* Without it the contribution is unusable; with it, the tool is
  self-contained.

### 3.6 What is *not* covered (honest limitations)

1. **RAID-0 (the factory default).** WD's own manual states the Duo ships
   as a striped RAID-0 array; the mirrored unit reverse-engineered here was
   owner-reconfigured. RAID-0 owners need **both member disks** and must
   reassemble the stripe after decrypting each (the platter cipher is
   per-disk ECB; either member alone carries only half of every other
   stripe). Log 0x9F page 2 holds an `IOP0` record
   (`IOP0 | len 0x09 | e14d0fc9 | … | 02 00 00 00` at offset 20) that
   plausibly encodes the RAID mode — `02` on our mirror — but that
   interpretation is unverified until someone dumps a RAID-0 member.
2. **Password-set Duos.** The password→KEK derivation lives in the same
   firmware (different path); not reversed yet. Future work — an owner who
   still has a working enclosure can also just remove the password first.
3. **JMS567/JMS579 "WDv2" records** (themaddoctor's SA-module-38 find on
   Duo-member disks): same architectural idea (magic-prefixed wrapped record),
   different wrap. The DEK2 parsing here may be a template, but it needs its
   own pass.
4. Only **CFU-10xx-era Duo firmware** was reversed (CFU-1009/1021/1033
   downloaded; 1033 fully reversed). Other JMS561SK/JMS568 products may use
   different constants.

### 3.7 Firmware RE appendix (facts only, no image)

For reproducibility, the addresses of the relevant routines in CFU-1033
bank 2 (runtime 0x0000–0xFFFF):

| Address | Role |
|---|---|
| `0xAC43` | AES-256 forward block cipher (FIPS-197 exact) |
| `0xB4F2` | CBC-encrypt wrapper (the **wrap** direction, IV=0) |
| `0x98F8` | boot unwrap entry: stages record, calls `0xAABD` |
| `0xAABD` | CBC-decrypt driver over the 6-block IVP0 record |
| `0xB34B` | AES-256 inverse block cipher (reversed round keys) |
| `0xBE15 / 0xDA5B / 0xE7D1` | InvShiftRows / InvSubBytes / InvMixColumns |
| `0x2004→0x2007` | hardware forward S-box window |
| `0x2006→0x2005` | hardware inverse S-box window |
| `0x9703` | `DEK2` magic check; copies record[32:64] → XDATA 0x4F00 |
| `0xC6C8` | verify/install DEK into engine slot `0x4148+port*0x20` |
| `0x41D3` (XDATA) | 240-byte key schedule staging |
| `0x4088+port*0x60` | per-port IVP0 record slot |

Method note: the constants were extracted by **running the firmware's own
code** on the real record under a purpose-built 8051 emulator (dual-DPTR, the
S-box windows hooked), cross-checked against OpenSSL AES on the FIPS C.3
KAT — not by guessing crypto. This is the part worth writing up in detail in
the issue: it is a reusable technique for the *next* WD/JMicron chip
(whoever tackles WDv2 will want it).

---

