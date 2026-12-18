# qris-checker

Parse and validate QRIS (EMVCo merchant-presented) QR payloads from the
command line: TLV field decoding plus CRC16-CCITT checksum verification.
Useful for checking whether a QR sticker's payload matches the merchant
name printed on it, and whether the payload has been tampered with.

No dependencies. Python 3.8+.

## Use

```bash
python3 qris_checker.py "00020101021126..."
# or: echo "<payload>" | python3 qris_checker.py
```

## Honest limits

A QRIS payload contains the merchant display name, city, and sometimes an
NMID. It does **not** contain the account owner's legal name or address —
that mapping is held by the payment provider (PJSP) and is not publicly
lookup-able. This tool will not pretend otherwise. For suspected fraud,
save the payload and report it to the provider / IASC OJK.

## Test

```bash
python3 -m pytest test_qris_checker.py
```

## License

MIT — see [LICENSE](LICENSE).
