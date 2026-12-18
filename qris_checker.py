#!/usr/bin/env python3
"""Parse and validate a QRIS / EMVCo merchant-presented QR payload.

Decodes the TLV structure, verifies the CRC16-CCITT checksum, and prints
the fields a payload actually contains (merchant name as printed in the QR,
city, amount, NMID when present).

What this deliberately does NOT do: identify the account owner behind a
QRIS code. That mapping lives with the payment provider (PJSP) and is not
in the payload — anyone claiming otherwise is selling a scam. For fraud,
report to the provider / IASC OJK with the payload as evidence.

Usage: python3 qris_checker.py "<payload>"   (or pipe via stdin)
"""
import sys

def crc16(data: bytes) -> int:
    crc=0xFFFF
    for b in data:
        crc ^= b<<8
        for _ in range(8):
            crc=((crc<<1)^0x1021)&0xFFFF if crc&0x8000 else (crc<<1)&0xFFFF
    return crc

def parse_tlv(s):
    fields={}; i=0
    while i+4<=len(s):
        tag=s[i:i+2]
        try: length=int(s[i+2:i+4])
        except ValueError: break
        fields[tag]=s[i+4:i+4+length]; i+=4+length
    return fields

LABELS={"00":"Payload format","01":"Point of initiation (11=static,12=dynamic)",
"52":"Merchant category (MCC)","53":"Currency (360=IDR)","54":"Amount",
"55":"Tip indicator","58":"Country","59":"Merchant name (as printed)",
"60":"Merchant city","61":"Postal code","62":"Additional data","63":"CRC16"}

def check(payload):
    payload=payload.strip()
    result={"valid_crc":False,"fields":{}}
    if len(payload)<8: return result
    body, given = payload[:-4], payload[-4:].upper()
    result["valid_crc"]=f"{crc16(body.encode()):04X}"==given
    result["fields"]=parse_tlv(payload)
    # Merchant account info templates 26-51 may carry NMID in subtag 02/03
    for tag in [f"{n:02d}" for n in range(26,52)]:
        if tag in result["fields"]:
            sub=parse_tlv(result["fields"][tag])
            result["fields"].setdefault("_merchant_account",{}).update(sub)
    return result

def main():
    payload=sys.argv[1] if len(sys.argv)>1 else sys.stdin.read()
    r=check(payload)
    print("CRC16 valid:", r["valid_crc"])
    for tag,val in r["fields"].items():
        if tag.startswith("_"):
            for st,sv in val.items(): print(f"  merchant-account subtag {st}: {sv}")
        else:
            print(f"  {tag} {LABELS.get(tag,'')}: {val}")
    if not r["valid_crc"]:
        print("WARNING: checksum mismatch - payload is corrupted or tampered.")

if __name__=="__main__": main()
