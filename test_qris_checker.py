from qris_checker import check, crc16
def make(body): return body+f"{crc16(body.encode()):04X}"
def test_valid():
    p=make("00020101021153033605802ID5910TOKO TEST 6007JAKARTA6304")
    r=check(p); assert r["valid_crc"] and r["fields"]["59"]=="TOKO TEST "
def test_tampered():
    p=make("00020101021153033605802ID5910TOKO TEST 6007JAKARTA6304")
    assert not check(p.replace("TOKO","TOKP"))["valid_crc"]
