import tempfile
import unittest
from pathlib import Path
import struct
import reset_xp950 as app


def status(state=0, error=0x10, pad=2, serial="ABCD123456"):
    data = bytes([1,1,state]) + (bytes([2,1,error]) if error is not None else b"")
    data += bytes([0x37,2,1,pad])
    data += bytes([0x40,len(serial)]) + serial.encode()
    return b"\x00@BDC ST2\r\n" + struct.pack("<H",len(data)) + data


def reply(id, oid, val, error=0):
    vb = app.tlv(0x30, app.tlv(6,app.oid_payload(oid)) + app.tlv(4,val))
    pdu = app.tlv(0xA2, app.int_tlv(id) + app.int_tlv(error) +
                  app.int_tlv(0) + app.tlv(0x30,vb))
    return app.tlv(0x30, app.int_tlv(0) + app.tlv(4,b"public") + pdu)


class FakeSNMP:
    def __init__(self, mode="normal", name=b"EPSON XP-950 Series"):
        self.mode, self.name = mode, name
        self.regs = {a:v for a,v in app.RESET.items()}
        self.regs[16] = 15
        self.regs[17] = 40
        self.serial = "ABCD123456"
        self.regs.update(dict(zip(app.SERIAL_ADDRS,self.serial.encode())))
        self.writes = []
        self.backup_check = None

    def get(self, oid, *, write=False):
        if oid in app.MODEL_OIDS:
            return self.name
        if oid == app.command_oid("st",b"\x01"):
            return status(serial=self.serial)
        part = bytes(oid[len(app.BASE):])
        if part[:2] == b"rw":
            self.assert_backup()
            self.writes.append("temporary")
            self.regs[52] = 105
            return b"rw:01:OK;\x0c"
        if part[:2] != b"||":
            raise AssertionError(oid)
        addr = int.from_bytes(part[9:11],"little")
        if part[6] == 65:
            return f"EE:{addr:04X}{self.regs[addr]:02X};".encode()
        if part[6] == 66:
            self.assert_backup()
            self.writes.append(addr)
            if self.mode == "normal":
                self.regs[addr] = part[11]
            return b"||:42:OK;\x0c"
        raise AssertionError(oid)

    def assert_backup(self):
        if self.backup_check:
            assert self.backup_check(), "écriture sans sauvegarde"


class ProtocolTests(unittest.TestCase):
    def test_request_known_ber(self):
        self.assertEqual(app.encode_request(1,(1,3,6,1,2,1,1,1,0)).hex(),
            "302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500")

    def test_response_roundtrip(self):
        oid = app.read_oid(493)
        packet = reply(128,oid,b"EE:01ED23;" + b"\x00" * 140)
        self.assertEqual(app.decode_response(packet,128,oid)[:10], b"EE:01ED23;")

    def test_response_rejects_wrong_request_id(self):
        with self.assertRaises(app.PrinterError):
            app.decode_response(reply(13,app.MODEL_OIDS[0],b"a"),14,app.MODEL_OIDS[0])

    def test_response_rejects_wrong_oid(self):
        with self.assertRaises(app.PrinterError):
            app.decode_response(reply(13,app.MODEL_OIDS[0],b"a"),13,app.MODEL_OIDS[1])

    def test_response_rejects_error(self):
        with self.assertRaises(app.PrinterError):
            app.decode_response(reply(13,app.MODEL_OIDS[0],b"",2),13,app.MODEL_OIDS[0])

    def test_response_rejects_truncation(self):
        with self.assertRaises(app.PrinterError):
            app.decode_response(reply(13,app.MODEL_OIDS[0],b"abc")[:-1],13,app.MODEL_OIDS[0])

    def test_read_command_bytes(self):
        self.assertEqual(bytes(app.read_oid(493)[len(app.BASE):]), b"||\x07\0\x72\x09\x41\xbe\xa0\xed\x01")

    def test_write_command_bytes(self):
        self.assertEqual(bytes(app.write_oid(493,0)[len(app.BASE):]),
                         b"||\x10\0\x72\x09\x42\xbd\x21\xed\x01\0Hmbejpmv")

    def test_arbitrary_write_refused(self):
        with self.assertRaises(app.PrinterError):
            app.write_oid(12,0)

    def test_status(self):
        st = app.parse_status(status())
        self.assertEqual(st["tampons"], [2])
        self.assertEqual(st["serie"], "ABCD123456")
        self.assertEqual(st["erreur"], 0x10)
        self.assertTrue(app.maintenance_required({"etat":st}))

    def test_status_bad_length(self):
        with self.assertRaises(app.PrinterError):
            app.parse_status(status()[:-1])

    def test_private_ip(self):
        self.assertEqual(app.private_ipv4("192.168.1.50"),"192.168.1.50")
        for ip in ("8.8.8.8", "localhost", "127.0.0.1", "192.168.1.256"):
            with self.assertRaises(app.PrinterError):
                app.private_ipv4(ip)


class WorkflowTests(unittest.TestCase):
    def make(self, fake=None):
        f = fake or FakeSNMP()
        return f, app.XP950("192.168.1.50",f)

    def test_snapshot_read_only(self):
        fake,p = self.make()
        s = p.snapshot()
        self.assertEqual(s["serie"],fake.serial)
        self.assertEqual(s["eeprom"]["16"],15)
        self.assertFalse(fake.writes)

    def test_wrong_model_blocked(self):
        f,p = self.make(FakeSNMP(name=b"EPSON XP-960 Series"))
        with self.assertRaises(app.PrinterError):
            p.snapshot()
        self.assertFalse(f.writes)

    def test_reset_requires_pads(self):
        f,p = self.make()
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(app.PrinterError):
                app.reset(p,p.snapshot(),"full",False,d,emit=lambda _:None)
            self.assertFalse(f.writes)

    def test_confirmed_reset_and_backup(self):
        f,p = self.make()
        with tempfile.TemporaryDirectory() as d:
            f.backup_check = lambda: len(list(Path(d).glob("*.json"))) == 1
            after = app.reset(p,p.snapshot(),"full",True,d,emit=lambda _:None)
            self.assertEqual(after["eeprom"],{str(a):v for a,v in app.RESET.items()})
            self.assertEqual(f.writes,[16,17])

    def test_firmware_ignores_write_stop(self):
        f,p = self.make(FakeSNMP("ignored"))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(app.PrinterError,"non enregistrée"):
                app.reset(p,p.snapshot(),"full",True,d,emit=lambda _:None)
            self.assertEqual(f.writes,[16])
            self.assertEqual(len(list(Path(d).glob("*.json"))),1)

    def test_temporary_verified_change(self):
        f,p = self.make()
        with tempfile.TemporaryDirectory() as d:
            after = app.reset(p,p.snapshot(),"temporary",True,d,emit=lambda _:None)
            self.assertEqual(f.writes,["temporary"])
            self.assertEqual(after["eeprom"]["52"],105)

    def test_changed_serial(self):
        f,p = self.make()
        prev = p.snapshot()
        prev["serie"] = "FOREIGN123"
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(app.PrinterError):
                app.reset(p,prev,"full",True,d,emit=lambda _:None)
            self.assertFalse(f.writes)

    def test_no_saturation(self):
        f,p = self.make()
        p.status = lambda: app.parse_status(status(4,None,0))
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(app.PrinterError):
                app.reset(p,p.snapshot(),"full",True,d,emit=lambda _:None)
            self.assertFalse(f.writes)


if __name__ == "__main__":
    unittest.main()
