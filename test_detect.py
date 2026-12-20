import unittest
from detect import detect

def event(i, event_id=4625, **fields):
    return dict(time=f"2026-01-01T00:{i:02}:00+00:00", event_id=event_id, host="DC01",user="demo",source="192.0.2.10", **fields)

class Tests(unittest.TestCase):
    def test_burst(self):
        self.assertEqual(len(detect([event(i) for i in range(6)])),1)
    def test_spread(self):
        self.assertEqual(detect([event(i*6) for i in range(5)]),[])
    def test_kerberos(self):
        self.assertEqual(detect([event(0,4769,ticket_encryption="0x17")])[0]["severity"],"low")
    def test_sysmon_provider(self):
        self.assertEqual(detect([event(0,1,image="whoami.exe",provider="Other")]),[])
    def test_sysmon(self):
        self.assertEqual(len(detect([event(0,1,image="whoami.exe",provider="Sysmon")])),1)

if __name__=="__main__": unittest.main()
