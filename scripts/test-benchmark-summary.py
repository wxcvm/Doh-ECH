import importlib.util
import struct
from pathlib import Path
import unittest

spec=importlib.util.spec_from_file_location("summary",Path(__file__).with_name("benchmark-summary.py"))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
probe_spec=importlib.util.spec_from_file_location("probe",Path(__file__).with_name("balanced-probe.py"))
probe=importlib.util.module_from_spec(probe_spec)
probe_spec.loader.exec_module(probe)

class BenchmarkTests(unittest.TestCase):
    def test_dns_section_type_diagnostics(self):
        def name(value):
            return b"".join(bytes([len(label)])+label.encode("ascii") for label in value.split("."))+b"\0"
        question=name("example.com")+struct.pack("!HH",28,1)
        answer=b"\xc0\x0c"+struct.pack("!HHIH",28,1,60,16)+bytes(range(16))
        authority=b"\xc0\x0c"+struct.pack("!HHIH",2,1,30,2)+b"\xc0\x0c"
        additional=b"\xc0\x0c"+struct.pack("!HHIH",1,1,45,4)+bytes([192,0,2,1])
        opt=b"\0"+struct.pack("!HHIH",41,1232,0,0)
        header=struct.pack("!6H",0x1234,0x8180,1,1,1,2)
        packet=header+question+answer+authority+additional+opt
        self.assertEqual(probe.dns_section_types(packet),{
            "answer":[28],"authority":[2],"additional":[1,41]
        })
        with self.assertRaises(ValueError):
            probe.dns_section_types(packet[:-1])

    def test_requested_record_outcomes(self):
        cname_soa={"answer":[5,5],"authority":[6],"additional":[]}
        cname_only={"answer":[5],"authority":[],"additional":[]}
        positive={"answer":[5,28],"authority":[],"additional":[]}
        self.assertEqual(probe.dns_outcome(0x8180,28,cname_soa),"nodata")
        self.assertEqual(probe.dns_outcome(0x8180,65,cname_only),"no_requested_rr")
        self.assertEqual(probe.dns_outcome(0x8180,28,positive),"noerror")
        self.assertEqual(probe.dns_outcome(0x8183,28,cname_soa),"nxdomain")
        self.assertEqual(probe.dns_outcome(0x8380,28,positive),"truncated")
        base={"host":"example.com","type":28,"rcode_low4":0,"answers":2,"outcome":"noerror"}
        rows=[dict(base,ms=1000,rr_types=cname_soa),dict(base,ms=500,rr_types=cname_only),dict(base,ms=30,rr_types=positive)]
        total=next(r for r in m.summarize(rows) if r["host"]=="all")
        self.assertEqual((total["positive"],total["nodata"],total["no_requested_rr"],total["failures"]),(1,1,1,0))
        self.assertEqual(total["p95_ms"],30)

    def test_negative_cache_latency_is_separate(self):
        base={"host":"example.cn","type":28,"rcode_low4":0,"answers":1}
        rows=[dict(base,ms=900,outcome="nodata",cache_status="negative-stored"),
              dict(base,ms=20,outcome="nodata",cache_status="negative-hit"),
              dict(base,ms=30,outcome="nodata",cache_status="negative-hit"),
              dict(base,ms=80,outcome="noerror"),
              dict(base,ms=None,outcome="nodata")]
        total=next(r for r in m.summarize(rows) if r["host"]=="all")
        self.assertEqual((total["positive"],total["nodata"],total["failures"]),(1,3,1))
        self.assertEqual(total["p95_ms"],80)
        self.assertEqual((total["nodata_p50_ms"],total["nodata_p95_ms"]),(30,900))
        self.assertEqual((total["negative_hits"],total["negative_stored"],total["negative_hit_p50_ms"]),(2,1,20))

    def test_percentile(self):
        self.assertIsNone(m.percentile([], .95))
        self.assertEqual(m.percentile([50,10,20,30,40], .5),30)
        self.assertEqual(m.percentile([50,10,20,30,40], .95),50)

    def test_no_fast_failure_bias(self):
        base={"host":"example.com","type":1,"rcode_low4":0,"answers":1}
        rows=[dict(base,ms=20,cache="DOH_HIT",cache_status="hit"),dict(base,ms=100,cache="DOH_MISS",cache_status="stored"),
              dict(base,ms=1,rcode_low4=2),dict(base,ms=2,answers=0,outcome="nodata"),
              dict(base,ms=40),dict(base,ms=3,error="HTTP 429"),
              dict(base,ms=4,truncated=True),dict(base,type="system_https",ms=1),
              dict(base,ms=200,endpoint="baseline")]
        result=m.summarize(rows)
        target=next(r for r in result if r["endpoint"]=="target" and r["host"]=="all")
        self.assertEqual((target["samples"],target["positive"],target["nodata"],target["failures"]),(7,3,1,3))
        self.assertEqual((target["p50_ms"],target["p95_ms"]),(40,100))
        self.assertEqual((target["observed_hits"],target["observed_misses"],target["unknown_cache"]),(1,1,1))
        self.assertEqual(target["cache_admission"],{"hit":1,"stored":1,"unknown":5})
        baseline=next(r for r in result if r["endpoint"]=="baseline" and r["host"]=="all")
        self.assertEqual(baseline["p50_ms"],200)

    def test_invalid_latency(self):
        base={"host":"example.com","type":1,"rcode_low4":0,"answers":1}
        for ms in [-1,float("nan"),float("inf"),None,True]:
            self.assertEqual(m.classify(dict(base,ms=ms)),"failure")

if __name__=="__main__":
    unittest.main()
