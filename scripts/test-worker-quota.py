import importlib.util
from datetime import datetime, timezone, timedelta
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("quota", Path(__file__).with_name("worker-quota.py"))
quota = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quota)

class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.window = quota.utc_window(datetime(2026,11,28,7,30,tzinfo=timezone(timedelta(hours=8))))

    def payload(self, total, scripts):
        return {"data":{"viewer":{"accounts":[{
            "total":[{"sum":{"requests":total}}],
            "scripts":[{"sum":{"requests":n},"dimensions":{"scriptName":name}} for name,n in scripts]
        }]}}}

    def test_utc_reset(self):
        start, end, reset = self.window
        self.assertEqual(quota.stamp(start), "2026-11-27T00:00:00Z")
        self.assertEqual(quota.stamp(end), "2026-11-27T23:30:00Z")
        self.assertEqual(quota.stamp(reset), "2026-11-28T00:00:00Z")

    def test_thresholds(self):
        for n, status in [(0,"normal"),(79999,"normal"),(80000,"warning"),(95000,"critical"),(100000,"exhausted"),(101000,"exhausted")]:
            result = quota.summarize(self.payload(n,[("doh-ech",n)]), *self.window)
            self.assertEqual(result["status"],status)
            self.assertEqual(result["estimated_remaining"],max(0,100000-n))

    def test_all_workers(self):
        result = quota.summarize(self.payload(85000,[("doh-ech",81000),("test",4000)]), *self.window)
        self.assertEqual(result["percent_used"],85)
        self.assertEqual(result["scripts"]["test"],4000)

    def test_errors_are_not_zero_usage(self):
        for data in [{"errors":[{"message":"denied"}]}, {"data":{"viewer":{"accounts":[]}}}, self.payload(10,[("test",1000)]), self.payload(-1,[])]:
            with self.assertRaises(ValueError):
                quota.summarize(data,*self.window)

    def recent_payload(self, total, recent):
        data = self.payload(total, [("doh-ech", total)])
        data["data"]["viewer"]["accounts"][0]["recent"] = [{"sum":{"requests":recent}}]
        return data

    def test_burst_below_daily_warning(self):
        start, end, reset = self.window
        result = quota.summarize(self.recent_payload(40000,15000), start,end,reset,
                                 recent_start=end-timedelta(minutes=15))
        self.assertEqual(result["status"],"normal")
        self.assertTrue(result["burst_detected"])
        self.assertTrue(result["alert"])
        self.assertEqual(result["estimated_minutes_to_limit"],60)

    def test_projected_exhaustion_before_reset(self):
        start,end,reset = quota.utc_window(datetime(2026,11,28,12,tzinfo=timezone.utc))
        result = quota.summarize(self.recent_payload(79000,6000),start,end,reset,
                                 recent_start=end-timedelta(minutes=15))
        self.assertFalse(result["burst_detected"])
        self.assertTrue(result["imminent_exhaustion"])
        self.assertTrue(result["alert"])
        self.assertEqual(result["estimated_minutes_to_limit"],52.5)

    def test_short_window_and_invalid_recent(self):
        start,end,reset = quota.utc_window(datetime(2026,11,28,0,2,tzinfo=timezone.utc))
        result = quota.summarize(self.recent_payload(1000,1000),start,end,reset,recent_start=start)
        self.assertIsNone(result["recent_requests_per_minute"])
        self.assertFalse(result["alert"])
        with self.assertRaises(ValueError):
            quota.summarize(self.recent_payload(1000,5000),start,end,reset,recent_start=start)

if __name__ == "__main__":
    unittest.main()
