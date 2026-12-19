import unittest
from sentinel.static_analyzer import run_static_analysis
from sentinel.siem_analyzer import analyze_siem_logs
class TestSentinel(unittest.TestCase):
 def test_hash(self):
  self.assertEqual(len(run_static_analysis('a.txt',b'hello')['hashes']['SHA256']),64)
 def test_bruteforce(self):
  log='\\n'.join(f'Failed password for admin from 203.0.113.9 port {5000+i} ssh2' for i in range(3))
  self.assertTrue((analyze_siem_logs(log)['Severity']=='HIGH').any())
if __name__=='__main__': unittest.main()
