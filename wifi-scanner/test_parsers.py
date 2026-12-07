import json, unittest
import wifiscan as w

NMCLI = r"""*:50\:C7\:BF\:21\:9A\:10:MiCasa:Infra:44:5220 MHz:866 Mbit/s:90:WPA2 WPA3:pair_ccmp group_ccmp psk sae:
 :98\:DA\:C4\:7A\:3C\:10:TP-LINK_7A3C:Infra:1:2412 MHz:130 Mbit/s:60:WPA2:pair_ccmp group_ccmp psk:
 :FA\:8F\:CA\:33\:10\:02:Cafe Free:Infra:3:2422 MHz:54 Mbit/s:70:--::
 :AA\:BB\:CC\:00\:00\:01:Corp:Infra:36:5180 MHz:300 Mbit/s:50:WPA2 802.1X:pair_ccmp group_ccmp 802.1x:
 :AA\:BB\:CC\:00\:00\:02:Old:Infra:6:2437 MHz:54 Mbit/s:40:WPA1 WPA2:pair_tkip pair_ccmp psk:pair_ccmp psk
"""
NETSH = """SSID 1 : Casa
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 50:c7:bf:21:9a:10
         Signal             : 80%
         Radio type         : 802.11ax
         Channel            : 36
SSID 2 : Libre
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : fa:8f:ca:33:10:02
         Señal              : 50%
         Canal              : 6
"""

class T(unittest.TestCase):
    def test_nmcli(self):
        n = {x["ssid"]: x for x in w.parse_nmcli(NMCLI)}
        self.assertEqual(n["MiCasa"]["bssid"], "50:C7:BF:21:9A:10")
        self.assertTrue(n["MiCasa"]["in_use"])
        self.assertEqual(n["MiCasa"]["signal_dbm"], -55)
        self.assertEqual(w.assess_security(n["MiCasa"]["proto"], n["MiCasa"]["akm"], n["MiCasa"]["ciph"])["label"], "WPA2/WPA3-Personal")
        self.assertEqual(n["Cafe Free"]["proto"], set())
        self.assertIn("EAP", n["Corp"]["akm"])
        self.assertIn("TKIP", n["Old"]["ciph"])
    def test_netsh(self):
        n = w.parse_netsh(NETSH)
        self.assertEqual(len(n), 2)
        self.assertEqual(n[0]["channel"], 36); self.assertEqual(n[0]["signal_dbm"], -60)
        self.assertEqual(n[1]["proto"], set()); self.assertEqual(n[1]["channel"], 6)
    def test_android(self):
        j = json.dumps([{"ssid":"A","bssid":"aa:bb:cc:dd:ee:ff","rssi":-50,"frequency_mhz":5180,"capabilities":"[RSN-SAE-CCMP][ESS]"},
                        {"ssid":"B","bssid":"aa:bb:cc:dd:ee:00","rssi":-70,"frequency_mhz":2437,"capabilities":"[WPA-PSK-TKIP][RSN-PSK-CCMP][ESS]"},
                        {"ssid":"C","bssid":"aa:bb:cc:dd:ee:01","rssi":-60,"frequency_mhz":2412,"capabilities":"[ESS]"},
                        {"ssid":"D","bssid":"aa:bb:cc:dd:ee:02","rssi":-60,"frequency_mhz":2412,"capabilities":"[WEP][ESS]"}])
        n = {x["ssid"]: x for x in w.parse_termux(j)}
        self.assertEqual(w.assess_security(n["A"]["proto"], n["A"]["akm"], n["A"]["ciph"])["label"], "WPA3-Personal")
        self.assertEqual(n["A"]["channel"], 36)
        self.assertEqual(n["B"]["proto"], {"WPA", "WPA2"}); self.assertIn("TKIP", n["B"]["ciph"])
        self.assertEqual(n["C"]["proto"], set()); self.assertEqual(n["D"]["proto"], {"WEP"})
        with self.assertRaises(w.ScanError): w.parse_termux('{"API_ERROR":"x"}')
    def test_scores(self):
        sc = lambda *a: w.assess_security(*a)["score"]
        self.assertLess(sc(set(), set(), set()), 10)
        self.assertLess(sc({"WEP"}, set(), {"WEP"}), 10)
        self.assertGreater(sc({"WPA3"}, {"SAE"}, {"CCMP"}), sc({"WPA2"}, {"PSK"}, {"CCMP"}))
        self.assertLess(sc({"WPA", "WPA2"}, {"PSK"}, {"TKIP", "CCMP"}), 45)
    def test_demo_eviltwin_and_xss_safe_json(self):
        r = w.do_scan(demo=True)
        cafe = [n for n in r["networks"] if n["ssid"] == "CafeCentral"]
        self.assertTrue(all(any("GEMELO" in f["text"] for f in n["findings"]) for n in cafe))
        json.dumps(r)

if __name__ == "__main__":
    unittest.main()
