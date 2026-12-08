"""Checks the model against results seen in Packet Tracer.

    python tests.py
"""
import os
import unittest

from simulator import Simulator

PKT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'hotel_network_improved.pkt')


class NetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sim = Simulator(PKT)

    def ping(self, a, b, down=()):
        return self.sim.ping(a, b, down)

    def test_it_reaches_hr(self):
        self.assertTrue(self.ping('PC1', 'PC3')['ok'])

    def test_sales_is_blocked_from_hr(self):
        result = self.ping('PC4', 'PC3')
        self.assertFalse(result['ok'])
        self.assertIn('TO-HR', result['summary'])

    def test_hr_gets_replies_from_store(self):
        self.assertTrue(self.ping('PC3', 'PC0')['ok'])

    def test_reception_reaches_web_server(self):
        self.assertTrue(self.ping('PC6', 'Web-Server')['ok'])

    def test_2f_routing_table_matches_show_ip_route(self):
        table = {str(n): (r['code'], r['cost'], sorted(ip for ip, _ in r['paths'] if ip))
                 for n, r in self.sim.routing_table('2F-Router').items()}
        self.assertEqual(table['192.168.1.0/24'], ('O', 65, ['10.10.10.2']))
        self.assertEqual(table['192.168.9.0/24'], ('O', 65, ['10.10.10.2']))
        for n in (6, 7, 8):
            self.assertEqual(table[f'192.168.{n}.0/24'], ('O', 65, ['10.10.10.6']))
        self.assertEqual(table['10.10.10.8/30'], ('O', 128, ['10.10.10.2', '10.10.10.6']))
        self.assertEqual(table['192.168.4.0/24'][0], 'C')

    def test_cut_serial_link_reroutes_through_1f(self):
        cut = [l.id for l in self.sim.links
               if {self.sim.devices[l.a].hostname, self.sim.devices[l.b].hostname} == {'2F-Router', '3F-Router'}]
        result = self.ping('PC3', 'PC1', cut)
        self.assertTrue(result['ok'])
        route = [self.sim.devices[h['device']].hostname for h in result['request']['hops']]
        self.assertIn('1F-Router', route)
        table = {str(n): r['cost'] for n, r in self.sim.routing_table('2F-Router', cut).items()}
        self.assertEqual(table['192.168.1.0/24'], 129)


if __name__ == '__main__':
    unittest.main()
