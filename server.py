"""Local web UI for the hotel network model.

    python server.py                      uses data/hotel_network_improved.pkt
    python server.py "path\\to\\file.pkt"    uses another project file

Then open http://127.0.0.1:8765. Saving the .pkt file in Packet Tracer and
refreshing the page picks up the new values.
"""
import ipaddress
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from simulator import Simulator

HERE = os.path.dirname(os.path.abspath(__file__))
PKT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, 'data', 'hotel_network_improved.pkt')
OVERRIDES = os.path.join(HERE, 'data', 'host_ips.json')
PAGE = os.path.join(HERE, 'ui', 'index.html')
PORT = int(os.environ.get('PORT', '8765'))

_lock = threading.Lock()
_cache = {'stamp': None, 'sim': None}


def read_overrides():
    try:
        with open(OVERRIDES, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def simulator():
    """Load the project file, and load it again if it or the saved addresses changed."""
    with _lock:
        stamp = (os.path.getmtime(PKT), os.path.getmtime(OVERRIDES) if os.path.exists(OVERRIDES) else 0)
        if stamp != _cache['stamp']:
            _cache['sim'] = Simulator(PKT, read_overrides())
            _cache['stamp'] = stamp
        return _cache['sim']


def network_summary(sim):
    return {
        'file': os.path.basename(PKT),
        'devices': [
            {'name': d.name, 'hostname': d.hostname, 'kind': d.kind, 'x': d.x, 'y': d.y,
             'ip': d.ip, 'vlan': d.vlan, 'dhcp': d.dhcp}
            for d in sim.devices.values()],
        'links': [{'id': l.id, 'a': l.a, 'b': l.b, 'a_port': l.a_port, 'b_port': l.b_port,
                   'serial': l.serial} for l in sim.links],
        'vlans': {str(v): {'name': sim.vlan_names.get(v, f'VLAN {v}'), 'network': str(i.network)}
                  for d in sim.devices.values() for i in d.interfaces.values()
                  for v in [i.vlan] if v},
    }


def save_address(sim, name, address):
    """Store the address a DHCP device really got (as shown by ipconfig)."""
    device = sim.find(name)
    if device is None or not device.dhcp:
        return 'Only DHCP devices can be changed'
    overrides = read_overrides()
    if not address:
        overrides.pop(device.name, None)
    else:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return f'{address} is not an IP address'
        network = ipaddress.ip_network(f'{device.gateway}/{device.mask}', strict=False)
        if ip not in network or ip in (network.network_address, network.broadcast_address) \
                or str(ip) == device.gateway:
            return f'Use a host address in {network}'
        if any(d.ip == str(ip) and d.name != device.name for d in sim.devices.values()):
            return f'{ip} is already used by another device'
        overrides[device.name] = str(ip)
    with open(OVERRIDES, 'w', encoding='utf-8') as f:
        json.dump(overrides, f, indent=2)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type='application/json'):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)

    def _local(self):
        host = (self.headers.get('Host') or '').split(':')[0]
        return host in ('127.0.0.1', 'localhost')

    def do_GET(self):
        if not self._local():
            return self._send(403, {'error': 'local use only'})
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == '/':
            with open(PAGE, 'rb') as f:
                return self._send(200, f.read(), 'text/html; charset=utf-8')
        if url.path == '/api/network':
            return self._send(200, network_summary(simulator()))
        if url.path == '/api/device':
            down = [int(x) for x in query.get('down', [''])[0].split(',') if x.isdigit()]
            info = simulator().describe(query.get('name', [''])[0], down)
            return self._send(200 if info else 404, info or {'error': 'unknown device'})
        return self._send(404, {'error': 'not found'})

    def do_POST(self):
        # Requiring a JSON content type stops other web pages posting to this server.
        if not self._local() or self.headers.get('Content-Type') != 'application/json':
            return self._send(403, {'error': 'local use only'})
        try:
            length = min(int(self.headers.get('Content-Length', 0)), 10000)
            data = json.loads(self.rfile.read(length) or b'{}')
        except ValueError:
            return self._send(400, {'error': 'bad request'})
        if self.path == '/api/ping':
            down = [int(x) for x in data.get('down', [])]
            return self._send(200, simulator().ping(str(data.get('src')), str(data.get('dst')), down))
        if self.path == '/api/address':
            error = save_address(simulator(), str(data.get('name')), str(data.get('ip') or '').strip())
            return self._send(400 if error else 200, {'error': error})
        return self._send(404, {'error': 'not found'})


def main():
    print(f'Reading {PKT} ...', flush=True)
    simulator()
    print(f'Open http://127.0.0.1:{PORT}   (Ctrl+C to stop)', flush=True)
    ThreadingHTTPServer(('127.0.0.1', PORT), Handler).serve_forever()


if __name__ == '__main__':
    main()
