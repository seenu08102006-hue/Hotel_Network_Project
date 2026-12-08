"""Reads a Cisco Packet Tracer .pkt file and builds a model of the network.

Everything here comes from the project file, with one exception: PCs and printers
use DHCP, and their leases are not saved in the file. They get a default address
(the first one after the router's excluded range) that can be overridden.
"""
import ipaddress
import re

from lxml import etree

import decoder

SERIAL_COST = 64   # OSPF cost of a serial link at the IOS default bandwidth
LAN_COST = 1

HOST_KINDS = ('pc', 'printer', 'server', 'ap')
KINDS = {'Router': 'router', 'Switch': 'switch', 'Pc': 'pc', 'Printer': 'printer',
         'Server': 'server', 'AccessPoint': 'ap'}


class Interface:
    def __init__(self, name):
        self.name = name
        self.ip = None
        self.network = None
        self.vlan = None        # dot1Q id of a sub-interface
        self.shutdown = False
        self.acl_in = None
        self.acl_out = None
        self.is_serial = name.startswith('Serial')


class Device:
    def __init__(self, name, kind, model):
        self.name = name          # Packet Tracer display name
        self.hostname = name      # IOS hostname for routers and switches
        self.kind = kind
        self.model = model
        self.x = 0.0
        self.y = 0.0
        # routers and switches
        self.interfaces = {}
        self.ports = {}
        self.acls = {}            # name -> parsed rules
        self.acl_lines = {}       # name -> original text
        self.ospf_networks = []
        self.dhcp_pools = []
        self.excluded = []
        self.config = []
        # end devices
        self.ip = None
        self.mask = None
        self.gateway = None
        self.dns = None
        self.mac = None
        self.dhcp = False
        self.vlan = None


class Link:
    def __init__(self, link_id, a, a_port, b, b_port):
        self.id = link_id
        self.a, self.a_port, self.b, self.b_port = a, a_port, b, b_port

    @property
    def serial(self):
        return self.a_port.startswith('Serial')

    def port_of(self, name):
        return self.a_port if self.a == name else self.b_port

    def other(self, name):
        return self.b if self.a == name else self.a


def _network(ip, wildcard):
    mask = ipaddress.ip_address(int(ipaddress.ip_address(wildcard)) ^ 0xFFFFFFFF)
    return ipaddress.ip_network(f'{ip}/{mask}', strict=False)


def _parse_ace(text):
    parts = text.split()
    rule = {'action': parts[0], 'proto': parts[1], 'src': None, 'dst': None,
            'echo_reply': 'echo-reply' in parts, 'established': 'established' in parts}
    rest = parts[2:]
    for side in ('src', 'dst'):
        if not rest:
            break
        if rest[0] == 'any':
            rest = rest[1:]
        elif rest[0] == 'host':
            rule[side] = ipaddress.ip_network(f'{rest[1]}/32')
            rest = rest[2:]
        else:
            rule[side] = _network(rest[0], rest[1])
            rest = rest[2:]
    return rule


def _redact(line):
    """Hide stored passwords before showing a configuration."""
    return re.sub(r'\b(password|secret)(\s+\d)?\s+\S+', r'\1 (hidden)', line)


def _parse_router(lines, dev):
    iface = acl = pool = None
    ospf = False
    for raw in lines:
        line = raw.rstrip()
        if not line or line == '!':
            continue
        s = line.strip()
        if not line.startswith(' '):
            iface = acl = pool = None
            ospf = False
            words = s.split()
            if words[0] == 'hostname':
                dev.hostname = words[1]
            elif words[0] == 'interface':
                iface = dev.interfaces.setdefault(words[1], Interface(words[1]))
            elif s.startswith('ip access-list extended '):
                acl = words[-1]
                dev.acls[acl] = []
                dev.acl_lines[acl] = []
            elif s.startswith('ip dhcp pool '):
                pool = {'name': words[-1]}
                dev.dhcp_pools.append(pool)
            elif s.startswith('ip dhcp excluded-address '):
                dev.excluded.append((words[3], words[4] if len(words) > 4 else words[3]))
            elif s.startswith('router ospf'):
                ospf = True
            continue
        if iface is not None:
            m = re.match(r'ip address (\S+) (\S+)', s)
            if m:
                iface.ip = m.group(1)
                iface.network = ipaddress.ip_network(f'{m.group(1)}/{m.group(2)}', strict=False)
            m = re.match(r'encapsulation dot1Q (\d+)', s)
            if m:
                iface.vlan = int(m.group(1))
            m = re.match(r'ip access-group (\S+) (in|out)', s)
            if m:
                setattr(iface, 'acl_' + m.group(2), m.group(1))
            if s == 'shutdown':
                iface.shutdown = True
        elif acl is not None and s.split()[0] in ('permit', 'deny'):
            dev.acls[acl].append(_parse_ace(s))
            dev.acl_lines[acl].append(s)
        elif pool is not None:
            key, _, value = s.partition(' ')
            if key == 'network':
                ip, mask = value.split()
                pool['network'] = str(ipaddress.ip_network(f'{ip}/{mask}'))
            elif key in ('default-router', 'dns-server', 'domain-name'):
                pool[key] = value
        elif ospf:
            m = re.match(r'network (\S+) (\S+) area (\d+)', s)
            if m:
                dev.ospf_networks.append(_network(m.group(1), m.group(2)))


def _parse_switch(lines, dev):
    port = None
    for raw in lines:
        line = raw.rstrip()
        if not line or line == '!':
            continue
        s = line.strip()
        if not line.startswith(' '):
            port = None
            words = s.split()
            if words[0] == 'hostname':
                dev.hostname = words[1]
            elif words[0] == 'interface' and re.match(r'(Fast|Gigabit)Ethernet', words[1]):
                port = dev.ports.setdefault(words[1], {'mode': 'access', 'vlan': 1, 'shutdown': False,
                                                       'port_security': False, 'sticky_mac': None})
            continue
        if port is None:
            continue
        if s == 'switchport mode trunk':
            port['mode'], port['vlan'] = 'trunk', None
        m = re.match(r'switchport access vlan (\d+)', s)
        if m:
            port['vlan'] = int(m.group(1))
        if s == 'shutdown':
            port['shutdown'] = True
        if s.startswith('switchport port-security'):
            port['port_security'] = True
        m = re.match(r'switchport port-security mac-address sticky (\S+)', s)
        if m:
            port['sticky_mac'] = m.group(1)


def load(pkt_path, ip_overrides=None):
    """Return (devices, links, vlan_names) built from the .pkt file."""
    xml = decoder.decode(pkt_path)
    root = etree.fromstring(xml, parser=etree.XMLParser(recover=True, huge_tree=True))
    network = root.find('NETWORK')

    devices, names_by_ref, vlan_names = {}, {}, {}
    for node in network.findall('DEVICES/DEVICE'):
        eng = node.find('ENGINE')
        name = eng.findtext('NAME')
        type_node = eng.find('TYPE')
        kind = KINDS.get((type_node.text or '').strip())
        if kind is None:
            continue
        dev = Device(name, kind, type_node.get('model') or type_node.text)
        dev.x = float(node.findtext('.//LOGICAL/X') or 0)
        dev.y = float(node.findtext('.//LOGICAL/Y') or 0)
        names_by_ref[eng.findtext('SAVE_REF_ID')] = name

        if kind in ('router', 'switch'):
            running = eng.find('RUNNINGCONFIG')
            lines = [(l.text or '') for l in running.findall('LINE')] if running is not None else []
            (_parse_router if kind == 'router' else _parse_switch)(lines, dev)
            dev.config = [_redact(l) for l in lines]
            if kind == 'switch':
                for vlan in eng.iter('VLAN'):
                    number = vlan.get('number')
                    if number and 1 < int(number) < 1000:
                        vlan_names[int(number)] = vlan.get('name')
        else:
            dev.gateway = eng.findtext('GATEWAY') or None
            dev.dns = eng.findtext('DNS_CLIENT/SERVER_IP') or None
            ports = list(eng.iter('PORT'))
            wired = next((p for p in ports if p.findtext('PORT_DHCP_ENABLE') is not None),
                         next((p for p in ports if p.findtext('MACADDRESS')), None))
            if wired is not None:
                dev.mac = wired.findtext('MACADDRESS')
                dev.dhcp = wired.findtext('PORT_DHCP_ENABLE') == 'true'
                dev.ip = wired.findtext('IP') or None
                dev.mask = wired.findtext('SUBNET') or None
        devices[name] = dev

    links = []
    for node in network.findall('LINKS/LINK'):
        cable = node.find('CABLE')
        if cable is None:
            continue
        a = names_by_ref.get(cable.findtext('FROM'))
        b = names_by_ref.get(cable.findtext('TO'))
        ports = [p.text for p in cable.findall('PORT')]
        if a and b and len(ports) >= 2:
            links.append(Link(len(links), a, ports[0], b, ports[1]))

    _address_end_devices(devices, links, ip_overrides or {})
    return devices, links, vlan_names


def _address_end_devices(devices, links, overrides):
    """Find each end device's VLAN from its switch port, then its DHCP address."""
    for link in links:
        for end, other in ((link.a, link.b), (link.b, link.a)):
            dev, switch = devices[end], devices[other]
            if dev.kind in HOST_KINDS and switch.kind == 'switch':
                port = switch.ports.get(link.port_of(other))
                if port:
                    dev.vlan = port['vlan']

    gateways = {}   # vlan -> (router, interface)
    for router in devices.values():
        for iface in router.interfaces.values():
            if iface.vlan and iface.ip:
                gateways[iface.vlan] = (router, iface)

    used = {d.ip for d in devices.values() if d.ip}
    # PCs first, then printers: the order Packet Tracer leases were seen in.
    for dev in sorted(devices.values(), key=lambda d: (d.kind != 'pc', d.name)):
        if dev.kind in ('ap', 'router', 'switch') or dev.vlan not in gateways:
            continue
        router, iface = gateways[dev.vlan]
        dev.gateway = iface.ip
        dev.mask = str(iface.network.netmask)
        if not dev.dhcp:
            continue
        for pool in router.dhcp_pools:
            if pool.get('network') == str(iface.network):
                dev.dns = pool.get('dns-server', dev.dns)
        if dev.name in overrides:
            dev.ip = overrides[dev.name]
        else:
            excluded = [ipaddress.ip_address(hi) for _, hi in router.excluded
                        if ipaddress.ip_address(hi) in iface.network]
            address = max(excluded, default=ipaddress.ip_address(iface.ip)) + 1
            while str(address) in used or str(address) in overrides.values():
                address += 1
            dev.ip = str(address)
        used.add(dev.ip)
