"""Follows a ping through the network model.

The echo request is traced hop by hop (switch VLANs, router routing tables and
access lists), then the echo reply is traced back the same way.
"""
import heapq
import ipaddress

from network_model import LAN_COST, SERIAL_COST, load


class Simulator:
    def __init__(self, pkt_path, ip_overrides=None):
        self.devices, self.links, self.vlan_names = load(pkt_path, ip_overrides)

    # ----- topology helpers -----
    def find(self, name):
        """Look a device up by Packet Tracer name or IOS hostname."""
        if name in self.devices:
            return self.devices[name]
        return next((d for d in self.devices.values() if d.hostname == name), None)

    def _links_of(self, name, down):
        for link in self.links:
            if name in (link.a, link.b) and link.id not in down:
                yield link

    def _link_between(self, a, b, down):
        return next((l for l in self._links_of(a, down) if l.other(a) == b), None)

    def _access_link(self, host, down):
        for link in self._links_of(host.name, down):
            switch = self.devices[link.other(host.name)]
            if switch.kind == 'switch':
                port = switch.ports.get(link.port_of(switch.name), {})
                if not port.get('shutdown'):
                    return switch, link
        return None, None

    # ----- routing -----
    def _up_interfaces(self, router, down):
        for iface in router.interfaces.values():
            if not iface.network or iface.shutdown:
                continue
            if iface.is_serial and not any(l.port_of(router.name) == iface.name
                                           for l in self._links_of(router.name, down)):
                continue
            yield iface

    def _neighbors(self, router, down):
        """Yield (neighbor, own port, neighbor IP) for each working serial link."""
        for link in self._links_of(router.name, down):
            other = self.devices[link.other(router.name)]
            if other.kind != 'router' or not link.serial:
                continue
            mine = router.interfaces.get(link.port_of(router.name))
            theirs = other.interfaces.get(link.port_of(other.name))
            if mine and theirs and not mine.shutdown and not theirs.shutdown:
                yield other, mine.name, theirs.ip

    def routing_table(self, router_name, down=()):
        """Connected routes plus OSPF routes (lowest cost, equal paths kept)."""
        down = set(down)
        router = self.find(router_name)
        routes = {}
        for iface in self._up_interfaces(router, down):
            routes[iface.network] = {'code': 'C', 'cost': None, 'paths': [(None, iface.name)]}

        # Dijkstra over the routers, remembering the first hops.
        dist = {router.name: 0}
        first = {router.name: set()}
        queue = [(0, router.name)]
        while queue:
            cost, name = heapq.heappop(queue)
            if cost > dist[name]:
                continue
            for nb, port, ip in self._neighbors(self.devices[name], down):
                new = cost + SERIAL_COST
                hops = {(ip, port)} if name == router.name else first[name]
                if new < dist.get(nb.name, float('inf')):
                    dist[nb.name], first[nb.name] = new, set(hops)
                    heapq.heappush(queue, (new, nb.name))
                elif new == dist.get(nb.name):
                    first[nb.name] |= hops

        for name, distance in dist.items():
            if name == router.name:
                continue
            other = self.devices[name]
            for iface in self._up_interfaces(other, down):
                if not any(iface.network.subnet_of(n) for n in other.ospf_networks):
                    continue
                total = distance + (SERIAL_COST if iface.is_serial else LAN_COST)
                current = routes.get(iface.network)
                if current is None or (current['code'] == 'O' and total < current['cost']):
                    routes[iface.network] = {'code': 'O', 'cost': total, 'paths': sorted(first[name])}
                elif current['code'] == 'O' and total == current['cost']:
                    current['paths'] = sorted(set(current['paths']) | first[name])
        return dict(sorted(routes.items(), key=lambda item: item[0]))

    # ----- access lists -----
    def _acl_check(self, router, acl_name, src_ip, dst_ip, is_reply):
        """Return (permitted, matching line). First match wins, implicit deny."""
        if not acl_name or acl_name not in router.acls:
            return True, None
        src, dst = ipaddress.ip_address(src_ip), ipaddress.ip_address(dst_ip)
        for rule, text in zip(router.acls[acl_name], router.acl_lines[acl_name]):
            if rule['proto'] not in ('ip', 'icmp'):
                continue
            if rule['echo_reply'] and not is_reply:
                continue
            if rule['src'] is not None and src not in rule['src']:
                continue
            if rule['dst'] is not None and dst not in rule['dst']:
                continue
            return rule['action'] == 'permit', text
        return False, 'implicit deny'

    # ----- forwarding -----
    def _trace(self, source, target, is_reply, down):
        hops = [{'device': source.name, 'link': None,
                 'note': f'{source.name} sends the {"reply" if is_reply else "request"} to {target.ip}'}]

        def hop(name, link, note):
            hops.append({'device': name, 'link': link.id, 'note': note})

        def fail(reason):
            return {'ok': False, 'hops': hops, 'reason': reason, 'drop_at': hops[-1]['device']}

        switch, access = self._access_link(source, down)
        if switch is None:
            return fail(f'{source.name} has no working cable')
        hop(switch.name, access, f'{switch.hostname} receives it on {access.port_of(switch.name)} '
                                 f'(VLAN {source.vlan})')

        if source.vlan == target.vlan:
            other, link = self._access_link(target, down)
            if other is None or other.name != switch.name:
                return fail(f'{target.name} is not reachable on VLAN {target.vlan}')
            hop(target.name, link, f'{switch.hostname} delivers it inside VLAN {target.vlan}')
            return {'ok': True, 'hops': hops, 'reason': 'delivered', 'drop_at': None}

        router, ingress, link = None, None, None
        for candidate in self._links_of(switch.name, down):
            device = self.devices[candidate.other(switch.name)]
            if device.kind == 'router':
                match = next((i for i in device.interfaces.values()
                              if i.vlan == source.vlan and not i.shutdown), None)
                if match:
                    router, ingress, link = device, match, candidate
        if router is None:
            return fail(f'no gateway for VLAN {source.vlan}')
        hop(router.name, link, f'Trunk carries VLAN {source.vlan} to gateway {router.hostname} '
                               f'{ingress.name} ({ingress.ip})')

        destination = ipaddress.ip_address(target.ip)
        for _ in range(8):
            allowed, line = self._acl_check(router, ingress.acl_in, source.ip, target.ip, is_reply)
            if not allowed:
                return fail(f'Dropped by access list {ingress.acl_in} on {router.hostname}: "{line}"')
            table = self.routing_table(router.name, down)
            matches = [net for net in table if destination in net]
            if not matches:
                return fail(f'{router.hostname} has no route to {target.ip}')
            net = max(matches, key=lambda n: n.prefixlen)
            route = table[net]
            next_ip, port = route['paths'][0]
            egress = router.interfaces[port]
            if route['code'] == 'C':
                egress = next((i for i in self._up_interfaces(router, down) if i.network == net), egress)
            allowed, line = self._acl_check(router, egress.acl_out, source.ip, target.ip, is_reply)
            if not allowed:
                return fail(f'Dropped by access list {egress.acl_out} on {router.hostname} '
                            f'{egress.name}: "{line}"')

            if route['code'] == 'C':
                last_switch, last_access = self._access_link(target, down)
                trunk = last_switch and self._link_between(router.name, last_switch.name, down)
                if not trunk:
                    return fail(f'{target.name} is not reachable from {router.hostname}')
                note = f'{router.hostname} routes it to {egress.name} (VLAN {target.vlan})'
                if egress.acl_out:
                    note += f'; {egress.acl_out} permits it: "{line}"'
                hop(last_switch.name, trunk, note)
                hop(target.name, last_access, f'{last_switch.hostname} delivers it to {target.name}')
                return {'ok': True, 'hops': hops, 'reason': 'delivered', 'drop_at': None}

            serial = next(l for l in self._links_of(router.name, down) if l.port_of(router.name) == port)
            following = self.devices[serial.other(router.name)]
            hop(following.name, serial, f'{router.hostname} forwards to {following.hostname} via {port} '
                                        f'(OSPF cost {route["cost"]}, next hop {next_ip})')
            ingress = following.interfaces[serial.port_of(following.name)]
            router = following
        return fail('routing loop')

    def ping(self, source_name, target_name, down=()):
        down = set(down)
        source, target = self.find(source_name), self.find(target_name)
        for device, name in ((source, source_name), (target, target_name)):
            if device is None or not device.ip or device.kind in ('router', 'switch', 'ap'):
                return {'ok': False, 'summary': f'{name} cannot send or receive a ping', 'request': None,
                        'reply': None}
        if source.name == target.name:
            return {'ok': False, 'summary': 'Choose two different devices', 'request': None, 'reply': None}
        request = self._trace(source, target, False, down)
        if not request['ok']:
            return {'ok': False, 'summary': f'Request failed. {request["reason"]}', 'request': request,
                    'reply': None}
        reply = self._trace(target, source, True, down)
        if not reply['ok']:
            return {'ok': False, 'summary': f'Reply failed. {reply["reason"]}', 'request': request,
                    'reply': reply}
        return {'ok': True, 'summary': f'{source.name} got a reply from {target.name} ({target.ip})',
                'request': request, 'reply': reply}

    # ----- device details -----
    def describe(self, name, down=()):
        d = self.find(name)
        if d is None:
            return None
        info = {'name': d.name, 'hostname': d.hostname, 'kind': d.kind, 'model': d.model}
        cables = []
        for link in self.links:
            if d.name in (link.a, link.b):
                other = self.devices[link.other(d.name)]
                cables.append({'port': link.port_of(d.name), 'to': other.hostname,
                               'to_port': link.port_of(other.name), 'down': link.id in set(down)})
        info['cables'] = sorted(cables, key=lambda c: c['port'])
        if d.kind == 'router':
            info['interfaces'] = [
                {'name': i.name, 'ip': i.ip, 'mask': str(i.network.netmask), 'vlan': i.vlan,
                 'shutdown': i.shutdown, 'acl_out': i.acl_out, 'acl_in': i.acl_in}
                for i in d.interfaces.values() if i.ip]
            info['routes'] = [
                {'code': r['code'], 'network': str(net), 'cost': r['cost'],
                 'via': [{'next_hop': ip, 'port': port} for ip, port in r['paths']]}
                for net, r in self.routing_table(d.name, down).items()]
            info['ospf_networks'] = [str(n) for n in d.ospf_networks]
            info['dhcp_pools'] = d.dhcp_pools
            info['excluded'] = d.excluded
            info['acls'] = d.acl_lines
            info['config'] = d.config
        elif d.kind == 'switch':
            used = {c['port'] for c in cables}
            info['ports'] = [dict(name=n, connected=n in used, **p) for n, p in d.ports.items()
                             if n in used]
            info['unused_shutdown'] = sum(1 for n, p in d.ports.items() if n not in used and p['shutdown'])
            info['config'] = d.config
        else:
            info.update(ip=d.ip, mask=d.mask, gateway=d.gateway, dns=d.dns, mac=d.mac, dhcp=d.dhcp,
                        vlan=d.vlan, vlan_name=self.vlan_names.get(d.vlan))
        return info
