"""Command line runner.

    python main.py PC3 PC0          send a message from PC3 to PC0
    python main.py --info PC3       show a device's values

The web UI is started with: python server.py
"""
import json
import os
import sys

from simulator import Simulator

PKT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'hotel_network_improved.pkt')


def main():
    args = sys.argv[1:]
    if len(args) != 2:
        print(__doc__)
        return
    sim = Simulator(PKT)
    if args[0] == '--info':
        print(json.dumps(sim.describe(args[1]), indent=2))
        return
    result = sim.ping(args[0], args[1])
    for part in ('request', 'reply'):
        if result[part]:
            print(part.upper())
            for hop in result[part]['hops']:
                print('  ', hop['note'])
    print('SUCCESS:' if result['ok'] else 'FAILED:', result['summary'])


if __name__ == '__main__':
    main()
