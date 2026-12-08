# Hotel Network Project (Cisco Packet Tracer)

A three-floor hotel network designed and simulated in Cisco Packet Tracer 9.0.

## Contents
- `hotel_network_improved.pkt`: the Packet Tracer project file.
- `Hotel_Network_Project_Report.docx`: the project report, starting from the cover page.

## Network summary
- Three floors, each with a Cisco 2911 router and a Catalyst 2960 switch.
- Routers joined in a triangle with serial links (10.10.10.0/30, 10.10.10.4/30, 10.10.10.8/30).
- Nine VLANs: IT 10, Admin 20, Sales 30, HR 40, Finance 50, Logistics 60, Store 70, Reception 80, Servers 90.
- Router-on-a-stick inter-VLAN routing, DHCP with DNS, and single-area OSPF.
- DNS server (192.168.9.10) and web server (192.168.9.11) on the servers VLAN.
- Extended ACLs protect Finance and HR, port security on access ports, SSH version 2 on routers.

## Opening the project
Open `hotel_network_improved.pkt` in Cisco Packet Tracer 9.0 or later.
