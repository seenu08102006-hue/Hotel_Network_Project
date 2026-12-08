# Hotel Network Simulator

A web UI for the hotel network, built from the Cisco Packet Tracer project file.
Click a device to see its values, send a message between two devices, and cut a
cable to watch the routing change.

## Run

    pip install -r requirements.txt

Then open `run.py` in VS Code and press the Run button. It starts the server and
opens the website in Chrome. To start it without opening a browser:

    python server.py

and open http://127.0.0.1:8765

To read another project file: `python server.py "path\to\file.pkt"`.
After saving in Packet Tracer, refresh the page to pick up the changes.

## Files

- `server.py`: the local web server.
- `ui/index.html`: the page.
- `simulator.py`: switching, routing (connected and OSPF) and access-list checks.
- `network_model.py`: reads devices, addresses, VLANs, links and configurations.
- `decoder.py`: opens the `.pkt` file.
- `main.py`: command line version.
- `tests.py`: checks against results seen in Packet Tracer.
- `data/`: the project file.

## Limits

- This is a model, not an emulator. It has no ARP, spanning tree, timing or IOS commands.
- PC and printer addresses come from DHCP and are not saved in the project file. The UI
  shows the first free address after the excluded range. If `ipconfig` shows something
  else, click the device and type the real address.
- Port-security violations are not simulated.
- Stored passwords are hidden in the UI, but the `.pkt` file itself still contains them.
