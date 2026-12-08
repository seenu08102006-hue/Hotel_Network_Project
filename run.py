"""Press the Run button in VS Code to start the website and open it in Chrome.

Press Ctrl+C in the terminal (or the Stop button) to stop it.
"""
import json
import os
import subprocess
import urllib.request
import webbrowser
from http.server import ThreadingHTTPServer

import server

URL = f'http://127.0.0.1:{server.PORT}'


def already_running():
    # No proxy: the request must go straight to this computer.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(URL + '/api/network', timeout=10) as reply:
            return 'devices' in json.load(reply)
    except (OSError, ValueError):
        return False


def open_chrome():
    for variable in ('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA'):
        chrome = os.path.join(os.environ.get(variable, ''), 'Google', 'Chrome', 'Application', 'chrome.exe')
        if os.path.isfile(chrome):
            subprocess.Popen([chrome, URL])
            return
    print('Chrome was not found, opening the default browser instead.')
    webbrowser.open(URL)


def main():
    if already_running():
        print(f'The website is already running. Opening {URL}')
        open_chrome()
        return
    print('Reading the Packet Tracer file...', flush=True)
    server.simulator()
    with ThreadingHTTPServer(('127.0.0.1', server.PORT), server.Handler) as web:
        print(f'Website running at {URL}   (Ctrl+C to stop)', flush=True)
        open_chrome()
        try:
            web.serve_forever()
        except KeyboardInterrupt:
            print('Stopped.')


if __name__ == '__main__':
    main()
