"""Drive the Trezor emulator in trezor-user-env (docker, websocket on :9001).

    python scripts/tenv.py start [MODEL] [VERSION]    # e.g. T3T1 2-latest; loads the "all all ..." seed
    python scripts/tenv.py clicker LOGFILE            # press YES on every screen, log screen text (for UX notes)
    python scripts/tenv.py cmd '{"type": "..."}'      # raw command
Models: T1B1 (One), T2T1 (Model T), T3B1 (Safe 3), T3T1 (Safe 5), T3W1 (Safe 7).
"""

import json
import sys
import time

import websocket

URL = "ws://127.0.0.1:9001"
ALL = "all all all all all all all all all all all all"


class Tenv:
    def __init__(self):
        self.ws = websocket.create_connection(URL, timeout=300)
        self.ws.recv()  # welcome message
        self.n = 0

    def cmd(self, type_, **kw):
        self.n += 1
        self.ws.send(json.dumps({"type": type_, "id": self.n, **kw}))
        while True:
            r = json.loads(self.ws.recv())
            if r.get("id") == self.n:
                if r.get("success") is False:
                    raise RuntimeError(r)
                return r


def start(model="T3T1", version="2-latest"):
    t = Tenv()
    print(t.cmd("emulator-start", model=model, version=version, wipe=True)["response"])
    print(t.cmd("emulator-setup", mnemonic=ALL, pin="", passphrase_protection=False, label="bunker")["response"])
    # no bridge: on macOS it is unusable from the host, and it steals UDP replies from the emulator


def clicker(logfile):
    t = Tenv()
    last = None
    with open(logfile, "a") as log:
        while True:
            try:
                screen = t.cmd("emulator-get-screen-content").get("response")
            except Exception as e:  # emulator busy
                screen = f"<{e}>"
            text = json.dumps(screen) if not isinstance(screen, str) else screen
            if text != last:
                log.write(f"{time.strftime('%H:%M:%S')} {text}\n")
                log.flush()
                last = text
            try:
                t.cmd("emulator-press-yes")
            except Exception:
                pass
            time.sleep(0.4)


if __name__ == "__main__":
    {"start": start, "clicker": clicker, "cmd": lambda s: print(Tenv().cmd(**json.loads(s)))}[sys.argv[1]](*sys.argv[2:])
