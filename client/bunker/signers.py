"""Signers. A signer turns a KeyId into an address, and signs a BunkerOp with it.

Both signers produce identical keys for the same seed: the software signer exists for tests
and for users without a hardware wallet, the Trezor signer never lets the key leave the device.
"""

import os
import time

from eth_account import Account

from . import eip712
from .derivation import KeyId

Account.enable_unaudited_hdwallet_features()


class SoftwareSigner:
    def __init__(self, mnemonic: str, passphrase: str = ""):
        self._mnemonic = mnemonic
        self._passphrase = passphrase

    def _account(self, key: KeyId):
        return Account.from_mnemonic(self._mnemonic, passphrase=self._passphrase, account_path=key.path())

    def address(self, key: KeyId, show: bool = False) -> str:
        return self._account(key).address

    def sign_bunker_op(self, key: KeyId, chain_id: int, account: str, user_op_hash: bytes, next_signer: str) -> bytes:
        d = eip712.digest(chain_id, account, user_op_hash, next_signer)
        sig = self._account(key).unsafe_sign_hash(d)
        return sig.r.to_bytes(32, "big") + sig.s.to_bytes(32, "big") + bytes([sig.v])


class TrezorSigner:
    """Talks to a Trezor through trezorlib (USB or Trezor Bridge; TREZOR_PATH selects a device,
    e.g. TREZOR_PATH=udp:127.0.0.1:21324 for the emulator)."""

    def __init__(self, log=print):
        from trezorlib import models

        self.log = log
        self.timings: list[tuple[str, float]] = []
        self.screens: list[str] = []  # emulator mode only: every screen shown, for UX analysis
        if os.environ.get("BUNKER_TREZOR_DEBUGLINK"):
            self._connect_emulator()
        else:
            from trezorlib.client import get_default_client

            self.client = get_default_client("bunker-wallet", button_callback=self._button)
            self.session = self._resume_or_new_session()
        self.is_model_one = self.client.model is models.T1B1

    SESSION_FILE = os.environ.get("BUNKER_TREZOR_SESSION_FILE", os.path.expanduser("~/.bunker-trezor-session"))

    def _resume_or_new_session(self):
        """Resume the device session from the last run, so a passphrase isn't asked on every command
        (what `trezorctl get-session` does). The device drops its sessions when unplugged or locked.
        The file holds only the session id (no secrets), readable by the owner only. Signing still
        needs on-device confirmation either way."""
        from trezorlib import exceptions
        from trezorlib.client import get_default_session
        from trezorlib.protocol_v1 import SessionV1, TrezorClientV1

        if isinstance(self.client, TrezorClientV1) and os.path.exists(self.SESSION_FILE):
            try:
                session = SessionV1(self.client, id=bytes.fromhex(open(self.SESSION_FILE).read().strip()))
                session.initialize()
                return session
            except (exceptions.InvalidSessionError, ValueError):
                pass  # expired (device unplugged / locked): start a new one
        session = get_default_session(self.client)
        if isinstance(self.client, TrezorClientV1) and session.id:
            fd = os.open(self.SESSION_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(session.id.hex())
        return session

    def _connect_emulator(self) -> None:
        """TEST ONLY: drive the emulator over DebugLink, confirming every screen like a user
        who presses OK on everything, and record what each screen shows."""
        from trezorlib.debuglink import TrezorTestContext
        from trezorlib.transport import get_transport

        ctx = TrezorTestContext(get_transport(os.environ.get("TREZOR_PATH"), prefix_search=True))

        def on_page(layout) -> None:
            text = " ".join(f"{layout.title()} | {layout.text_content()}".split())
            self.screens.append(text)
            self.log(f"  [screen] {text}")

        careful = os.environ.get("BUNKER_EMU_USER") == "careful"  # opens "show full message" when offered

        def flow():
            while True:
                br = yield
                if careful and br.name == "should_show_struct":
                    on_page(ctx.debug.read_layout())
                    ctx.debug.click(ctx.debug.screen_buttons.menu())
                    ctx.debug.button_actions.navigate_to_menu_item(0)
                else:
                    ctx.ui._paginate_and_confirm(br.pages, on_page=on_page)

        ctx.ui.input_flow = flow()
        next(ctx.ui.input_flow)
        self._ctx = ctx
        self.client = ctx.client
        self.session = ctx.get_session()

    def _button(self, _request) -> None:
        self.log("  -> confirm on your Trezor")

    def _timed(self, label: str, fn):
        t = time.monotonic()
        try:
            return fn()
        finally:
            self.timings.append((label, time.monotonic() - t))

    def address(self, key: KeyId, show: bool = False) -> str:
        from trezorlib import ethereum

        return self._timed(
            "show_address" if show else "get_address",
            lambda: ethereum.get_address(self.session, key.address_n(), show_display=show),
        )

    def sign_bunker_op(self, key: KeyId, chain_id: int, account: str, user_op_hash: bytes, next_signer: str) -> bytes:
        from trezorlib import ethereum

        if self.is_model_one:
            # Trezor One can't parse EIP-712; it signs the two hashes (blind).
            resp = self._timed(
                "sign",
                lambda: ethereum.sign_typed_data_hash(
                    self.session,
                    key.address_n(),
                    eip712.domain_hash(chain_id, account),
                    eip712.message_hash(user_op_hash, next_signer),
                ),
            )
        else:
            data = eip712.typed_data(chain_id, account, user_op_hash, next_signer)
            resp = self._timed("sign", lambda: ethereum.sign_typed_data(self.session, key.address_n(), data))
        return bytes(resp.signature)
