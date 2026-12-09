"""Bunker key derivation (see docs/DERIVATION.md).

A *vault* is one BunkerAccount on one chain. It owns two *lanes* of keys:

    lane 0 = ROTATING keys: the normal wallet signs every UserOp with one of them
    lane 1 = EXIT     keys: used only by the emergency exit tool

Every key in both lanes is a one-time key: it signs exactly one UserOp, which retires it and
activates the next key of the same lane.

    STRICT   (default, works on every Trezor with default safety checks):
        m/44'/60'/(100 - vault)'/lane/index
    HARDENED (every key on its own hardened branch; Trezor needs safety checks = "prompt"):
        m/44'/60'/(100 - vault)'/lane'/index'

Both are plain BIP-32/BIP-44 paths under the user's existing seed: nothing new to back up.
"""

from dataclasses import dataclass

HARDENED = 0x8000_0000

ROTATING = 0
EXIT = 1

STRICT = "strict"
PROFILES = (STRICT, "hardened")

MAX_VAULT = 89  # accounts 100' .. 11'; accounts 0'..10' are left to ordinary wallets
MAX_INDEX = 1_000_000  # Trezor's limit for a non-hardened address index


@dataclass(frozen=True)
class KeyId:
    vault: int
    lane: int
    index: int
    profile: str = STRICT

    def __post_init__(self) -> None:
        if not 0 <= self.vault <= MAX_VAULT:
            raise ValueError(f"vault must be in [0, {MAX_VAULT}]")
        if self.lane not in (ROTATING, EXIT):
            raise ValueError("lane must be 0 (rotating) or 1 (exit)")
        if not 0 <= self.index <= MAX_INDEX:
            raise ValueError(f"index must be in [0, {MAX_INDEX}]")
        if self.profile not in PROFILES:
            raise ValueError(f"profile must be one of {PROFILES}")

    def next(self) -> "KeyId":
        return KeyId(self.vault, self.lane, self.index + 1, self.profile)

    @property
    def account(self) -> int:
        return 100 - self.vault

    def path(self) -> str:
        if self.profile == STRICT:
            return f"m/44'/60'/{self.account}'/{self.lane}/{self.index}"
        return f"m/44'/60'/{self.account}'/{self.lane}'/{self.index}'"

    def address_n(self) -> list[int]:
        """The path as a list of integers, as trezorlib expects it."""
        out = []
        for part in self.path().split("/")[1:]:
            out.append(int(part[:-1]) | HARDENED if part.endswith("'") else int(part))
        return out

    def __str__(self) -> str:
        lane = "rotating" if self.lane == ROTATING else "exit"
        return f"vault {self.vault} {lane} #{self.index} ({self.path()})"


def initial_keys(vault: int, profile: str = STRICT) -> tuple[KeyId, KeyId]:
    """The two keys a new vault is initialized with: [rotating #0, exit #0]."""
    return KeyId(vault, ROTATING, 0, profile), KeyId(vault, EXIT, 0, profile)
