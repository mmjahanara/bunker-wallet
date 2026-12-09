"""bunker: command-line wallet for BunkerAccount.

    python -m bunker.cli [global options] <command> [options]

Global options can also come from the environment:
    BUNKER_RPC, BUNKER_ENTRYPOINT, BUNKER_FACTORY, BUNKER_RELAYER_KEY, BUNKER_BUNDLER,
    BUNKER_MNEMONIC (software signer only; otherwise a Trezor is used), BUNKER_REGISTRY
"""

import argparse
import os
import sys

from eth_utils import to_checksum_address

from .chain import Rpc
from .derivation import ROTATING, EXIT, PROFILES, initial_keys
from .wallet import BunkerWallet, Call, Registry, SafetyError

ENTRYPOINT_V08 = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108"


def make_signer(args):
    mnemonic = os.environ.get("BUNKER_MNEMONIC")
    if args.signer == "mnemonic" or (args.signer == "auto" and mnemonic):
        from .signers import SoftwareSigner

        if not mnemonic:
            sys.exit("BUNKER_MNEMONIC is not set")
        return SoftwareSigner(mnemonic, os.environ.get("BUNKER_PASSPHRASE", ""))
    from .signers import TrezorSigner

    return TrezorSigner()


def make_wallet(args) -> BunkerWallet:
    if not args.factory:
        sys.exit("--factory (or BUNKER_FACTORY) is required")
    return BunkerWallet(Rpc(args.rpc), args.entrypoint, args.factory, make_signer(args), args.vault, args.profile)


def submit(w: BunkerWallet, args, calls: list[Call], lane: int) -> None:
    Registry(args.registry).bind(w.vault, w.chain_id, w.profile, w.account())
    if args.bundler:
        print("userOpHash:", w.send(calls, lane, bundler=Rpc(args.bundler)))
        return
    if not args.relayer_key:
        sys.exit("need --relayer-key (any EOA with ETH for gas: self-bundling) or --bundler")
    r = w.send(calls, lane, relayer_key=args.relayer_key)
    print(f"tx {r['transactionHash']}  gasUsed {int(r['gasUsed'], 16)}  userOp success: {r.get('userOpSuccess')}")
    if "rotated" in r:
        print(f"rotated {r['rotated'][0]} -> {r['rotated'][1]}")


def cmd_keys(w: BunkerWallet, args) -> None:
    for key in initial_keys(w.vault, w.profile):
        print(f"{w.signer.address(key, show=args.show)}  {key}")
    print("account:", w.account())


def cmd_status(w: BunkerWallet, args) -> None:
    acct = w.account()
    print(f"chain         {w.chain_id}")
    print(f"account       {acct}  ({'deployed' if w.deployed() else 'not deployed yet'})")
    print(f"balance       {w.rpc.balance(acct)} wei")
    for lane in (ROTATING, EXIT):
        key = w.current_key(lane)
        print(f"{'rotating' if lane == ROTATING else 'exit':8} key  {w.key_address(key)}  {key}")


def cmd_send(w: BunkerWallet, args) -> None:
    data = bytes.fromhex(args.data[2:]) if args.data else b""
    submit(w, args, [Call(to_checksum_address(args.to), int(args.value), data)], EXIT if args.exit_lane else ROTATING)


def cmd_rotate(w: BunkerWallet, args) -> None:
    """An empty UserOp: replaces a stuck one (same nonce) and forces a rotation."""
    submit(w, args, [], EXIT if args.exit_lane else ROTATING)


def cmd_exit(w: BunkerWallet, args) -> None:
    """Emergency exit: sweep all ETH to --to, signed by the EXIT lane. Needs nothing but the seed."""
    acct = w.account()
    probe = w.build([Call(to_checksum_address(args.to), 1)])
    max_gas_cost = (probe.verification_gas_limit + probe.call_gas_limit + probe.pre_verification_gas) * probe.max_fee_per_gas
    amount = w.rpc.balance(acct) - max_gas_cost
    if amount <= 0:
        sys.exit("balance does not cover gas; fund the account's EntryPoint deposit from any EOA (depositTo)")
    print(f"sweeping {amount} wei to {args.to}")
    submit(w, args, [Call(to_checksum_address(args.to), amount)], EXIT)


def cmd_approve_hash(w: BunkerWallet, args) -> None:
    submit(w, args, [w.approve_hash(bytes.fromhex(args.hash[2:]), not args.revoke)], ROTATING)


def cmd_show_next(w: BunkerWallet, args) -> None:
    """Displays the next rotating key on the device, to compare with nextSigner when signing."""
    nxt = w.current_key(ROTATING).next()
    print(f"{w.signer.address(nxt, show=True)}  {nxt}")


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="bunker", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rpc", default=os.environ.get("BUNKER_RPC", "http://127.0.0.1:8545"))
    p.add_argument("--entrypoint", default=os.environ.get("BUNKER_ENTRYPOINT", ENTRYPOINT_V08))
    p.add_argument("--factory", default=os.environ.get("BUNKER_FACTORY"))
    p.add_argument("--relayer-key", default=os.environ.get("BUNKER_RELAYER_KEY"))
    p.add_argument("--bundler", default=os.environ.get("BUNKER_BUNDLER"))
    p.add_argument("--registry", default=os.environ.get("BUNKER_REGISTRY", os.path.expanduser("~/.bunker-vaults.json")))
    p.add_argument("--signer", choices=["auto", "trezor", "mnemonic"], default="auto")
    p.add_argument("--vault", type=int, default=0)
    p.add_argument("--profile", choices=PROFILES, default="strict")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keys", help="initial keys and the account address")
    s.add_argument("--show", action="store_true", help="also display each address on the Trezor")
    s.set_defaults(fn=cmd_keys)
    sub.add_parser("status", help="account, balance and current key of each lane").set_defaults(fn=cmd_status)
    s = sub.add_parser("send", help="send ETH / call a contract")
    s.add_argument("--to", required=True)
    s.add_argument("--value", default="0")
    s.add_argument("--data")
    s.add_argument("--exit-lane", action="store_true")
    s.set_defaults(fn=cmd_send)
    s = sub.add_parser("rotate", help="empty UserOp: force a rotation / replace a stuck op")
    s.add_argument("--exit-lane", action="store_true")
    s.set_defaults(fn=cmd_rotate)
    s = sub.add_parser("exit", help="emergency: sweep all ETH using the exit lane")
    s.add_argument("--to", required=True)
    s.set_defaults(fn=cmd_exit)
    s = sub.add_parser("approve-hash", help="EIP-1271: approve (or --revoke) a hash")
    s.add_argument("--hash", required=True)
    s.add_argument("--revoke", action="store_true")
    s.set_defaults(fn=cmd_approve_hash)
    sub.add_parser("show-next", help="display the next rotating key on the Trezor").set_defaults(fn=cmd_show_next)

    args = p.parse_args(argv)
    try:
        args.fn(make_wallet(args), args)
    except SafetyError as e:
        sys.exit(f"refused: {e}")


if __name__ == "__main__":
    main()
