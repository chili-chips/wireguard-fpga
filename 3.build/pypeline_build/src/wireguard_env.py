# SPDX-FileCopyrightText: 2026 Julian Kemmerer
# SPDX-FileCopyrightText: 2026 Chili.CHIPS
#
# SPDX-License-Identifier: BSD-3-Clause

"""Shared build configuration and import setup for the Pypeline design.

Import this first in every design file:

    import wireguard_env  # noqa: F401

This adds source subdirectories to sys.path for flat imports and resolves
PypelineC's -D parameters. build.py and measure.py use the same profile and
output-path helpers without requiring PypelineC. See ../README.md#setup-and-options
for the options; DEFAULT_PROFILE defines the validated default.
"""

import math
import os
import sys

try:
    from pypeline import DesignParamError, param
except ImportError:
    # Host-side tools can resolve profiles without PypelineC installed.
    DesignParamError = ValueError

    def param(name, default=None, **_kwargs):
        return default


IMPLEMENTATIONS = ("pipelined", "legacy")
DESIGNS = ("encrypt", "decrypt", "shared")
SHARE_CHOICES = ("auto", "none", "chacha20", "poly1305", "both")
MULT_IMPLEMENTATIONS = ("inferred", "hybrid", "hybrid_square", "inferred_body")
BLOCK_RATES = (1, 2)
DATA_BITWIDTHS = (128, 256)
COMPUTE_IMPLEMENTATIONS = ("fsm", "mcp")

# Keep this aligned with the validated profile in README's current results.
DEFAULT_PROFILE = {
    "design": "shared",
    "implementation": "pipelined",
    "data_bitwidth": 256,
    "multiplier": "inferred_body",
    "compute": "fsm",
    "sharing": {"chacha20": True, "poly1305": False},
    "target_mhz": 80,
    "prologue_cap": 44,
    "epilogue_cap": 45,
}
# --soc: the SoC's DPE stream is 128-bit (1.hw/ip.infra/axis_if.sv, dpe_pkg) on an 80 MHz
# clock (clk_80p0); other settings keep their defaults.
SOC_PROFILE = {"data_bitwidth": 128, "target_mhz": 80}
DEFAULT_MULT_IMPL = DEFAULT_PROFILE["multiplier"]
DEFAULT_COMPUTE_IMPL = DEFAULT_PROFILE["compute"]
DEFAULT_DATA_BITWIDTH = DEFAULT_PROFILE["data_bitwidth"]
DEFAULT_TARGET_MHZ = DEFAULT_PROFILE["target_mhz"]
# Fallback clocks for pipelined profiles outside the default width/multiplier.
SHARED_TARGET_MHZ = 85  # Both ChaCha20 and Poly1305 shared.
BASE_TARGET_MHZ = 30
LEGACY_TARGET_MHZ = 80


def selected_implementation(value=None):
    choice = DEFAULT_PROFILE["implementation"] if value is None else value
    if choice not in IMPLEMENTATIONS:
        raise ValueError(f"POLY1305_IMPL must be one of {IMPLEMENTATIONS}, got {choice!r}")
    return choice


def selected_data_bitwidth(value=None, implementation="pipelined"):
    choice = (128 if implementation == "legacy" else DEFAULT_DATA_BITWIDTH) if value is None else value
    if type(choice) is not int or choice not in DATA_BITWIDTHS:
        raise ValueError("DATA_BITWIDTH must be 128 or 256 bits")
    if implementation == "legacy" and choice != 128:
        raise ValueError("Legacy Poly1305 supports only --data-bitwidth 128")
    return choice


def selected_blocks_per_cycle(value=None, implementation="pipelined"):
    choice = 1 if value is None else value
    if type(choice) is not int or choice not in BLOCK_RATES:
        raise ValueError("POLY1305_BLOCKS_PER_CYCLE must be 1 or 2")
    selected_data_bitwidth(128 * choice, implementation)
    return choice


def selected_sharing(chacha20=True, poly1305=True, *, implementation=None, data_bitwidth=None):
    """The shared-resource set: {"chacha20": bool, "poly1305": bool}.

    Poly1305 sharing shares the initialization/finalization compute units at
    256 bits, and the whole MAC at 128 bits.
    """
    result = {"chacha20": bool(chacha20), "poly1305": bool(poly1305)}
    if result["poly1305"] and selected_implementation(implementation) == "legacy":
        raise ValueError("Legacy has no initialization/finalization compute units to share; use --share-chacha20 --poly1305 legacy")
    return result


def resolve_sharing(design, implementation, share, compute=None, *, data_bitwidth=None):
    """SHARE (a SHARE_CHOICES name) -> the shared-resource set for this design."""
    if share not in SHARE_CHOICES:
        raise ValueError(f"SHARE must be one of {SHARE_CHOICES}, got {share!r}")
    if share == "auto":
        if design != "shared":
            share = "none"
        elif implementation == DEFAULT_PROFILE["implementation"] and selected_compute(compute) == DEFAULT_COMPUTE_IMPL:
            share = share_name_for(DEFAULT_PROFILE["sharing"])
        else:
            share = "both" if implementation == "pipelined" and selected_compute(compute) == "mcp" else "chacha20"
    if design != "shared" and share != "none":
        raise ValueError(f"SHARE={share} needs DESIGN=shared: one direction has nothing to share")
    return selected_sharing(share in ("chacha20", "both"), share in ("poly1305", "both"),
                            implementation=implementation, data_bitwidth=data_bitwidth)


def default_target_mhz(implementation=None, sharing=None, *, data_bitwidth=None, multiplier=None):
    """The 256-bit inferred-body profile targets 80 MHz, independent of sharing."""
    implementation = selected_implementation(implementation)
    if implementation == "legacy":
        return LEGACY_TARGET_MHZ
    if (selected_data_bitwidth(data_bitwidth, implementation) == DEFAULT_DATA_BITWIDTH
            and selected_mult(multiplier, implementation) == DEFAULT_MULT_IMPL):
        return DEFAULT_TARGET_MHZ
    if sharing is None:
        sharing = selected_sharing(implementation=implementation)
    # The fallback for both shared is the 256-bit compute units'; a 128-bit
    # MAC shared whole keeps the base one (--soc sets 80 MHz)
    wide = selected_data_bitwidth(data_bitwidth, implementation) == DEFAULT_DATA_BITWIDTH
    return (SHARED_TARGET_MHZ if wide and sharing["chacha20"] and sharing["poly1305"]
            else BASE_TARGET_MHZ)


def selected_target(value):
    try:
        target = float(value)
    except (TypeError, ValueError):
        target = None
    if (target is None or isinstance(value, bool) or not math.isfinite(target)
            or target <= 0 or not target.is_integer()):
        raise ValueError(f"TARGET_MHZ must be a positive integer MHz value, got {value!r}")
    return int(target)


def selected_mult(value=None, implementation="pipelined"):
    choice = ("inferred" if implementation == "legacy" else DEFAULT_MULT_IMPL) if value is None else value
    if choice not in MULT_IMPLEMENTATIONS:
        raise ValueError(f"POLY1305_MULT_IMPL must be one of {MULT_IMPLEMENTATIONS}, got {choice!r}")
    if implementation == "legacy" and choice != "inferred":
        raise ValueError("Legacy Poly1305 supports only --poly1305-mult inferred")
    return choice


def selected_compute(value=None):
    choice = DEFAULT_COMPUTE_IMPL if value is None else value
    if choice not in COMPUTE_IMPLEMENTATIONS:
        raise ValueError(f"POLY1305_COMPUTE_IMPL must be one of {COMPUTE_IMPLEMENTATIONS}, got {choice!r}")
    return choice


HISTORICAL_COMPUTE_CAP = 64
DEFAULT_NEAR_MAX_PACKET_BYTES = 1420
DEFAULT_CAP_AAD_BYTES = 29


def default_compute_caps(data_bitwidth=None):
    """Use the default profile's caps, or bound them by the packet budget."""
    width = selected_data_bitwidth(data_bitwidth)
    if width == DEFAULT_DATA_BITWIDTH:
        return DEFAULT_PROFILE["prologue_cap"], DEFAULT_PROFILE["epilogue_cap"]
    blocks = ((DEFAULT_CAP_AAD_BYTES + 15) // 16
              + (DEFAULT_NEAR_MAX_PACKET_BYTES + 15) // 16 + 1)
    rate = width // 128
    budget = (blocks + rate - 1) // rate + 2
    return tuple(min(HISTORICAL_COMPUTE_CAP, budget - handoff) for handoff in (4, 3))


def _selected_compute_cap(cap, parameter):
    if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
        raise ValueError(f"{parameter} must be a positive integer, got {cap!r}")
    return cap


CHACHA20_PASSES_CHOICES = (1, 2)


def default_chacha20_passes(data_bitwidth):
    """Times each block goes through ChaCha20's round stages.

    The packet datapath needs a block per 4 clocks and direction at 128 bits,
    per 2 at 256 bits. Two passes give one block per 2 clocks with half the rounds.
    """
    return 2 if data_bitwidth == 128 else 1


def selected_prologue_cap(value=None, data_bitwidth=None):
    cap = default_compute_caps(data_bitwidth)[0] if value is None else value
    return _selected_compute_cap(cap, "POLY1305_PROLOGUE_MAX_LATENCY")


def selected_epilogue_cap(value=None, data_bitwidth=None):
    cap = default_compute_caps(data_bitwidth)[1] if value is None else value
    return _selected_compute_cap(cap, "POLY1305_EPILOGUE_MAX_LATENCY")


def resolve_profile(design="shared", implementation=None, share="auto", target_mhz=None,
                    multiplier=None, blocks_per_cycle=None, *, data_bitwidth=None,
                    compute=None, prologue_cap=None, epilogue_cap=None):
    """Resolve the profile shared by hardware, build.py and measure.py."""
    if design not in DESIGNS:
        raise ValueError(f"DESIGN must be one of {DESIGNS}, got {design!r}")
    implementation = selected_implementation(implementation)
    # Accept the old compiler parameter for archived build commands. Width is
    # the public selection; the MAC block rate follows from 128-bit blocks.
    if blocks_per_cycle is not None:
        old_width = 128 * selected_blocks_per_cycle(blocks_per_cycle, implementation)
        if data_bitwidth is not None and data_bitwidth != old_width:
            raise ValueError("DATA_BITWIDTH conflicts with POLY1305_BLOCKS_PER_CYCLE")
        data_bitwidth = old_width
    data_bitwidth = selected_data_bitwidth(data_bitwidth, implementation)
    multiplier = selected_mult(multiplier, implementation)
    compute = selected_compute(compute)
    if implementation == "pipelined" and data_bitwidth == 128 and compute != DEFAULT_COMPUTE_IMPL:
        raise ValueError("The 128-bit Poly1305 has no initialization/finalization compute units: "
                         "--poly1305-compute applies to 256 bits")
    sharing = resolve_sharing(design, implementation, share, compute, data_bitwidth=data_bitwidth)
    if target_mhz is None:
        target_mhz = default_target_mhz(implementation, sharing, data_bitwidth=data_bitwidth,
                                       multiplier=multiplier)
    return {
        "design": design,
        "implementation": implementation,
        "multiplier": multiplier,
        "compute": compute,
        "prologue_cap": selected_prologue_cap(prologue_cap, data_bitwidth),
        "epilogue_cap": selected_epilogue_cap(epilogue_cap, data_bitwidth),
        "data_bitwidth": data_bitwidth,
        "blocks_per_cycle": data_bitwidth // 128,
        "sharing": sharing,
        "target_mhz": selected_target(target_mhz),
    }


def share_name_for(sharing):
    """The SHARE value that selects this shared-resource set."""
    if sharing["chacha20"] and sharing["poly1305"]:
        return "both"
    if sharing["chacha20"]:
        return "chacha20"
    return "poly1305" if sharing["poly1305"] else "none"


def add_sharing_arguments(parser):
    """A supplied flag selects the complete sharing set, not an extra toggle."""
    parser.add_argument("--share-chacha20", action="store_true",
                        help="Share ChaCha20 (alone unless --share-poly1305 is also supplied)")
    parser.add_argument("--share-poly1305", action="store_true",
                        help="Share Poly1305: the whole MAC at 128 bits, the initialization/finalization "
                             "compute at 256 bits (pipelined MAC only)")
    parser.add_argument("--share-none", action="store_true",
                        help="Combined design with private ChaCha20 and Poly1305 for each direction")


def sharing_from_args(args, *, standalone=False):
    share_none = getattr(args, "share_none", False)
    shared = getattr(args, "shared", False)
    explicit = (args.share_chacha20 or args.share_poly1305 or share_none
                or shared)
    if standalone:
        if explicit:
            raise ValueError("Sharing selectors cannot be combined with --enc or --dec")
        return {"chacha20": False, "poly1305": False}
    if share_none:
        if args.share_chacha20 or args.share_poly1305 or shared:
            raise ValueError("--share-none cannot be combined with --shared or another sharing flag")
        return {"chacha20": False, "poly1305": False}
    if explicit and not shared:
        return selected_sharing(args.share_chacha20, args.share_poly1305,
                                implementation=args.poly1305, data_bitwidth=args.data_bitwidth)
    if shared:
        # Everything: ChaCha20, and the MAC (128 bits) or its compute units (256 bits).
        return selected_sharing(implementation=args.poly1305, data_bitwidth=args.data_bitwidth)
    return resolve_sharing("shared", args.poly1305, "auto", getattr(args, "poly1305_compute", None))


def add_soc_argument(parser):
    parser.add_argument("--soc", action="store_true",
                        help="SoC profile: --data-bitwidth 128 --target-mhz 80, "
                             "matching the DPE stream and clock")


def apply_soc_profile(args):
    """--soc fills the SoC width and clock; an explicit, different value is an error."""
    if not getattr(args, "soc", False):
        return
    for key, value in SOC_PROFILE.items():
        given = getattr(args, key)
        if given is not None and given != value:
            raise ValueError(f"--soc sets --{key.replace('_', '-')} {value}; got {given}")
        setattr(args, key, value)


def profile_from_args(args, *, standalone=False):
    """Resolve build.py and measure.py arguments through the hardware's resolver."""
    apply_soc_profile(args)
    implementation = selected_implementation(args.poly1305)
    args.poly1305 = implementation
    sharing = sharing_from_args(args, standalone=standalone)
    profile = resolve_profile(
        "encrypt" if standalone else "shared", implementation, share_name_for(sharing),
        args.target_mhz, args.poly1305_mult, data_bitwidth=args.data_bitwidth,
        compute=args.poly1305_compute, prologue_cap=args.poly1305_prologue_cap,
        epilogue_cap=args.poly1305_epilogue_cap,
    )
    for name, key in (("data_bitwidth", "data_bitwidth"), ("poly1305_mult", "multiplier"),
                      ("poly1305_compute", "compute"), ("poly1305_prologue_cap", "prologue_cap"),
                      ("poly1305_epilogue_cap", "epilogue_cap"), ("target_mhz", "target_mhz")):
        setattr(args, name, profile[key])
    return profile


def sharing_name(sharing):
    return "-".join(name for name in ("chacha20", "poly1305") if sharing[name]) or "none"


# Every build/measure output directory lives under generated-files/<name>/.
GENERATED_FILES = "generated-files"
# The synthesis store every build shares (pypelinec --syn_cache), relative to this tree
SYN_CACHE_DIR = os.path.join(GENERATED_FILES, "syn_cache")
# Tracked starting depths per profile: <hardware out_dir name>.json, a copy of
# that build's latency_profile.json (build.py --latency-hints)
LATENCY_HINTS_DIR = "latency_hints"


def profile_name(kind, profile):
    """Name a build or measurement using all resolved hardware profile options."""
    return (
        f"{kind}-poly1305-{profile['implementation']}-share-{sharing_name(profile['sharing'])}"
        f"-mult-{profile['multiplier']}-compute-{profile['compute']}"
        f"-{profile['data_bitwidth']}bit-{profile['target_mhz']}mhz"
        f"-procap{profile['prologue_cap']}-epicap{profile['epilogue_cap']}"
    )


# PypelineC writes this into a build's output directory once it meets timing.
BUILT_HARDWARE_FILE = "built_hardware.json"


# ─── This build's profile ───────────────────────────────────────────────────

DESIGN = param("DESIGN", "shared", choices=DESIGNS,
               help="encrypt or decrypt alone, or both directions (shared)")
POLY1305_IMPL = param("POLY1305_IMPL", DEFAULT_PROFILE["implementation"], choices=IMPLEMENTATIONS,
                      help="Poly1305 MAC architecture")
_DATA_BITWIDTH = param("DATA_BITWIDTH", type=int, choices=DATA_BITWIDTHS,
                       help="packet datapath width in bits (default 256; legacy 128; ChaCha20 stays 512)")
_OLD_BLOCKS_PER_CYCLE = param("POLY1305_BLOCKS_PER_CYCLE", type=int, choices=BLOCK_RATES,
                             help="deprecated: use DATA_BITWIDTH=128 or 256")
SHARE = param("SHARE", "auto", choices=SHARE_CHOICES,
              help="resources both directions share (DESIGN=shared only); "
                   "auto: published sharing, or sharing derived from an explicit compute override")
_MULT_IMPL = param("POLY1305_MULT_IMPL", choices=MULT_IMPLEMENTATIONS,
                   help="130-bit multiply implementation (256-bit pipelined MAC only)")
POLY1305_COMPUTE_IMPL = param("POLY1305_COMPUTE_IMPL", DEFAULT_COMPUTE_IMPL,
                            choices=COMPUTE_IMPLEMENTATIONS,
                            help="initialization and finalization implementation (256-bit pipelined MAC only)")
_PROLOGUE_CAP = param("POLY1305_PROLOGUE_MAX_LATENCY",
                      type=int,
                      help="AUTO_FSM initialization cap (256 bits; default: published QoR profile)")
_EPILOGUE_CAP = param("POLY1305_EPILOGUE_MAX_LATENCY", type=int,
                     help="AUTO_FSM finalization cap (256 bits; default: published QoR profile)")
_TARGET_MHZ = param("TARGET_MHZ", type=int,
                    help="clock goal in MHz (default: the profile's)")
try:
    _PROFILE = resolve_profile(DESIGN, POLY1305_IMPL, SHARE, _TARGET_MHZ, _MULT_IMPL,
                               _OLD_BLOCKS_PER_CYCLE, data_bitwidth=_DATA_BITWIDTH,
                               compute=POLY1305_COMPUTE_IMPL, prologue_cap=_PROLOGUE_CAP,
                               epilogue_cap=_EPILOGUE_CAP)
except ValueError as e:
    raise DesignParamError(str(e)) from None

ENCRYPT = DESIGN in ("encrypt", "shared")
DECRYPT = DESIGN in ("decrypt", "shared")
SHARING = _PROFILE["sharing"]
DATA_BITWIDTH = _PROFILE["data_bitwidth"]
POLY1305_BLOCKS_PER_CYCLE = _PROFILE["blocks_per_cycle"]
POLY1305_MULT_IMPL = _PROFILE["multiplier"]
POLY1305_PROLOGUE_MAX_LATENCY = _PROFILE["prologue_cap"]
POLY1305_EPILOGUE_MAX_LATENCY = _PROFILE["epilogue_cap"]
TARGET_MHZ = float(_PROFILE["target_mhz"])
_CHACHA20_PASSES = param("CHACHA20_PASSES", type=int, choices=CHACHA20_PASSES_CHOICES,
                         help="1: all 20 ChaCha20 rounds unrolled; 2: 10 rounds, each block goes "
                              "through them twice (default: 2 at 128 bits, 1 at 256)")
CHACHA20_PASSES = _CHACHA20_PASSES or default_chacha20_passes(DATA_BITWIDTH)
# 1: decrypt releases plaintext before its verdict (stream_to_verify): every
# beat but a packet's last at once, the last with the verdict. 0: the whole
# packet after it (wait_to_verify). build.py --decrypt-stream
DECRYPT_STREAM = param("DECRYPT_STREAM", 0, type=int, choices=(0, 1),
                       help="1: decrypt plaintext before its tag check, the last beat held "
                            "for the verdict (default 0: after it)")


# ─── sys.path bootstrap ─────────────────────────────────────────────────────

_here = os.path.dirname(os.path.abspath(__file__))


def _add_import_path(path):
    path = os.path.abspath(path)
    if path not in sys.path:
        sys.path.insert(0, path)


for _sub in ("chacha20", "poly1305", "prep_auth_data", "auth_tag", "chacha20poly1305"):
    _add_import_path(os.path.join(_here, _sub))
_add_import_path(_here)
