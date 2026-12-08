#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 Chili.CHIPS*ba
# SPDX-License-Identifier: BSD-3-Clause

"""Build the encrypt, decrypt, or shared WireGuard hardware, or simulate it.

Builds src/chacha20poly1305.py for the selected profile. Pipelined native
simulation (--sim --native or --perf, without --comb) runs its testbench on
the hardware already built in that profile's output directory.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
from wireguard_env import (
    IMPLEMENTATIONS, selected_target,
    MULT_IMPLEMENTATIONS, DATA_BITWIDTHS, COMPUTE_IMPLEMENTATIONS,
    profile_from_args, profile_name, GENERATED_FILES, BUILT_HARDWARE_FILE,
    add_sharing_arguments, add_soc_argument, sharing_name, share_name_for,
    SYN_CACHE_DIR, LATENCY_HINTS_DIR,
)

# Design parameters this script sets from its own flags (see src/wireguard_env.py)
PROFILE_PARAMS = (
    "DESIGN", "DATA_BITWIDTH", "POLY1305_IMPL", "POLY1305_BLOCKS_PER_CYCLE",
    "POLY1305_MULT_IMPL", "POLY1305_COMPUTE_IMPL",
    "POLY1305_PROLOGUE_MAX_LATENCY", "POLY1305_EPILOGUE_MAX_LATENCY",
    "SHARE", "TARGET_MHZ", "DECRYPT_STREAM",
)


def check_pipelinec_ref(here, pypelinec_bin):
    """Warn when the pypelinec checkout predates pipelinec.ref.

    pipelinec.ref names the oldest PipelineC commit this design is known to work
    with; that commit or any newer one is fine, and the latest is preferred.
    """
    try:
        with open(os.path.join(here, "pipelinec.ref")) as f:
            oldest = next(line.strip() for line in f
                          if line.strip() and not line.lstrip().startswith("#"))
        exe = shutil.which(pypelinec_bin)
        if exe is None:
            raise OSError(f"{pypelinec_bin} not found")
        repo = os.path.dirname(os.path.dirname(os.path.realpath(exe)))
        # Only a checkout of its own counts: git would otherwise answer for an
        # enclosing repository, such as this one around a copied compiler.
        top = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, check=True).stdout.strip()
        if os.path.realpath(top) != os.path.realpath(repo):
            raise OSError(f"{repo} is not a git checkout")
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
        # Exit 0: the checkout contains that commit; otherwise it is older, on
        # another branch, or a shallow clone without it.
        contained = subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor",
                                    oldest, head], capture_output=True).returncode == 0
    except (OSError, StopIteration, subprocess.CalledProcessError):
        print("--> WARNING: cannot compare the PipelineC checkout with pipelinec.ref")
        return
    if not contained:
        print(f"--> WARNING: PipelineC {head[:12]} does not contain {oldest[:12]}, the "
              "oldest commit this design is known to work with (pipelinec.ref)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    design = parser.add_mutually_exclusive_group()
    design.add_argument("--enc", action="store_true", help="Encrypt top")
    design.add_argument("--dec", action="store_true", help="Decrypt top")
    design.add_argument("--shared", action="store_true", help="Explicitly share both ChaCha20 and Poly1305 compute")
    add_sharing_arguments(parser)
    add_soc_argument(parser)
    parser.add_argument("--poly1305", choices=IMPLEMENTATIONS,
                        help="MAC architecture (default pipelined)")
    parser.add_argument("--data-bitwidth", type=int, choices=DATA_BITWIDTHS,
                        help="Encrypt/decrypt packet datapath width in bits (default 256; legacy 128)")
    parser.add_argument("--poly1305-mult", choices=MULT_IMPLEMENTATIONS,
                        help="130-bit multiply implementation (default inferred_body; legacy inferred)")
    parser.add_argument("--poly1305-compute", choices=COMPUTE_IMPLEMENTATIONS,
                        help="Initialization/finalization implementation (default: published QoR profile)")
    parser.add_argument("--poly1305-prologue-cap", type=int, metavar="N",
                        help="AUTO_FSM initialization cap (default: published QoR profile; fsm only)")
    parser.add_argument("--poly1305-epilogue-cap", type=int, metavar="N",
                        help="AUTO_FSM finalization cap (default: published QoR profile; fsm only)")
    parser.add_argument("--target-mhz", type=selected_target,
                        help="Clock goal (default: 256-bit inferred_body 80 MHz; other profiles retain their clock)")
    parser.add_argument("--decrypt-stream", action="store_true",
                        help="Decrypt releases plaintext before its tag is checked, holding each "
                             "packet's last beat until the verdict, which that beat carries "
                             "(DECRYPT_STREAM; the SoC's top_pkg STREAM_DECRYPT). Output "
                             "directories end in -stream")
    parser.add_argument("--sim", action="store_true",
                        help="Simulate instead of building the hardware; a pipelined native run "
                             "simulates the hardware already built for this profile")
    parser.add_argument("--verilog", action="store_true",
                        help="Also convert the built hardware top to Verilog (GHDL + Yosys), "
                             "with its FIFOs as memories (Yosys memory -nomap)")
    parser.add_argument("--comb", action="store_true", help="Simulate without automatic slicing")
    parser.add_argument("--syn_tb", action="store_true", help="Use the fixed-vector synthesizable testbench")
    parser.add_argument("--native", action="store_true", help="Use native simulation instead of cocotb/GHDL")
    parser.add_argument("--perf", action="store_true",
                        help="Native performance mode for the combined design; "
                             "implies --sim --native (used by measure.py)")
    parser.add_argument("--wave", metavar="FILE",
                        help="With --sim, write the simulation's waveform: .vcd or .fst (native; "
                             "FST needs GTKWave's vcd2fst), or .vcd/.fst/.ghw from GHDL. The "
                             "testbenches show the hardware top's flat ports, encrypt_s_axis_tdata, ...")
    parser.add_argument("--wave-signals", action="append", default=[], metavar="PATTERN",
                        help="With --wave and --native, also record the global Wires whose waveform "
                             "path matches the glob, e.g. 'encrypt_dataflow/*' or '*' "
                             "(pypelinec --wave_signals; repeatable)")
    parser.add_argument("-D", "--define", action="append", default=[], metavar="NAME=VALUE",
                        help="Pass a design parameter on to pypelinec, e.g. -D TB_STRESS=1 or "
                             "-D PERF_SIZES=64,1420 (the profile itself comes from the flags above)")
    parser.add_argument("-j", "--jobs", type=int,
                        help="Maximum concurrent synthesis jobs (use 1 on low-RAM systems)")
    parser.add_argument("--continue", dest="continue_build", action="store_true",
                        help="Keep the selected output directory and reuse valid build caches")
    parser.add_argument("--rebuild", action="store_true",
                        help="Build the hardware even when its output directory already holds "
                             "a build of these exact inputs (pypelinec --rebuild); by default "
                             "pypelinec reports such a build as up to date and does nothing")
    parser.add_argument("--out-dir", help="Separate output cache (must be empty unless --continue); "
                                          "a pipelined native simulation runs on the hardware built there")
    parser.add_argument("--latency-hints", action="append", default=[], metavar="FILE|none",
                        help="Starting pipeline depths for the hardware build: a latency_profile.json "
                             "from an earlier build (pypelinec --latency_hints; repeatable). Default: "
                             f"this profile's file in {LATENCY_HINTS_DIR}/ if there is one; 'none' skips it")
    parser.add_argument("--show-config", action="store_true", help="Print the resolved profile and cache paths without building")
    parser.add_argument("--syn-cache", default=None,
                        metavar="DIR|none",
                        help="Synthesis store every profile's output directory shares, so a run "
                             "whose exact inputs were already synthesized is reused "
                             "(default: generated-files/syn_cache; 'none' disables it)")
    args = parser.parse_args()

    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be at least 1")
    if args.verilog and args.sim:
        parser.error("--verilog converts the built hardware; it does not apply to --sim")
    if args.rebuild and (args.sim or args.perf):
        parser.error("--rebuild builds the hardware; it does not apply to --sim")
    if args.wave and not (args.sim or args.perf):
        parser.error("--wave records a simulation; add --sim")
    if args.wave_signals and not (args.wave and (args.native or args.perf)):
        parser.error("--wave-signals chooses what a native simulation's --wave records")
    if args.perf:
        if args.enc or args.dec:
            parser.error("--perf supports only the shared top; measure.py --dirs selects measured directions")
        if args.syn_tb:
            parser.error("--perf and --syn_tb select different testbenches")
        args.sim = args.native = True
    for define in args.define:
        name = define.partition("=")[0].strip()
        if name == "PERF":
            parser.error("-D PERF: use --perf to select native performance simulation")
        if name in PROFILE_PARAMS:
            parser.error(f"-D {name}: set the profile with this script's flags "
                         "(--enc/--dec/--shared, --share-*, --poly1305, --poly1305-mult, --poly1305-compute, --poly1305-prologue-cap, --poly1305-epilogue-cap, --data-bitwidth, --target-mhz)")
    try:
        resolved = profile_from_args(args, standalone=args.enc or args.dec)
        sharing = resolved["sharing"]
    except ValueError as exc:
        parser.error(str(exc))

    if args.enc:
        design_param, design_name, design_short = "encrypt", "encrypt", "enc"
    elif args.dec:
        design_param, design_name, design_short = "decrypt", "decrypt", "dec"
    else:
        design_param, design_name, design_short = "shared", "encrypt_decrypt_shared", "shared"
    resolved["design"] = design_param
    here = os.path.dirname(os.path.abspath(__file__))
    if args.syn_cache is None:
        args.syn_cache = os.path.join(here, SYN_CACHE_DIR)
    defines = [
        f"DESIGN={design_param}",
        f"POLY1305_IMPL={args.poly1305}",
        f"DATA_BITWIDTH={args.data_bitwidth}",
        f"POLY1305_MULT_IMPL={args.poly1305_mult}",
        f"POLY1305_COMPUTE_IMPL={args.poly1305_compute}",
        f"POLY1305_PROLOGUE_MAX_LATENCY={args.poly1305_prologue_cap}",
        f"POLY1305_EPILOGUE_MAX_LATENCY={args.poly1305_epilogue_cap}",
        f"SHARE={share_name_for(sharing)}",
        f"TARGET_MHZ={args.target_mhz}",
        f"DECRYPT_STREAM={int(args.decrypt_stream)}",
    ] + args.define
    if args.sim and not args.syn_tb:
        defines.append(f"PERF={int(args.perf)}")

    pypelinec_bin = os.environ.get("PYPELINEC") or "pypelinec"
    check_pipelinec_ref(here, pypelinec_bin)
    if args.decrypt_stream and args.enc:
        parser.error("--decrypt-stream changes the decrypt direction: --dec or the shared top")
    stream_suffix = "-stream" if args.decrypt_stream else ""
    hardware_name = profile_name("hardware-" + design_short, resolved) + stream_suffix
    out_dir = args.out_dir or os.path.join(".", GENERATED_FILES, hardware_name)
    if not args.out_dir and os.path.isfile(os.path.join(out_dir, BUILT_HARDWARE_FILE)):
        args.continue_build = True
    # Use the hardware build's latencies; synthesis can remove unexercised testbench logic.
    on_built_hardware = args.sim and args.native and not args.comb
    if args.sim:
        tb_type = "syn_tb" if args.syn_tb else "tb"
        src_file = f"./src/chacha20poly1305_{tb_type}.py"
        kind = "perf" if args.perf else "syn-tb" if args.syn_tb else "sim"
        dir_parts = [kind, "comb" if args.comb else "pipe", design_short]
        if args.native:
            dir_parts.append("native")
        if not on_built_hardware and not args.out_dir:
            sim_name = profile_name("-".join(dir_parts), resolved) + stream_suffix
            out_dir = os.path.join(".", GENERATED_FILES, sim_name)
        options = ["--sim"]
        if args.comb:
            options.append("--comb")
        if not args.native:
            options.extend(["--cocotb", "--ghdl"])
        options.extend(["--run", "all"])  # Testbenches finish themselves.
        if args.wave:
            options.extend(["--wave", os.path.abspath(args.wave)])
        for pattern in args.wave_signals:
            options.extend(["--wave_signals", pattern])
    else:
        src_file = "./src/chacha20poly1305.py"
        options = ["--top", f"chacha20poly1305_{design_name}"]
        if args.enc or args.dec:
            # Standalone cores share helper module names; each core's own
            # prefix lets both netlists go into one SoC (PipelineC#400, #59)
            options.extend(["--module_prefix", f"{design_short}_"])
        if args.verilog:
            options.append("--verilog")
        if args.rebuild:
            options.append("--rebuild")
        # Starting depths: the given files, else this profile's tracked one
        hints = args.latency_hints
        if not hints:
            tracked = os.path.join(here, LATENCY_HINTS_DIR, hardware_name + ".json")
            hints = [tracked] if os.path.exists(tracked) else []
        for hint in hints:
            if hint != "none":
                options.extend(["--latency_hints", os.path.abspath(hint)])
    if args.show_config:
        print(json.dumps(dict(profile=resolved, out_dir=out_dir, syn_cache=args.syn_cache), indent=2))
        return 0
    if on_built_hardware and not os.path.exists(os.path.join(out_dir, BUILT_HARDWARE_FILE)):
        parser.error(f"{out_dir} holds no hardware build that met timing: build it first with "
                     "this profile's flags and no --sim")
    cmd = [pypelinec_bin, src_file, "--out_dir", out_dir] + options
    for define in defines:
        cmd.extend(["-D", define])
    if not (args.sim and args.comb):
        cmd.append("--stop_on_over_capacity")
    if args.jobs is not None:
        cmd.extend(["-j", str(args.jobs)])
    if args.syn_cache != "none":
        cmd.extend(["--syn_cache", args.syn_cache])
    print(f"--> {design_short}: Poly1305 {args.poly1305}, clock target {args.target_mhz} MHz")
    print(f"--> Packet datapath: {args.data_bitwidth} bits; Poly1305 blocks/cycle: {args.data_bitwidth // 128}")
    print(f"--> Poly1305 multiplier: {args.poly1305_mult}")
    print(f"--> Poly1305 initialization/finalization: {args.poly1305_compute}"
          + (f" (initialization/finalization caps {args.poly1305_prologue_cap}/{args.poly1305_epilogue_cap})"
             if args.poly1305_compute == "fsm" else ""))
    print(f"--> Shared resources: {sharing_name(sharing)}")
    if args.decrypt_stream:
        print("--> Decrypt: plaintext before the verdict, the last beat held for it (stream)")
    if on_built_hardware:
        print(f"--> Simulating the hardware built in {out_dir}")
    else:
        prepare_out_dir(parser, args, out_dir)

    print(f"\n--- Running Command ---\n{shlex.join(cmd)}\n")
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as exc:
        print(f"Build failed with exit code {exc.returncode}")
        return exc.returncode
    if not args.sim and design_short == "shared":
        mismatches = direction_latency_mismatches(out_dir)
        if mismatches:
            print("Build rejected: encrypt and decrypt instantiate identical hardware, but the "
                  "build gave them different latencies:\n  " + "\n  ".join(mismatches))
            return 1
    if args.verilog:
        return reexport_verilog_nomap(out_dir, f"chacha20poly1305_{design_name}")
    return 0


def reexport_verilog_nomap(out_dir, top):
    """Convert the top to Verilog again with Yosys "memory -nomap".

    pypelinec --verilog runs Yosys "memory", which maps every FIFO to flops: in
    Vivado the shared SoC core then takes 129k LUT and 302k FF instead of
    53.5k LUT and 46.6k FF (2026-11-24). With -nomap the FIFOs stay memories,
    which synthesis maps to block RAM. Same GHDL/Yosys commands otherwise.
    """
    script = os.path.join(out_dir, top, "convert_to_verilog.sh")
    try:
        with open(script) as f:
            text = f.read()
    except OSError as exc:
        print(f"Verilog re-export failed: {exc}")
        return 1
    nomap = text.replace("; memory;", "; memory -nomap;")
    if "; memory -nomap;" not in nomap:
        print(f"Verilog re-export failed: no Yosys \"memory\" step found in {script}")
        return 1
    if nomap != text:
        with open(script, "w") as f:
            f.write(nomap)
    print(f"--> Converting {top} to Verilog again with Yosys \"memory -nomap\" (FIFOs stay memories)")
    try:
        subprocess.run(["bash", os.path.basename(script)], cwd=os.path.dirname(script), check=True)
    except subprocess.CalledProcessError as exc:
        print(f"Verilog re-export failed with exit code {exc.returncode}")
        return exc.returncode
    print(f"Top level Verilog file: {os.path.join(os.path.dirname(script), top + '.v')}")
    return 0


def direction_latency_mismatches(out_dir):
    """Report unequal or missing encrypt/decrypt AUTO_PIPELINE and AUTO_FSM twins.

    Ignore generated _s<digest> source hashes when pairing direction keys.
    """
    with open(os.path.join(out_dir, BUILT_HARDWARE_FILE)) as f:
        built = json.load(f)
    latencies = dict(built["auto_pipeline_latencies"])
    latencies.update({key: schedule["latency"] for key, schedule in built["auto_fsm_schedules"].items()})
    by_shape = {re.sub(r"_s[0-9a-f]{12}(?=_|$)", "", key): (key, latency)
                for key, latency in latencies.items()}
    direction = re.compile(r"(?<![^_])(encrypt|decrypt)(?![^_])")
    mismatches = []
    for shape, (key, latency) in sorted(by_shape.items()):
        found = direction.findall(shape)
        if len(found) != 1:
            continue
        twin_shape = direction.sub("decrypt" if found[0] == "encrypt" else "encrypt", shape)
        if twin_shape not in by_shape:
            mismatches.append(f"{key}: {latency}; {twin_shape}: not built")
        elif found[0] == "encrypt" and by_shape[twin_shape][1] != latency:
            twin_key, twin_latency = by_shape[twin_shape]
            mismatches.append(f"{key}: {latency}; {twin_key}: {twin_latency}")
    return mismatches


def prepare_out_dir(parser, args, out_dir):
    print(f"--- Preparing output directory: {out_dir} ---")
    os.makedirs(out_dir, exist_ok=True)
    if args.out_dir and not args.continue_build and os.listdir(out_dir):
        parser.error("Custom --out-dir is not empty; choose a fresh directory or use --continue")
    if args.continue_build:
        print("--> --continue active: Keeping output directory.")
    else:
        print("--> Clearing output directory...")
        for filename in os.listdir(out_dir):
            file_path = os.path.join(out_dir, filename)
            if os.path.isfile(file_path) or os.path.islink(file_path):
                os.unlink(file_path)
            elif os.path.isdir(file_path):
                shutil.rmtree(file_path)


if __name__ == "__main__":
    sys.exit(main())
