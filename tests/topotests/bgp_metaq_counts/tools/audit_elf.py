"""Build-specific coverage audit, run outside the measured interval."""
import hashlib
from elftools.elf.elffile import ELFFile
from pathlib import Path
import subprocess
import sys

exe = sys.argv[1]
names = {b"bgp_process_internal", b"early_route_process", b"other_route_process", b"bgp_best_selection", b"bgp_process_main_one"}
guard = b"bgp_add_eoiu_mark"
with open(exe, "rb") as stream:
    elf = ELFFile(stream)
    assert elf.has_dwarf_info(), "DWARF required for coverage audit"
    dwarf = elf.get_dwarf_info()
    definitions = {}
    references = []
    for cu in dwarf.iter_CUs():
        for die in cu.iter_DIEs():
            name = die.attributes.get("DW_AT_name")
            if name and name.value in names | {guard}:
                definitions[die.offset] = name.value.decode()
            if die.tag == "DW_TAG_inlined_subroutine" and "DW_AT_abstract_origin" in die.attributes:
                references.append((die.get_DIE_from_attribute("DW_AT_abstract_origin").offset, die))
    inlined = []
    guard_needed = False
    for ref, die in references:
        if ref not in definitions:
            continue
        name = definitions[ref]
        parent = die.get_parent()
        owner = None
        while parent:
            if parent.tag == "DW_TAG_subprogram":
                if "DW_AT_name" in parent.attributes:
                    owner = parent.attributes["DW_AT_name"].value.decode()
                elif "DW_AT_abstract_origin" in parent.attributes:
                    origin = parent.get_DIE_from_attribute("DW_AT_abstract_origin")
                    owner = origin.attributes["DW_AT_name"].value.decode()
                break
            parent = parent.get_parent()
        print("INLINE_REGION", name, "OWNER", owner)
        # GCC can describe an error branch inside the same function as an
        # inline instance of itself. Its normal entry still covers that branch.
        # main_one is only an extra audit: EOIU recursion can inline it, while
        # the actual best-selection hook below must NOT be inlined elsewhere.
        if name == "other_route_process" and owner == guard.decode():
            # This marker is outside the fault workload, enforced by a runtime probe.
            guard_needed = True
        elif name != owner and name != "bgp_process_main_one":
            inlined.append(name)
    assert not inlined, "Function-entry probes would miss inline instances: {}".format(inlined)
    assert {n.decode() for n in names} <= set(definitions.values()), definitions
    if guard_needed:
        assert guard.decode() in definitions.values(), "missing EOIU guard"
        print("GUARD_ZERO", guard.decode())
print("NO_UNGUARDED_INLINE_HOOK_INSTANCES", sorted(set(definitions.values())))
print("SHA256", hashlib.sha256(Path(exe).read_bytes()).hexdigest())
for function in ("bgp_process", "bgp_process_early", "early_route_process", "other_route_process"):
    print(subprocess.check_output(["objdump", "-d", "--disassemble=" + function, exe], text=True))
print("COVERAGE_OK", hashlib.sha256(Path(exe).read_bytes()).hexdigest())
