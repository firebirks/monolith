"""Checks that a Windows program needs no C runtime DLL.

Windows does not include the Visual C++ runtime (VCRUNTIME140.dll and its
kin), so a program that imports it does not start on a machine where no
other program installed it. build.ps1 links the runtime in (crt-static) and
runs this on the result. Prints the DLLs the program imports and exits 1 if
one of them is a C runtime DLL.

Usage: python check_imports.py PROGRAM.exe
"""

import struct
import sys

# Lower-case name prefixes of the DLLs of the Visual C++ runtime and of the
# Universal C runtime.
RUNTIME = ("vcruntime", "msvcp", "msvcr", "concrt", "vccorlib", "ucrtbase", "api-ms-win-crt-")


def imports(data):
    """The names of the DLLs in the import directory of a PE file."""
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe : pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    (sections,) = struct.unpack_from("<H", data, pe + 6)
    (optional_size,) = struct.unpack_from("<H", data, pe + 20)
    optional = pe + 24
    (magic,) = struct.unpack_from("<H", data, optional)
    directories = optional + (112 if magic == 0x20B else 96)
    (import_rva,) = struct.unpack_from("<I", data, directories + 8)
    table = []
    for index in range(sections):
        header = optional + optional_size + 40 * index
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, header + 8
        )
        table.append((virtual_address, max(virtual_size, raw_size), raw_offset))

    def offset(rva):
        for address, size, raw in table:
            if address <= rva < address + size:
                return rva - address + raw
        raise ValueError(f"address {rva:#x} is in no section")

    names = []
    if import_rva == 0:
        return names
    entry = offset(import_rva)
    while True:
        lookup, _, _, name, address = struct.unpack_from("<IIIII", data, entry)
        if not (lookup or name or address):
            return names
        start = offset(name)
        names.append(data[start : data.index(b"\0", start)].decode("ascii"))
        entry += 20


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip().splitlines()[-1])
    with open(sys.argv[1], "rb") as program:
        names = imports(program.read())
    runtime = [name for name in names if name.lower().startswith(RUNTIME)]
    for name in names:
        print(name)
    if runtime:
        print("needs a C runtime DLL: " + ", ".join(runtime), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
