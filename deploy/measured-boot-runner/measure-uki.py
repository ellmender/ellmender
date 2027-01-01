#!/usr/bin/env python3
"""Computes what the TPM of a VM measures when its firmware boots a unified kernel image.

Prints PCR 4, 12 and 13 as JSON. PCR 4 is the kernel image. PCR 12 and 13 stay zero unless somebody adds command line
options, credentials or system extensions on the EFI partition.

PCR 4 depends on Secure Boot. Without it, the firmware also measures the kernel that systemd-stub starts from inside the image. With
it, systemd-stub bypasses the firmware's check of that kernel, and with it the measurement; that of the image covers the kernel.
"""
import argparse
import hashlib
import json

import pefile


def authenticode(data, bank):
    """The hash that UEFI firmware measures: all but the checksum and the signature."""
    pe = pefile.PE(data=data, fast_load=True)
    header = pe.OPTIONAL_HEADER
    checksum = header.get_file_offset() + 64
    security = header.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    entry = security.get_file_offset()
    h = hashlib.new(bank)
    h.update(data[:checksum])
    h.update(data[checksum + 4:entry])
    h.update(data[entry + 8:header.SizeOfHeaders])
    end = header.SizeOfHeaders
    for s in sorted(pe.sections, key=lambda s: s.PointerToRawData):
        if s.SizeOfRawData:
            h.update(data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
            end += s.SizeOfRawData
    h.update(data[end:len(data) - security.Size])
    return h.digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--bank", choices=["sha256", "sha384"], required=True)
    parser.add_argument("--secure-boot", action="store_true")
    args = parser.parse_args()
    with open(args.image, "rb") as f:
        data = f.read()

    size = hashlib.new(args.bank).digest_size
    pcr4 = bytes(size)
    events = [
        hashlib.new(args.bank, b"Calling EFI Application from Boot Option").digest(),
        hashlib.new(args.bank, bytes(4)).digest(),  # the separator
        authenticode(data, args.bank),
    ]
    if not args.secure_boot:
        linux = next(s for s in pefile.PE(data=data, fast_load=True).sections if s.Name.rstrip(b"\0") == b".linux")
        events.append(authenticode(data[linux.PointerToRawData:][:linux.Misc_VirtualSize], args.bank))
    for event in events:
        pcr4 = hashlib.new(args.bank, pcr4 + event).digest()
    print(json.dumps({"4": pcr4.hex(), "12": "0" * 2 * size, "13": "0" * 2 * size}))


if __name__ == "__main__":
    main()
