"""Minimal ELF section header reader.

Only reads what size analysis needs (section names, types and sizes), so it avoids the cost of a
full LIEF parse on every binary in a container image.
"""

import struct

from dataclasses import dataclass

ELF_MAGIC = b"\x7fELF"

_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2

_SHT_NOBITS = 8

_ET_EXEC = 2
_ET_DYN = 3


@dataclass(frozen=True)
class ElfSection:
    name: str
    type: int
    size: int

    @property
    def occupies_file(self) -> bool:
        return self.type != _SHT_NOBITS


@dataclass(frozen=True)
class ElfInfo:
    elf_type: int
    sections: list[ElfSection]

    @property
    def is_executable_or_shared(self) -> bool:
        return self.elf_type in (_ET_EXEC, _ET_DYN)

    @property
    def debug_size(self) -> int:
        return sum(
            s.size
            for s in self.sections
            if s.occupies_file and (s.name.startswith(".debug") or s.name.startswith(".zdebug"))
        )

    @property
    def symtab_size(self) -> int:
        return sum(s.size for s in self.sections if s.occupies_file and s.name in (".symtab", ".strtab"))


def is_elf(data: bytes) -> bool:
    return data[:4] == ELF_MAGIC


def parse_elf_sections(data: bytes) -> ElfInfo | None:
    """Parse section headers from an in-memory ELF file. Returns None if the data is not a sane ELF."""
    if len(data) < 64 or not is_elf(data):
        return None

    elf_class = data[4]
    elf_data = data[5]
    if elf_data == _ELFDATA2LSB:
        endian = "<"
    elif elf_data == _ELFDATA2MSB:
        endian = ">"
    else:
        return None

    try:
        if elf_class == _ELFCLASS64:
            (e_type,) = struct.unpack_from(endian + "H", data, 16)
            (e_shoff,) = struct.unpack_from(endian + "Q", data, 40)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 58)
            sh_format = endian + "IIQQQQIIQQ"
        elif elf_class == _ELFCLASS32:
            (e_type,) = struct.unpack_from(endian + "H", data, 16)
            (e_shoff,) = struct.unpack_from(endian + "I", data, 32)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", data, 46)
            sh_format = endian + "IIIIIIIIII"
        else:
            return None

        if e_shoff == 0 or e_shnum == 0 or e_shentsize < struct.calcsize(sh_format):
            return ElfInfo(elf_type=e_type, sections=[])
        if e_shoff + e_shnum * e_shentsize > len(data) or e_shstrndx >= e_shnum:
            return None

        raw_headers = []
        for i in range(e_shnum):
            fields = struct.unpack_from(sh_format, data, e_shoff + i * e_shentsize)
            # (name, type, flags, addr, offset, size, ...)
            raw_headers.append((fields[0], fields[1], fields[4], fields[5]))

        _, _, strtab_offset, strtab_size = raw_headers[e_shstrndx]
        strtab = data[strtab_offset : strtab_offset + strtab_size]

        sections = []
        for name_offset, sh_type, _, sh_size in raw_headers:
            end = strtab.find(b"\x00", name_offset)
            name = strtab[name_offset:end].decode("ascii", errors="replace") if end >= 0 else ""
            sections.append(ElfSection(name=name, type=sh_type, size=sh_size))
    except struct.error:
        return None

    return ElfInfo(elf_type=e_type, sections=sections)
