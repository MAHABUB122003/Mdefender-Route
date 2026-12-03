"""Compact, Zero-Dependency In-Memory Bloom Filter for MDefender Route.

Uses Kirsch-Mitzenmacher double hashing via standard library blake2b for
sub-microsecond O(1) membership queries with zero native dependencies.
Memory footprint for 5,000,000 threat domains is under 10 MB.
"""

from __future__ import annotations

import hashlib
import os
import struct


class BloomFilter:
    HEADER_FMT = "<4sIIII"  # MAGIC, num_bits, num_bytes, num_hashes, count
    MAGIC = b"MDBF"

    def __init__(self, num_bits: int = 80_000_000, num_hashes: int = 8) -> None:
        self.num_bits = num_bits
        self.num_bytes = (num_bits + 7) // 8
        self.num_hashes = num_hashes
        self.bitarray = bytearray(self.num_bytes)
        self.count = 0

    def add(self, item: str | bytes) -> None:
        if isinstance(item, str):
            item = item.encode("utf-8")
        digest = hashlib.blake2b(item, digest_size=16).digest()
        h1 = int.from_bytes(digest[:8], "little")
        h2 = int.from_bytes(digest[8:], "little")

        num_bits = self.num_bits
        for i in range(self.num_hashes):
            bit_index = (h1 + i * h2) % num_bits
            self.bitarray[bit_index >> 3] |= 1 << (bit_index & 7)
        self.count += 1

    def __contains__(self, item: str | bytes) -> bool:
        if isinstance(item, str):
            item = item.encode("utf-8")
        digest = hashlib.blake2b(item, digest_size=16).digest()
        h1 = int.from_bytes(digest[:8], "little")
        h2 = int.from_bytes(digest[8:], "little")

        num_bits = self.num_bits
        bitarray = self.bitarray
        for i in range(self.num_hashes):
            bit_index = (h1 + i * h2) % num_bits
            if not (bitarray[bit_index >> 3] & (1 << (bit_index & 7))):
                return False
        return True

    def save(self, filepath: str) -> None:
        header = struct.pack(
            self.HEADER_FMT,
            self.MAGIC,
            self.num_bits,
            self.num_bytes,
            self.num_hashes,
            self.count,
        )
        tmp_path = f"{filepath}.tmp"
        with open(tmp_path, "wb") as f:
            f.write(header)
            f.write(self.bitarray)
        if os.path.exists(filepath):
            os.replace(tmp_path, filepath)
        else:
            os.rename(tmp_path, filepath)

    @classmethod
    def load(cls, filepath: str) -> "BloomFilter":
        with open(filepath, "rb") as f:
            header_size = struct.calcsize(cls.HEADER_FMT)
            header = f.read(header_size)
            magic, num_bits, num_bytes, num_hashes, count = struct.unpack(
                cls.HEADER_FMT, header
            )
            if magic != cls.MAGIC:
                raise ValueError(f"Invalid BloomFilter magic: {magic}")
            instance = cls.__new__(cls)
            instance.num_bits = num_bits
            instance.num_bytes = num_bytes
            instance.num_hashes = num_hashes
            instance.count = count
            instance.bitarray = bytearray(f.read(num_bytes))
            return instance

