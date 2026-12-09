from typing import Final

from pydantic import BaseModel

SEQUENCE: Final[bytes] = b"\x30"
SET: Final[bytes] = b"\x31"
INTEGER: Final[bytes] = b"\x02"
OCTET_STRING: Final[bytes] = b"\x04"
# Reason: the first tag byte's b5..b1 all set means the tag number continues in the next bytes (X.690 8.1.2.4)
HIGH_TAG_NUMBER: Final[int] = 0x1F


class DerElement(BaseModel):
    """One DER TLV: its tag bytes, its value, and the whole encoding."""

    tag: bytes
    value: bytes
    encoded: bytes


def tlv(tag: bytes, value: bytes) -> bytes:
    """DER tag-length-value, definite length in the shortest form."""
    length = len(value)
    if length < 0x80:
        return tag + bytes([length]) + value
    size = (length.bit_length() + 7) // 8
    return tag + bytes([0x80 | size]) + length.to_bytes(size, "big") + value


def sequence(*items: bytes) -> bytes:
    """DER SEQUENCE of already encoded items."""
    return tlv(SEQUENCE, b"".join(items))


def set_of(*items: bytes) -> bytes:
    """DER SET OF already encoded items, in the given order."""
    return tlv(SET, b"".join(items))


def integer(value: int) -> bytes:
    """DER INTEGER, minimal two's complement."""
    return tlv(
        INTEGER, value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True)
    )


def octet_string(value: bytes) -> bytes:
    """DER OCTET STRING."""
    return tlv(OCTET_STRING, value)


def explicit(number: int, inner: bytes) -> bytes:
    """[number] EXPLICIT: context-specific constructed, high-tag-number form from 31 up."""
    if number < HIGH_TAG_NUMBER:
        return tlv(bytes([0xA0 | number]), inner)
    digits = []
    while number:
        digits.insert(0, number & 0x7F)
        number >>= 7
    # Reason: base-128 digits, b8 set on every digit but the last
    tag = bytes([0xA0 | HIGH_TAG_NUMBER]) + bytes(
        [d | 0x80 for d in digits[:-1]] + digits[-1:]
    )
    return tlv(tag, inner)


def read_element(encoded: bytes, offset: int = 0) -> DerElement:
    """The DER element starting at offset."""
    position = offset + 1
    if encoded[offset] & HIGH_TAG_NUMBER == HIGH_TAG_NUMBER:
        while encoded[position] & 0x80:
            position += 1
        position += 1
    tag = encoded[offset:position]
    length = encoded[position]
    position += 1
    if length & 0x80:
        size = length & 0x7F
        length = int.from_bytes(encoded[position : position + size], "big")
        position += size
    end = position + length
    if end > len(encoded):
        raise ValueError("DER element runs past the end of its data")
    return DerElement(tag=tag, value=encoded[position:end], encoded=encoded[offset:end])


def read_children(encoded: bytes) -> list[DerElement]:
    """Elements inside a constructed DER element such as a SEQUENCE."""
    value = read_element(encoded).value
    children = []
    offset = 0
    while offset < len(value):
        child = read_element(value, offset)
        children.append(child)
        offset += len(child.encoded)
    return children
