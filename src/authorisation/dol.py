"""Data Object Lists (EMV Book 3, 5.4): which terminal data a card command carried, and where."""


def dol_values(dol: str, data: str) -> dict[str, str]:
    """
    Split a DOL's Related Data into its data objects.

    Args:
        dol: the DOL value as hex, tag-length entries back to back
        data: the DOL Related Data as hex, exactly as sent to the card

    Returns:
        Uppercase hex value keyed by uppercase hex tag, in DOL order

    Raises:
        ValueError: the data's length isn't the sum of the DOL's lengths
    """
    entries = bytes.fromhex(dol)
    values = bytes.fromhex(data)
    result: dict[str, str] = {}
    i = offset = 0
    while i < len(entries):
        start = i
        # Reason: a first byte of xxx11111 means more tag bytes follow, each but the last with bit 8 set
        if entries[i] & 0x1F == 0x1F:
            i += 1
            while entries[i] & 0x80:
                i += 1
        i += 1
        tag = entries[start:i].hex().upper()
        length = entries[i]
        i += 1
        result[tag] = values[offset : offset + length].hex().upper()
        offset += length
    if offset != len(values):
        raise ValueError(
            f"DOL Related Data length {len(values)} isn't the DOL's {offset}"
        )
    return result
