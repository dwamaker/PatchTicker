"""The plain bytes of a body that travelled compressed.

Every request says it takes gzip; what is stored, converted and read for the next page is always the plain body, so
the Processor never has to unpack anything. The size cap holds for what a body unpacks to."""

import zlib

GZIP = ("gzip", "x-gzip")


def plain(body, headers, cap):
    packed = any(name.lower() == "content-encoding" and value.strip().lower() in GZIP for name, value in headers or ())
    if not packed:
        return body
    pieces, size, rest = [], 0, body
    while rest:  # a gzip body may be several members one after another
        member = zlib.decompressobj(wbits=31)
        try:
            piece = member.decompress(rest, cap + 1 - size)
        except zlib.error as error:
            raise ValueError(f"the body is not the gzip its header says ({error})") from None
        pieces.append(piece)
        size += len(piece)
        if size > cap:  # a failure, like a body over the cap as it travels
            raise ValueError(f"the answer unpacks to more than size_cap_bytes ({cap})")
        if not member.eof:  # the host closed early: half a body is not the answer
            raise ValueError("the gzip body ends before its end")
        rest = member.unused_data
    return b"".join(pieces)
