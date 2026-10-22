"""Validate standard DEX structure and digests without rewriting captured bytes.

This checks bounded structures, not full instruction semantics. SDK dexdump and
fixture execution provide independent acceptance evidence.
"""
from __future__ import annotations
import hashlib
import struct
import zlib

MAX_DEX_BYTES = 64 * 1024 * 1024
SUPPORTED_VERSIONS = {b"035", b"037", b"038", b"039", b"040"}


class DexError(ValueError):
    pass


def validate_dex(data: bytes) -> dict:
    identity = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "transformed": False, "instructionSemanticsVerified": False}
    try:
        result = _validate(data)
        return {**identity, **result, "valid": True, "detail": "bounded_structure_and_digests_valid"}
    except (DexError, struct.error) as exc:
        return {**identity, "valid": False, "detail": str(exc)}


def _validate(data: bytes) -> dict:
    size = len(data)
    def require(condition, reason):
        if not condition:
            raise DexError(reason)
    require(112 <= size <= MAX_DEX_BYTES, "capture_size_out_of_bounds")
    require(data[:4] == b"dex\n" and data[7] == 0, "unsupported_magic")
    require(data[4:7] in SUPPORTED_VERSIONS, "unsupported_dex_version")
    def u32(off): return struct.unpack_from("<I", data, off)[0]
    def u16(off): return struct.unpack_from("<H", data, off)[0]
    def span(off, count, width=1, minimum=112, alignment=1):
        require(count >= 0 and width > 0, "invalid_section_count")
        if count == 0:
            require(off == 0, "empty_section_has_nonzero_offset")
            return
        require(minimum <= off <= size and off % alignment == 0 and count <= (size-off)//width,
                "section_out_of_bounds_or_misaligned")
    require(u32(32) == size, "file_size_mismatch")
    require(u32(36) == 112, "unsupported_header_size")
    require(u32(40) == 0x12345678, "unsupported_endian")
    require(hashlib.sha1(data[32:]).digest() == data[12:32], "sha1_mismatch")
    require(zlib.adler32(data[12:]) & 0xffffffff == u32(8), "adler32_mismatch")
    span(u32(48), u32(44))
    sections = [("strings",56,4), ("types",64,4), ("protos",72,12),
                ("fields",80,8), ("methods",88,8), ("classes",96,32)]
    counts={}; ranges=[]
    for name, header, width in sections:
        count, off=u32(header),u32(header+4)
        span(off,count,width,alignment=4)
        counts[name]=count
        if count: ranges.append((off,off+count*width,name))
    require(counts["classes"] > 0, "no_class_definitions")
    ranges.sort()
    require(all(a[1] <= b[0] for a,b in zip(ranges,ranges[1:])), "overlapping_id_sections")
    data_size,data_off=u32(104),u32(108)
    span(data_off,data_size,alignment=4)
    require(data_size > 0 and data_off+data_size == size, "data_section_mismatch")
    require(all(end <= data_off for _,end,_ in ranges), "id_section_overlaps_data")
    map_off=u32(52)
    require(data_off <= map_off <= size-4 and map_off % 4 == 0, "invalid_map_offset")
    map_count=u32(map_off)
    require(1 <= map_count <= (size-map_off-4)//12, "map_count_out_of_bounds")
    map_seen=set();map_rows=[];last=-1
    fixed_widths={0x0000:112,0x0001:4,0x0002:4,0x0003:12,0x0004:8,0x0005:8,0x0006:32,
                  0x0007:4,0x0008:8}
    for n in range(map_count):
        entry=map_off+4+n*12;kind=u16(entry);unused=u16(entry+2);count=u32(entry+4);off=u32(entry+8)
        require(unused==0 and count>0 and kind not in map_seen and off>last and off<size, "invalid_map_entry")
        map_seen.add(kind);last=off;map_rows.append((kind,count,off))
        if kind in fixed_widths:
            require(count <= (size-off)//fixed_widths[kind], "map_fixed_section_out_of_bounds")
    require((0,1,0) in map_rows and (0x1000,1,map_off) in map_rows, "missing_header_or_map_entry")
    for idx,(_,header,_) in enumerate(sections,1):
        count,off=u32(header),u32(header+4)
        require((idx,count,off) in map_rows if count else idx not in map_seen, "map_header_disagreement")
    def uleb(off):
        value=0
        for shift in range(0,35,7):
            require(data_off <= off < size, "uleb_out_of_bounds")
            b=data[off];off+=1
            require(shift!=28 or b<16, "uleb_overflow")
            value |= (b & 127)<<shift
            if not b&128:return value,off
        raise DexError("unterminated_uleb")
    string_off=u32(60); strings=[]
    for n in range(counts["strings"]):
        off=u32(string_off+n*4);_,start=uleb(off)
        end=data.find(b"\0",start)
        require(end>=start, "unterminated_string")
        strings.append(data[start:end])
    type_off=u32(68); types=[]
    for n in range(counts["types"]):
        index=u32(type_off+n*4);require(index<counts["strings"], "type_string_index_out_of_bounds")
        types.append(strings[index])
    def type_list(off):
        if not off:return
        require(data_off<=off<=size-4 and off%4==0, "invalid_type_list_offset")
        count=u32(off);require(count <= (size-off-4)//2, "type_list_out_of_bounds")
        for i in range(count):require(u16(off+4+i*2)<counts["types"], "type_list_index_out_of_bounds")
    proto_off=u32(76)
    for n in range(counts["protos"]):
        off=proto_off+n*12
        require(u32(off)<counts["strings"] and u32(off+4)<counts["types"], "proto_index_out_of_bounds")
        type_list(u32(off+8))
    for name,header,_ in sections[3:5]:
        off=u32(header+4)
        for n in range(counts[name]):
            entry=off+n*8
            require(u16(entry)<counts["types"] and u16(entry+2)<counts["types" if name=="fields" else "protos"]
                    and u32(entry+4)<counts["strings"], "member_index_out_of_bounds")
    def code_item(off):
        require(data_off<=off<=size-16 and off%4==0, "invalid_code_item_offset")
        insns=u32(off+12);require(insns <= (size-off-16)//2, "instructions_out_of_bounds")
        debug=u32(off+8);require(debug==0 or data_off<=debug<size, "debug_info_out_of_bounds")
        tries=u16(off+6)
        if tries:
            start=off+16+insns*2+(2 if insns%2 else 0)
            require(tries <= (size-start)//8, "try_items_out_of_bounds")
            for n in range(tries):
                row=start+n*8;begin=u32(row);count=u16(row+4)
                require(begin<=insns and count<=insns-begin, "try_range_out_of_bounds")
    def class_data(off):
        if not off:return
        quantities=[]
        for _ in range(4):n,off=uleb(off);quantities.append(n)
        for group,total in enumerate(quantities):
            limit=counts["fields" if group<2 else "methods"]
            require(total<=limit, "class_member_count_out_of_bounds")
            index=0
            for i in range(total):
                delta,off=uleb(off);index+=delta
                require(index<limit and (i==0 or delta>0), "class_member_delta_out_of_bounds")
                _,off=uleb(off)
                if group>=2:
                    code,off=uleb(off)
                    if code:code_item(code)
    class_off=u32(100); descriptors=[]
    for n in range(counts["classes"]):
        off=class_off+n*32;klass=u32(off);superclass=u32(off+8);source=u32(off+16)
        require(klass<counts["types"] and (superclass==0xffffffff or superclass<counts["types"])
                and (source==0xffffffff or source<counts["strings"]), "class_index_out_of_bounds")
        type_list(u32(off+12))
        for member in (20,24,28):
            ptr=u32(off+member);require(ptr==0 or data_off<=ptr<size, "class_data_offset_out_of_bounds")
        class_data(u32(off+24))
        descriptors.append(types[klass].decode("ascii", "backslashreplace"))
    return {"version":data[4:7].decode(), "classCount":counts["classes"], "methodCount":counts["methods"],
            "classDescriptors":descriptors, "sha1Matches":True,"adler32Matches":True,
            "structureScope":"header_map_ids_class_data_code_bounds"}
