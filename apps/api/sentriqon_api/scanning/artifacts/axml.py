"""Minimal reader for Android binary XML (``AndroidManifest.xml`` in an APK).

Compiled manifests are a resource chunk stream, not text. Only the subset needed
to describe the manifest is decoded: the string pool, namespace declarations,
elements and attributes. Everything is bounds-checked; malformed input raises
``ArtifactError`` rather than returning partial truth.

Format reference: AOSP ``frameworks/base/libs/androidfw/ResourceTypes.h``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from sentriqon_api.scanning.artifacts.container import ArtifactError

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

_UTF8_FLAG = 0x100
_NO_INDEX = 0xFFFFFFFF

_TYPE_REFERENCE = 0x01
_TYPE_STRING = 0x03
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_INT_BOOLEAN = 0x12


@dataclass
class AxElement:
    name: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[AxElement] = field(default_factory=list)

    def get(self, *names: str, default: str | None = None) -> str | None:
        for name in names:
            if name in self.attrs:
                return self.attrs[name]
        return default

    def child(self, name: str) -> AxElement | None:
        return next((item for item in self.children if item.name == name), None)

    def all(self, name: str) -> list[AxElement]:
        return [item for item in self.children if item.name == name]


def _need(offset: int, length: int, size: int) -> None:
    if offset < 0 or length < 0 or offset + length > size:
        raise ArtifactError("malformed_manifest", "binary XML chunk is out of bounds")


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[offset + 1], offset + 2
    return first, offset + 1


def parse_string_pool(data: bytes, offset: int, size: int) -> list[str]:
    header_size = struct.unpack_from("<H", data, offset + 2)[0]
    count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    if count > 200_000:
        raise ArtifactError("malformed_manifest", "string pool is implausibly large")
    offsets = struct.unpack_from(f"<{count}I", data, offset + header_size)
    base = offset + strings_start
    strings: list[str] = []
    for relative in offsets:
        cursor = base + relative
        _need(cursor, 1, offset + size)
        if flags & _UTF8_FLAG:
            _utf16_length, cursor = _varint(data, cursor)
            byte_length, cursor = _varint(data, cursor)
            _need(cursor, byte_length, offset + size)
            strings.append(data[cursor : cursor + byte_length].decode("utf-8", "replace"))
        else:
            length = struct.unpack_from("<H", data, cursor)[0]
            cursor += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, cursor)[0]
                cursor += 2
            byte_length = length * 2
            _need(cursor, byte_length, offset + size)
            strings.append(data[cursor : cursor + byte_length].decode("utf-16-le", "replace"))
    return strings


def _attribute_value(data_type: int, value: int, strings: list[str]) -> str:
    if data_type == _TYPE_STRING:
        return strings[value] if 0 <= value < len(strings) else ""
    if data_type == _TYPE_INT_BOOLEAN:
        return "true" if value else "false"
    if data_type == _TYPE_INT_DEC:
        return str(struct.unpack("<i", struct.pack("<I", value))[0])
    if data_type == _TYPE_INT_HEX:
        return f"0x{value:08x}"
    if data_type == _TYPE_REFERENCE:
        return f"@0x{value:08x}"
    return str(value)


def parse_axml(data: bytes) -> AxElement:
    """Decode a binary XML document into a single-rooted element tree."""
    if len(data) < 8:
        raise ArtifactError("malformed_manifest", "manifest is too short")
    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        raise ArtifactError("malformed_manifest", "manifest is not binary XML")
    end = min(file_size or len(data), len(data))

    strings: list[str] = []
    attributes: dict[str, str] = {}
    roots: list[AxElement] = []
    stack: list[AxElement] = []
    offset = header_size
    while offset + 8 <= end:
        chunk_type, chunk_header, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size < 8:
            raise ArtifactError("malformed_manifest", "zero-length chunk")
        _need(offset, chunk_size, end)

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = parse_string_pool(data, offset, chunk_size)
        elif chunk_type == RES_XML_START_NAMESPACE:
            prefix_index, uri_index = struct.unpack_from("<II", data, offset + 16)
            prefix = strings[prefix_index] if prefix_index < len(strings) else ""
            uri = strings[uri_index] if uri_index < len(strings) else ""
            attributes[f"xmlns:{prefix}" if prefix else "xmlns"] = uri
        elif chunk_type == RES_XML_START_ELEMENT:
            line, _comment, _ns, name_index = struct.unpack_from("<IIII", data, offset + 8)
            del line
            (
                attr_start,
                attr_size,
                attr_count,
            ) = struct.unpack_from("<HHH", data, offset + 24)
            element = AxElement(name=strings[name_index] if name_index < len(strings) else "")
            attrs_at = offset + chunk_header + attr_start
            for index in range(attr_count):
                base = attrs_at + index * attr_size
                _need(base, 20, end)
                ns_index, attr_name, raw_value = struct.unpack_from("<III", data, base)
                data_type = data[base + 15]
                value = struct.unpack_from("<I", data, base + 16)[0]
                key = strings[attr_name] if attr_name < len(strings) else ""
                if ns_index != _NO_INDEX and ns_index < len(strings):
                    prefix = _namespace_prefix(attributes, strings[ns_index])
                    if prefix:
                        key = f"{prefix}:{key}"
                if raw_value != _NO_INDEX and raw_value < len(strings):
                    element.attrs[key] = strings[raw_value]
                else:
                    element.attrs[key] = _attribute_value(data_type, value, strings)
            if stack:
                stack[-1].children.append(element)
            else:
                roots.append(element)
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT:
            if not stack:
                raise ArtifactError("malformed_manifest", "unbalanced element end")
            stack.pop()
        elif chunk_type == RES_XML_RESOURCE_MAP:
            continue
        offset += chunk_size

    if not roots:
        raise ArtifactError("malformed_manifest", "manifest declares no root element")
    return roots[0]


def _namespace_prefix(attributes: dict[str, str], uri: str) -> str:
    for key, value in attributes.items():
        if value == uri and key.startswith("xmlns:"):
            return key[len("xmlns:") :]
    return ""
