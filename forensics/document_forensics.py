"""Read-only text, metadata, revision, and structure checks for documents."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO
import re
from pathlib import PurePosixPath
import unicodedata
from typing import Any
from zipfile import BadZipFile, ZipFile
from xml.etree import ElementTree

from pypdf import PdfReader
from pypdf.errors import FileNotDecryptedError, PdfReadError
from pypdf.generic import IndirectObject, StreamObject

from forensics.forensic_report import (
    ForensicAnalysisError,
    ForensicReport,
    ForensicResourceLimitError,
    UnsupportedForensicFormatError,
)
from forensics.metadata_analysis import MetadataReport, analyze_metadata_file

MAX_DOCUMENT_FILE_BYTES = 50 * 1024 * 1024
MAX_DOCUMENT_TEXT_CHARS = 2_000_000
MAX_TEXT_PREVIEW_CHARS = 20_000
MAX_PDF_PAGES = 1000
MAX_PDF_OBJECTS = 2000
MAX_DOCX_ENTRIES = 2000
MAX_DOCX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_DOCX_XML_PART_BYTES = 5 * 1024 * 1024
MAX_DOCX_TOTAL_XML_BYTES = 20 * 1024 * 1024
MAX_DOCX_XML_PARTS = 100
MAX_EMBEDDED_OBJECTS = 100
_WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_WORD_TEXT_TAGS = {f"{_WORD_NS}t", f"{_WORD_NS}delText"}
_WORD_REVISION_TAGS = (
    f"{_WORD_NS}ins",
    f"{_WORD_NS}del",
    f"{_WORD_NS}moveFrom",
    f"{_WORD_NS}moveTo",
)
_ZERO_WIDTH_NAMES = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE",
    "\u00ad": "SOFT HYPHEN",
}
_CONFUSABLES = {
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ј": "j",
    "ӏ": "l",
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Υ": "Y",
    "Χ": "X",
    "ο": "o",
    "ρ": "p",
    "ν": "v",
}
_LONG_SPACE_RUN = re.compile(r"[ \t]{8,}")


@dataclass(frozen=True)
class DocumentForensicsResult:
    """Structured document findings and the shared JSON report."""

    report: ForensicReport


def _text_analysis(text: str) -> tuple[dict[str, Any], list[str]]:
    zero_width_counts: dict[str, int] = {}
    control_characters: list[dict[str, str | int]] = []
    control_character_count = 0
    confusables: dict[str, dict[str, Any]] = {}
    unusual_spaces: dict[str, int] = {}

    for character in text:
        if character in _ZERO_WIDTH_NAMES:
            label = _ZERO_WIDTH_NAMES[character]
            zero_width_counts[label] = zero_width_counts.get(label, 0) + 1
        category = unicodedata.category(character)
        if category == "Cc" and character not in "\t\n\r\f":
            control_character_count += 1
            if len(control_characters) < 100:
                control_characters.append(
                    {
                        "codepoint": f"U+{ord(character):04X}",
                        "name": unicodedata.name(character, "UNNAMED CONTROL"),
                        "count": 1,
                    }
                )
        if character.isspace() and character not in " \t\n\r\f\v":
            label = f"U+{ord(character):04X} {unicodedata.name(character, 'UNNAMED SPACE')}"
            unusual_spaces[label] = unusual_spaces.get(label, 0) + 1
        if character in _CONFUSABLES:
            entry = confusables.setdefault(
                character,
                {
                    "character": character,
                    "codepoint": f"U+{ord(character):04X}",
                    "unicode_name": unicodedata.name(character, "UNKNOWN"),
                    "latin_lookalike": _CONFUSABLES[character],
                    "count": 0,
                },
            )
            entry["count"] += 1

    long_space_runs = len(_LONG_SPACE_RUN.findall(text))
    observations: list[str] = []
    if zero_width_counts:
        observations.append(
            "Zero-width or default-ignorable characters were found. They can "
            "be used for formatting or steganography; inspect their context."
        )
    if control_characters:
        observations.append(
            f"{control_character_count} non-whitespace control-character "
            "occurrence(s) were found in extracted text."
        )
    if confusables:
        observations.append(
            "Characters with common Greek/Cyrillic Latin lookalikes were found. "
            "This is not proof of spoofing; review script and language context."
        )
    if unusual_spaces:
        observations.append(
            "Non-standard Unicode whitespace was found; it may be intentional "
            "typography or formatting."
        )
    if long_space_runs:
        observations.append(
            f"{long_space_runs} run(s) of at least eight ordinary spaces or "
            "tabs were found."
        )

    return (
        {
            "character_count": len(text),
            "zero_width_character_counts": zero_width_counts,
            "control_character_occurrences": control_characters[:100],
            "control_character_occurrence_count": len(control_characters),
            "confusable_character_counts": list(confusables.values())[:100],
            "unusual_whitespace_counts": unusual_spaces,
            "long_space_run_count": long_space_runs,
            "extracted_text_preview": text[:MAX_TEXT_PREVIEW_CHARS],
            "text_preview_truncated": len(text) > MAX_TEXT_PREVIEW_CHARS,
        },
        observations,
    )


def _decode_txt(data: bytes, metadata: dict[str, str]) -> tuple[str, str]:
    encoding_label = metadata.get("Encoding", "Not Available")
    encodings = {
        "UTF-8": "utf-8",
        "UTF-8 with BOM": "utf-8-sig",
        "UTF-16": "utf-16",
        "UTF-32": "utf-32",
        "Windows-1252 (heuristic)": "cp1252",
    }
    encoding = encodings.get(encoding_label)
    if encoding is None:
        candidates = (
            ("utf-8-sig", "UTF-8"),
            ("utf-16", "UTF-16"),
            ("utf-32", "UTF-32"),
            ("cp1252", "Windows-1252 (heuristic)"),
            ("latin-1", "ISO-8859-1 (fallback)"),
        )
    else:
        candidates = ((encoding, encoding_label),)

    for candidate, label in candidates:
        try:
            return data.decode(candidate), label
        except UnicodeDecodeError:
            continue
    raise ForensicAnalysisError("The TXT file could not be decoded as text.")


def _docx_text_and_structure(
    data: bytes,
) -> tuple[str, dict[str, Any], list[str]]:
    observations: list[str] = []
    try:
        with ZipFile(BytesIO(data)) as package:
            infos = package.infolist()
            if len(infos) > MAX_DOCX_ENTRIES:
                raise ForensicResourceLimitError(
                    "DOCX analysis is limited to 2,000 package entries."
                )
            if sum(info.file_size for info in infos) > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise ForensicResourceLimitError(
                    "DOCX uncompressed content exceeds the 100 MiB analysis limit."
                )
            by_name = {info.filename: info for info in infos}
            names = set(by_name)
            if "[Content_Types].xml" not in names or "word/document.xml" not in names:
                raise ForensicAnalysisError(
                    "The ZIP package is missing required DOCX structure."
                )

            duplicate_names = len(infos) - len(names)
            if duplicate_names:
                observations.append(
                    f"The DOCX package contains {duplicate_names} duplicate "
                    "entry name(s); package consumers may interpret these differently."
                )

            embedded_infos = [
                info for info in infos if info.filename.startswith("word/embeddings/")
            ][:MAX_EMBEDDED_OBJECTS]
            embedded_objects = [
                {
                    "name": info.filename[:512],
                    "format": PurePosixPath(info.filename).suffix.lstrip(".").upper()
                    or "Unknown",
                    "size_bytes": info.file_size,
                }
                for info in embedded_infos
            ]

            relevant_parts = [
                name
                for name in sorted(names)
                if name == "word/document.xml"
                or name == "word/comments.xml"
                or re.fullmatch(
                    r"word/(?:header|footer)\d+\.xml|word/(?:footnotes|endnotes)\.xml",
                    name,
                )
            ][:MAX_DOCX_XML_PARTS]
            extracted_text_parts: list[str] = []
            revision_counts = {tag.rsplit("}", 1)[-1]: 0 for tag in _WORD_REVISION_TAGS}
            hidden_run_count = 0
            comment_texts: list[dict[str, str]] = []
            parsed_parts = 0
            parsed_xml_bytes = 0

            for name in relevant_parts:
                info = by_name[name]
                if (
                    info.file_size > MAX_DOCX_XML_PART_BYTES
                    or parsed_xml_bytes + info.file_size > MAX_DOCX_TOTAL_XML_BYTES
                ):
                    observations.append(
                        f"DOCX XML part {name} was skipped because an XML "
                        "analysis resource limit was reached."
                    )
                    continue
                try:
                    part_data = package.read(info)
                    parsed_xml_bytes += len(part_data)
                    root = ElementTree.fromstring(part_data)
                except (ElementTree.ParseError, BadZipFile, OSError, RuntimeError) as error:
                    raise ForensicAnalysisError(
                        f"DOCX XML part {name} is malformed or unreadable."
                    ) from error
                parsed_parts += 1

                if name == "word/document.xml":
                    for tag in _WORD_REVISION_TAGS:
                        revision_counts[tag.rsplit("}", 1)[-1]] = sum(
                            1 for _ in root.iter(tag)
                        )
                    hidden_run_count = sum(
                        1
                        for tag in (
                            f"{_WORD_NS}vanish",
                            f"{_WORD_NS}webHidden",
                        )
                        for _ in root.iter(tag)
                    )
                if name == "word/comments.xml":
                    for comment in root.findall(f"{_WORD_NS}comment"):
                        text_value = "".join(
                            node.text or ""
                            for node in comment.iter()
                            if node.tag in _WORD_TEXT_TAGS
                        )
                        comment_texts.append(
                            {
                                "id": comment.attrib.get(f"{_WORD_NS}id", "Not Available"),
                                "author": comment.attrib.get(
                                    f"{_WORD_NS}author", "Not Available"
                                ),
                                "text": text_value[:2000],
                            }
                        )
                        extracted_text_parts.append(text_value)

                if name != "word/comments.xml":
                    extracted_text_parts.append(
                        "".join(
                            node.text or ""
                            for node in root.iter()
                            if node.tag in _WORD_TEXT_TAGS
                        )
                    )

            external_relationship_count = 0
            relationship_parts = [
                name
                for name in sorted(names)
                if name.endswith(".rels") and name.startswith("word/")
            ][:MAX_DOCX_XML_PARTS]
            relationship_parts_parsed = 0
            for name in relationship_parts:
                info = by_name[name]
                if (
                    info.file_size > MAX_DOCX_XML_PART_BYTES
                    or parsed_xml_bytes + info.file_size > MAX_DOCX_TOTAL_XML_BYTES
                ):
                    continue
                try:
                    part_data = package.read(info)
                    parsed_xml_bytes += len(part_data)
                    root = ElementTree.fromstring(part_data)
                except (ElementTree.ParseError, BadZipFile, OSError, RuntimeError):
                    observations.append(
                        f"DOCX relationship file {name} could not be parsed."
                    )
                    continue
                relationship_parts_parsed += 1
                external_relationship_count += sum(
                    1
                    for relationship in root
                    if relationship.attrib.get("TargetMode") == "External"
                )

            doc_text = "\n".join(extracted_text_parts)
            if len(doc_text) > MAX_DOCUMENT_TEXT_CHARS:
                doc_text = doc_text[:MAX_DOCUMENT_TEXT_CHARS]
                observations.append(
                    "DOCX text analysis was truncated at the 2 million character limit."
                )
            structure = {
                "package_entry_count": len(infos),
                "xml_parts_parsed": parsed_parts,
                "relationship_parts_parsed": relationship_parts_parsed,
                "xml_bytes_parsed": parsed_xml_bytes,
                "duplicate_entry_name_count": duplicate_names,
                "embedded_objects": embedded_objects,
                "embedded_object_count": sum(
                    info.filename.startswith("word/embeddings/") for info in infos
                ),
                "external_relationship_count": external_relationship_count,
                "tracked_change_counts": revision_counts,
                "hidden_run_marker_count": hidden_run_count,
                "comments": comment_texts[:100],
                "comment_count": len(comment_texts),
                "macro_project_present": "word/vbaProject.bin" in names,
            }
    except ForensicAnalysisError:
        raise
    except (BadZipFile, OSError, RuntimeError) as error:
        raise ForensicAnalysisError(
            "The DOCX package is corrupted or could not be read."
        ) from error

    if structure["embedded_object_count"]:
        observations.append(
            f"The DOCX contains {structure['embedded_object_count']} embedded "
            "object(s). Names and sizes are listed; payloads were not extracted."
        )
    if structure["comment_count"]:
        observations.append(
            f"The DOCX contains {structure['comment_count']} comment(s)."
        )
    if any(revision_counts.values()):
        observations.append(
            "Tracked insertions, deletions, or moves are present in DOCX XML."
        )
    if hidden_run_count:
        observations.append(
            f"{hidden_run_count} DOCX run(s) have hidden-text formatting markers."
        )
    if structure["external_relationship_count"]:
        observations.append(
            f"The DOCX contains {structure['external_relationship_count']} "
            "external relationship(s); destinations were not opened."
        )
    if structure["macro_project_present"]:
        observations.append(
            "A VBA project part is present in the DOCX package; it was not "
            "executed or inspected."
        )
    return doc_text, structure, observations


def _deref(value: Any) -> Any:
    get_object = getattr(value, "get_object", None)
    return get_object() if callable(get_object) else value


def _pdf_name_tree(
    root: Any, tree_name: str, *, capture_attachments: bool
) -> list[dict[str, Any]]:
    names = _deref(root.get("/Names")) if hasattr(root, "get") else None
    tree = _deref(names.get(tree_name)) if hasattr(names, "get") else None
    stack = [tree] if tree is not None else []
    visited: set[int] = set()
    entries: list[dict[str, Any]] = []

    while stack and len(visited) < MAX_PDF_OBJECTS and len(entries) < MAX_EMBEDDED_OBJECTS:
        node = _deref(stack.pop())
        if not hasattr(node, "get") or id(node) in visited:
            continue
        visited.add(id(node))
        pairs = node.get("/Names", [])
        if isinstance(pairs, (list, tuple)):
            for index in range(0, len(pairs) - 1, 2):
                name = str(pairs[index])[:512]
                value = _deref(pairs[index + 1])
                if not capture_attachments:
                    entries.append({"name": name})
                    continue
                file_spec = value
                embedded = _deref(file_spec.get("/EF")) if hasattr(file_spec, "get") else None
                stream = None
                if hasattr(embedded, "get"):
                    stream = _deref(
                        embedded.get("/UF") or embedded.get("/F")
                    )
                params = _deref(stream.get("/Params")) if hasattr(stream, "get") else None
                declared_size = params.get("/Size") if hasattr(params, "get") else None
                subtype = stream.get("/Subtype") if hasattr(stream, "get") else None
                entries.append(
                    {
                        "name": str(
                            file_spec.get("/UF")
                            or file_spec.get("/F")
                            or name
                        )[:512]
                        if hasattr(file_spec, "get")
                        else name,
                        "format": (
                            str(subtype).lstrip("/")
                            if subtype
                            else PurePosixPath(name).suffix.lstrip(".").upper()
                            or "Unknown"
                        ),
                        "size_bytes": (
                            int(declared_size)
                            if isinstance(declared_size, int)
                            else None
                        ),
                    }
                )
                if len(entries) >= MAX_EMBEDDED_OBJECTS:
                    break
        kids = node.get("/Kids", [])
        if isinstance(kids, (list, tuple)):
            stack.extend(kids[:MAX_EMBEDDED_OBJECTS])

    return entries


def _has_javascript_action(action: Any, limit: int = 100) -> int:
    stack = [action]
    visited: set[int] = set()
    found = 0
    while stack and len(visited) < limit:
        item = _deref(stack.pop())
        if not hasattr(item, "get") or id(item) in visited:
            continue
        visited.add(id(item))
        if str(item.get("/S", "")) == "/JavaScript":
            found += 1
        next_actions = item.get("/Next")
        if isinstance(next_actions, (list, tuple)):
            stack.extend(next_actions[:limit])
        elif next_actions is not None:
            stack.append(next_actions)
        for key in ("/O", "/C", "/E", "/X", "/D", "/U", "/Fo", "/Bl"):
            nested_action = item.get(key)
            if nested_action is not None:
                stack.append(nested_action)
    return found


def _pdf_structure(reader: PdfReader) -> tuple[dict[str, Any], list[str]]:
    root = reader.trailer.get("/Root")
    attachment_entries = _pdf_name_tree(
        root, "/EmbeddedFiles", capture_attachments=True
    )
    javascript_entries = _pdf_name_tree(
        root, "/JavaScript", capture_attachments=False
    )
    javascript_action_count = 0
    if hasattr(root, "get"):
        javascript_action_count += _has_javascript_action(root.get("/OpenAction"))
        javascript_action_count += _has_javascript_action(root.get("/AA"))

    page_count = min(len(reader.pages), MAX_PDF_PAGES)
    for page_index in range(page_count):
        page = reader.pages[page_index]
        javascript_action_count += _has_javascript_action(page.get("/AA"))
        annotations = page.get("/Annots", [])
        if isinstance(annotations, (list, tuple)):
            for annotation in annotations[:MAX_PDF_OBJECTS]:
                annotation_object = _deref(annotation)
                if hasattr(annotation_object, "get"):
                    javascript_action_count += _has_javascript_action(
                        annotation_object.get("/A")
                    )
                    javascript_action_count += _has_javascript_action(
                        annotation_object.get("/AA")
                    )

    xref_sections = getattr(reader, "xref", {})
    object_references: list[IndirectObject] = []
    if isinstance(xref_sections, dict):
        for generation, objects in xref_sections.items():
            if isinstance(objects, dict):
                object_references.extend(
                    IndirectObject(object_id, generation, reader)
                    for object_id in objects
                )
            if len(object_references) >= MAX_PDF_OBJECTS:
                break
    object_references = object_references[:MAX_PDF_OBJECTS]
    stream_count = 0
    stream_declared_bytes = 0
    object_errors = 0
    javascript_object_count = 0
    for reference in object_references:
        try:
            obj = reader.get_object(reference)
        except (PdfReadError, OSError, RecursionError, TypeError, ValueError):
            object_errors += 1
            continue
        if hasattr(obj, "get") and (
            str(obj.get("/S", "")) == "/JavaScript" or obj.get("/JS") is not None
        ):
            javascript_object_count += 1
        if isinstance(obj, StreamObject):
            stream_count += 1
            stream_length = obj.get("/Length")
            if isinstance(stream_length, int) and stream_length > 0:
                stream_declared_bytes += stream_length

    observations: list[str] = []
    javascript_action_count = max(
        javascript_action_count, javascript_object_count
    )
    if attachment_entries:
        observations.append(
            f"The PDF contains {len(attachment_entries)} embedded file(s). "
            "Names and declared sizes are listed; attachment data was not read."
        )
    if javascript_entries or javascript_action_count:
        observations.append(
            "JavaScript name-tree entries or actions were found. They were "
            "reported only and never executed."
        )
    if len(reader.pages) > MAX_PDF_PAGES:
        observations.append(
            f"PDF page inspection was limited to the first {MAX_PDF_PAGES} pages."
        )
    if object_errors:
        observations.append(
            f"{object_errors} indexed PDF object(s) could not be inspected."
        )

    return (
        {
            "page_count": len(reader.pages),
            "xref_section_count": len(xref_sections)
            if isinstance(xref_sections, dict)
            else 0,
            "indexed_object_count_inspected": len(object_references),
            "stream_object_count_inspected": stream_count,
            "stream_declared_length_total_bytes": stream_declared_bytes,
            "stream_contents_decompressed": False,
            "object_scan_errors": object_errors,
            "embedded_files": attachment_entries,
            "embedded_file_count_listed": len(attachment_entries),
            "javascript_name_tree_entries": javascript_entries,
            "javascript_action_count": javascript_action_count,
            "javascript_object_count": javascript_object_count,
            "javascript_executed": False,
        },
        observations,
    )


def _pdf_text_and_structure(
    data: bytes,
) -> tuple[str, dict[str, Any], list[str]]:
    try:
        reader = PdfReader(
            BytesIO(data),
            strict=False,
            root_object_recovery_limit=1000,
            xref_stream_maximum_entries=100000,
            xref_rebuild_maximum_entries=100000,
        )
        if reader.is_encrypted:
            return (
                "",
                {
                    "encrypted": True,
                    "text_extraction_status": "Unavailable: PDF is encrypted.",
                    "page_count": 0,
                    "embedded_files": [],
                    "javascript_executed": False,
                },
                ["The PDF is encrypted; document text was not extracted."],
            )
        structure, observations = _pdf_structure(reader)
        text_parts: list[str] = []
        character_count = 0
        pages_inspected = min(len(reader.pages), MAX_PDF_PAGES)
        for page_index in range(pages_inspected):
            page_text = reader.pages[page_index].extract_text() or ""
            remaining = MAX_DOCUMENT_TEXT_CHARS - character_count
            if remaining <= 0:
                observations.append(
                    "PDF text extraction was truncated at the 2 million "
                    "character limit."
                )
                break
            text_parts.append(page_text[:remaining])
            character_count += min(len(page_text), remaining)
            if len(page_text) > remaining:
                observations.append(
                    "PDF text extraction was truncated at the 2 million "
                    "character limit."
                )
                break
        structure["encrypted"] = False
        structure["pages_inspected"] = pages_inspected
        structure["text_extraction_status"] = "Text extracted where available."
        return "\n".join(text_parts), structure, observations
    except (
        FileNotDecryptedError,
        OSError,
        PdfReadError,
        RecursionError,
        ValueError,
    ) as error:
        raise ForensicAnalysisError(
            f"The PDF is malformed or could not be parsed: {error}"
        ) from error


def analyze_document_file(
    filename: str,
    data: bytes,
    *,
    metadata_report: MetadataReport | None = None,
) -> DocumentForensicsResult:
    """Analyze PDF, DOCX, or TXT content without executing active content."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not filename:
        raise ValueError("filename must be a non-empty string")
    if len(data) > MAX_DOCUMENT_FILE_BYTES:
        raise ForensicResourceLimitError(
            "Advanced document analysis is limited to files of 50 MiB or smaller."
        )

    if metadata_report is None:
        try:
            metadata_report = analyze_metadata_file(filename, data)
        except (OSError, ValueError) as error:
            raise ForensicAnalysisError(
                f"Basic file metadata could not be generated: {error}"
            ) from error

    detected_format = metadata_report.detected_format
    observations: list[str] = []
    if detected_format == "TXT":
        text, encoding = _decode_txt(data, metadata_report.metadata)
        if len(text) > MAX_DOCUMENT_TEXT_CHARS:
            text = text[:MAX_DOCUMENT_TEXT_CHARS]
            observations.append(
                "TXT analysis was truncated at the 2 million character limit."
            )
        structure: dict[str, Any] = {
            "document_type": "TXT",
            "encoding": encoding,
            "embedded_document_metadata": (
                "Plain text generally has no standard embedded document metadata."
            ),
            "structure_check": (
                "Plain text has no standardized object or attachment structure."
            ),
        }
    elif detected_format == "DOCX":
        text, structure, docx_observations = _docx_text_and_structure(data)
        observations.extend(docx_observations)
        structure["document_type"] = "DOCX"
    elif detected_format == "PDF":
        text, structure, pdf_observations = _pdf_text_and_structure(data)
        observations.extend(pdf_observations)
        structure["document_type"] = "PDF"
    else:
        raise UnsupportedForensicFormatError(
            "Advanced document analysis supports PDF, DOCX, and TXT files; "
            f"detected {detected_format}."
        )

    text_results, text_observations = _text_analysis(text)
    observations.extend(text_observations)
    analysis = {
        "structure": structure,
        "text_analysis": text_results,
    }
    return DocumentForensicsResult(
        report=ForensicReport(
            module_name="Advanced Document Forensics",
            metadata_report=metadata_report,
            analysis=analysis,
            observations=tuple(observations),
        )
    )
