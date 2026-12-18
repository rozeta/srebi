"""Bounded static document inspection. stdin is bytes, never a path or URL."""
import hashlib
import io
import json
import logging
import posixpath
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
except (ImportError, OSError, ValueError):
    pass

MAX_TEXT = 100000
WHEEL_HASH = "2068a8b29c28e498eb1c1fe531c53ef8f9be323252cb42fb9b3d1d3190ea91c3"
W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
X = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
R = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
REL = "{http://schemas.openxmlformats.org/package/2006/relationships}"
CT = "{http://schemas.openxmlformats.org/package/2006/content-types}"


def require(ok):
    if not ok:
        raise ValueError("unsupported")


class Extract:
    def __init__(self, enabled):
        self.enabled = enabled
        self.parts = []
        self.remaining = MAX_TEXT
        self.truncated = False

    def add(self, value):
        if not self.enabled or not value.strip():
            return
        value = value.strip() + "\n"
        if len(value) > self.remaining:
            self.truncated = True
        if self.remaining:
            self.parts.append(value[:self.remaining])
            self.remaining -= len(self.parts[-1])


def pdf(data, out):
    # Load the pinned pure-Python wheel in isolated mode, without installing it.
    wheel = Path(__file__).resolve().parent / "vendor/pypdf-7.3.1-py3-none-any.whl"
    if wheel.is_symlink() or not wheel.is_file() or hashlib.sha256(wheel.read_bytes()).hexdigest() != WHEEL_HASH:
        sys.exit(69)
    sys.path.insert(0, str(wheel))
    from pypdf import Configuration, PdfReader
    from pypdf.generic import IndirectObject, NameObject, StreamObject
    logging.disable(logging.CRITICAL)
    for key in ("zlib_maximum_output_length", "lzw_maximum_output_length", "run_length_maximum_output_length",
                "array_based_stream_maximum_output_length", "image_maximum_buffer_size"):
        setattr(Configuration, key, 4 << 20)
    Configuration.stream_decoding_work_maximum_length = 16 << 20
    Configuration.stream_filters_maximum_length = 3
    Configuration.stream_parsing_work_maximum_count = 20000
    Configuration.page_tree_maximum_entries = 500
    Configuration.page_tree_maximum_page_entries = 200
    Configuration.xform_maximum_invocations_per_extraction = 100
    require(re.match(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]", data) and data.rstrip().endswith(b"%%EOF"))
    require(data.count(b"%%EOF") == 1 and data.count(b"%PDF-") == 1)
    reader = PdfReader(io.BytesIO(data), strict=True, xref_stream_maximum_entries=10000,
                       xref_rebuild_maximum_entries=10000)
    require(not reader.is_encrypted and "/Prev" not in reader.trailer)
    # Walk indirect objects as well as the catalog, including compressed objects.
    forbidden = set("""/AA /JS /JavaScript /Launch /URI /GoToR /GoToE /SubmitForm /ImportData
        /ResetForm /AcroForm /XFA /EmbeddedFiles /EmbeddedFile /Filespec /FileAttachment
        /RichMedia /RichMediaContent /Rendition /Movie /Sound /3D /Collection /EF /AF
        /FDF /Encrypt /XRefStm /OPI /Ref /PostScript /PS /JBIG2Decode /JPXDecode""".split())
    refs = [(i, gen) for gen, table in reader.xref.items() for i, off in table.items() if i and off]
    refs += [(i, 0) for i in reader.xref_objStm]
    require(len(refs) <= 6000)
    stack = [reader.trailer] + [IndirectObject(i, gen, reader) for i, gen in refs]
    seen = set()
    budget = 150000
    while stack:
        obj = stack.pop()
        budget -= 1
        require(budget >= 0)
        if isinstance(obj, IndirectObject):
            key = (obj.idnum, obj.generation)
            if key in seen:
                continue
            seen.add(key)
            obj = obj.get_object()
        if isinstance(obj, dict):
            require(not forbidden.intersection(obj))
            if "/OpenAction" in obj:
                require(isinstance(obj["/OpenAction"], list))
            if "/S" in obj:
                require(str(obj["/S"]) not in ("/Named", "/Action", "/SetOCGState", "/Hide", "/Thread"))
            if isinstance(obj, StreamObject):
                require("/F" not in obj and "/FFilter" not in obj)
                filters = obj.get("/Filter", [])
                if isinstance(filters, IndirectObject):
                    filters = filters.get_object()
                for f in (filters if isinstance(filters, list) else [filters]):
                    require(str(f) in ("/FlateDecode", "/DCTDecode", "/ASCII85Decode", "/ASCIIHexDecode",
                                       "/RunLengthDecode", "/LZWDecode", "/CCITTFaxDecode"))
            stack.extend(obj.values())
        elif isinstance(obj, list):
            stack.extend(obj)
        elif isinstance(obj, NameObject):
            require(obj not in forbidden)
    require(1 <= len(reader.pages) <= 200)
    if out.enabled:
        for n, page in enumerate(reader.pages, 1):
            text = page.extract_text() or ""
            if text.strip():
                out.add(f"[PDF {n}쪽]\n{text}")
            if not out.remaining:
                out.truncated |= n < len(reader.pages)
                break
    reader.close()


def local(tag):
    return tag.rsplit("}", 1)[-1]


def xml(raw):
    text = raw.decode("utf-8-sig")
    require("\x00" not in text and not re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I))
    require("<?" not in re.sub(r"^<\?xml\s[^?]*\?>", "", text))
    root = ET.fromstring(text)
    stack = [(root, 0)]
    count = 0
    while stack:
        node, level = stack.pop()
        count += 1
        require(level <= 80 and count <= 80000)
        stack.extend((child, level + 1) for child in node)
    return root, count


def parts(data, kind):
    require(data.startswith(b"PK\x03\x04") and data[-22:-18] == b"PK\x05\x06" and data[-2:] == b"\0\0")
    disk, cd_disk, count, total, size, offset = struct.unpack_from("<4H2I", data, len(data)-18)
    require(disk == cd_disk == 0 and count == total and 3 <= count <= 256 and offset+size == len(data)-22)
    parsed, paths, images = {}, set(), set()
    nodes = xml_bytes = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        files = sorted(z.infolist(), key=lambda f: f.header_offset)
        require(len(files) == count and files[0].header_offset == 0 and sum(f.file_size for f in files) <= 25_000_000)
        for i, f in enumerate(files):
            name = f.filename
            require(name == f.orig_filename and len(name) <= 200 and name.lower() not in paths)
            paths.add(name.lower())
            require(not name.startswith("/") and not re.search(r"(?:^|/)\.{1,2}(?:/|$)|//|[:\\%\x00-\x1f]", name))
            require(f.compress_type in (0, 8) and not f.flag_bits & ~0x80e and (f.external_attr >> 28) != 10)
            require(f.file_size <= (20_000_000 if re.search(r"\.(?:png|jpe?g)$", name, re.I) else 2 << 20) and f.file_size <= 200 * f.compress_size + 4096)
            # Disallow overlapping records, hidden local entries and mismatched headers.
            p = f.header_offset
            flags, method = struct.unpack_from("<HH", data, p+6)
            n, extra = struct.unpack_from("<HH", data, p+26)
            require(flags == f.flag_bits and method == f.compress_type)
            start = p+30+n+extra
            end = start+f.compress_size
            if method == 8:
                dec = zlib.decompressobj(-15)
                check = dec.decompress(data[start:end], f.file_size+1)
                require(len(check) == f.file_size and dec.eof and not dec.unused_data and not dec.unconsumed_tail)
            else:
                require(f.file_size == f.compress_size)
            if flags & 8:
                if data[end:end+4] == b"PK\x07\x08":
                    end += 4
                require(struct.unpack_from("<III", data, end) == (f.CRC, f.compress_size, f.file_size))
                end += 12
            else:
                require(struct.unpack_from("<III", data, p+14) == (f.CRC, f.compress_size, f.file_size))
            require(end == (files[i+1].header_offset if i+1 < len(files) else offset))
            raw = z.read(f)
            require(len(raw) == f.file_size)
            if f.is_dir():
                require(not raw)
                continue
            require(name == "[Content_Types].xml" or name.startswith(("_rels/", "docProps/", "customXml/",
                    "word/" if kind == "docx" else "xl/")))
            require(not re.search(r"activex|vbaproject|embeddings/|externallinks/|macrosheet|dialogsheet|oleobject|connections\.xml|querytables/|webextensions/|attachedtoolbars", name, re.I))
            if re.fullmatch(r"(?:(?:word|xl)/media/[^/]+|docProps/thumbnail)\.(?:png|jpe?g)", name, re.I):
                if name.lower().endswith(".png"):
                    require(raw.startswith(b"\x89PNG\r\n\x1a\n") and raw.endswith(b"IEND\xaeB\x60\x82"))
                else:
                    if name == "docProps/thumbnail.jpeg":
                        raw = raw.removesuffix(b"\x00")
                    require(raw.startswith(b"\xff\xd8\xff") and raw.endswith(b"\xff\xd9"))
                images.add(name)
                continue
            require(name.endswith((".xml", ".rels")))
            xml_bytes += len(raw)
            require(xml_bytes <= 4 << 20)
            root, num = xml(raw)
            nodes += num
            require(nodes <= 180000)
            parsed[name] = root
    return parsed, images


def formula(value):
    # Simple arithmetic and a few local functions only. Never calculate a formula.
    value = re.sub(r"\s+", "", value.upper())
    require(0 < len(value) <= 1024)
    tokens = re.compile(r"[0-9.,+*/^():%$=<>-]|[A-Z]{1,3}[0-9]{1,7}|(?:SUM|MIN|MAX|AVERAGE|COUNT|ROUND|IF)(?=\()")
    require(not tokens.sub("", value))
    require(not re.search(r"[A-Z]{1,3}\d+\(", value))


def inspect_xml(files, images, main, kind):
    types = files["[Content_Types].xml"]
    require(types.tag == CT+"Types")
    main_type = "application/vnd.openxmlformats-officedocument." + (
        "wordprocessingml.document.main+xml" if kind == "docx" else "spreadsheetml.sheet.main+xml")
    manifest = {}
    for part in types:
        key = (part.get("PartName") or part.get("Extension") or "").lower()
        mime = part.get("ContentType", "").lower()
        require(key and key not in manifest and part.tag in (CT+"Override", CT+"Default"))
        require(mime.endswith("+xml") or mime in ("application/xml", "image/jpeg", "image/png"))
        require(not re.search("macro|vba|activex|oleobject|externallink|embedded|javascript", mime))
        manifest[key] = mime
    require(manifest.get("/"+main) == main_type)
    links = {}
    for path, root in files.items():
        if path.endswith(".rels"):
            require(root.tag == REL+"Relationships" and posixpath.basename(posixpath.dirname(path)) == "_rels")
            base = posixpath.dirname(posixpath.dirname(path))
            table = links[path] = {}
            for rel in root:
                target, rid, role = rel.get("Target", ""), rel.get("Id"), rel.get("Type", "").rsplit("/", 1)[-1]
                require(rel.tag == REL+"Relationship" and rid and rid not in table)
                require(rel.get("TargetMode", "Internal") == "Internal" and target and role)
                require(not re.search(r"[:\\%?#\s]|//", target))
                require(not re.search("macro|vba|activex|oleobject|package|externallink|attachedtemplate|afchunk|control|hyperlink|connection", role, re.I))
                dest = posixpath.normpath(posixpath.join(base, target)).lstrip("/")
                require(not dest.startswith("../") and (dest in files or dest in images))
                table[rid] = (dest, role)
            continue
        for node in root.iter():
            tag = local(node.tag).lower()
            require(tag not in {"object", "oleobject", "control", "altchunk", "subdoc", "attachedtemplate",
                 "mailmerge", "datasource", "externallink", "externalreference", "ddeitem", "ddelink",
                 "webpublishitem", "connection", "querytable", "customui", "script", "olelink", "webextension"})
            if tag in {"instrtext", "delinstrtext", "fldsimple"}:
                instr = node.get(W+"instr", node.text or "").strip()
                require(re.fullmatch(r"(?:PAGE|NUMPAGES|SECTIONPAGES)(?:\s+\\\*\s+MERGEFORMAT)?", instr, re.I))
            if tag in {"f", "formula", "formula1", "formula2", "calculatedcolumnformula", "totalsrowformula"}:
                formula(node.text or "")
            if tag == "definedname":
                require(node.get("name") in ("_xlnm.Print_Area", "_xlnm.Print_Titles", "_xlnm._FilterDatabase"))
                require(re.fullmatch(r"[\w '\uAC00-\uD7A3!$:,.-]+", node.text or ""))
            for attr, value in node.attrib.items():
                require(local(attr).lower() not in ("href", "src", "onaction", "macro", "codebase", "click", "link"))
    require([dest for dest, role in links["_rels/.rels"].values() if role == "officeDocument"] == [main])
    return links


def word(body, out):
    require(body.tag == W+"document" and body.find(W+"body") is not None)
    for paragraph in body.iter(W+"p"):
        pieces = []
        for run in paragraph.iter(W+"r"):
            if any(run.find(W+"rPr/"+W+prop) is not None for prop in ("vanish", "webHidden")):
                continue
            for item in run:
                if item.tag == W+"t":
                    pieces.append(item.text or "")
                elif item.tag in {W+"tab", W+"br", W+"cr"}:
                    pieces.append(" ")
        out.add("".join(pieces))


def column_index(ref):
    col = 0
    for c in ref:
        if not 'A' <= c <= 'Z':
            break
        col = col * 26 + ord(c) - 64
    return col


def spreadsheet(files, links, out):
    book = files["xl/workbook.xml"]
    require(book.tag == X+"workbook")
    sheets = book.findall(X+"sheets/"+X+"sheet")
    require(1 <= len(sheets) <= 64)
    strings = files.get("xl/sharedStrings.xml")
    shared = [] if strings is None else ["".join(t.text or "" for t in s.iter(X+"t")) for s in strings.findall(X+"si")]
    for sheet in sheets:
        name, role = links["xl/_rels/workbook.xml.rels"][sheet.get(R+"id")]
        require(role == "worksheet" and files[name].tag == X+"worksheet")
        if not out.enabled or sheet.get("state", "visible") != "visible":
            continue
        hidden = [(int(c.get("min")), int(c.get("max"))) for c in files[name].iter(X+"col")
                  if c.get("hidden") in ("1", "true")]
        require(len(hidden) <= 256)
        for row in files[name].iter(X+"row"):
            if row.get("hidden") in ("1", "true"):
                continue
            cells, used = [], 0
            for c in row.findall(X+"c"):
                ref = c.get("r", "")
                require(re.fullmatch(r"[A-Z]{1,3}[1-9][0-9]{0,6}", ref))
                if any(a <= column_index(ref) <= b for a, b in hidden):
                    continue
                v = c.findtext(X+"v") or ""
                if c.find(X+"f") is not None:
                    v = "[수식 생략]"
                elif c.get("t") == "s":
                    require(v.isdigit() and int(v) < len(shared))
                    v = shared[int(v)]
                elif c.get("t") == "inlineStr":
                    v = "".join(e.text or "" for e in c.iter(X+"t"))
                if v:
                    if used >= out.remaining:
                        out.truncated = True
                        break
                    cells.append(ref+"="+v[:out.remaining-used])
                    used += len(v) + len(ref) + 1
                    out.truncated |= used > out.remaining
            if cells:
                out.add("["+sheet.get("name", "")[:64]+"] "+" | ".join(cells))
            if not out.remaining:
                out.truncated = True
                return


def run():
    kind, mode = sys.argv[1:]
    require(kind in ("docx", "xlsx", "pdf") and mode in ("read", "check"))
    data = sys.stdin.buffer.read(20000001)
    require(0 < len(data) <= 20000000)
    out = Extract(mode == "read")
    if kind == "pdf":
        pdf(data, out)
    else:
        files, images = parts(data, kind)
        main = "word/document.xml" if kind == "docx" else "xl/workbook.xml"
        links = inspect_xml(files, images, main, kind)
        if kind == "docx":
            word(files[main], out)
        else:
            spreadsheet(files, links, out)
    sys.stdout.buffer.write(json.dumps({"ok": True, "text": "".join(out.parts), "truncated": out.truncated},
                                       ensure_ascii=False).encode("utf-8"))


if __name__ == "__main__":
    try:
        run()
    except (ImportError, OSError):
        sys.exit(69)
    except Exception:
        sys.exit(65)
