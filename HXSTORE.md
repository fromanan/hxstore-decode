# HxStore.hxd Binary Database Format

A reverse-engineering reference for the proprietary binary database used by Microsoft Outlook for Mac and Windows Mail.

---

## Table of Contents

1. [Overview](#1-overview)
2. [File Layout](#2-file-layout)
3. [Header Page](#3-header-page)
4. [Store IDs](#4-store-ids)
5. [Data Pages & Slot Headers](#5-data-pages--slot-headers)
6. [Record Compression (LZ4)](#6-record-compression-lz4)
7. [Record Format Types](#7-record-format-types)
8. [Decompressed Record Structure](#8-decompressed-record-structure)
9. [Attachment Storage](#9-attachment-storage)
10. [Blob Pages](#10-blob-pages)
11. [Index Pages (B-tree / Cola)](#11-index-pages-b-tree--cola)
12. [Data Encoding Details](#12-data-encoding-details)
13. [Companion Files](#13-companion-files)
14. [Internal Architecture (Cola Engine, HxCore.framework)](#14-internal-architecture-cola-engine-hxcoreframework)
15. [Key Constants](#15-key-constants)
16. [Current Capabilities & Limitations](#16-current-capabilities--limitations)
17. [Approach to Further Reverse Engineering](#17-approach-to-further-reverse-engineering)

---

## 1. Overview

**HxStore.hxd** is the proprietary binary database used by **Microsoft Outlook for Mac** (the native Cocoa/AppKit/SwiftUI app -- NOT Electron-based) and the **Windows Mail** app to store emails, calendar events, contacts, and other mailbox data locally. It replaces the legacy `Outlook.sqlite` + `.olk15*` file system on Mac.

There is no public documentation of this format. Everything in this document was discovered through binary analysis of live HxStore.hxd files and reverse engineering of Outlook's application frameworks.

| Property | Value |
|----------|-------|
| Magic bytes | `Nostromoi` (Mac), `Nostromoh` (Windows) |
| Storage engine | **Cola** (`Hx::Storage::Cola` namespace in HxCore.framework) |
| Compression | **LZ4 Block** (raw, no frame header) |
| Page size | 4096 bytes (0x1000) |
| Typical file size | 50--300 MB |
| Safe to read while Outlook is running | Yes (read-only) |
| Timestamp encoding | .NET ticks (int64, 100ns since 0001-01-01) |

### File Location

**macOS:**
```
~/Library/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/<Profile>/HxStore.hxd
```

The default profile name is `Main Profile`.

**Windows:**
```
%LOCALAPPDATA%\Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState\
```

### Access Requirements (macOS)

**Full Disk Access** is required. Enable it in System Settings > Privacy & Security > Full Disk Access for the terminal or application reading the file. Without FDA, access to the Group Containers directory raises `PermissionError`.

---

## 2. File Layout

The file is organized as a sequence of **4096-byte (0x1000) pages**. A 164 MB file contains approximately 40,000 pages.

```
Offset
0x00000  ┌──────────────────────────────────────┐
         │  Header Page (4096 bytes)             │
0x01000  ├──────────────────────────────────────┤
         │  Bitmap / Allocation Pages            │
         ├──────────────────────────────────────┤
         │  Data Pages (type 0x08)               │  -- structured records (8 slots each)
         ├──────────────────────────────────────┤
         │  Index Pages (B-tree)                 │  -- lookup indices (secondary store_id)
         ├──────────────────────────────────────┤
         │  Blob Pages                           │  -- email bodies, HTML, large content
         └──────────────────────────────────────┘
```

### Page Type Distribution (Typical)

| Page Type | Typical Count | Purpose |
|-----------|--------------|---------|
| Data (0x08) with primary store_id | ~4,500 | Structured record storage |
| Index with secondary store_id | ~1,100 | B-tree index pages |
| Blob pages (no store_id match) | ~34,000 | Raw content (HTML bodies, etc.) |

---

## 3. Header Page

The first 4096 bytes (page 0) contain the file header.

### Known Header Fields

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0x00 | 9 | ASCII | Magic: `Nostromoi\0` (null-terminated) |
| 0x08 | 1 | uint8 | Format version (observed: 0x69 = 105) |
| 0x10 | 8 | uint64_le | Logical file size (may differ from physical file size) |
| 0x18 | 8 | uint64_le | First section offset (bitmap / B-tree root) |
| 0x20 | 8 | uint64_le | Second section offset (data / Cola area) |
| 0x28 | 4 | uint32_le | Record count (tentative) |
| 0x2C | 4 | uint32_le | Flags |
| 0x30 | 4 | uint32_le | Checksum |
| 0x38 | 8 | uint64_le | Page size (always 0x1000 = 4096) |
| 0x40 | 8 | uint64_le | Free page map offset |
| 0x48 | 4 | uint32_le | Max pages (observed: 65521) |
| 0x4C | 4 | uint32_le | Flags |
| 0x50 | 4 | uint32_le | `0xDEADBEEF` sentinel (marks unused section pointer) |
| 0x58 | 8 | uint64_le | Section 3 offset |
| 0x68 | 4 | uint32_le | Count 1 (observed: 3611) |
| 0x6C | 4 | uint32_le | Count 2 (observed: 221) |
| 0x78 | 8 | uint64_le | Section 4 offset |
| 0xC0 | 8 | uint64_le | Data area start offset (tentative) |

`0xDEADBEEF` sentinel values appear extensively in unused header slots, indicating uninitialized or absent section pointers. The remaining header bytes (through offset 0xFFF) contain additional metadata whose structure has not been fully decoded.

### Slot allocation census

`hxdecode.allocation.read_allocation_summary` follows the page-aligned pointer at header offset `0x18` and reads one bitmap bit per physical 512-byte slot. It returns counts only when the bitmap population equals the logical size at `0x10` divided by 512. On the tested profile, the 16,384-byte bitmap counted 108,644 marked slots out of 131,072 physical slots. Multiple snapshots showed the same invariant as the counts changed.

The header's logical size is an allocation population for this layout. It is not the location of the last marked slot. Until bit ordering, allocation generations, and any stale-record semantics can be validated independently, the decoder does not use individual bits to exclude records.

---

## 4. Store IDs

Every data page and index page carries an **8-byte store identifier** at offset +8 within the page. A single HxStore file contains at least two store IDs:

| Store ID | Location | Purpose |
|----------|----------|---------|
| **Primary** | Data pages (type 0x08) | Most frequently occurring store_id; identifies record storage pages |
| **Secondary** | Index pages | Identifies B-tree / Cola index pages |

### Discovery Method

The primary store_id is discovered by frequency analysis: scan the first ~2 MB of data pages and select the most common 8-byte value at `page_offset + 8` among pages where the uint32 at `page_offset + 16` equals `DATA_PAGE_TYPE (8)`.

Store IDs appear to be randomly generated on account creation and remain stable across syncs.

---

## 5. Data Pages & Slot Headers

### Identifying Data Pages

A page is a data page when:
1. The **primary store_id** matches the 8 bytes at `page_offset + 8`
2. The **type field** is `0x08` (uint32_le) at `page_offset + 16`

### Slot Layout

Each data page is divided into **8 slots of 512 bytes (0x200)** each:

```
Page (4096 bytes = 8 x 512-byte slots)
┌─────────────────────────────────────────┐
│ Slot 0  (page header + first record)    │  offset + 0x000
│ Slot 1  (record)                        │  offset + 0x200
│ Slot 2  (record)                        │  offset + 0x400
│ Slot 3  (record)                        │  offset + 0x600
│ Slot 4  (record)                        │  offset + 0x800
│ Slot 5  (record)                        │  offset + 0xA00
│ Slot 6  (record)                        │  offset + 0xC00
│ Slot 7  (record)                        │  offset + 0xE00
└─────────────────────────────────────────┘
```

Not all slots contain valid records. Empty slots have zeroed store_id or non-matching type fields.

**Note:** Data records can also appear on index pages — the slot layout is shared. See [Section 11](#11-index-pages-b-tree--cola) for details.

### Slot Header (32 bytes)

Each 512-byte slot begins with a 32-byte header:

| Offset (within slot) | Size | Type | Description |
|----------------------|------|------|-------------|
| 0x00 | 8 | uint64_le | Hash (indexing / lookup key) |
| 0x08 | 8 | bytes | Store ID (must match primary store_id) |
| 0x10 | 4 | uint32_le | Page/record type (must be `8` for data) |
| 0x14 | 4 | uint32_le | `size_a` -- compressed payload size in bytes |
| 0x18 | 4 | uint32_le | `size_b` -- uncompressed payload size in bytes |
| 0x1C | 4 | uint32_le | Unknown field (observed values: 2, 4, 6) |

After the 32-byte header, the remaining bytes (up to `size_a` bytes) contain the **record data** (an 8-byte record ID followed by LZ4-compressed payload).

### Multi-Slot Records

When `size_a` exceeds the usable space in a single slot (480 bytes = 512 - 32), the record data continues contiguously into subsequent bytes in the page. The data is read as a contiguous block starting at `slot_offset + 32` for `size_a` bytes, potentially crossing slot boundaries.

---

## 6. Record Compression (LZ4)

Records are compressed using **LZ4 Block format** (raw block, no frame header).

### Confirmation

The compression algorithm was confirmed through two independent methods:

1. **Binary analysis**: The `HxCore.framework` binary contains the C++ symbol `Hx::Compressor::CopyStreamToCompressed_LZ4(IStream*, IStream*)`. The `mso20.framework` statically links 100+ LZ4 symbols (LZ4 core, LZ4HC high compression, LZ4F frame, and streaming APIs).

2. **Empirical decompression**: 100% success rate across all tested records using a lenient LZ4 block decoder.

### Record Data Layout

```
Record data (size_a bytes, starting after the 32-byte slot header):
  [8 bytes: record_id (uint64_le)]  -- NOT compressed
  [size_a - 8 bytes: LZ4 block]    -- compressed payload

size_a = 8 + len(compressed_payload)
size_b = 8 + len(decompressed_payload)
```

### Decompression

```python
import struct
import lz4.block

record_id = struct.unpack_from("<Q", record_data, 0)[0]
compressed = record_data[8:]
uncompressed_size = size_b - 8
decompressed = lz4.block.decompress(compressed, uncompressed_size=uncompressed_size)
```

### C Library Compatibility

The standard `lz4.block` C library (Python `lz4` package) successfully decompresses approximately 3% of records. It is strict about end-of-stream conditions and rejects records where:
- The LZ4 stream terminates with a truncated final literal run
- Trailing bytes exist after the compressed stream
- The decompressed output is slightly short of `size_b - 8` (typically 7--17 bytes)

A **lenient manual LZ4 block decoder** that gracefully handles truncated literals and non-standard stream endings achieves **100% decompression success**. The decompressed output from the lenient decoder is correct -- verified by extracting readable email content (sender, subject, body, message IDs) from decompressed records.

### Compression Statistics

| Metric | Value |
|--------|-------|
| Min compression ratio (size_b / size_a) | 1.3x |
| Max compression ratio | 13.2x |
| Median ratio | ~2.5x |
| Most common range | 2.0x--5.0x |
| Average space saving | ~74% |

### Algorithms Ruled Out

zlib, zstd, brotli, LZ4 Frame, LZMA/XZ, MS-XPRESS (LZ77 plain and Huffman), LZNT1, LZX, LZMS, snappy, LZF, LZO, and ESE 7-bit compression were all tested and ruled out. zlib is linked by HxCore for HTTP gzip transport, not for storage compression.

---

## 7. Record Format Types

The first 4 bytes of the LZ4 compressed stream (i.e., the uint32_le at `record_data[8]` before decompression, which becomes the first 4 bytes after decompression of the non-record-ID portion) identify the record format type. In practice, these are the first 4 bytes of the decompressed payload, acting as a version/flags field.

| Format Type | Decimal | Description | Content Profile |
|-------------|---------|-------------|-----------------|
| 0x03B0 | 944 | **Email records** (primary) | 100% contain IPM.Note. Full email metadata, HTML bodies. Best quality. |
| 0x03B1 | 945 | **Email records** (variant) | Email records, similar structure to 0x03B0 |
| 0x10013 | 65,555 | **Mixed records** | 41% emails, 59% metadata/folders/settings |
| 0x0191 | 401 | **Email summary records** | 48% contain IPM.Note. Sender, subject, body preview. |
| 0x0190 | 400 | **Entity/container records** | Includes account containers with folder name tables. Other payloads remain unclassified. |
| 0x310F4 | 200,948 | **Rich email records** | Full HTML bodies, ~90% readable content |
| 0x30FF1 | 200,689 | **Rich email records** | Full HTML bodies, ~90% readable content |
| 0x0150 | 336 | **Small metadata records** | ~6% readable, compact binary metadata |
| 0x07B0 | 1,968 | Rare, purpose unknown | |
| 0x04B0 | 1,200 | Rare, purpose unknown | |
| 0x06B0 | 1,712 | Rare, purpose unknown | |
| 0x09B0 | 2,480 | Rare, purpose unknown | |
| 0x01B0 | 432 | Rare, purpose unknown | |

### Typical Distribution (1,302 records)

| Format | Count | Avg Compression Ratio | Avg Readable % |
|--------|-------|----------------------|----------------|
| 0x10013 | 631 | 2.4x | 10.6% |
| 0x03B0 | 243 | 3.4x | 43.9% |
| 0x0190 | 198 | 4.4x | 40.3% |
| 0x0191 | 185 | 4.8x | 19.6% |
| 0x0150 | 15 | -- | 6.1% |
| 0x310F4 | 13 | 6.1x | 89.9% |
| 0x30FF1 | 3 | -- | 90.5% |

Higher compression ratios correlate with records containing more repetitive UTF-16LE text and boilerplate HTML.

---

## 8. Decompressed Record Structure

After LZ4 decompression, the record payload has a general structure:

```
Decompressed data:
  [0x00] uint32_le  -- version/flags field (0x03 for email records, 0x00/0x01 for metadata)
  [0x04] varies     -- format-specific header and property data
  ...
  Sections divided by marker bytes: 00 01 00 00 00 00 01
  ...
  UTF-16LE strings, ASCII strings, binary data
```

### Common Header Patterns

| Format | First Bytes (decompressed) | Description |
|--------|---------------------------|-------------|
| 0x03B0, 0x310F4 | `03 00 00 00` | Email records |
| 0x0190, 0x0191 | `01 00 00 00` or `00 00 00 00` | Summary / entity records |
| 0x10013 | `00 00 00 00 00 00 00 00 01 00 00 00` | Metadata records |

### Section Markers

Records are divided into sections by the byte sequence:
```
00 01 00 00 00 00 01
```

These markers separate logical groups of properties within a record.

### String Sequences by Format Type

The following sequences describe the order of UTF-16LE strings found in decompressed email records. Strings are extracted by scanning for runs of printable-ASCII-range bytes interleaved with `\x00` (the UTF-16LE encoding pattern).

#### Format 0x03B0 (Primary Email Records)

```
IPM.Note
sender_email          (e.g., "sender@example.com")
sender_name           (e.g., "Jane Doe")
recipient_email       (e.g., "recipient@example.com")
recipient_name        (e.g., "John Smith")
[... additional recipient_email / recipient_name pairs ...]
IPM.Note              (repeated)
message_ids           (Internet Message-ID and Exchange identifiers)
body_preview          (first ~200 chars of email body as plain text)
subject               (email subject line)
combined_preview      (subject + body preview combined)
```

In 0x03B0 records, the HTML body (ASCII, terminated by `</html>`) immediately follows the first `IPM.Note` string. A GUID or content hash (16 bytes) precedes the first `IPM.Note` at a fixed offset (~0x1A2 in the decompressed data).

#### Format 0x10013 (Mixed / Metadata Records)

For records that contain email data (41% of 0x10013 records):

```
IPM.Note
message_ids
body_preview
subject
subject               (repeated)
```

The remaining 59% contain folder metadata, settings, and configuration data without the IPM.Note marker.

##### 0x10013 Record Header (Decoded)

All 0x10013 records share a common 64-byte header:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0-7 | 8 | bytes | Zeros |
| 8 | 4 | uint32_le | Entry count (1-10) |
| 12 | 4 | uint32_le | Total size |
| 16 | 2 | uint16_le | Constant `0x0006` |
| 18 | 2 | uint16_le | Constant `0x0570` (Cola store tag) |
| 20 | 4 | uint32_le | Self-referencing record ID (100% confirmed) |
| 28 | 2 | uint16_le | Near ObjectType (0x00C7=199 for emails, close to MessageHeader=201) |
| 34 | 2 | uint16_le | Sub-type tag: `0x0290` (emails + some metadata), `0x01F0` (skeleton objects), `0x00D0`/`0x0070` (small metadata) |
| 44 | 2 | uint16_le | **ObjectType** (see below) |
| 48 | 4 | uint32_le | Account root record ID |

##### ObjectType at Offset 44

The uint16 at offset 44 in decompressed 0x10013 records classifies the record:

| ObjectType | Value | Description | Count (typical) |
|------------|-------|-------------|-----------------|
| Email (MessageHeader) | 0xBF (191) | Email record | ~864 |
| Folder (View) | 0x4D (77) | Mail folder definition | ~45 |
| Contact | 0xE0 (224) | Contact record | ~26 |
| Calendar | 0x68 (104) | Calendar item | ~6 |
| Search | 0x120 (288) | Search session | ~38 |

##### Schema Table (Bytes 64-532)

The 475 bytes from offset 64 to 532 are a **fixed schema table** that is 100% identical across all email records. It contains property definition entries in a 10-byte format: `[uint32 property_id][uint32 type=3][uint16 padding=0]`, with 4-byte sequence counters separating groups.

##### Section Marker Structure

After the schema table and a variable footer, section markers (`00 01 00 00 00 00 01`) divide the record into property groups. Each section begins with a 16-byte header:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0 | 4 | uint32_le | Section data length |
| 4 | 2 | uint16_le | Constant `0x0005` |
| 6 | 2 | uint16_le | Format subtype (e.g. `0x0613` for email) |
| 8 | 4 | uint32_le | Section data length (repeated) |
| 12 | 2 | uint16_le | Padding |
| 14 | 2 | uint16_le | Object type (e.g. `0x00C9`=201 for MessageHeader) |

Records may contain multiple sections for child objects (Recipients, AttachmentHeaders).

#### Format 0x0191 (Email Summary Records)

```
IPM.Note
sender_email          (e.g., "sender@example.com")
sender_email          (repeated)
body_preview
sender_name_combined  (display name, possibly with email)
subject
subject               (repeated)
IPM.Note              (repeated)
```

#### Format 0x0190 (Account Containers and Unclassified Data)

The legacy folder reader searches large records of this format for folder
name tables. Record size is a search filter and does not classify the payload.
In one read-only audit, 1,697 slots used this format. Of those, 109 decoded
payloads were at least 10,000 bytes. None contained the exact `IPM.Note`
string, and none of the extracted UTF-16LE strings parsed as a JSON object or
array. Two slots contained a UTF-16LE string beginning with an HTTP or HTTPS
URL. These observations do not establish the schema or ownership of the
unclassified records.

#### Format 0x310F4 / 0x30FF1 (Rich Email Records)

These contain full HTML email bodies and are approximately 90% readable text after decompression. Structure is similar to 0x03B0 but with larger HTML payloads.

### Two-Object Model (MessageHeader + MessageData)

Outlook stores emails as two separate Cola objects:

| Object | Type ID | Contents |
|--------|---------|----------|
| **MessageHeader** | 201 | Subject, sender, date, flags, preview, read status, size, serverId |
| **MessageData** | (separate) | `_messageDataHTMLBodyBytes`, `_body`, `_bodyEncoding`, `_bodyType` |

The MessageHeader links to its MessageData via a `_messageDataId` property. In decompressed 0x10013 records, this property has been observed at byte offsets 632, 652, and 848.

**Three-tier body storage:**

| Tier | Condition | Storage Location |
|------|-----------|-----------------|
| Inline | Small bodies | Directly in the MessageData record |
| Object stream | Medium bodies | Key-value store (blob pages) |
| External file | Large bodies (68--152 KB HTML) | `~/Files/S0/3/EFMData/N.dat` (gzip-compressed) |

### Folder/Mailbox Mapping

Two folder-reference layouts are verified for typed `0x10013` message headers.

#### Folder Reference in Email Records

Each email record (0x10013, ObjectType 0xBF at offset 44) contains a **16-byte folder reference pattern** at fixed offset **1520** in the decompressed data:

```
Offset 1520:
  [uint32 folder_ref_id]   -- identifies the containing folder
  [uint32 0x00000000]      -- zero padding
  [uint32 0x00000002]      -- constant
  [uint32 account_root_id] -- account container record ID
```

This pattern resolves **100% of standard email records** (863/864 in a typical database). The single exception is a folder record (ObjectType 0x4D) that coincidentally contains email-like content.

#### Folder Name Table (Container Records)

Folder names are stored in **large 0x0190 container records** (typically 50-100 KB). These records contain the complete folder hierarchy with paired entries in a linked-list structure.

The container record uses the same `[ref_id, 0, 2, root_id]` pattern to define folder entries. Each folder appears as two consecutive entries: the first entry's ref_id is the folder's own identifier, and the second entry's ref_id is the next folder's identifier (linked-list forward pointer).

Folder names appear as UTF-16LE strings within each entry, positioned before the ref_id pattern. The `05 00 4D 04` byte sequence acts as a separator between catalog entries, though the catalog keys after this separator are B-tree internal identifiers rather than the folder ref_ids used in email records.

#### Extraction Algorithm

1. Find large 0x0190 container records (>10 KB)
2. The container's own record ID is the account root ID
3. Search for all `[ref_id, 00000000, 02000000, root_id]` patterns
4. For each pattern, find the first UTF-16LE string within 200 bytes before it
5. Allow overwrites (last mapping wins) to handle the linked-list paired structure
6. For email records, read uint32 at offset 1520 as the folder ref_id

#### Example Folder Map

| ref_id | Folder Name | Emails |
|--------|-------------|--------|
| 1182 | Inbox | 304 |
| 1636 | Sent Mail | 208 |
| 4558 | m.johnson@massey.ac.nz | 123 |
| 4569 | elwesties@gmail.com | 97 |
| 4580 | Uni Mass email shit | 93 |
| 1658 | Spam | 15 |
| 1204 | Drafts | 4 |
| 1669 | Archive | 0 |
| 1647 | Trash | 0 |
| 4602 | Call For Papers | 0 |
| 2145 | Conversation History | 0 |
| 4591 | UNI | 0 |

#### Key Findings

- **MAPI property tags are NOT used** for folder linkage. `PidTagParentFolderId` (0x6749) and `PidTagFolderId` (0x6748) do not appear in Cola records. The Cola engine uses its own record-ID reference system.
- **IPF.Note** (folder container class, distinct from IPM.Note message class) was not found in folder records. Folder records are identified by ObjectType 0x4D at offset 44.
- The folder reference at offset 1520 enables **incoming vs outgoing mail filtering**: emails in "Sent Mail" folders are outgoing, all others are incoming.
- Multiple email accounts share a single HxStore file. Each account has its own container record with a distinct root_id.

---

## 9. Attachment Storage

Attachments are **NOT stored inside HxStore.hxd**. They are stored as real files on the filesystem at:

```
<Profile>/Files/S0/3/Attachments/0/<filename>[<id>].<ext>
```

Where:
- `<Profile>` is the Outlook profile directory
- `<id>` is a numeric identifier in square brackets
- Example: `report[12345].pdf`

Records within HxStore reference attachments via paths like:
```
~/Files/S0/3/Attachments/0/<filename>[<id>].<ext>
```

Additionally, **EFMData/*.dat** files store **gzip-compressed HTML email bodies** for large emails that exceed inline storage limits. These files decompress to 68--152 KB of full HTML. Records reference them via paths like `~/Files/S0/3/EFMData/N.dat`.

A typical Outlook profile contains 300--400 attachment files.

---

### Corroborated MessageHeader References

`iter_local_attachment_files` inventories regular files under the profile's
attachment directories without opening their contents or following directory
symlinks. A physical file alone does not establish message ownership.

Attachment references also occur in standalone blobs, including folder and
opaque records. `iter_blob_attachment_references` inventories explicit paths
within the profile's attachment directories from exact-length decoded blobs.
An opaque blob has an unknown local record ID, represented as zero. Only a
validated MessageHeader with an `IPM.Note` marker supplies direct mail-header
provenance. The viewer requires a verified cached message association.

`hxdecode.attachment.iter_attachment_message_links` resolves a non-mail path reference only if the same stored path occurs in exactly one structurally validated `0x10013` MessageHeader. The source and target record offsets are retained. An ID that appears repeatedly in a batch container does not identify the owner of every attachment in that container.

A read-only profile scan found 286 corroborated links from 1,207 non-mail path references, covering 241 distinct MessageHeader records. The remaining 921 non-mail references were left without inferred parent links.


## 10. Blob Pages

The majority of pages (~34,000 in a 164 MB file) do not match either store_id and lack the standard data page header structure. These are **blob pages** containing:

- HTML email bodies (detectable by `<html` markers)
- Plain text email bodies
- Inline images (base64 or raw binary)
- Calendar event data (ICS/vCalendar fragments)
- Other large content

### Blob Page Header (Type 4 / LZ4 Compressed Blobs)

Some blob pages carry their own header indicating LZ4-compressed content:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0x00 | 16 | bytes | Hash/checksum (possibly MD5 of content) |
| 0x10 | 4 | uint32_le | Header version/flags (typically 8) |
| 0x14 | 4 | uint32_le | Compressed size (bytes) |
| 0x18 | 4 | uint32_le | Uncompressed size (bytes) |
| 0x1C | 4 | uint32_le | Compression type (4 = LZ4) |
| 0x20 | 8 | bytes | Additional metadata |
| 0x28 | ... | bytes | LZ4 compressed data (raw block, no frame header) |

Headers can start at the beginning of a page or an interior 512-byte slot. The compressed stream starts at `header_start + 0x28` and can span contiguous blob pages. In the tested profile, strict length-verified decoding recovered 13,138 blocks from interior slots, including 7,502 multi-page streams. These are observations for one profile, not a format-wide coverage estimate.

Use `hxdecode.blob.iter_blob_decodes` to enumerate candidate headers and dispositions. It checks type and flags, respects a configurable compressed and output length bound, rejects spans outside the file or overlapping record/index pages, and accepts only exact-length native LZ4 output. Accepted blocks suppress candidate headers within their own compressed bytes. A complete blob may continue into the last partial page when the bytes stay inside the file and the continuation does not classify as a data or index page. The scanner does not start new blobs in that partial page. This is a structural decoder. It does not associate a blob to a message, calendar item, or attachment.

### Compression Type Distribution in Blob Pages

| Type | Count (typical) | Meaning |
|------|-----------------|---------|
| 4 | ~616 | LZ4 block compression (confirmed) |
| 2 | ~24 | Unknown (different header structure, possibly uncompressed or zlib) |
| 1 | ~13 | Unknown (different header structure) |

### Searching Blob Pages

Blob pages can be searched with full-text scanning:
```python
# UTF-8 search
file_data.find(query.encode("utf-8"))

# UTF-16LE search
file_data.find(query.encode("utf-16-le"))

# HTML body extraction: search for <html and read until </html>
```

---

## 11. Index Pages (B-tree / Cola)

Pages carrying the **secondary store_id** contain **B-tree index nodes** managed by the Cola storage engine. These pages share the same 8-slot-per-page layout as data pages — individual slots may contain either index nodes or data records.

### Mixed Page Layout

Index pages use the same 8 x 512-byte slot structure as data pages. Each slot is independently typed:
- Slots with the **secondary store_id** and type=8 are **index nodes**
- Slots with the **primary store_id** and type=8 are **data records** (emails, metadata)

This means **data records can live on index pages**. In a typical database, ~61 data records are found on index pages that would be missed by scanning only primary-store-ID pages.

### Index Node Header (32 bytes)

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0x00 | 8 | uint64_le | Node hash |
| 0x08 | 8 | bytes | Secondary store_id |
| 0x10 | 4 | uint32_le | Node ID (unique per node) |
| 0x14 | 4 | uint32_le | Always 0x200 (512 = slot size) |
| 0x18 | 4 | uint32_le | Entry region end offset (0x20 + entry_count * 20) |
| 0x1C | 4 | uint32_le | B-tree level (1 = leaf, 2 = internal) |

### Index Entries (20 bytes each)

Starting at offset 0x20 within the slot, entries are packed sequentially:

| Offset | Size | Type | Description |
|--------|------|------|-------------|
| 0x00 | 4 | uint32_le | Key (sorted ascending within node) |
| 0x04 | 4 | uint32_le | Type (always 8) |
| 0x08 | 4 | uint32_le | cumulative_size_a — subtree size statistic (NOT a blob page pointer; correlates with size_a at 69%) |
| 0x0C | 4 | uint32_le | cumulative_size_b — subtree size statistic (matches record IDs at 39%) |
| 0x10 | 4 | uint32_le | Reserved (always 0) |

### B-tree Structure

| Property | Value |
|----------|-------|
| Typical index nodes | ~82 (62 internal, 20 leaf) |
| Entries per node | 1--2 (sparse; capacity for ~24) |
| Keys sorted within node | 83% ascending |
| Level 1 (leaf) | val1 may reference child index pages |
| Level 2 (internal) | Contains range keys for subtree navigation |

Entry fields are `[key, type=8, cumulative_size_a, cumulative_size_b, 0]` — these encode **subtree statistics** rather than direct page pointers. The `cumulative_size_a` field correlates with record `size_a` values at 69%, confirming it tracks aggregate compressed sizes. The tree navigation mechanism uses range-based key comparison rather than explicit child page pointers. Full traversal is not yet implemented.

### Statistics

| Metric | Value |
|--------|-------|
| Index pages | ~37 |
| Index nodes across all pages | ~82 |
| Data records found on index pages | ~61 |
| Dense index region | Pages 4573--5489 (all 8 slots are index nodes) |

---

## 12. Data Encoding Details

### Email Addresses

Stored as **plain ASCII** within decompressed record data. Extractable with:
```python
re.finditer(rb"[\w.+-]+@[\w.]+\.\w{2,6}", decompressed_data)
```

Multiple addresses may appear in a single record (sender, recipients, CC, BCC).

### Display Names and Subject Lines

Stored as **UTF-16LE** (Little Endian UTF-16). Each ASCII character occupies 2 bytes: the character byte followed by `\x00`.

Detection pattern:
```python
re.finditer(rb"(?:[\x20-\x7e]\x00){3,}", decompressed_data)
```

### Message Class

Email records contain the string `IPM.Note` encoded as UTF-16LE. This is the MAPI message class (`PR_MESSAGE_CLASS`, tag 0x001A) identifying the record as an email message.

### Timestamps

Timestamps are stored as **.NET ticks** — `int64` little-endian values representing 100-nanosecond intervals since **0001-01-01 00:00:00 UTC**. This is the same encoding as C# `DateTime.Ticks`.

**NOT** Cocoa epoch, **NOT** Unix epoch, **NOT** Windows FILETIME.

| Property | Value |
|----------|-------|
| Encoding | int64_le (8 bytes) |
| Epoch | 0001-01-01 00:00:00 UTC |
| Unit | 100-nanosecond intervals (10,000,000 per second) |
| Precision | Whole seconds (sub-second remainder is always 0) |
| Extraction rate | 100% across all 669 email records |

Timestamps are embedded in a **48-byte sentinel block** within the decompressed record:

```
+0x00  8B  Sync/modification timestamp (.NET ticks)
+0x08  8B  Sentinel: FF 3F 37 F4 75 28 CA 2B
+0x10  8B  displayTime (.NET ticks) — the email send date
+0x18  8B  Sentinel (repeated)
+0x20  8B  Sentinel (repeated)
+0x28  8B  Sentinel (repeated)
```

The sentinel value `0x2BCA2875F4373FFF` is a **null/unset marker** (overflows as a date). Its lower 4 bytes (`0x2BCA2875` = 734,668,917) were previously misidentified as a Cocoa "schema date."

Conversion:
```python
from datetime import datetime, timedelta, timezone

DOTNET_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)
DOTNET_TICKS_PER_SECOND = 10_000_000

dt = DOTNET_EPOCH + timedelta(seconds=ticks / DOTNET_TICKS_PER_SECOND)
```

### Property Encoding

Properties within decompressed records are **not** stored in a standard TLV, protobuf, or msgpack format. The data uses a proprietary serialization that interleaves ASCII strings, UTF-16LE strings, and raw binary data. Section boundaries are marked by the byte sequence `00 01 00 00 00 00 01`.

The property format has not been fully decoded. Current extraction relies on heuristic regex methods (see [Current Capabilities & Limitations](#16-current-capabilities--limitations)).

---

## 13. Companion Files

### hxcore.hfl

| Property | Value |
|----------|-------|
| Location | `<Profile>/hxcore.hfl` |
| Format | **Binary log format** (not Nostromoi) |
| Typical size | ~50 MB |
| Purpose | Binary log or auxiliary index for HxCore |

The file does not begin with the Nostromoi magic. First 8 bytes: `08 00 00 00 00 00 01 00`. Binary log format — contains version strings (e.g., `16.0.19819.33806`) and a DEADBEEF marker, but uses a completely different internal structure from HxStore.hxd.

### Outlook.sqlite

| Property | Value |
|----------|-------|
| Location | `<Profile>/Data/Outlook.sqlite` |
| Format | Standard SQLite database |
| Purpose | **Legacy** storage format |

Contains tables for `Mail`, `CalendarEvents`, `Contacts`, `Folders`, `Blocks`, `Conversations`, `Tasks`, `Notes`, `Settings`, and others. The `Main` table links record IDs to `.olk15Main` files in the `Data/Main/` directory. This is the pre-HxStore storage format; HxStore.hxd is the current format used by the Cola engine.

### HxStore.lock

File-level lock used by Outlook to prevent concurrent writes.

### ExternalCounters.ctr

Counter file for internal bookkeeping.

---

## 14. Internal Architecture (Cola Engine, HxCore.framework)

### Application Bundle

| Component | Path | Role |
|-----------|------|------|
| HxCore.framework | `.../Frameworks/HxCore.framework/` | Core database engine (Cola storage, compression, sync) |
| mso20.framework | `.../Frameworks/mso20.framework/` | Microsoft Office shared library; contains full statically-linked LZ4 |
| HxPlorer.framework | `.../Frameworks/HxPlorer.framework/` | SwiftUI browser layer for HxStore (no compression code) |
| mbukernel.framework | `.../Frameworks/mbukernel.framework/` | Base utility kernel; uses Apple Compression framework |

Outlook for Mac is a **native Cocoa application** (AppKit/SwiftUI). It is not Electron-based. No Electron, asar, or node_modules components are present.

### Cola Storage Engine

The HxCore binary contains an extensive `Hx::Storage::Cola` namespace implementing a page-based database:

| Class | Purpose |
|-------|---------|
| `Cola::Store` / `IStore` | Top-level database store |
| `Cola::StoreObject` / `IStoreObject` | Individual stored objects |
| `Cola::StoreCollection` / `IStoreCollection` | Object collections |
| `Cola::IndexPage` | B-tree index page management |
| `Cola::CollectionPage` | Collection data page management |
| `Cola::IndexPageCache` | LRU cache for index pages |
| `Cola::PersistenceGroup` | Persistence / transaction groups |
| `Cola::KvStoreReader` | Key-value store reader |
| `Cola::GlobalLRUEvictor` | LRU eviction policy |

### Object Type System

Cola objects are typed by integer IDs. The following types have been identified:

| ObjectType | Value | Description |
|------------|-------|-------------|
| Account | 73 | Email account |
| View | 77 | Mail folder/view |
| Calendar | 104 | Calendar |
| Appointment | 107 | Calendar item |
| MessageHeader | 201 | Email metadata |
| DataReplication | 202 | Sync data |
| AttachmentHeader | 212 | Attachment metadata |
| Contact | 224 | Contact |
| SearchSession | 288 | Search |
| Person | 359 | Person record |

**Key relationships:** A MessageHeader has children (Recipients, CcRecipients, BccRecipients, AttachmentHeaders) and links to a MessageData object via `_messageDataId`.

### Storage Layers

Cola sits on a **KeyValueStore** layer comprising:

| Component | Purpose |
|-----------|---------|
| `KeyValueBlock` | Fixed-size storage blocks |
| `KeyDirectory` | Key-to-block mapping |
| `Blob` | Large value storage |
| `Transaction` | ACID transaction support |

### Compression Symbols

**HxCore.framework** exports:
- `Hx::Compressor::CopyStreamToCompressed_LZ4(IStream*, IStream*)` -- the primary compression entry point
- `Hx::GzipCompressStreamImpl` -- used for HTTP transport, not storage

**mso20.framework** contains 100 exported LZ4 symbols:

| API Family | Example Symbols | Count |
|-----------|----------------|-------|
| LZ4 core | `LZ4_compress_default`, `LZ4_decompress_safe`, `LZ4_compress_fast` | ~40 |
| LZ4HC | `LZ4_compress_HC`, `LZ4_compress_HC_extStateHC` | ~20 |
| LZ4F (frame) | `LZ4F_compressBegin`, `LZ4F_decompress`, `LZ4F_getFrameInfo` | ~25 |
| LZ4 streaming | `LZ4_createStream`, `LZ4_createStreamDecode` | ~15 |

### Telemetry

The string `streamDataFileCompressionType` appears in HxCore at two offsets, adjacent to other telemetry event names. This confirms the compression type is a tracked/configurable property (type 4 = LZ4).

### zlib Usage

HxCore dynamically links `/usr/lib/libz.1.dylib` and imports `compress2`, `deflate`, `inflate`, etc. These are used exclusively for **HTTP gzip transport** (`GzipCompressStreamImpl`), NOT for database storage compression.

---

## 15. Key Constants

```python
HXSTORE_MAGIC       = b"Nostromoi"     # Mac; b"Nostromoh" on Windows
PAGE_SIZE           = 0x1000           # 4096 bytes
SLOT_SIZE           = 0x200            # 512 bytes
SLOTS_PER_PAGE      = 8               # PAGE_SIZE / SLOT_SIZE
SLOT_HEADER_SIZE    = 32               # 8B hash + 8B store_id + 4x uint32
SLOT_DATA_SIZE      = 480              # SLOT_SIZE - SLOT_HEADER_SIZE
DATA_PAGE_TYPE      = 8               # uint32 at page+16 for data pages
RECORD_ID_SIZE      = 8               # Uncompressed record ID prefix
DOTNET_TICKS_PER_SECOND = 10_000_000                   # 100-nanosecond intervals per second
DOTNET_SENTINEL     = b"\xff\x3f\x37\xf4\x75\x28\xca\x2b"  # Null/unset timestamp marker
DOTNET_TICKS_MIN    = 633_979_008_000_000_000  # ~2010-01-01
DOTNET_TICKS_MAX    = 642_297_024_000_000_000  # ~2030-01-01
DEADBEEF_SENTINEL   = 0xDEADBEEF     # Marks unused header section pointers
BLOB_COMPRESS_LZ4   = 4               # Blob page compression type for LZ4
SECTION_MARKER      = b'\x00\x01\x00\x00\x00\x00\x01'  # Record section delimiter

# Record format types
FORMAT_EMAIL        = 0x03B0           # 944: Primary email records
FORMAT_EMAIL_ALT    = 0x03B1           # 945: Email variant
FORMAT_MIXED        = 0x10013          # 65555: Mixed metadata/email
FORMAT_SUMMARY      = 0x0191           # 401: Email summary records
FORMAT_ENTITY       = 0x0190           # 400: Entity extraction data
FORMAT_RICH_EMAIL   = 0x310F4          # 200948: Rich email with full HTML
FORMAT_RICH_EMAIL2  = 0x30FF1          # 200689: Rich email variant
FORMAT_METADATA     = 0x0150           # 336: Small metadata records
```

---

## 16. Current Capabilities & Limitations

### What Works

- **LZ4 decompression** with reported completeness. The CLI audit distinguishes declared-length output, slot-tail recovery, and remaining length mismatches.
- **Email record identification** via IPM.Note marker in decompressed data
- **Sender extraction** -- email address and display name (UTF-16LE)
- **Subject line extraction** (UTF-16LE)
- **Body preview extraction** (UTF-16LE)
- **Timestamp extraction** — .NET ticks decoded from 48-byte sentinel blocks (100% extraction rate)
- **Full-text search** across decompressed records and blob pages (UTF-8 + UTF-16LE)
- **HTML body extraction** from blob pages
- **Record enumeration**, ID-based lookup, and format type classification
- **Blob page decompression** for type-4 (LZ4) blob pages (99.5% success with standard library)
- **Record format type classification** distinguishing emails, metadata, entities, and rich content
- **Folder/mailbox mapping** via a 16-byte reference pattern at offset 1520 in the original sample. Other profile layouts may expose folder definitions without recognizable message references.
- **ObjectType classification** -- uint16 at offset 44 in 0x10013 records distinguishes emails (0xBF), folders (0x4D), contacts (0xE0), calendar items (0x68), and search sessions (0x120)
- **Incoming/outgoing mail filtering** -- folder membership enables direction-based filtering (Sent Mail = outgoing, all others = incoming)

### Recovery completion criteria

Every observed redacted or unavailable resource must either be recovered
with verifiable evidence or have a documented exhaustion of applicable,
authorized read-only local sources. This includes all address roles
(From, To, Cc, Bcc, and Reply-To), message metadata, bodies, inline
resources, attachment metadata and bytes, and folder, conversation, and
category relationships. Track known missing values separately from
unverified presence so optional fields are counted accurately.

For each remaining gap, record aggregate counts, the local sources and
layouts checked, the evidence required to verify a match, and why the
available evidence cannot resolve it. Distinguish absent local data,
diagnostic redaction, ambiguity, and unsupported decoding. Keep gaps open
when an applicable source or decoder still needs investigation. Report
counts and evidence without publishing mailbox contents or addresses.
Refresh the separate SQLite cache and recount gaps after verified
recoveries. Outlook stays read-only throughout.

### What Does Not Work (Yet)

The original sample recovered 59% of bodies through five resolver paths.
That rate applies to that sample. An unresolved body in another snapshot
may reflect a missing download, unavailable local bytes, or an unverified
format or ownership link. The Outlook integration reports these states
separately in its current body coverage views. Sentinel blocks provide
display timestamps. Verified send and received times require additional
layout or sync evidence.

| Gap | Description |
|-----|-------------|
| Structured property decoding | The property format within decompressed records is not decoded as structured TLV. Relies on heuristic regex extraction. |
| Folder and category membership across profiles | Folder definitions are recoverable in some layouts. The fixed message offset is sample-specific, and category assignments require a separate decoder. |
| Attachment-to-message association | Explicit cache paths are tied to the source record. A non-mail reference can be linked when exactly one validated MessageHeader names the identical cached path. Remaining links require structural evidence. |
| Index page traversal | The Cola decoder validates index nodes and the integration corroborates specific index targets. Complete traversal and current-record selection across layouts remain unverified. |
| Calendar event fields | Typed sync observations recover event fields and participants. Complete coverage of the physical calendar layouts remains unverified. |
| Recipient differentiation | Typed metadata and corroborated local layouts recover roles for some records. Redacted, missing, and conflicting recipient evidence remain open. |

---


### Mixed object ID references at offset 48

The 32-bit field at payload offset 48 can match the embedded local ID of
another validated mixed header. A profile scan found a chain of type pairs
`0x2A9 → 0x2A8 → 0x2A5 → 0x2A4`. The field matched a single target type for
19, 120, and 28 physical source headers respectively. The `0x2A8` group also
contained one unresolved reference. Duplicate physical records can share a
local ID. These observations establish ID and type agreement, and the object
names, direction of ownership, and live records remain unverified.

### Mixed message header body reference

A validated mixed message header (object type `0x00BF`) stores a little-endian
rich body record ID at payload offset 294. In 647 independently matched
header/body pairs, this value agreed with the body blob's Cola index record ID.
Recovery requires a unique verified blob address for the ID, matching display
timestamps, complete HTML, and agreement with any independently confirmed
Internet Message-ID. If the blob contains several Message-ID candidates, the
header must contain every one of those candidates. Additional header candidates
are allowed because the header can contain strings absent from the rich blob.
When the timestamps differ or are missing, the verified address can still recover the body
if the header and blob carry identical Message-ID candidate sets and the
stored preview matches the beginning of the body text under the rules below.
Index address and size agreement does not establish entry liveness.

A separate recovery path matches a rich blob to the header by display time,
Message-ID candidates, and the stored preview. It requires a single distinct
HTML candidate with a closing tag. The normalized preview must match the
beginning of the body text and contain at least 40 characters. If spacing
differs between the preview and the HTML rendering, the matcher can ignore
whitespace when at least 40 non-whitespace characters match. Conflicting
HTML candidates leave the preview in place.

## 17. Approach to Further Reverse Engineering

### Coverage milestones

- Validate record enumeration against Cola allocation and indexes, including free slots, duplicate IDs, and profile changes.
- Resolve declared-length discrepancies by layout variant. Slot-tail recovery accepts the observed pairs of one extra compressed byte with a two-byte decoded overrun, or two extra compressed bytes with a three-byte overrun. It requires full consumption within the final slot and preservation of the original prefix before trimming to the declared length.
- Identify message property types with fixtures that change one value at a time. Cover sender and recipient roles, Internet Message-ID, timestamps, read/flag/download state, folder membership and category assignments.
- Link bodies and attachments by validated identifiers. Compare downloaded, remote-only and unavailable content against ground truth.
- Map calendar, contact, and other record types with controlled source fixtures. Keep unknown types observable in aggregate audits.

For each milestone, add positive and negative fixture tests and record observed coverage separately from format claims. A successful decode on one Outlook profile does not establish coverage across profiles or versions.

### Research techniques

1. **Differential analysis**: Create an email with known content, sync Outlook, compare the HxStore before and after to isolate the new record and map exact byte offsets to known fields.

2. **Index page parsing**: Decode the Cola B-tree structure to enable efficient lookups instead of sequential scans. The `Cola::IndexPage` and `Cola::KvStoreReader` symbols provide clues about the node format.

3. **Property tag identification**: Microsoft Exchange uses MAPI property tags (e.g., `PR_SUBJECT = 0x0037`, `PR_SENDER_EMAIL_ADDRESS = 0x0C1F`). Scanning for known tag values near property data could reveal the encoding scheme.

4. **Section marker analysis**: The `00 01 00 00 00 00 01` section markers divide records into logical groups. Systematic analysis of content between markers across many records could reveal the property layout.

5. **Cross-platform comparison**: Windows Mail uses the same HxStore.hxd format (magic "Nostromoh"). Comparing Mac and Windows files could clarify platform-specific vs. universal structures.

6. **Compaction/WAL analysis**: The file may have write-ahead log mechanics. Observing the file across multiple sync cycles could reveal these patterns.

7. **Dynamic analysis**: Using LLDB or Frida to hook `Hx::Compressor::CopyStreamToCompressed_LZ4` and `Cola::StoreObject` methods at runtime could reveal the exact serialization format used when writing records.

8. **Property offset mapping via `_messageDataId`**: The `_messageDataId` field appears at known offsets (632, 652, 848) in decompressed 0x10013 records. Cross-referencing these positions with other known field values (subject, sender, dates) across many records could build a proper property offset map, replacing heuristic extraction with structured field decoding.

---

## References

- **Boncaldo's Forensics Blog (2018)**: First public research on HxStore.hxd. Identified the "Nostromoh" magic header (Windows variant). Noted the format is undocumented.
- **"Navigating the Windows Mail database"** (ScienceDirect): Academic forensics paper analyzing the format.
- **LZ4 Block Format Specification**: https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md

No other public documentation of the Nostromoi/HxStore internal format is known to exist as of March 2026.

### Folder observations from New Outlook sync diagnostics

The local `Osa` response files are independent of the HxStore binary format. An explicit message header carries a nested `ViewId/ImmId`, and `GetFolder` responses associate those immutable folder IDs with names. `hxdecode.sync_folders.SyncFolderIndex` corroborates one HxStore Internet Message-ID candidate with the display timestamp and requires a unique remote item identity. The resulting folder observation carries the source response's log time. It is historical evidence and cannot prove a folder is still current after the last observed sync response. New Outlook category assignments remain unresolved.

### Calendar observations

`hxdecode.sync_calendar.iter_appointment_observations(profile)` reads explicit appointment structures in successful local `SyncAppointmentHeader` and `GetAppointmentBody` responses. The observations retain their account, calendar and item identities, event interval, and response timestamp, without assuming that repeated item IDs represent a single occurrence. Diagnostic placeholders are omitted from user-facing title, location, and category values. Redacted categories are counted separately. The API preserves explicit participants and their response status without copying appointment bodies.

The tested profile yielded 118 appointment observations covering 19 account/calendar/item identities and 21 observed intervals. None of those identities matched the six validated binary 0x68 mixed objects in the scan. These are distinct persisted observations, not a binary HxStore calendar decoder or a complete/current calendar.

### Acknowledged mail actions

`iter_message_actions` pairs local `FlagMessage` and `MarkMessageRead` requests
with unique success responses by account, operation, and request GUID. It
preserves the explicit immutable item IDs, action values, and observation
times. Acknowledged same-mailbox `MoveMessage` requests additionally preserve
the explicit destination folder ID. These events describe historical acknowledged actions.

### Folder corroboration through shared body blobs

A local cache can recover some folder placements from a directly filed or
sync-bridged sibling when both records resolve to the same complete HTML
blob. Require exact display time, sender address, subject, and at least one
shared Message-ID candidate. Retain the source record offset, reject
conflicting folder or account evidence, and preserve any independent folder
observation on the candidate message.

For slot-backed bodies, a filed sibling can also point at the original inline
body slot through its recovered body record ID. Verify that the target local
ID appears at one enumerated slot, that both copies contain complete matching
rendered HTML, and that the display time and single Message-ID candidate
agree. Conflicting sender, account, or folder evidence leaves placement
unresolved.

Rich blobs can also point to external `EFMData` HTML files. The decoder retains
the explicit profile-contained path, exact Message-ID candidate set, and
display time. The cache accepts a single distinct complete external body
when a sufficiently long stored preview matches the body prefix. It keeps
the blob offset and the relative filename as provenance.

### Mixed section header inventory

`iter_mixed_section_headers` finds bounded section headers only inside a
validated mixed record. It checks the marker placement, version, reserved
word, and both copies of the declared length. Common subtype/object pairs in
MessageHeader blobs are `0x060F/0x00C9` and `0x031E/0x016A`. This scan
preserves structural offsets and does not interpret intervening bytes as
properties or category assignments.

The `0x031E/0x016A` section in validated mixed message headers contains
explicit attachment paths. Its presence agreed with direct path references
on 3,108 cached mixed message headers in the audited snapshot. An attachment
reference retains the section offset only when its exact stored path occurs
in one such bounded section. This evidence does not interpret size fields
inside the section.

The main `0x060F/0x00C9` section at offset 270 also carries .NET tick
timestamps at absolute offsets 562 (received) and 1002 (sent). The decoder
requires that both offsets lie inside the recognized section. Both fields
were corroborated against independent sync observations, including records
where sent and display timestamps differ.

Six non-mixed mail slot formats share another timestamp layout. With the
first valid display-time sentinel as the anchor, the sent timestamp is at
`+448` and the receive timestamp occurs at both `+8` and `+552`. The decoder
checks that the receive ticks agree exactly and that the sent timestamp is
plausible before exposing either field. The viewer favors separately observed
sync timestamps when both sources are available.

Alternate mail slots can carry the same `[folder, 0, 2, account root]`
reference at `+628` from the validated display-time sentinel. Require the
receive-time copy at `+552` to match the sentinel value. The cache resolves
the pointer against a typed folder with the same account root and preserves
any independent sync folder unless the existing folder bridge agrees.

Slot formats `0x108F1`, `0x104F5`, and `0x104FD` can use a shorter layout anchored at
payload offset 311. The folder pointer is at `+316`. The receive-time copy
is at `+456`, and two independent root fields at `-24` and `-8` must agree
with the account root in the pointer.


Some `0x02B0` slots replace the second display-time sentinel with another
plausible timestamp. Accept this variant only for the expected rich-slot
prefix and a valid send timestamp, with the receive ticks repeated at the
usual offset. This locates the folder pointer and recovers send/receive
timestamps. The adjacent timestamp's meaning remains unverified.

In rich `0x0260`, `0x02B0`, and `0x02B1` slots, a recipient list can appear after the closed HTML
body and immediately before the timestamp anchor. Accept it only when
the trailing UTF-16LE address/name pairs are complete, contiguous as
fields, distinct by address, and agree in number with the independently
observed recipient count. In a mixed-role list, the binary role of each
recipient remains unresolved.

Typed `IPM.Schedule.Meeting` messages can be corroborated by the same exact
Internet Message-ID and display-time checks as ordinary mail. Successful
sync headers supply an explicit `MeetingHeader/CalendarItemReferenceId`.
The cache links it to an event's `GlobalObjectId` within the same account,
retaining distinct occurrence bounds where available.

When a typed mail record has several Internet Message-ID candidates or no
usable display timestamp, independent sync evidence can still corroborate an
identity. Require one candidate identity with exact local sent and received
timestamps, and require those timestamps to differ from each other. An
available display timestamp must also agree.

A rich HTML blob with a different display timestamp can still corroborate
a preview-only record. Require the confirmed Internet Message-ID, compatible
candidate IDs, exact and distinct sent and received times, one distinct
complete HTML body, and a matching stored preview prefix.

Calendar category assignments can retain a catalog ID even when the label in
the event response is opaque. Correlate the exact value from an explicit
calendar category field to a unique master category ID in the same account.
The cache records the category ID and observed event occurrence. It does not
copy the opaque value into the assignment or apply the event's categories to
meeting mail.

The calendar reference index looks for exact ASCII and UTF-16LE encodings
of calendar sync GlobalObjectIds in decoded slots and blobs. It also
records which observed intervals have both UTC timestamp fields present
as little-endian .NET ticks in the same payload. A payload may contain
references to several events. An identifier or timestamp match does not
establish the payload's type, ownership, or category assignment.

### Mixed message recipient coverage

The bounded `0x060F / 0x00C9` section of mixed `0x10013` message
headers is not a verified recipient list. In a read-only profile audit
of 1,380 slots with independently observed recipient counts, 1,355
contained only the same distinct address as the cache's sender field
across these sections. Among 266 slots with recipient evidence from a
verified rich-record alias, only four had any non-sender address in
the section that matched a recovered recipient. None matched the
whole recovered list once the sender was excluded. The bounded
`0x031E / 0x016A` sections yielded no standalone UTF-16LE email
addresses in this sample.

A standalone address in the mixed header therefore remains unassigned
to a recipient role. Supported rich-record lists and verified aliases
remain usable. The remaining work is to identify an independently
validated recipient object or cross-record reference for mixed records.

Additional slot formats `0x0360`, `0x104F1`, `0x106F0`, `0x108F1`,
`0x109F0`, `0x210F4`, `0x30FF1`, and `0x310F4` can carry the same
timestamp block. Recovery still requires the exact repeated receive
timestamp and a valid send timestamp at the established relative
offset. Some records of a supported format lack this layout.

A `0x10CF1` slot carried the same timestamp layout. Its proposed send,
receive, and display times matched a single sync record by exact
Internet Message-ID. In contrast, 81 `0x108F1` and 10 `0x104F5` messages
without a recovered send time repeated the display timestamp at
offset +456 from the sentinel. These repeats supply no verified send
time. One other `0x108F1` message carried the supported timestamp layout
and matched its independent sync timestamps.

### Address pairs after the display timestamp

Some rich blobs have a separate sequence of adjacent UTF-16LE
address/name pairs after the display timestamp. Even when the first
address matches the known sender and the number of remaining pairs
equals the sync recipient count, this sequence is currently
unverified. In 46 independently identified messages with a complete
one-address list from the supported layout, the corresponding
one-address sequence after the timestamp contained a different
address in every case. That mismatch rules out using pair count and
sender agreement alone to assign these addresses to the message.

A scan of the message body boundaries found no second HTML document
after the timestamp in 1,033 rich blobs whose trailing address count
equalled the sync recipient count plus one. Their Internet Message-IDs
were in the trailing region. The trailing address pairs therefore
cannot be dismissed as part of a second HTML body, but their
relationship to the identified message remains unresolved.

The companion `Outlook.sqlite` in the tested New Outlook profile has
a `Mail` table with recipient, To, and Cc columns and a separate
`Mail_Categories` join table. Both tables had zero rows in the
read-only audit. The `Categories` catalog contained eight definitions.
The presence of legacy SQLite schema does not establish that New
Outlook populated it with assignments or recipients.

### Attachment corroboration limits

In the tested snapshot, 2,168 local attachment files had a decoded
message link, 733 had decoded references without a message link, and
153 had no decoded reference. An attachment reference in a rich blob
with a sync-confirmed message identity remains a candidate on its own.
The sync attachment IDs did not appear verbatim in unlinked paths,
and the sync descriptor sizes did not match the local file sizes on
already linked messages. These checks did not establish a new
attachment-to-message association.

For size-matched attachment sections without an assigned message, an
exact UTF-16LE string search found no cached immutable Outlook item
IDs. Six paths contained a known Internet Message-ID elsewhere in the
blob. Two also matched the cached sender and exact send and receive
times. Neither of those two matched the cached subject or had a
positive Outlook attachment flag. Those partial matches are
insufficient to assign the files to either message.

Run `hxdecode audit --objects` to count slot formats by payload decode
status, unrecognized mixed headers, typed slots and blobs, and bounded
mixed sections without printing their contents. A declared-length
payload can still contain an unrecognized record layout.
Unclassified top-level `0x00C9` blobs commonly contain one
`0x01B2 / 0x01B1` section. A repeated section layout does not
establish its semantic type or relationship to a message.

### Category ID namespaces

The account category catalog and the local OMC catalog use the same
16-digit identifiers for six definitions in this profile. The master
catalog uses a different identifier format. The catalogs did not
share exact IDs or exact diagnostic name tokens within the same
account.

A read-only scan of decoded slots and blobs found none of the 13
master IDs as exact ASCII or UTF-16LE strings, as ASCII hexadecimal
suffixes, or as the eight-byte value of the hexadecimal suffix in
either byte order. The account IDs have seven zero bytes when
interpreted as eight-byte hexadecimal values, and those byte patterns
occur tens of thousands of times. Their occurrence alone supplies no
evidence of a category assignment.

The rich meeting slot formats `0x04B0` and `0x50FF1` can also carry
the repeated receive-time layout. In the tested profile, all four
verified meeting messages in these formats matched both Outlook
sync timestamps. A slot must still pass the same timestamp checks.

A counts-only scan of message, item, and category response logs
found category fields only in the two category catalog operations.
This profile had no category-specific request or response outside
those catalog operations. The account catalog logs use the status
`Ok`, and the master catalog logs use `Success`.

Paired local `UpdateEvent` requests and successful acknowledgments
provide historical calendar category lists when both carry the same
immutable event ID. The decoder retains the requested calendar ID,
observed time, visible names, and a count of redacted entries.
These observations carry no message identity.

### Full-body hash key observations

The GetMessage response exposes a signed 32-bit decimal `BodyHashKey`.
For 2,377 independently linked message slots, the little-endian integer
occurred in 1,043 payloads. None contained the decimal value as an ASCII
or UTF-16LE string. In format `0x02B0`, 695 of 1,021 linked slots
matched at offset 1671 and 305 matched at offset 2441. A smaller group
matched at neighboring offsets. Other formats require separate layout
verification.

The value is shared by distinct server item IDs. It corroborates a body
property on a message already linked by independent evidence. The
observed matches do not establish the hash algorithm, identify the body
bytes, or prove ownership of an unlinked record.

The same key was also found in all 2,469 decoded body blobs with an
independently linked message and an observed full-body hash key. Of
those, 2,428 matched at offset 1671 or 2441. The other matches were
at offsets 1675, 2445, 2449, or 2457. This links the property to the
rich body layout as well as the corresponding slot layout.

Two preview-only messages shared a key and preview prefix with a
different complete cached message in the same account. Both pairs
differed in Internet Message-ID, sender, subject, and send and receive
timestamps. A key and preview match alone are insufficient for body
recovery.

### Named-property category check

A read-only scan of 5,462 length-valid slots and 12,061 decoded
blobs found no literal `PS_PUBLIC_STRINGS` property-set GUID in
binary, ASCII, or UTF-16LE form. Two untyped blobs contained the
UTF-16LE substring `keywords`, but neither contained it as a
standalone extracted string or carried an `IPM.Note` marker.
Other encodings and property identifiers remain unverified.

In the sampled GetMessage logs, all 5,664 observed `MipLabelId`
fields were empty. This field yielded no message category evidence.

### Local category labels in an untyped blob

An exact UTF-16LE label scan across the same 5,462 slots and
12,061 blobs found all six distinct local OMC category names together
in one untyped 10,989-byte blob. Each name occurred once. The five
successive label starts were 264 to 270 bytes apart. The blob did not
contain any of the six exact textual catalog IDs, an Internet
Message-ID candidate, or an `IPM.Note` marker. It had no verified
index target or cached message body link. The repeated layout is
evidence of a category-bearing record and warrants further format
analysis. Message assignment semantics remain unverified.

All six label strings in that blob follow the same 23-byte prefix.
The prefix occurs 18 times in the blob and was absent from the other
decoded payloads in the snapshot. Its first six occurrences are
followed by the catalog labels. Its other 12 occurrences have a
different immediate layout, so the prefix alone cannot identify
an entry. No single tested offset around the text matched all six
catalog color codes or IDs. The blob remains a candidate for catalog
storage. Its record type and relationship fields are unresolved.

Accounting for the UTF-16LE name length corroborates all six catalog
IDs. Treating the textual ID as hexadecimal, the two eight-byte windows
start 57 plus the name's byte length and 13 plus the name's byte length
before the name, respectively. They match the little- and big-endian
representations. The significant bytes in the observed small IDs do not
establish the native width or byte order for larger values. The matches
verify the label-to-catalog-ID association without identifying messages.

A separate read-only pass checked for the two binary ID windows at
the catalog's 44-byte separation without requiring a label. The
pattern appeared in 18 blobs besides the verified catalog in that
snapshot. None of the 18 had an Internet Message-ID candidate or
a cached message body link. One had a verified Cola index link to
the blob itself. The verified catalog had seven such pairs and six
corroborated labels, so a bare ID pair can occur outside the decoded
label layout even within the catalog. No message assignments were
inferred from these pairs.

### Reaction activity identity

Successful activity-feed responses preserve the last reaction time and
reactor count, while actor, subject, preview, and reaction type may be
redacted. Eight observations in one profile referred to one activity
message identifier. It did not match the item's immutable ID, Internet
Message-ID, network ID, conversation ID, or thread ID in the cache.

The activity ID and 5,604 independently observed sync header IDs all
decoded to 76 bytes. One header identifier differed by one byte. Its
exact diagnostic subject token also differed, so the near match was
insufficient to join the activity to that header.

The paired UpdateReaction logs contained one acknowledged item in
this profile. Five later GetMessage responses for that exact account
and immutable item ID repeated the request's opaque owner reaction
type token. This corroborates the acknowledged operation with a
subsequent message state observation. The token does not reveal the
reaction type or identify the separate activity-feed item.

A read-only exact-string check covered two profile HFL files and
seven other OMC configuration or text files. None contained any of
the six catalog labels or textual IDs in UTF-8 or UTF-16LE. This
check covered literal values only. The HFL record layout and possible
encoded membership data remain unverified.

A read-only structural pass over the two HFL companions found 3,333
and 2,925 occurrences of the big-endian `DEADBEEF` byte sequence and
no little-endian occurrences. None of the four-byte words within
24 bytes of a marker equaled the distance to either adjacent
marker. No surrounding byte position was constant across the
markers within either file. Marker hits therefore do not establish
record boundaries. HFL framing and field semantics remain
unsupported.

### Small metadata slot reference

Of 332 format `0x0150` slots with a verified repeated self-ID,
323 carried the same nonzero, non-self 32-bit identifier at
offsets 87, 107, and 115. In this snapshot 92 of those references
matched a unique length-valid `0x02B0` slot with that ID. Of those
92 targets, 22 were also corroborated by the Cola index. The
reference establishes a candidate relationship to a rich slot.
The purpose of the referencing metadata remains unverified.

A field audit found two payload size groups among 333 small metadata
slots. The 133 slots with 280-byte payloads all contained the same
single extracted UTF-16LE string. The other 200 had more variable
text. The scan found no URL, email address, ISO date, or attachment
path at the start of an extracted string. None of the 92 linked
slots contained its target's exact send, receive, or available
display timestamp as a little-endian .NET tick value. The repeated
identifier remains the evidence for the candidate relationship.

The variable-length subtype has text associated with the referenced
body. Among 56 linked records in this subtype, 53 had at least one
normalized, word-bounded text match in the linked body and 50 had at
least two. A rotated pairing of the same records and bodies produced
19 and 9 matches at those respective thresholds. No target subjects
matched. None of the 36 linked fixed-length records had such a body
match. These checks support a body-text relationship for the
variable-length subtype. They do not establish the semantic type of
each string or show category membership.

The same repeated self-ID layout also verified 1,686 length-valid
`0x0190` slots, five `0x0160` slots, two `0x0191` slots, and two
`0x01B0` slots in the tested snapshot. The repeated non-self field
was present in 1,371, five, one, and zero slots of those formats,
respectively. The largest solved group was 296 `0x0190` records
whose reference matched a unique length-valid `0x02B0` slot. The
shared offsets establish a common structural layout while the
semantic relationships remain unverified.

A wider word scan showed that the two common hash locations
actually begin adjacent equal signed words. Paired fields also
occur at 2449 and 2457. A single occurrence, such as at 1675 or
2445 with no matching preceding word, remains unverified. The
decoder requires a unique matching pair. The remaining
timestamp-matched, multi-ID blob lacked an observed sync hash
key, so its exclusion is due to missing corroboration.

An additional timestamp-matched rich blob had an exact network
message ID and a corroborated secondary hash word. It carried an
explicit EFMData path and no inline HTML. The referenced local
file was absent during the read-only audit, so this body remains
unavailable.

The current mixed-section audit found 442 GUID-bearing references
to six typed folder records. Each of the three GUIDs occurred with
two distinct folder IDs. All six targets had the same local account
root, and that root had no verified mapping to a sync account.
None of the GUIDs matched a textual folder ID or appeared in the
decoded binary folder IDs from the folder, well-known folder, or
search-folder catalogs. The GUIDs can group local references, but
their meaning and any connection to email categories remain
unverified.

A case-insensitive exact scan found the three mixed-section GUIDs
outside their known sections in 23 untyped blobs and three
`0x0190` slots. None of the 23 blobs carried an extracted
Internet Message-ID, an `IPM.Note` marker, an HTML body, or a
verified body link. Eighteen untyped blobs carried all three GUIDs
at stable positions 18,811, 9,985, and 4,345 bytes before the end
of the decoded payload. These recurring positions describe a
shared layout. They do not establish message ownership.

All 18 three-GUID blobs shared the same byte-for-byte 18,811-byte
tail, while their preceding bytes formed 14 distinct groups. The
GUID occurrences therefore reflect one repeated tail layout. A
scan found no little-endian typed folder ID within 1,000 bytes of
any of the three GUID fields in that tail. A separate scan of
9,067 bounded local sync responses found none of the three GUIDs
as literal text.

A bounded tail audit of 34 length-mismatched slots tested up to
16 additional bytes, staying within the last occupied slot. None
produced a complete decode with the declared payload length. A
subset of `0x0190` slots stops with the input exhausted and a
four-byte gap. The cache retains a repeated metadata reference
from that prefix only when the self-ID and reference layouts
both validate. The slot retains its length-mismatch status.

A follow-up bounded scan of 36 mismatched slots (eight with the mail
class marker) tested every available byte through the last occupied
slot boundary. None produced the declared length or at most nine bytes
of overrun with a valid complete stream and matching decoded prefix.
One length-valid slot shared the same local record ID and format, but
its bytes did not match the recovered prefix. Two same-ID Cola blob
targets did not pass the bounded indexed blob read. These observations
supply no verified replacement payloads. The counts-only
`audit --objects` command reports the remaining failures by format,
stop reason, and decoded length gap.


A later cache audit reconciled 36 incomplete slot decodes and 13
incomplete sequential blob decodes with independently decoded fields.
Seven incomplete slots corresponded to a complete cached body, and six
others had a verified metadata target. One additional slot contained
closed meeting HTML without a matching message or calendar identity.
Two overlapping blobs decoded through independently verified index
spans, one of which linked to a cached body. The physical decode
failures remain in the inventory when separate evidence supplies some
of their fields.

### Recipient directory limits

The local GetContact and GetPdl responses in this profile carried
sync state but no contact or distribution-list records. The HxStore
scan found no validated mixed contact objects. SyncRecipients
contained 566 entries, all with redacted email addresses. Of 142
distinct account-scoped directory address tokens, 76 also appeared
among 94 distinct redacted To, Cc, Bcc, or Reply-To tokens in
GetMessage responses. This verifies shared token equality across
the two sources. The directory exposes no clear addresses to add
to the verified recipient mappings.

All six corroborated cross-folder copy pairs in the audited cache
already had complete recovered recipient sets. Three cached
messages still had redacted recipient counts and no verified
recipient recovery. Two of those supplied an unambiguous address
token. Neither token occurred in a redacted From address that
could independently be paired with a recovered sender address
in GetMessage. The copy and sender checks provided no additional
recipient addresses.

### Mail cache coverage snapshot

The local Outlook integration's read-only SQLite audit reported
5,561 slots across 36 format values, with 35 length mismatches.
It recorded 12,203 blob candidates, of which 12,187 passed the
decoded-length check. These counts describe structural coverage
in one profile.

The same cache contained 4,352 logical messages. Of those, 4,351
had a folder assignment, 4,174 had a recovered outer HTML closing
tag, 176 were preview-only, one contained partial HTML, and one
referenced an unavailable external body file. The cache retained
1,375 additional, independently folder-listed sync headers
without corresponding imported messages, and 41 message-linked
attachment paths lacked a local file.

The category audit verified six local catalog definitions against
a decoded HxStore blob. The two corroborated category update
links apply to calendar items. Verified email category
assignments, remaining format semantics, and full local message
and attachment coverage remain open.

A later preview-body audit found 130 preview-only messages. Of these,
48 had a confirmed non-truncated sync body hash and redacted sync body
values. None had a complete same-account body with the same hash in
the live cache or retained archive. The other 82 had no confirmed sync
body hash. None of the 130 had a verified slot or blob body pointer or
a locally available external file with complete HTML in that snapshot.

A subsequent cache refresh retained one `zero_offset` fragment in
`hxstore_unidentified_mail_fragments`. The fragment had less than
half its declared decoded length, empty formatted HTML, and no
recoverable envelope or folder identity. The logical viewer listed
4,352 messages with folder assignments after excluding that fragment.
The underlying slot remains available in the cache for analysis.

The six rows in the latest sync category list shared one account and
one nonempty `Tag` value. The category tag cannot distinguish the six
catalog entries in this profile and supplies no email assignment.

### Whole-profile sync category audit

A read-only pass parsed all 16,360 local compressed XML sync
documents without a parse failure. Category-named fields occurred
in appointment and calendar responses, category catalog responses,
event updates, and initialization responses. The five initialization
responses exposed only the `SupportsCategories` capability.
No document contained both a category-named field (or `Keywords`)
and a `MessageHeader`, `MessageData`, or `FlattenedMessage` element.

A later read-only audit parsed 17,503 documents and separately counted
mail retrieval and mail mutation contexts. It found category fields in
zero of 3,931 mail retrieval or message-record documents and zero of
550 recognized mail-action documents. Calendar contexts had category
fields in two requests and 38 responses. The audit counts XML names and
attributes without using field values as membership evidence.

A case-insensitive scan for all 19 known textual catalog IDs found
apparent matches in seven GetMessage, two GetMessageHeaderById,
and seven GetNotification documents. Every such match was a
substring of a `CalendarItemReferenceId` value. None was a full
field value or attribute. These checks rule out those apparent
text matches as email category evidence in this snapshot. Encoded
membership and other binary representations remain open.

The expanded audit recognizes folder message-ID listings, batch
header reads, and search result sets. It also counts category-like
fields in untyped portions of otherwise mail-bearing documents.
Across 17,691 parsed documents, 6,403 had a recognized mail retrieval
context and 550 had a mail action context. No category-like field
occurred within those contexts or in an untyped sibling context in
the same documents. Calendar contexts still contained such fields
in 40 documents.

### Local attachment coverage by message

The cache's per-message audit found 1,803 available path references
and 41 missing path references across 39 messages. Another 43 messages
had sync descriptors without decoded paths. Of 1,902 sync descriptors
on logical messages, 1,737 linked to local files through the corroborated
attachment identity view. The file inventory also contained 153 files
without a decoded attachment reference.

An exact case-insensitive filename comparison used the decoded section
name when available and otherwise the path basename. None of the missing
references matched a filename in the inventoried files. This comparison
does not establish whether renamed files or other storage locations hold
the same attachment bytes.

Among 1,737 existing attachment identities, 1,710 local files had
creation and modification times within one second of a matching
full-download acknowledgment. Of the 153 files without decoded
references, 135 had a size shared by an unlinked download, but none
matched either file timestamp within 60 seconds. Size alone does not
identify those files. For decoded paths already assigned to a message,
the timestamp check can distinguish same-message attachment descriptors
when size agrees and both candidate directions are unique.

### Category evidence in companion files

Neither HFL companion contained any of the six confirmed OMC
catalog ID pairs in the same opposite-endian layout and 44-byte
spacing seen in the decoded HxStore catalog. Neither contained
the HxStore file magic or the known .NET timestamp sentinel.
An identity control sampled 24 independently linked messages.
Across the two files, none of the 72 immutable-ID representations,
96 network-ID representations, or 48 Internet Message-ID
representations matched. The controls used literal text and, where
applicable, full decoded binary identifiers. These checks cover
uncompressed occurrences only. HFL framing remains unverified.

All eight legacy SQLite category definitions had an empty Exchange
GUID field. That field supplies no category key to bridge from
the legacy catalog to New Outlook messages.

In a later snapshot all 13 master-category entries used diagnostic
redaction tokens for their IDs. The separate account category list
had six visible IDs. None of the 37 physical category candidates
in that cache joined an independently identified mail item.
The sync audit reports master entry and redacted-ID counts so
placeholder identifiers remain distinguishable from catalog keys.

### HFL frame boundaries

A wider structural scan found an unsigned little-endian length
28 bytes before the big-endian `DEADBEEF` marker. At corroborated
boundaries, the length equals the marker-to-marker distance.
The earlier 24-byte scan did not reach this field.

`hxdecode.hfl.iter_hfl_frames` returns the header offset and declared
size when the length reaches a second marker. It can resynchronize
after an invalid length and leaves a trailing frame without a
successor unverified. The two local companions yielded 3,317 and
2,923 nonoverlapping frames, covering 52,372,322 and 52,368,907
bytes respectively. None of the 17 apparent gzip signatures
produced a complete stream in a bounded decompression check.
The frame contents and their relation to messages or categories
remain unresolved.

### HFL payload decoding

The observed frame variant has a 40-byte header followed by a raw
LZ4 block. The little-endian words at offsets 4 and 20 agree and
include the header in the expanded byte count. Offsets 12, 16,
24, and 36 carry 0, 2, 2, and 40 respectively in this variant.
The decoder checks these fields, requires the entire compressed
block to be consumed, and verifies the exact expanded payload size.

All 6,240 framed records in the two companions passed those checks.
A counts-only scan of the expanded payloads found the literal
`IPM.Note` in 211 frames and `MessageHeader` in 340. Neither
`Categories`, `CategoryName`, nor `Keywords` appeared in ASCII
or UTF-16LE. These token counts do not establish message ownership
or rule out structurally encoded category fields.

The expanded-payload scan for the six verified local OMC catalog
labels found zero ASCII or UTF-16LE matches in the original 6,240
frames. A control using immutable, network, and Internet Message-ID
representations for 24 cached messages also returned zero matches.
This was a sampled identity check and does not rule out identities
encoded differently.

The decoder can also validate a frame starting at the end of a
corroborated frame when the successor marker is unavailable. It
requires the full declared frame to fit in the gap and the LZ4
block to consume the declared bytes and expand to the exact
length. This recovered two additional frames in each companion,
bringing decoded coverage to 3,319 and 2,925 frames.

Run `hxdecode audit-hfl PATH [PATH ...]` to count verified frames,
decoded frames, and byte coverage without displaying their contents.
The two local companions yielded 6,244 decoded frames covering
104,820,749 stored bytes and 408,429,976 expanded payload bytes.

A scan of those payloads found no candidate meeting the verified
HxStore mixed header layout. The 211 frames containing the literal
`IPM.Note` yielded no Internet Message-ID candidates through the
existing UTF-16LE extraction and message-ID validation path.

No master catalog IDs occurred literally. Sixteen-digit account
catalog IDs had substring hits in 4,064 frames, but none matched
with alphanumeric token boundaries in ASCII or UTF-16LE. These
partial matches supply no verified category link.

### Records inside expanded HFL frames

Each observed inner record has a 16-bit little-endian record
length at offset 32 and a 16-bit header length of 40 at offset 34.
Record lengths are multiples of eight. The reader walks from
offset zero and yields boundaries only when the chain consumes
the entire expanded frame and every header and length validates.

One read-only pass partitioned all 6,243 frames in the live
snapshot into 4,958,604 inner records. The companions rotate,
so snapshot counts can differ from earlier audits. The
`audit-hfl` command now reports both partitioned payload counts
and inner record counts. Inner field semantics and email category
assignments remain unverified.

The 16 bytes at offset zero in each inner record were either
all zero or a version-4 UUID in network byte order across all
4,958,604 records in one snapshot. Almost every distinct nonzero
value recurred within its companion. No value matched either byte
order of any of 4,054 independently observed network message
UUIDs. The evidence supports a repeated record identifier field,
but supplies no message ownership or category relationship.

The validated inner record API exposes the raw identifier, the
little-endian 64-bit word at offset 16, the three unclassified
32-bit header words, and the bounded body. The greatest observed
offset-16 values, interpreted as nanoseconds since the current
Mac boot, came within approximately 60 seconds and 4 milliseconds
of the two companions' modification times. This supports a
boot-relative clock interpretation on this host. The API leaves
the value raw because files from earlier boots need separate
epoch evidence.

A record-level scan found 466 records containing `IPM.Note`
and 177 containing the ASCII substring `Category`. All 177
category hits were embedded in longer alphanumeric tokens.
No record contained both markers, and none of the tested
category-specific field names occurred in these hits. These
records provide no verified per-message category assignment.

Three additional sync-only bodies shared the same repeated record ID
at offsets 39, 59, 67, 87, and 107. One used prefix 4 with the meeting
request class. The other two used prefix 2 with the out-of-office
template class as the first extracted string. Both out-of-office
record IDs agreed with their Cola entries. The decoder recognizes
these layouts without treating other note subtypes as ordinary mail.

A prefix-4 meeting request blob carried the matching signed body
hash twice, starting at offset 2350. The exact Internet and network
message IDs and send, receive, and display times all matched the
same folder-listed sync item. Of five prefix-4 meeting blobs with
a known network identity, three used the existing offset 1671 and
one used offset 2350. The additional offset is accepted only for
a validated meeting blob with an exact network ID. Multiple
matching hash locations remain ambiguous.

A further complete prefix-2 body for a folder-listed sync item
matched the Internet Message-ID and all three observed timestamps.
Its body hash appeared in the known secondary field at offset 1675,
and the payload contained no recognized competing network message
ID. The alternate corroboration path requires all three timestamps
and does not extend to the secondary field at offset 2445.

### Standalone legacy category definitions

The observed `.olk15Category` files carry a fixed 12-byte signature,
the same record ID at offsets 12 and 108, six raw color bytes at
112, and a UTF-16LE name at 118. The length field at offset 72
counts name bytes, and the observed trailer is 68 bytes.
`decode_legacy_category` validates the layout without inferring
the color encoding or category membership.

All eight files matched their legacy SQLite definitions on record
ID, name, and raw color. The legacy mail category join remains
empty. The one legacy contact-category row did not join to a
catalog definition by category record ID. The two ancillary SQLite
files held lock and settings tables. An additional literal scan of
the profile's legacy records, root logs, telemetry and configuration
companions produced no New Outlook master catalog IDs and found
local category names only in the known OMC category catalog.

The latest category pair audit found 28 untyped, prefix-1 blobs
with 50 pair occurrences. Of those, 49 shared the same exact
52-byte window. One blob had a Cola index link. None had a
verified metadata reference, mixed object header, Internet
Message-ID, or mail body link. Nearby unused numeric IDs
produced no corresponding pair hits. The prefix-6 catalog
blob had seven pairs, six with corroborated labels. The
repetition supports a shared binary structure, but supplies
no email category assignment.

All 50 prefix-1 pair occurrences encode the same catalog ID.
Four of the 28 prefix-1 blobs also contain the three verified
folder GUIDs, with six possible folder record targets between
them. Each of the four has exactly one category-pattern pair
before the first folder GUID.

All 25 blobs containing those three UTF-16LE folder GUIDs share
the same byte-for-byte 18,811-byte tail starting at the first
GUID. The four pair occurrences sit outside that repeated
tail. The pair and the folder GUID fields therefore occupy
separate portions of those blobs. Their co-occurrence supplies
no verified folder or message category assignment.

A prefix-one metadata layout begins with `01000000f001`, carries
a little-endian record ID at offset 6, and has `000000003700`
at offset 10. The field matched the outer slot ID in all 288
length-valid samples across formats `0x102F0`, `0x103F0`,
`0x105F0`, `0x10AF0`, and `0x114F1`. It also agreed with
355 independently address-and-size matched Cola blob entries,
including one category-pattern blob. The four category-pattern
blobs with a folder GUID tail use a different prefix-one layout.
The verified index identity does not establish category membership.

The alternate prefix-one layout starts with `010000003609` and
has `000000000127` at offset 10. Its record ID is repeated at
offsets 39, 59, and 67. The field at offset 6 disagreed with
all four outer slot IDs and all six independently matched Cola
entries. The repeated fields agreed with all ten witnesses.

All 25 decoded blobs of this layout shared one embedded record
ID. Four contained the category ID pattern. None was byte-for-byte
identical to any of the four decoded slots with the same ID.
This layout provides a per-entry index identity check, while
shared IDs alone do not identify a unique physical object or
establish category membership.

The alternate prefix-one signature generalizes across 294 observed
header variants with independent Cola witnesses. The prefix word
is one, bytes 10 through 14 are `0000000001`, and byte 15 equals
byte 4 minus 15 modulo 256. The ID must still agree at all three
offsets 39, 59, and 67. These checks matched 2,029 length-valid
outer slots and 965 address-and-size matched Cola entries without
a contradictory ID witness. Six Cola entries were already
verified by the specifically recognized variant.

For prefix values 2 through 5, the known repeated ID fields
at offsets 39, 59, 67, 87, and 107 also corroborate index
identities on payloads without a recognized mail class. A
prefix-2 alternative repeats the first three fields at
offset 159. Both checks require the observed header tag at
offsets 10 through 14. The address-and-size matched index
provided ten new witnesses for the first layout and seven
for the second. Mail classification continues to require
its own layout and message class evidence.

Two additional prefix-one variants retain the same three ID
fields at offsets 39, 59, and 67. The header's byte 14 is zero
in one variant, and byte 15 does not follow the previously
observed arithmetic relation in the other. The decoder now
requires the common header and all three matching ID fields.
A read-only control found 2,033 matching outer slot IDs and
825 matching Cola index entries for the generalized layout,
with no conflicting witnesses. The four remaining index
candidates with prefix `01000000660b` contain the index ID only
once, at offset 67, and have no corroborating slot.

The four remaining address-and-size-only blob entries share
one index ID and a 173-byte common header across their five
observed payload variants. No independently decoded slot or
fully verified blob entry corroborates that ID. The payloads
contain no recognized mail body or explicit external body
path, and the parser leaves their embedded identity unverified.

`iter_index_entry_checks` reports either a verified direct
link or the first failed check for each physical Cola entry.
The failure distinguishes absent and conflicting targets,
compressed-length disagreement, and missing or conflicting
record IDs. It does not decide whether an unmatched entry is
live or stale.

An audit of 184 unmatched index addresses found 89 inside already
decoded blob spans and 35 outside the store or with insufficient
bytes for a header. Two candidates crossed pages classified as
non-blob, but had exact indexed compressed lengths and decoded
to the exact expanded length. Both embedded IDs agreed with the
index. One also corroborated an imported message through its
Internet and network message IDs, all three timestamps, and
repeated body hash. This data is used only in the targeted
index recovery path. Sequential blob scanning still reports
the overlapping candidates separately.

The indexed mixed message header recovered on a data page
contains two bounded sections, `0x060F/0x00C9` and
`0x031E/0x016A`. The latter carries an attachment path that
already belongs to the matched message. The header's explicit
body reference agrees with the imported body's record ID.
Neither section produced a verified local category label,
exact catalog ID, or a corroborated category ID pair.

A length-valid slot scan found 23 category ID pairs in ten slots
across formats `0x0190`, `0x102F0`, and `0x114F1`. Sixteen
pairs had the exact same 52-byte window as the prefix-one blob
pattern. The other seven had no exact blob window match.
None of the ten slots carried a verified category label,
a direct Cola index link, or a verified mail identity. The
2,417 slots with a verified mail identity had no pair hits.
The slot occurrences therefore supply no email category assignment.

A later read-only pass found one `0x0190` slot whose compressed
input ends seven decoded bytes short. Its decoded prefix still
verifies the repeated self-ID and reference fields. The reference
matches one length-valid `0x02B0` slot with an independently
corroborated Cola link. The cache retains the reference while
preserving the source's length-mismatch status. Across the 35
length-mismatched slots in the same snapshot, no complete slot
or blob copy matched the declared length, record ID, and entire
decoded prefix together.

The unified reference inventory resolved 18 of 19 incomplete
`0x0190` slots to unique physical targets. The other slot had one
partial target with closed HTML. Eleven unique blob targets lacked
index corroboration. Eight of those supplied complete HTML already
linked to a cached message. This accounts for their reference
relationships while preserving the original length mismatch.

The Outlook importer can use that reference layout to recover complete
prefix-three mail records without a sync counterpart. An aggregate
fixture accepted 14 distinct records with independently corroborated
local folder IDs, anchored message IDs, and closed HTML. One different
meeting blob shared HTML with an existing message but had a different
Internet Message-ID. It did not qualify for the prefix-three rule.

The same checks accepted 46 additional prefix-three records whose
unique references came from fully decoded metadata blobs. Their
Internet Message-IDs each occurred once across decoded prefix-two
and prefix-three blobs, and none appeared in a typed search result
in that snapshot.

A prefix-three envelope can store two adjacent Message-ID strings
after its mail class and adjacent label. The second ID agreed with
the independently confirmed Internet Message-ID in one prefix-three
control and in 116 prefix-two controls with the analogous adjacent
pair. The decoder requires exactly one pair and one occurrence of
each value. A local fixture accepted 90 previously unlinked complete
messages with unique primary IDs and verified folders. None had an
identical rendered body in the existing cache.

A later check recovered 33 more blobs whose primary ID appeared
among candidate strings in other cached mail. Every competing
record had an independently confirmed different ID and a different
subject and all three envelope timestamps. None of the 33 shared
rendered HTML with an existing record, and each primary ID had
one anchored occurrence across the decoded prefix-three blobs.

One previously unlinked prefix-two blob had a single anchored
Internet Message-ID, a unique metadata reference, complete HTML,
corroborated timestamps, and a verified local folder. The importer
preserves this message body and leaves the sender and subject unset
because the generic string positions disagreed with independent
headers in the control sample.

Eight further prefix-three messages passed the same envelope, folder,
and body checks but contained 11 inline content IDs without verified
local image paths. The importer preserves the complete HTML and
the viewer renders an unavailable-image placeholder for each unresolved
image. Message ownership does not establish attachment ownership.

The Outlook importer's local metadata rule also recovered 10
prefix-five meeting records with distinct complete HTML, verified
folders, and unique local metadata targets. Two additional candidates
shared the same rendered HTML and were withheld. A sender was preserved
only where the known repeated sender envelope validated.

An alternate request envelope repeats the first five class-adjacent
strings, the address at offsets -1 and +13, and the display name
and label around a third copy of that address. Requiring a unique
matching tail resolved the sender in three of nine previously
unresolved, locally corroborated meeting records. The label's
meaning and the meeting subject remain unverified.

Another request layout starts with the doubled meeting class section.
It repeats the sender address at offsets +12 and +16, then repeats it
again beside the same label and near the same display name. Four
additional cached requests met all checks. One more request repeated
the address and label, while lacking the repeated display name.
The decoder preserves its address with the display name unset. A
label mismatch still leaves the sender unverified.

Calendar reference matching also accepts the exact binary representation
of a structurally validated GlobalObjectId. A fixture verified that
the binary ID and both interval timestamps must agree for linking.
A read-only scan of the current decoded slots and blobs found no
binary matches among the 21 validated observed event intervals.

An eviction fixture removed both the attachment path reference and
its file inventory entry from a copy of the Outlook cache. The
viewer still served byte-identical archived bytes when the exact
account, item, attachment, and full-download size agreed. A
conflicting full-download size disabled the fallback.

Two Outlook attachment descriptors for one message shared an exclusive
set of two same-size, same-time candidate files. Their SHA-256 digests
were identical and neither file had a verified path assignment. The
importer retains a byte-verified payload for each attachment ID without
selecting a physical path. Overlapping but different candidate sets
or candidates owned by another message are excluded.

The SQLite coverage view separates verified path availability from
download availability. In the refreshed snapshot it reported 1,797
linked local files, two downloadable retained equivalents, and 48
unavailable descriptors. A simulated conflicting download size removed
both retained equivalents from the downloadable count.

The Outlook cache found four messages whose calendar ID matched two
observed intervals. Verified physical header or body references selected
one interval for two messages. The other two remain ambiguous and their
candidate intervals are retained for investigation without confirming
an event link.

A preview-only meeting request had a complete prefix-4 blob
with matching Internet and network message IDs, all three
times, and the recovered preview. The signed body hash repeated
at offsets 2344 and 2348. The body index now checks this layout
under the same network and meeting class requirements as the
other meeting hash position. The ordinary body hash search
continues to exclude these subtype-only candidates.

One preview-only message has an explicit body record reference
to a unique Cola target verified by address, size, and repeated
record ID. The complete body agrees on Internet Message-ID,
network message ID, send time, receive time, and repeated body
hash. Its display timestamp is absent. The network body lookup
now accepts an absent display timestamp for an ordinary mail
blob only with this unique indexed target and the existing
identity and hash checks. A conflicting display timestamp
still prevents recovery.

One preview-only meeting request referenced a unique complete
blob by its repeated local record ID. The blob carried the same
meeting class, a single matching Internet Message-ID, and exact
display, send, and receive times. The full normalized preview
occurred as a contiguous phrase after the introductory body
content. This path requires those checks and a unique explicit
body reference. It supplies no fallback for an unreferenced
body or a partial phrase.

A later audit found 82 attachment descriptors on 49 logical
messages with no decoded attachment path. All 82 had a local
full-download acknowledgment. Exact byte size and one-second
agreement with both file timestamps yielded 73 possible pairs
across 15 messages and 61 distinct files. Every file was already
linked to a cached message, and none shared a corroborated
account-scoped attachment ID with the unresolved descriptors.
Timestamp and size agreement alone is insufficient for these
pairs. The cache exposes the successful download count separately
from local path and verified attachment identity coverage.

Raw HTML from locally decoded message bodies retains `cid:`
image sources. The sync attachment descriptors in the audited
profile exposed no visible Content-ID. A targeted comparison
found 32 distinct-per-body CID references among sources for
messages with no decoded attachment paths. None could be
matched to a local attachment through a validated path or
an explicit Content-ID in a bounded attachment section.
The decoder preserves explicit CID image sources for future
corroboration, without dereferencing remote URLs.

A recurring inline attachment sequence has an explicit Content-ID,
a fixed 25-byte binary separator, and a UTF-16LE filename and
profile-relative attachment path separated by a null character.
The Content-ID must also occur in the same complete HTML body.
The cache corroborates the filename and path against the same
logical message's independently decoded attachment references.
Other observed separator layouts remain unverified.

The inline attachment decoder also recognizes a 31-byte separator
with an extra six-byte field between the same fixed prefix and
suffix. Five adjacent CID, name, and path sequences on verified
mail sources used this form in one snapshot. The decoder accepts
only the observed values of the extra field. The same-message
filename and path corroboration still applies before rendering.

Two longer separators have lengths 87 and 95. Both contain
`0d20` at offset 26 and end with the same 21-byte marker.
The 95-byte form has the eight-byte extension beginning at
offset 66. In the audited snapshot 15 and nine additional
same-message CID, filename, and path sequences respectively
used these forms. The decoder again requires the exact CID in
the HTML and corroborates the filename and path in the cache.

Three further fixed separators have lengths 53, 71 and 73 and
end in the marker `ff f8 82 12 00`. Each sequence was observed
with independently corroborated filenames and paths on the same
messages. The decoder matches the full separator bytes.

Three layouts place the filename and profile-relative path before
a 67-, 71-, or 95-byte separator and a UTF-16LE image name.
The image name's stem must exactly match a Content-ID referenced
in the rendered HTML. The decoder returns these layouts only
in the mode that requires independent attachment ownership evidence.

Separators of lengths 41, 49 and 97 have recurring byte positions
and variable fields. A comparison found two, three and two
sequences respectively with exact CIDs and independently decoded
same-message paths. These layouts can produce CID candidates for
existing attachment links. They supply no evidence for assigning
an unowned path to a message.

For bodies selected from a sibling slot with a matching Message-ID
or from a linked message-data slot, the body index exposes the
physical source offset when it can identify the payload.
Identical HTML from distinct sibling record IDs can preserve the
body while leaving the source offset unset. A physical source
offset identifies the decoded body payload. Attachment ownership
still requires separate corroboration.

A record-slot layout stores a CID, a 919-byte gap, an image MIME
type, a 94-byte descriptor, and a UTF-16LE filename and path
separated by a null character. Three samples matched attachments
independently assigned to the same messages. The decoder checks
the exact distances and recurring header and descriptor signatures.
The cache applies the ownership checks used for variable layouts.

Two additional sequences matched independently owned attachment
paths. One uses a 31-byte separator with an alternate suffix.
The other uses a 97-byte separator with a different internal
sequence and four terminal descriptor fields. Both require exact
separator bytes and the same ownership corroboration as the
variable layouts.

### Category evidence on verified mail sources

A read-only scan examined 2,422 decoded record slots and 4,613
decoded blobs mapped to observed mail items or their verified
body sources. None contained an exact UTF-16LE catalog ID or a
standalone ASCII catalog ID. Ten ASCII ID occurrences were
embedded in longer alphanumeric values. None of the 80 decoded
ID-pair candidates joined a verified mail source or its body
source, and none of the blob candidates joined a mail-mapped
indexed blob. The audit included the physical sibling body
offsets now preserved by the cache.

A later read-only `audit --binary-categories` compared isolated
eight-byte OMC ID words with the observed 44-byte-separated ID
pair. Of 17,325 fully decoded slot and blob payloads, 17,255
contained an isolated word and only 13 contained a pair. All
7,445 independently mapped mail or body payloads contained a
word, and none contained a pair. The short significant bytes in
these catalog IDs make an isolated word unsuitable for attributing
categories to messages.

The same profile had 16,660 readable compressed sync documents.
Of 67 documents with a category-related element or attribute,
none also carried a typed mail header or body element. The
categories linked to calendar items remain the positive evidence
for category assignments in this snapshot. New Outlook mail
category assignments remain unverified.

A subsequent read-only audit scanned 17,965 Osa XML gzip files for
`CategoryList`, `Categories`, and category ID or name tags. All files
were readable within the 32 MiB uncompressed scan limit. Matching
files comprised 19 `GetAppointmentBody` responses, 19
`SyncAppointmentHeader` responses, seven `GetMasterCategoryList`
responses, and two `UpdateEvent` requests. The local SQLite audit
found 38 physical category-pair candidates and zero same-source mail
links. Seven candidate rows coincided with catalog records. This audit
covers the named XML tags and recognized binary pairs in one profile
snapshot. Other encodings and future sync operations remain open.


Run `hxdecode audit --sync-categories --path /path/to/HxStore.hxd`
to count readable request and response documents and the documents with
category-like fields inside typed mail, calendar, or other XML contexts.
The audit reports counts only. A field outside a typed item does not
establish an assignment.

A follow-up checked the inverse relationship, looking for known sync
mail item IDs inside the decoded category-pair sources. The current
snapshot had 23 pair occurrences across four blobs and four record
slots. None of the eight payloads contained any of the 5,606 known
sync mail item IDs as a full binary token, ASCII hex, or UTF-16LE hex.
None contained a final 16-byte binary suffix unique within the known
ID set. Eight pair occurrences had corroborated mailbox context.
These checks cover those representations for the currently observed
IDs. An encoded pointer or a different item namespace remains possible.

A Cola index check found one verified direct link across the eight
physical sources. Its index record ID had no other verified physical
target. None of the eight sources appeared as an alternate index
target. The prefix-one and repeated-ID decoders found embedded IDs
in three blobs and three slots. One blob ID appeared among verified
index targets. None of the embedded IDs or outer slot IDs matched
a cached mail record with a known sync item identity. These checks
rule out a direct join via the observed index and local record IDs
in this snapshot.

A separate scan compared complete XML element and attribute values
against all 19 known master and account category IDs. Nine of 16,751
readable Osa request and response documents contained an exact catalog
ID. None of those nine exposed a message header, message body, or
get, sync, update, move, or search message operation element. The
account catalog contained no category-tag values eight characters
or longer to check independently. This tests literal field equality.
It leaves encoded category references and other representations open.

The six unredacted account category IDs are short numeric values
serialized as 16 hex digits. Each verified mail or body source
tested (2,359 slots and 4,954 blobs) contained an eight-byte token
matching a catalog ID in each byte order. None contained the
verified category ID pair layout. Single-token matches therefore
provide no basis for attributing categories to those messages.

Microsoft's [PidNameKeywords specification](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/18d20619-a886-4b14-b171-c06a22e7471b)
defines a named message property in the PS_PUBLIC_STRINGS namespace.
A scan of all 5,289 decoded slots and 11,634 decoded blobs found
zero occurrences of that namespace GUID in either standard or
mixed-endian binary byte order. The result covers a literal
namespace identifier and leaves compact property mappings unverified.


The prefix-six catalog blob can also be decoded without
`category.cfg`. From the beginning of each entry, a 32-bit
length at offset 12 and a 16-bit length at offset 24 hold the
UTF-16LE label byte count plus five. The three bytes at offset
16 hold the label byte count plus two. The decoder checks the
surrounding markers, both category ID words, and the terminating
null. It recovers all six labels and IDs at the same offsets as
the independent companion-catalog comparison. The observed OMC
color code equals the numeric category ID in all six entries,
so these samples do not establish a separate color field.

The most frequent unlabeled ID pair has a fixed 36-byte interior
and is followed by `00 03 24 00` and a 36-byte ASCII GUID.
All 49 blob occurrences and 16 slot occurrences held the same
GUID. It appeared in `MailboxGuid` fields in successful
initialization responses and in typed mail headers. Successful
initialization links the value to the sync account. No verified
message ID accompanies this pair layout, so the relationship
establishes mailbox context only.

### Quoted message headers

Complete recovered mail bodies can contain consecutive From,
Sent or Date, To, optional Cc and Bcc, and Subject lines. The
decoder preserves those lines as quoted header observations,
including the sender and timestamp as printed. A read-only scan
found no line-framed In-Reply-To, References, Thread-Index,
Thread-Topic, or Message-ID headers in 2,584 decoded mail
slots and 4,672 decoded mail blobs. A quoted header can survive
when the corresponding original message is absent from the
profile cache.

### External body file coverage

The EFMData reference iterator preserves explicit contained paths
in decoded payloads, including references to files missing locally.
A scan found 16 local files with complete HTML and multiple cases
where the same path occurred in many physical payloads. Only
independently corroborated body provenance identifies the owning
message.

In the audited profile, 31 physical records shared a byte-identical
2,171-byte span from the first through the last of 11 EFMData paths.
Their whole decoded payloads were frequently different. Four blobs
also contained a mailbox-scoped category pair. In each, that pair
was outside the common external-body region. These observations
corroborate a shared region and its byte offsets. Its relationship
to individual items remains unverified.

### URL-scan metadata in mail payloads

One repeated UTF-16LE field is Base64 wrapping a JSON object
whose keys include `IsUrlBeingScanned`, `UrlWriteTime`,
`ASDirectionality`, `PhishEdu`, and `MsgScanSuspicionLevel`.
The decoder preserves the five raw strings and their physical
offset. It does not interpret the enum values or timestamp
timezone. The object also occurs in two EFMData-referencing
blobs with unverified message ownership. A scan of 4,495
Base64 JSON objects found no category, Keywords, message ID,
conversation ID, or thread ID keys.

`UrlWriteTime` follows an English month/day/year, 12-hour clock
layout with seconds and AM or PM. It contains no timezone marker.
When compared as UTC, 4,179 of 4,183 linked observations were
within 60 seconds of the cached receive time. An independent
binary send, receive, or display timestamp matched the same
second in 1,080 physical records. The parser preserves the
normalized clock time without attaching a timezone or treating
it as a message timestamp.

An unindexed complete mail blob can corroborate its envelope
when the confirmed Internet Message-ID occurs once among the
first two identifier fields after an `IPM.Note` marker. The
URL-scan clock, interpreted as UTC for comparison, must also
fall within 60 seconds of the independently observed receive
time. The importer combines this with exact send, receive and
display timestamps, a unique repeated local record ID, folder
membership and absence of conflicting index or item identities.
The scan clock does not replace the verified message timestamps.

Two additional unindexed meeting requests carry a 112-character
hex calendar reference immediately after the UTF-16LE timezone
suffix `Standard Time` and its null terminator. The same layout
appeared in previously linked meeting records. The importer
requires this exact reference from the sync meeting header in
addition to the Message-ID in the meeting envelope and the
usual three timestamp and independent scan-clock checks.

### Batched preview envelopes

A recurring `0x106F0` entry contains null-separated UTF-16LE
fields for the mail class, Internet Message-ID, preview, and two
identical copies of the subject. The sender address and name
follow a 1,740-byte block. The decoder validates these boundaries
and records the offset of each entry. Multiple entries can belong
to the same physical slot. Where one matched a separate typed
header, its preview, subject, address and name agreed exactly.
The remaining entries do not establish complete-body provenance.

The batched preview's 1,740-byte block also carries the observed
.NET sentinel at offset 319, repeated at 335. The value between
them at 327 is repeated at 871, and the timestamp at 767 is
earlier or equal. Offset 415 carries another timestamp. The
bracket and repeat check passed on 673 of 679 decoded entries in
one snapshot. Among the linked messages, the bracketed timestamp
followed the cached receipt order but often differed from the
receipt timestamp. The decoder preserves the batch fields as
separate observations.

Typed attachment sections `0x031E/0x016A` carry two identical
72-byte attachment IDs at payload offsets 786 and 1010. Exact
matching against hexadecimal attachment IDs in the sync descriptors
corroborates the fields. The decoder requires both copies, and the
cache verifies the attachment against the same account and message
before linking it to an independently owned path.

### Repeated attachment identifiers in rich message bodies

Some rich bodies repeat a 72-byte attachment identifier three times around a
UTF-16LE attachment path. In the longer layout, with the path starting at
offset zero, the first identifier is at `-lead` for an odd lead from 619 to
765 in the R layout, or 635 to 765 in the T layout. A four-byte zero prefix precedes it. The second identifier is 224 bytes
after the first. The third is at `(lead + 147) / 2` when that yields an
even offset. An odd result allows either adjacent even offset. Exact
account and message matches independently corroborated this alignment in
219 known links. The path ends with a
UTF-16LE null followed by `R`. The equivalent `T` variant uses
`(lead + 155) / 2` for the third copy, with the same even-offset rule.

The compact layouts place the first two copies at -467 and -353, with the
same zero prefix. The third is at +390 for a null followed by `K`, or +738
for a null followed by `C`. Use a known attachment descriptor to corroborate
the sequence and verify the body belongs to the message before assigning
the path.

Independently owned local paths also appear with two repeated 72-byte
IDs in shorter descriptors. Relative to the UTF-16LE path start, the
IDs begin at -333 and -221, -335 and -221, or -449 and -337. The first
copy has a four-byte zero prefix. Both shorter layouts end the path
with a null followed by R, T, or K. The -449 layout uses C. Links
require existing path ownership and a matching full-download length.

In one snapshot, the extended R and T layouts produced 14 further
physical matches for unresolved descriptors. Each path already
belonged to a different sync item. All matched the existing owner's
account, but only two also matched both its confirmed Internet
Message-ID and full-body hash. The cache kept all 14 competing
observations out of the verified attachment links.

Some descriptors have a variable third-copy offset. The first two
72-byte IDs each follow four zero bytes, with the IDs 112 or 114
bytes apart. The first starts 320 to 500 bytes before the path.
A third identical ID after the path carries an explicit little-endian
72-byte length immediately before it. The parser bounds this search
to the local descriptor and requires all three copies. Verified
message ownership and competing-path checks still apply in the cache.

### Attachment IDs inside HFL records

All 2,981 sampled sync attachment IDs contain their 51-byte item
ID as a prefix, followed by `01 12 00 10 00` and 16 more bytes.
An item-prefix hit inside an attachment ID is consequently not
independent ownership evidence. The HFL reader counts exact
72-byte matches to known sync descriptors only when contained
entirely in a verified inner record. The sampled records carried no
local attachment path marker, so the observation alone supplies
no path link.

Three HFL record layouts also expose a little-endian 32-bit descriptor
size after the attachment identifier. The field is preceded by
`00 16` and followed by two zero bytes. The position varies by two
bytes in each layout. The decoder checks the record subtype, the ID
position, the field markers and uniqueness. In a read-only audit,
100 observations agreed with the sync descriptor size. None carried
the separately recorded download byte count at those locations.

The compact K and C layouts also have
observed third copies at +2040 and +2576, respectively. Each extended
copy has an explicit little-endian 72-byte length immediately before
the ID. The importer corroborates this extension with the independently
observed download size and both local file timestamps.

A large `0x209F0` recipient run follows the rich time block.
In the observed example it carried 54 unique UTF-16LE address/name
pairs. Adjacent pairs were separated by 410 to 426 even bytes
containing 299 zeros, and the final pair had the trailer
`0000000000000200`. The cache checks the exact sync To count
and requires token-backed To addresses inside the recovered run.
A separate pre-time run has the same structure and trailer. It
contains 24 Cc entries representing 15 distinct addresses. The cache
compares the set of repetition counts with the Cc token counts and
requires the decoded To and Cc runs to be disjoint. It preserves the
repeated entries without mapping individual Cc tokens by position.

Some `0x02B0` and `0x04B0` messages repeat the independently
verified sender as address/name pairs at UTF-16LE string indices
5 and 9 after the closing HTML tag. A terminal run begins at
index 11 or 12 before the rich time anchor. Pair adjacency and
unique non-sender addresses are required. A To-only sync count
and previously verified To addresses corroborate the complete
run before the cache promotes it.

After the structured and token-backed recipient passes, six sync
recipient entries across six imported messages remained unresolved.
They represented four distinct account-scoped redaction tokens.
A read-only scan of the typed sync header sender fields found no
occurrence of those tokens as senders. A second check found two
additional decoded blobs mentioning the corresponding Internet
Message-IDs, but neither matched both send and receive timestamps.
The existing records with both timestamps supplied no additional
independently corroborated address list.

A subsequent read-only check found all four unresolved tokens in typed
calendar participant records for the same account. They occurred 216 times
across 19 distinct calendar items. No matching item, role, and display-name
group exposed a visible address in another observation. Four items had an
exact calendar-object link to cached mail. On linked meeting requests with
a known sender, these tokens occurred only as required or optional
attendees. The organizer occurrences could therefore not be verified
against a request sender. These observations track token reuse across mail
and calendar while leaving the six email addresses unresolved.

The hex calendar references can be validated as
[GlobalObjectIds](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxocal/1d3aac05-a7b9-45cc-a213-47f0a0a2c5c1).
The decoder validates the wire signature, reserved bytes, payload length,
and optional exception date before returning the
[clean series identifier](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxocal/6dfb37ac-94e7-4a73-b6dd-f289bcb1f47c).
A clean ID supports series comparisons, while the original ID and
occurrence bounds remain available for exact matches.

A follow-up bounded read of the OMC tree checked five configuration
files and three text files. The recognized category catalog was the
only file with a known category ID or a category-related keyword.
It held six known category IDs. None of the eight files contained a
complete binary sync message item ID from the cache. This excludes
a direct join through those literal representations in this snapshot.

A local search audit paired 20 readable SubstrateSearchQueryV2
requests with successful responses by account and request GUID.
All 20 queries had diagnostic-redacted query fields. No request
exposed an explicit category filter or a literal category query
operator. These records provide typed message results but no
verified category-to-message assignment.

### Category pairs beside recovered folder listings

After linking 45 catalog folders to local IDs, a read-only comparison
checked the 22 mailbox-scoped category pairs in the profile. Five
physical payloads (three blobs and two record slots) carried the same
ordered list of seven verified folder identities. The folder fields
were matched using both the typed local pointer and the exact immutable
ID at the corroborated displacement. The enclosing spans had four
distinct byte representations.

Ten category pairs occurred in those five payloads, two per payload.
Each pair was between paired folder field ranges. The two gap positions
were stable across all five copies. None was inside a paired field range,
from its local pointer through the end of its immutable ID. The 12
other category pairs were in payloads without that verified folder
listing layout. No category pair shared the physical source of a verified
mail body. These observations identify another repeated folder listing
layout and leave the interpretation of the categories in its gaps open.


A follow-up scan of six other HFL attachment-ID layouts checked
the complete bounded inner record around each exact ID. None
contained a 32-bit little- or big-endian copy of the observed sync
descriptor size or full-download size outside the identifier. The
most frequent layout places the 72-byte ID at the end of a
104-byte inner body. An ID match supports attachment identity while
the size field remains unverified for these layouts.

### Sync body fragment boundaries

The GetMessage fragment lists use an all-ones unsigned 32-bit end for
the last range. This is an open end, not a body length. In a read-only
audit, 24 messages with multiple ranges had a complete local HTML
source that independently reproduced the cached HTML. All 82 finite
boundaries aligned with HTML tags when read as UTF-16 code-unit offsets.
Two boundaries failed that check when treated as Unicode character
offsets. The finite ranges did not overlap. The decoder can resolve
these ranges against matching original HTML. The offsets do not supply
the fragment text when the local body is missing.

A subsequent recipient audit separated the six unresolved address
occurrences into four distinct account-scoped tokens. Two tokens each had
one complete list that narrowed them to a single address. One appeared
in a single 54-address witness set, and one had no complete address
witness. The sync logs also reused one unresolved token in a search
suggestion's modification metadata. All of its occurrences there
remained redacted. A single witness or another redacted occurrence
does not independently identify the address.

### Rich body slots outside the verified index

A validated mixed-header body record ID can refer to a unique decoded
`0x02B0` slot even when no verified index entry addresses it. A read-only
audit found one remaining preview with this relationship. The slot
contained two byte-identical closed HTML blocks. The Internet Message-ID,
network message ID, class, sent and received times, display timestamp,
and untruncated sync body hash agreed with the header. The known excerpt occurred inside the
HTML text. This is a body link, with its own slot provenance. The record
ID alone establishes a candidate and requires envelope corroboration.

The audit also checked 48 outstanding body record IDs against the IDs
decoded from standalone blob layouts. No decoded blob ID matched.

### Prefix-one metadata in overlapping spans

Three additional sequential candidates crossed a non-blob page but
decoded to the exact declared length when read as bounded spans. Their
760–771-byte payloads have the prefix-one layout with repeated self IDs
at offsets 39, 59, and 67 and repeated non-self references at 87, 107,
and 115. None had an independently verified target slot or index
entry for the referenced ID. The cache preserves the typed identifiers
as metadata evidence and retains the original overlap status.

Separate body provenance links three overlapping spans to cached bodies.
One link came from an exact index span and two from corroborated sync
envelopes. Sequential decoding still reports these spans as overlaps.

A follow-up collected embedded IDs from sequentially decoded blobs,
including those absent from the index. Each of the three overlapping
metadata references resolved to one such blob. None of those three
destinations had independent index corroboration. Across supported
slot and blob layouts, 4,488 of 4,625 repeated references resolved to one
physical location, including 1,089 with independent index corroboration.
These are record relationships. Mail ownership still requires a separate
identity check.

The three targets of the overlapping metadata references each supply
one independently cached complete message body. Across the profile,
4,183 metadata records could be linked to a single complete cached
body. A read-only scan of those records found zero corroborated
category ID pairs, including in the three overlapping spans. Another
24 metadata records resolved to physical body locations shared by
several cached messages, leaving their message links ambiguous.

### Invalid sequential blob prefixes

Six blob candidates fail strict raw LZ4 decoding. A bounded prefix
diagnostic found three zero offsets and three back-references beyond
the available output. Four prefixes retain a recognized embedded
record ID, but none provides closed HTML or a complete typed metadata
reference. Two same-ID copies were found in sequentially decoded blobs.
Neither agreed on both the declared size and the decoded prefix. Trying
the available trailing bytes within the last occupied slot did not
produce a complete decode for any of the six. The original candidates
remain invalid, with the stop reason and prefix evidence available for
future comparisons.

### Locally corroborated meeting mail

One `0x50FF1` slot ended nine decoded bytes short. Its fully decoded
`0x0190` metadata source uniquely referenced the slot by repeated record
ID. The meeting slot retained one Internet Message-ID candidate, the
recognized meeting class, local send, receive and display timestamps,
a validated folder reference, and closed and consistent HTML. The
cache imports the meeting with local evidence and preserves the
length-mismatch status. It leaves the sync item ID unset.

The `0x05B0`, `0x507F1`, and `0x510F4` rich meeting layouts also
carry the repeated receive-time fields observed in `0x50FF1`. The
decoder checks those repeated values and requires a typed meeting
class and closed HTML before treating a slot as a rich meeting.
A local recovery additionally requires a unique repeated metadata
reference and a validated mailbox folder. The metadata source can
be a fully decoded `0x0190` slot or a decoded prefix-one blob.

A separate `0x05B0` meeting slot has an exact index match by address,
compressed size, and record ID. It retains the same class, unique
candidate Message-ID, local timestamps, physical folder reference,
and complete HTML required for local meeting recovery. Its identity
comes from the index and local record, with the sync item ID unset.

Three complete `0x10013` meeting header slots point to separately
cached meeting body slots. Their header pointers name unique slot IDs,
and their Internet Message-ID candidates, meeting classes, local folder
references, and display, sent, and received timestamps agree with the
cached bodies. The cache retains these physical header relationships
without creating duplicate mailbox rows. Other meeting slots sharing
a Message-ID candidate still require these independent checks.

One other decoded `0x10013` meeting header has a local sender address
three fields before its meeting class, followed by a preview and its
only Internet Message-ID candidate after the class. Its timestamps and
typed folder reference validate, but its body pointer has no recognized
target. The cache preserves the sender address and preview. The generic
string layout would return the candidate Message-ID as the subject, so
the subject stays unset until a typed field corroborates it.

A subsequent lookup resolved that header's body pointer to a unique
decoded prefix-five blob outside the verified index. Its repeated
record ID, Internet Message-ID candidate, meeting class, folder,
and display, sent, and received timestamps agreed with the header.
The complete HTML contained the recorded preview. The cache records
the physical blob as the body source and retains the original local
header identity.

The same header and body agree on the sender address and display name.
The header shows the display name immediately after the sender address.
The body repeats the address around an adjacent label and repeats the
name in its sender region. The cache requires agreement on all three
values before taking the display name. The adjacent label is also
repeated in the two records. Its field semantics remain unverified,
and the recovered message has no subject value.

A second prefix-five meeting body has a unique repeated metadata
reference and matches a sync header by Internet Message-ID and all
three timestamps. Its embedded folder reference agrees with the
verified folder bridge and a dated folder membership response for
the same item. The cache uses the meeting body with this combined
evidence. The source also contains one inline content reference,
which requires separate attachment evidence before display.

The inline content reference in the sync-linked prefix-five meeting
body has one local attachment path. Its image bytes match three
independently owned files already linked to the same content ID.
The cache uses that byte evidence together with the verified body
and path, without assigning a sync attachment descriptor.

The cache can retain the byte-corroborated image independently of the
Outlook file. The fallback requires the same account, immutable sync
item, Internet Message-ID, content ID, and digest of the complete
cached HTML. A changed body invalidates the retained-image link.

The same exact-body retention rule also covers already linked inline
files when the message identity is verified but the usual sync
attachment or body-hash evidence is unavailable. Nine additional
files met that rule in the read-only cache audit. The 20 inline
references whose local files were missing had no available verified
same-CID file in the cache.

### Allocation marks outside verified page spans

Raw blob headers can share the primary store ID and both size words
with a slot header at the same physical address. A read-only check
of 11,888 populated overlaps found that the slot decoder returned
a strict prefix of the verified blob payload in every case. This
rules out interpreting those slot reads as additional records.

A direct slot read at an otherwise rejected Cola index address found
three payloads with matching compressed lengths and record IDs. One
slot recovered its declared length using the supported tail variant
and exposed a typed message header with a body pointer. The other
two retain their length-mismatch status. These slots contribute
physical span evidence without claiming an additional message owner.

The recovered index-addressed message header matched one cached message
on its confirmed Internet Message-ID, independently decoded blob ID,
local folder, and sent, received, and display timestamps. The cache
now records that second physical source without adding a mail row.

One index-addressed `0x02B0` slot stopped 68 bytes short but
contained the exact closed HTML of an already verified indexed
body. Its Internet Message-ID, record ID, folder, and three
timestamps also agreed. The slot and blob interpretations begin
at the same physical address. The cache records the partial decode
as shared header evidence, with no second body copy.

An index-addressed `0x0190` slot exhausted its input four bytes
short of the declared length. Its repeated metadata reference
matched a unique index-corroborated blob that already supplied
one cached body. The cache retains the metadata-to-body link
and the original decode failure.

An ID-and-size comparison against all decoded physical targets
found nine additional unique alternate candidates for rejected
Cola entries, eight blobs and one slot. It also found a second
decoded candidate for one previous alternate supported by a
separate index entry. These candidates do not establish which
physical address the rejected index entry intended.

The allocation audit measured 53 unique alternate spans. In
21 cases both candidate bit orders marked every slot at the
alternate and fewer than all slots at the rejected address.
Seven original spans were out of bounds. Allocation corroborates
the physical footprint but does not establish the intended target.

Eighty-four level-zero slots declared no index entries, but their
tails carried two or three 20-byte entries followed by zero padding.
The decoder validates the address, type, size, ID, and reserved word
fields of all entries before recording the tail. Of 171 recognized
entries, one matched a fully decoded physical target. These are
reported separately from the declared index.

A bounded read at one of the trailing addresses decoded a complete
`0x02B0` slot on a fallback blob page. It matched the raw closed
HTML, confirmed Internet Message-ID, folder, and all three envelope
timestamps of an existing cached message. The verified message body
was a blob at that same address. The cache preserves the level-zero
address evidence without counting a second body copy.

The same message identity, folder, and timestamp checks resolved
775 distinct decoded mixed-header sources to existing mail in
one snapshot. Each had an exact body record pointer and used a
different physical address from the message's imported record and
body. These are header relationships rather than additional mail rows.

A role audit compared the address two decoded strings before `IPM.Note`
against the cached sender for 773 linked sources. It agreed for 387 and
differed for 386. Of the differing addresses, 249 matched a cached CC
recipient. The cached sender can itself come from local recovery.
The evidence leaves the role of this position dependent on the envelope.
A separate audit compared all fixed bit positions in the first 340 bytes
with 760 observed read states. No position in either polarity agreed
with all observed values.

Each complete 4 KiB page corresponds to one bitmap byte. Its population
count is independent of bit order. The audit counts marks only when the
overall bitmap population matches the header. In the inspected snapshot,
358 nonzero pages with the fallback blob classification and no verified
slot, blob, index, or bitmap span contained 1,598 marks. Another 1,094
all-zero pages with that classification contained 40 marks. These counts
prioritize unexplained physical pages for further analysis. The layout,
meaning, and live-record status of their individual marks remain open.

Exact full-page comparison found four pairs of contiguous runs among
unexplained nonzero pages, with 5, 16, 30, and 32 pages per copy.
Every corresponding page in the three longer runs was fully marked
in both copies, accounting for 1,248 marks. The five-page run had no
marks in either copy. Physical equality establishes repeated bytes.
The enclosing structure, record identifiers, and ownership remain open.

The three longer repeated runs share an aligned sparse five-byte cell
layout. In each run the fourth byte stays zero. The first four bytes
are distinct among populated cells and are zero exactly when the fifth
byte is zero. One copy of each run contains 14,134 populated and 49,762
empty complete cells in total. The scan excludes partial boundary cells.
Neither the four-byte field nor the trailing byte has a verified meaning.

The repeated anchors share a displacement of 80 pages. Checking both
adjacent 80-page regions from the first anchor verifies two aligned arrays
of 65,536 cells each. Each has 14,460 populated cells and 51,076 empty cells
in the same positions, with identical trailing bytes. Three value bytes
differ across two cells. Direct comparison of the values with decoded slot
numbers and index targets matched only a small fraction. Array ownership
and the reason for the differing values remain open.

Aligned little-endian 64-bit fields at header offsets `0x58` and
`0x78` point to the two array starts. The respective next 16 bytes
matched in the initial snapshot. A later snapshot matched only the
first eight of those bytes. The reader uses these fields to locate in-bounds adjacent
65,536-cell candidates and verifies both arrays before using the
header evidence. The descriptor fields after each pointer still
lack verified semantics.

In the later snapshot both arrays independently conformed to the cell
layout, with 14,471 and 14,460 populated cells. The four-byte values
differed in 31 cells and the trailing byte differed in 17. The physical
coverage audit recognizes all 160 header-referenced array pages, leaving
195 other nonzero fallback pages without a verified structure in that
snapshot.

In that divergent snapshot the two arrays shared 14,440 four-byte
values. Every shared value kept its cell position and trailing byte.
The arrays also held 31 and 20 values unique to each copy. This
distinguishes replacement and occupancy differences from movement,
but does not establish which copy is current or what the values mean.

### Body hash matches for incomplete mail

A read-only profile audit found 27 complete local body candidates for
15 header-only messages with the same non-truncated body hash and
account. One candidate also agreed on Internet Message-ID, sent time,
conversation, and thread and was already available through verified
copy recovery. The remaining 26 candidates differed on all four
fields. None of their 14 target headers exposed a sender address or
a corroborated quoted sender or excerpt. These header-only candidates
lack the prefix and sender evidence used for preview-based recovery.

The same snapshot had one cached message with an absent external body
file. It had a confirmed Internet Message-ID and non-truncated sync
hash. The typed sources containing that ID yielded one external path,
which was absent from the EFMData inventory. No complete cached
message in the account had the same non-truncated hash.

### Unowned attachment file evidence

A read-only local inventory found 189 files without a decoded cached
message owner. Of these, 36 had a decoded path reference and 153 had
no reference. None had a typed section attachment ID or an established
exact or timestamp-based attachment identity.

Comparing these files with unlinked header-only attachment downloads
produced 2,989 equal-size pairs across 136 paths and 339 attachment
IDs. No pair had both file timestamps within one second of the
acknowledged download. No header-only descriptor shared its exact
account and attachment ID with a downloadable cached descriptor, and
no verified message-copy link connected it to a downloadable descriptor.
File length alone leaves ownership unresolved.

### Remaining recipient-address gaps

The local cache had 4,009 logical messages with a redacted recipient
count. Four lacked one expected address each. Three unresolved tokens
had one candidate address from a single witness item, and one had no
witness. The resolver requires independent evidence before promoting a
candidate. An additional 532 logical messages had neither a recovered
recipient list nor an observed redacted count. Those records do not
establish how many addresses are missing.

### Incomplete 0x190 metadata slots

The cache contained 19 sequential format `0x190` slots ending in
`input_exhausted`. Eighteen were four bytes shorter than declared,
and one was seven bytes shorter. All retained a decodable metadata
reference. Eighteen references named a unique complete target and one
named a unique partial target. Sixteen already linked to a cached
body.

Two remaining targets were complete format `0x03b0` slots, each
used by two logical cache records without a verified sync identity.
The final target was a complete prefix-five meeting blob. Its
sanitized HTML, meeting class, and folder matched one cached record.
Its sent and received times differed, and the cached record supplied
no matching message ID. The importer leaves all three ownership
relationships unresolved.

### Invalid-LZ4 blob prefixes

A read-only audit examined six blob candidates rejected by strict LZ4
decoding. Three stopped at a bad offset and three at a zero offset.
Their decoded prefixes spanned 976 to 1,958 bytes. Four retained a
recognized record ID, but none had a verified index link at its
physical address.

Two zero-offset candidates retained an `IPM.Note` marker and the first
34 characters of an HTML fragment. Both had a repeated record ID
referenced by local metadata. Neither contained closed HTML, a
Message-ID, a recoverable send time, or a folder pointer. One shared
its local record ID with a cached slot, whose sanitized body did not
contain the fragment. These prefixes remain physical evidence and do
not establish another complete body or message.

Comparing every failed blob with a recognized record ID against the
decoded slot inventory yielded one same-ID slot. The failed blob and
the complete format `0x02b0` slot shared their first 1,928 decoded
bytes. All 30 remaining bytes of the failed prefix differed. A
local metadata reference already resolves to the complete slot.
The shared prefix corroborates related physical records, while the
divergent tail leaves their exact copy relationship unresolved.

The seven exact-length overlapping blobs in a later snapshot
comprised three rich bodies and four prefix-one metadata payloads.
All three bodies had corroborated cached mail owners. One of the
metadata payloads also had an index-verified span. Its repeated self
ID and decoded length agreed with the index evidence, and its
reference resolved to one physical target and one cached body.
The importer now retains both forms of evidence for that payload.

### Index blobs verified by address and size only

Nine indexed blob targets decoded to the length expected at their
addresses but lacked a self ID verified by the current decoder. Eight
were 2,934-byte prefix-one records sharing one index ID. That value
occurred exactly once in each payload, at byte 67. Across all eight
payloads only 22 byte positions differed, in six ranges. Each had 12
trailing zero bytes. This establishes a repeated layout with several
variants for the same index ID.

The ninth target was a 25,678-byte prefix-one record. Its index ID
occurred 420 times, including at bytes 39 and 67. Neither of the two
index IDs was used as a reference target by the metadata decoded in
the cache. None of these nine records contained closed HTML or a mail
class marker. The repeated or fixed-position values remain evidence
for further format analysis.

A size-matched scan found two other 2,934-byte decoded blobs. One
had a verified prefix-one ID and shared only 183 corresponding bytes
with each of the eight address-and-size-only variants. The other
started with prefix zero. In each of the eight variants, the nonzero
values at bytes 39 and 59 agreed with each other and differed from
the index ID at byte 67. Applying the verified prefix-one rule to
this size alone would conflate separate layouts.

In the 25,678-byte blob, 99 consecutive structures began 193 bytes
apart. Each contained the index ID at relative offsets 0, 16, 36,
and 64. These structures accounted for 396 of the 420 occurrences
in that blob. The repeated value establishes a fixed-stride region,
while the role of its entries and other fields remains unverified.

Of the 99 fixed-stride entries, 91 matched a typed folder object
using the repeated ID at bytes 88 and 108. For 75 of those, byte
128 repeated the same folder ID and both values at bytes 120 and
136 matched the account root independently decoded from the folder
header. Forty-five of the 75 already appear in the mailbox catalog.
The other 30 have corroborated local folder identity. In the 45
catalog matches, neither value at 120 or 136 matched the catalog
parent's local folder ID.

A follow-up compared all four-byte windows in the 193-byte entries
with the known parent IDs of the 37 catalog folders whose parents
also had local IDs. No window matched its known parent. In all 37,
the account root appeared at bytes 120 and 136.

The 30 corroborated folders outside the mailbox catalog had zero
cached message references, sync folder bridges, or matching folder
listing evidence in this snapshot. Eight had a local name candidate.
The typed object name differed from the mailbox display name for
all 45 catalog matches, so it does not supply a validated viewer
label for the remaining folders.

None of the 75 corroborated folder IDs appeared in the decoded
object-folder reference or folder GUID evidence. Of the 30
out-of-catalog identities, 11 belonged to an account root already
bridged to sync and 19 belonged to four other roots with no
unambiguous sync bridge. The same-account catalog comparison found
zero exact name-candidate matches. Four of the 30 folders also had
a typed header at an index-verified address with matching size and
record ID. That verifies another physical relationship for those
folders and leaves their sync identity and parent unresolved.

Six entries also matched typed calendar object IDs. Five
independently agreed with the object header's root at both bytes
120 and 136, and three of those repeated the object ID a third time
at byte 128. None of the six had a decoded GlobalObjectId or a
physical category pair in the cache. The root and record corroboration
establish local object evidence. Event interval, server item identity,
and category assignment remain unverified.

All five corroborated calendar object payloads were readable in a
follow-up audit. None contained either endpoint of the 21 observed
calendar intervals as .NET ticks, Windows FILETIME, Unix seconds
or milliseconds, or the observed ISO timestamp string. None contained
a valid mail-style .NET timestamp sentinel block. The 19 observed
calendar item IDs were also absent as ASCII, UTF-16LE, and decoded
base64 bytes. The retained local object IDs therefore have no verified
event or interval link in this snapshot.

A physical-source join associated 27 locally decoded GlobalObjectIds
with 37 cached messages. Eight messages had an ID seen in calendar
sync, and 14 agreed with the message's existing calendar reference.
The other ID occurrences remain possible mentions. A matching ID
alone does not establish timing, an event owner, or a category.

The locally linked meeting request and cancellation share two
minute-aligned .NET tick values separated by 30 minutes. In both
records the values are 288 and 312 bytes before the validated
GlobalObjectId. The surrounding field bytes also agree. Six
independently matched sync intervals used the same surrounding
field bytes with endpoints separated by 24 bytes in the payload,
though the position relative to the GlobalObjectId varied.

Applying the stricter GlobalObjectId-relative offsets to all local
IDs yielded 15 structurally similar pairs. Two had GlobalObjectIds
also seen in sync, but neither pair equaled an observed interval for
that ID. The 30-minute pair is retained here as evidence for further
validation. This audit does not establish that the fields encode
the current event interval for every matching payload.

The 15 physical occurrences group into 12 distinct candidate
intervals across four GlobalObjectIds. Ten intervals span 30 minutes
and two span 15 minutes. Two intervals recur across separate physical
sources. Each of the four IDs has multiple candidate intervals.
Two candidates have a sync observation for the ID with the same
duration, but their dates and start times differ. Grouping by the
ID and both endpoints preserves this variation without selecting an
occurrence.

Of 339 recovered GlobalObjectIds carrying an exception date, 274
matched clean IDs for two locally observed weekly patterns. All 274
dates fell within the pattern range, matched the weekday mask, and
fell on an eligible week when anchored to the specified first day.
This corroborates their recurrence dates. The check does not
establish their event times, individual sync identities, or statuses.

Thirteen recovered exception IDs exactly matched observed calendar
occurrences, their clean master IDs, and their original start dates.
All 13 have at least one category observed on the exact occurrence
and interval. None of those 13 IDs was found in the physical sources
of a cached mail record, so this evidence belongs to calendar
occurrences. It does not establish any mail category assignment.

The other 65 dated IDs span five clean IDs without an observed
weekly recurrence pattern for those series. Four groups, containing
22, 21, four, and four dates, respectively, had a uniform 14-day
gap throughout the recovered sequence. The remaining 14 dates fell
on two weekdays with mixed gaps. Only the 22-date group had a
matching clean ID in sync. The available sync logs contained no
non-weekly recurrence patterns that could corroborate these dates.

A later snapshot contained 62 recognized category ID pair candidates.
Seven coincided with catalog blobs. None coincided with a cached
message, a verified metadata-to-body link, a calendar event link, or
a physical GlobalObjectId source.

A separate textual audit verified all 449 decoded payloads containing
a dated GlobalObjectId. Every payload contained an ASCII or UTF-16LE
substring matching at least one of the six numeric OMC category IDs.
None contained one as a standalone hexadecimal token. In 448 payloads
all such matches fell inside validated GlobalObjectId text spans.
In the remaining payload, the extra UTF-16LE substring was also part of
a longer hexadecimal sequence. Unbounded string searches can therefore
produce apparent category matches on calendar records with no
independent category field.

The 62 category-pair observations occupied 30 physical sources.
Twenty-nine sources had a decoded local record ID, and one had an
independently index-verified address, length, and record ID. No
candidate record ID matched a cached message's local or body ID.
None was an identified source or target in the decoded metadata
reference graph. All 30 payloads lacked a mail class marker, an
Internet Message-ID candidate, and closed HTML.

The index-verified source was a 31,910-byte prefix-one blob. Its
self ID agreed with the index, but it lacked the repeated reference
fields of the recognized prefix-one metadata layouts. Index identity
for this blob does not supply an item-level category relationship.

The 31,910-byte blob's category pair agrees with only 25 of the
36 intervening bytes in the known mailbox pair layout. The blob
contains no ASCII GUID and no UTF-16LE label for the paired category.
An exact comparison with all 5,607 observed mail item IDs found
no ASCII, UTF-16LE, or decoded base64 matches in this payload.
The verified index record and the category word pair therefore
leave both mailbox and item ownership uncorroborated.

Across all 30 category-candidate sources, an exact scan of 5,607
observed mail item IDs found zero ASCII, UTF-16LE, or decoded
base64 matches. All 42 candidates with a corroborated mailbox GUID
belonged to 21 repeated regions for a single mailbox and category.
Of those 21 regions, 20 could be revalidated in the live store at
their cached locations and represented eight byte-exact variants.
The importer now retains a snapshot-time digest so subsequent
analysis can distinguish region variants even as Outlook rewrites
the store.

The 20 hash-matched copies of the repeated mailbox region contained
eight variants. Three variants occurred in both a sequential blob
and a record slot. Only 41 of 1,392 byte positions differed across
the variants. Six groups of changes started eight bytes apart,
at offsets 924 through 964 within the region.

The eight-byte word at regional offset 636 decoded as a plausible
microsecond-aligned .NET tick value in every variant, with seven
distinct values. None was within one second of an observed calendar
category update, master category response, or mail display timestamp
in the cache. The field's meaning and item ownership remain
unverified.

Across the eight hash-confirmed variants, the six consecutive
eight-byte words starting at regional byte 924 held one repeated
value within each region. Only two such values occurred across all
variants, compared with seven distinct timestamp-like words at
byte 636. Neither repeated value matched an OMC category ID in
either byte order. Their four-byte halves did not match a decoded
folder ID or account root. The aligned words around the other
varying positions likewise did not match a cached mail or body
record ID.

A later mail audit found a complete prefix-two body with a single
Internet Message-ID and no corresponding cached message. Its exact
sent and received timestamps, network message ID, and body hash
agreed with one observed sync item. The binary folder reference
also agreed with the independently corroborated folder bridge.
This supplies an import path when the display timestamp and
folder-page list entry are absent.

A subsequent audit found 18 unowned prefix-three mail blobs with
closed HTML, a typed folder, an anchored primary Message-ID, and
a metadata reference. Each primary ID was mentioned by at least
one already imported record. Two passed a stronger ownership
check. The competing mention belonged to a different envelope
whose independently recovered body had a different anchored
primary ID and no occurrence of the disputed ID. This allowed the
importer to distinguish those primary IDs from incidental mentions.

One unassigned complete body explicitly references two existing
attachment paths. Comparing those files with acknowledged downloads
yielded four size matches, none of which agreed with both file
timestamps within one second of the download. Read-only SHA-256
comparisons found nine byte-identical peer files for one path
and two for the other. One cached message referenced peers of both
files. Its Message-ID, folder-independent envelope fields, and
all three timestamps failed to corroborate the unassigned body.
The shared files establish matching content across records and leave
message ownership unresolved.

The complete body with two unassigned paths includes two rendered
Content-IDs. One ID has two local path candidates, both requiring an
independently corroborated owner. Both files have valid PNG signatures,
but their SHA-256 digests differ. The second Content-ID has no
same-source candidate path. Other mail records reuse these
Content-IDs, so their file mappings cannot supply ownership here.

### Remaining inline-image links

The verified-message inline inventory contained 114 locally readable
Content-IDs and 32 gaps. Fourteen gaps had an assigned path whose file
was absent, six had absent candidate files, six had unverified path
ownership, and six had no decoded path. Eleven assigned paths matched
an exact sync attachment identity, but none had retained attachment
bytes. No gap had a matching sync Content-ID field or a readable image
with the same Content-ID on an independently verified message copy.
Seven gaps had that ID on other readable messages, which shows why
Content-ID equality alone cannot supply the missing image.

### Remaining mailbox folder gaps

The logical cache contained 4,548 messages. Of these, 4,547 had a
folder assigned. The sole unassigned message was a format `0x10013`
slot with a preview, a sender candidate, and a display timestamp,
but no Internet Message-ID or folder pointer. A single cached message
shared the displayed time and sender, but differed on subject, local
record ID, and body content. The sender and display time alone do not
corroborate a folder transfer.

All cached messages with an assigned folder were under one of 52
named folders. The three unnamed folders had no imported messages.
One search-only folder had three additional headers and no sync
catalog entry. The other two unnamed folders had exact binary ID
occurrences, but none contained a validated tagged display name.

The unnamed search-only folder has the expected 89-byte immutable
ID, but a scan of decoded sequential blobs and inventoried slots
found no exact binary occurrence or tagged display name. Its three
search headers carry three distinct conversation IDs. Each links
to a cached conversation through account and conversation evidence,
but none appears in sync folder-page membership observations.
The viewer exposes all three conversation links. The folder's name
and parent remain unverified.

Among 142 search-only headers, three matched an exact Message-ID
and account on a cached message with a complete body. The
conversation IDs also agreed. The folder, sent time, and display
time differed in all three cases, and the search records did not
supply comparable thread IDs. None had a verified message-copy link
or a retained body for the exact item. They remain candidate links
rather than recovered search-header bodies.

A second pass found preview-linked competing records whose cached
rows lacked the body record ID. Their exact blob addresses had
repeated body IDs independently corroborated by metadata references.
Using that evidence to revalidate the competing bodies made 15
additional local mail bodies eligible for import. Their competing
record had a different anchored primary ID and different envelope.
One newly eligible body also shared the primary ID, sent time, and
verified folder with a search-only header. Its display and receipt
times differed, and the search item lacked the independent evidence
needed to assign its remote item identity.

After the previous import, two complete mail blobs remained
unassigned. The prefix-two blob's anchored primary Message-ID
appeared in one competing slot. That slot had a different
confirmed sync Message-ID, subject, sent time, received time, and
display time. The importer can now use this verified difference
for prefix-two bodies with an exact metadata reference and a
corroborated folder. Sender and subject are left unassigned for
this body layout. The remaining prefix-three blob has a competing
preview record without an independently confirmed identity.

The remaining prefix-three body's competing slot was a nine-member
`0x106f0` batch. Its disputed ID was present as a loose string and
absent from every decoded member. The cached preview and subject
exactly matched one other typed member. That member's anchored
Message-ID, subject, and sender matched a separately imported
sync message. This provides an independent explanation for the
competing preview and permits the complete local body to be imported.

One format `0x106f0` batched preview and one complete format `0x03b0`
slot agreed on the local folder and sent, received, and display
timestamps. The normalized complete body began with the full preview.
The primary Message-ID from the complete slot appeared among the
batch candidates, and a separate metadata record named the complete
slot exclusively. The importer retains both physical records and
uses the complete slot as the logical message when the evidence
identifies a one-to-one match.

A batch preview audit found 280 physical entries without an existing
canonical preview link. Of those, 279 had a confirmed Message-ID
already present in the cache. For 152 entries, the cached subject
also agreed while the sender differed. Grouping those entries by
message and candidate sender yielded 146 observations. In 67, the
cached sender address also appeared in the recovered recipient list.
None of the 146 had an independently observed clear sender address.
The importer exposes this disagreement without replacing the sender.

An independent pass read the physical body sources for all 146
batch sender disagreements. Every body had the expected anchored
primary Message-ID. The generic body address agreed with the
cached sender in 68 cases, the batch sender in one, and neither
in 77. In the single batch agreement, the body folder and three
message timestamps also agreed with the cached message, and the
batch and body address names agreed. The address also appeared
as a recovered recipient, and the rich-slot fallback chooses its
first address without proving sender role. The sync header recorded
`sender_is_me` but no clear sender address. The comparison preserves
the candidate without replacing the cached sender.

A follow-up traced the four unresolved recipient tokens across the
same account's cached sync headers without exporting token values.
The three unresolved To tokens appeared on 21, six, and one other
items in that role. One also appeared once in a different recipient
role. The unresolved CC token appeared in a different recipient
role on 22 items. None appeared in another item's Reply-To field.
These occurrences identify additional records to investigate without
supplying complete independently decoded address lists.

A complete prefix-four meeting body with one redacted CC token
retained three copies of its sender address and one distinct
address/name pair after the second meeting class marker. The same
account token independently mapped to that address on another
message. The importer contributes the bounded meeting pair as a
second witness, leaving role and conflict handling to the existing
multi-item token resolver.

A follow-up checked the materialized category coverage view against the
refreshed integration cache. Of 57 candidate pairs, seven overlapped a
category catalog region and zero linked through either the physical mail
or sync mail indexes exposed by this view. The cache separately held 142
calendar category links and four explorer-linked calendar category rows.
The mail candidate audit supplies no message-level category assignment.

A fresh read-only sync audit covered 18,121 parsed documents, including
6,407 typed mail documents and 550 mail-action documents. No mail or
mail-action context carried a category field. Calendar contexts carried
category fields in two requests and 38 responses. All 13 observed master
category entries had redacted IDs. The accompanying slot audit found 37
remaining length mismatches, eight with mail markers.

The object audit now groups mail-marked slot mismatches by format,
failure, and missing decoded bytes. In the refreshed store, six were
format `0x02b0` and two were `0x03b0`. Seven lacked 9–68 decoded
bytes. The remaining `0x02b0` slot stopped at a zero back-reference
and lacked 15,959 bytes.

A follow-up checked all eight mail-marked mismatches against intact
slot and blob payloads in the same profile. None matched both the
entire decoded prefix and declared output length, even when the slot
record ID requirement was relaxed. Feeding successive prefixes of
physical padding through the end of the final occupied slot also
produced zero complete, exact-length decodes.

The integration independently retains closed HTML for seven of the
eight partial mail slots. The eighth retained 1,958 decoded bytes
with a single mail-class marker and an unclosed HTML fragment that
sanitized to empty. No typed message ID, folder reference, or message
timestamps were decoded from that slot. Its local record ID had no
other occurrence in the cached slot inventory.

The live decode-gap view also found one unowned closed HTML fragment
in an incomplete slot outside the mail-marker group. It had no decoded
message ID, folder reference, or message timestamps, no incoming typed
metadata reference to the partial slot, and no exact sanitized HTML
match among canonical cached bodies. It remains preserved as an
unassigned physical artifact.

All six unresolved blob candidates in the refreshed decode-gap view
were revalidated at their physical offsets. Three stopped at a bad
back-reference and three at a zero back-reference. Each retained at
least 32 decoded bytes. No completely decoded blob or slot began with
any candidate’s full decoded prefix, even without requiring the same
record ID or declared payload length.

Neither the rejected declared index addresses nor the level-zero index
tails pointed at any of the six unresolved blobs. One decoded prefix
record ID did match an address-, size-, and ID-verified record slot
already linked to a cached body. The complete slot did not start with
the blob’s recovered prefix, so the ID match alone does not establish
that the slot contains the missing blob payload.

The object audit now counts mail-class markers and complete HTML in
failed blob prefixes. Two of the six unresolved blobs had a mail-class
marker. None exposed closed HTML, a typed mixed header, a message ID,
or an attachment path in the available prefix.

The refreshed explorer cache assigned 4,563 of 4,564 canonical
messages to folders. Of these, 4,084 also carried a sync item ID.
The sole unorganized message was a declared-length `0x10013` slot
with an IPM.Note marker. It had no typed message ID, duplicate local
record ID, local folder reference, or observed sync folder ID.
The folder catalog had 52 named entries and three without names.

A follow-up checked whether physical folder listings supplied missing
labels. Two unnamed folders had 34 exact-ID payload occurrences and
known parents. Neither had a tagged display name or a nonempty
listing label corroborated by immutable ID or by account root and
local folder ID. The third had no sync catalog entry, verified label,
or parent.

A wider scan searched for the known display-name marker in the 512
bytes following each exact immutable ID, stopping at the next known
folder ID. Both unnamed folders appeared in 17 fully decoded physical
sources each. No recognized label was found within the extended range.

An untagged text scan over the same bounded regions found the exact
UTF-16LE label for all 52 named controls. Neither unnamed ID had a
nearby ASCII-compatible printable text candidate of at least four
characters in UTF-16LE or null-terminated UTF-8. Shorter and other
Unicode-only labels were outside this candidate scan.

The sole unorganized row in the refreshed viewer was reclassified as
a structurally verified folder object. Its decoded payload contained a
mail marker and three pointers to known folders, but it was not itself
a message header. The importer filters typed non-mail containers out
of canonical mail after recording their physical object metadata.

Two canonical rows still lacked one To address each. The preview slot
contained only its sender address in decoded UTF-16LE fields and had
no token witness. The blob contained two distinct non-sender addresses
for one expected To recipient and had one token witness. Neither row
had an explicit visible recipient history, a quoted recipient role,
or a typed blob recipient list. These sources do not uniquely verify
the missing addresses.

In the unresolved single-To blob, both non-sender addresses appeared as
separate UTF-16LE strings after the HTML document began. One also
appeared as text in the closed HTML. No directly observed recipient
control of the same message class matched the two class-marker positions
in this blob. Neither position establishes a To assignment.

An exact-token check found one unresolved To placeholder on each of
the remaining two messages. Neither placeholder occurred as UTF-8 or
UTF-16LE in its own local payload. Neither placeholder was a hex token
that could be matched as an exact binary value.

The refreshed cache retained 129 canonical preview-only messages and
one canonical message referencing an absent EFMData file. The absent
file had no complete cached body sharing its Internet Message-ID or
same-account body hash. Among 1,523 sync-header-only items, 15 had
27 same-account complete hash-copy candidates in total. One matched
the full envelope and already had a verified cross-item body copy.

A follow-up checked all 129 canonical previews. None matched a complete
canonical body by confirmed Message-ID or exact untruncated body hash
within a known account, and none matched the retained exact-item body
archive. One preview carried an unconfirmed ID candidate shared by
11 complete bodies, but none of those pairs also had an agreeing
observed account. The candidate does not identify a unique body.

The refreshed cache exposed 1,797 linked local attachment files and
two retained equivalent byte copies, with 48 canonical descriptors
unavailable. Among 1,134 header-only attachment descriptors, 1,132
had acknowledged download sizes without verified paths and two had
verified paths with no surviving files. One unlinked descriptor had
an HFL ID observation. None matched an exact retained item/attachment
identity or the account and attachment ID of a verified cached file.

The one unlinked header-only attachment with an HFL observation had
matching descriptor lengths but no typed section path. Seven local
files shared its acknowledged download length. Two also matched both
file timestamps within one second, but both belonged to other verified
items in the account and lacked a corroborated message-copy relationship.
Neither file can be attributed to the header-only item.

Two incomplete mixed mail headers retained valid body pointers and
folder references despite a bad LZ4 offset. Each pointer led to one
complete decoded blob owned by exactly one canonical message. In both
cases the folder, sent, received, and display times independently
matched the canonical message. The integration records these links
as partial-header evidence without claiming full physical decoding.

The refreshed physical inventory identified 210 unclassified nonzero
fallback pages, with 350 allocation marks across 48 pages. A direct
scan of all 1,680 slot-aligned positions found five primary store-ID
matches but no valid data slot headers. Standard slot decoding did not
recover records from these pages.

A byte-aligned scan across the same unexplained pages looked for type-4
blob flags, mode, and bounded positive declared and compressed lengths
between standard slot boundaries. It found zero candidates. Moving the
standard blob scan off slot boundaries did not recover a record.

Exact whole-page comparison found 31 pairs linking 27 unclassified
pages to pages in verified spans. Six of the 27 unclassified pages
had allocation marks. The matches lay in decoded blob spans for 16
pages, complete slot spans for eight, and the bitmap span for three.
The comparison identifies repeated bytes without establishing record
ownership at the unclassified addresses.

Extending all 31 exact page-copy pairs to the maximal contiguous
byte-identical spans produced 22 distinct runs. Eighteen were one
page long, with one each at lengths two through five. None contained
the complete span of a decoded blob or standard data-slot record.

A counts-only transport-header scan checked 5,637 complete decoded
slots and 12,019 decoded blobs. It found no ASCII or UTF-16LE block
containing line-delimited Received, Message-ID, From, and Date fields
together within 64 KiB. The canonical cache had structured Internet
Message-IDs on 4,084 of 4,563 messages and network IDs on 4,003. The
scan does not exclude other encodings or separated header fields.

A follow-up did not require a Received line. It found no line-delimited
Message-ID, Received, MIME-Version, Return-Path, or
Authentication-Results marker in ASCII or UTF-16LE in the complete
decoded slots and blobs. It also found no Message-ID/From/Date
envelope block in those representations.

The refreshed canonical cache preserved sent and received timestamps
for 4,483 of 4,563 messages. All 4,084 messages with both local and
sync values agreed exactly on both timestamps. The remaining 80 mail
slots had display-time anchors but none passed the corroborated
send/receive layout, even when the format restriction was relaxed.

A bytewise scan of the 640 bytes following the display-time anchor in
the 71 unresolved `0x108f1` records and nine unresolved `0x104f5` records
found the display value at offsets +8 and +456 in every record. No
other offset contained a distinct timestamp within one day of display
in at least half of either format group. The only same-format sync
control was one `0x108f1` record with the already supported layout.

Two unlinked replies contained the Internet Message-IDs of all four
earlier sync-only headers in the same account, conversation, and
thread. Each earlier ID occurred twice in the corresponding source.
Each reply had one earlier ID immediately before its own ID within
a complete typed `0x060f/0x00c9` section. The same fixed adjacent
pair layout did not occur for ten typed comparison replies with
existing parent links. The cache preserves the adjacency as evidence
without promoting it to an In-Reply-To field.

An audit of 10,105 readable sync responses found 5,687 MessageData
InReplyToId containers. Every container had an empty Id and Type 0.
There were no alternate In-Reply-To, InternetReferences, References,
InternetMessageHeaders, ReplyToId, or ParentMessageId elements in
these responses. The sync data supplied no explicit parent ID.

An alternate category-field check scanned 7,850 mail-linked decoded
payloads for textual Keywords, PidNameKeywords, the mail-header
keywords URI, and textual or binary forms of the public-strings GUID.
None of those markers occurred in the mail-linked payloads. Two of
9,806 other payloads contained the literal Keywords. This scan does
not rule out numeric properties or other encodings.

A response-value audit decoded 128,061 base64-shaped values up to
4,096 characters under typed mail contexts. None decoded to a whole
known OMC category ID, contained an encoded textual catalog ID, or
contained an observed category word repeated 44 bytes apart. The
same tests found no matches in 760,722 other decoded values.

An exact decoded-copy audit revalidated all 28 physical sources with
category-pair evidence. No source had a byte-identical decoded copy at
a distinct mail-linked location, including indexed slots and blobs,
verified body locations, and independently linked mixed headers.

A synthetic SQLite check ran the production category-label views with
a reused category ID in two accounts and conflicting labels within
one account. The account with a visible label retained it, the other
did not inherit it, and the conflicting label stayed unresolved.
In the live cache, four explorer-linked calendar category rows shared
one diagnostic ID with a redacted master label. None matched an OMC
or account category-list ID, and color supplied no linked label.

A raw XML category-shape audit counted 142 redacted response members:
71 on calendar items, 19 on calendar view items, and 52 on exceptional
occurrences. All 142 were represented in the calendar category-link
inventory. Two UpdateEvent requests each carried one redacted
category member, and both were represented in the update-link view.
No category leaf was found in a mail item response or request.

The refreshed cache resolves all 131 distinct `0x2a9` records through
the `0x2a8 → 0x2a5 → 0x2a4` type sequence using agreeing offset-48
references across physical copies. DataGrip can query the chain and
physical copy counts in `hxstore_mixed_id_reference_chains`. Object
semantics, ownership direction, and current-record selection remain
unverified. The 469 top-level `0x00c9` sources all carried the same
verified section type and a typed folder reference.

Of 77 mixed object IDs with multiple decoded payloads, both bitmap bit
orders agreed on one fully marked payload for 12 IDs. A verified index
also pointed to that same payload in three cases, but pointed to other
distinct payloads for each of those IDs. No ID had a single variant
independently selected by both bitmap orders and the index.

Trailing-zero comparison found that six of 77 variant-bearing mixed IDs
differed only in terminal zero bytes. Among the 20 IDs with multiple
index-backed raw payloads, one reduced to a single index-backed payload
after removing terminal zero bytes. The other 19 still had multiple
index-backed variants. The comparison does not change stored records.

A read-only identity audit checked 623 decoded physical copies in the
four-type mixed chain. None contained a known UTF-16LE Internet
Message-ID, exact binary immutable folder ID, standalone IPM.Note
marker, decoded attachment path, or recognized calendar GlobalObjectId.
The chain remains structurally verified without a confirmed mail,
folder, or calendar meaning.

All 623 decoded mixed-chain copies matched a bounded envelope. The
decoded length exceeded the header-declared size by eight bytes for
342 record slots and by 16 bytes for 281 blobs. The observed header
entry counts were two, five, two, and one for types `0x02a4`, `0x02a5`,
`0x02a8`, and `0x02a9`, respectively. The variant inventory now
validates these fields before counting copies.

The variable-offset four-field pattern corroborates 123 reciprocal
links across 118 physical `0x02a8` records. The other eight `0x02a9`
IDs were absent after byte 64 in all 48 copies of their immediate
targets, 14 copies at the next chain level, and seven terminal copies.
One of the eight had an address-, size-, and ID-verified index entry.
Seven had no fully marked span in either candidate bitmap bit order.

The chain also has corroborated `0x02a5 → 0x02bd` links. Eight
copies of the same ID appear at offsets 0, 20, 112, 140, 160, 188,
208, and 236 relative to each group start in a validated `0x02a5`
payload. All 19 observed `0x02bd` IDs point back to the matching
`0x02a5` ID at offset 48. The cache retains 113 physical observations
of this relationship in `hxstore_mixed_chain_02bd_links`.

The `0x00c9` folder-reference inventory contains 490 observations across
469 sources and six validated local folder targets. Twenty-one sources
reference multiple targets. Each of three observed section GUIDs is
shared by exactly two folder record IDs. None of the six targets
joins the sync folder bridge, mailbox folder catalog, local name
candidates, or a canonical message folder pointer.

A direct scan of the six `0x00c9` folder targets found one validated
physical copy of each local folder record. All six had the same
declared size and root field. The root did not match a validated
mixed object. The payloads contained neither a recognized display-name
field nor an exact immutable ID from the observed mailbox catalog.

The six local folder targets reciprocate through 16 decoded root slots
across formats `0x06b0` and `0x607f1`. All 16 full decoded payloads
are distinct, but the 776-byte span covering the ten repeated ID
fields is byte-identical across both formats for each target. No
span contained a known mailbox folder name or immutable folder ID.

All 16 decoded root copies place the expanded 16 local folder IDs
in the same physical sequence at 1,255-byte intervals. Each of the
ten newly corroborated IDs had an invariant repeated-field span across
all copies. Neither the typed targets nor their root groups contained
a verified mailbox catalog identity or tagged name. The SQLite order
view represents the shared physical sequence; UI folder order has
not been independently verified for this root.

A read-only decoded-prefix comparison covered all seven unresolved slot
entries in the refreshed decode-gap view, 5,637 completely decoded
slots, and 12,019 completely decoded blobs. One `0x02b0` slot matched
a blob on both the entire 2,375-byte decoded prefix and the indexed
local record ID. The blob was 40 bytes longer than the slot's
declared payload length, with 31 nonzero bytes in that extra span.
Trimming the blob to the slot's declared payload length left the
same closed HTML, and the full blob already supplied one explorer
message body. This corroborates the body copy while leaving exact
slot reconstruction and the extra bytes' semantics unverified.
The other six slots had no complete prefix match.

Across the five roots with agreed physical membership, 35 local
folder IDs had no mailbox-catalog match even when the root requirement
was relaxed. None joined a verified listing or an imported message's
root and folder pair. The legacy container proximity heuristic
produced eight same-root name candidates from a recovered-tail slot.
None matched a sync-observed catalog name after trimming and case
folding, and these candidates lack independent name evidence.

One prefix-one index blob independently corroborated 19 of the 35
root and folder pairs across four roots using the repeated folder ID
and account-root fields. The two multi-member roots it covered had
four and five adjacent order inversions, respectively, relative to
the root payload order. The two sequences can corroborate membership
but cannot establish a shared mailbox display order.

The direction of the folder-list relationship was checked against 37
catalog parent-child pairs with both local IDs. None of 44 decoded
child copies contained the parent's local ID or immutable ID, in
binary or the observed textual encoding. In the reverse direction,
166 parent-copy comparisons contained both the child's local ID and
its exact binary immutable ID. Every pair was represented, and no
same-root catalog folder outside the parent's children matched either
identifier in the checked parent payloads, excluding the parent's
own identity. The production listing decoder already retains 234
entry observations covering all 37 pairs. This supports reading
relationships from the parent's listing and leaves uncataloged
folders without independently verified parents.

A follow-up checked 224 typed folder copies for the verified
child-list pointer marker. None pointed to any of the 35 uncataloged
members of the five reconstructed roots. In the 76 copies under
those same roots, raw four-byte comparisons nevertheless found 35
distinct cross-record ID pairs. Every pair appeared at offset 36
in at least one copy, and none was reciprocal. Offset 36 repeated
the owning record's ID in all 70 catalog-linked control copies.
The discrepant offset-36 IDs are evidence of a separate relationship
or copy layout. The observed field cannot establish parentage.

Across 224 validated typed folder copies, the decoder's byte-36 field
repeated the owning record ID in 120 copies. All 104 remaining copies
pointed to another typed folder under the same root, yielding 90
distinct directed pairs. No source had conflicting values across
copies, and no pair pointed back. The field is recoverable as a local
folder-record relationship. Its role in mailbox identity and folder
hierarchy remains unverified.

The 90 alternate-ID pairs form a one-to-one mapping with disjoint
source and target sets. Every source copy had one header entry.
Every target copy had four and repeated its own ID at byte 36.
None of the target copies contained the source ID, and no source
and target payload matched in size or in the bytes after the mixed
header. This distinguishes the two physical record layouts.

Of the 90 targets, 45 matched a mailbox catalog entry and its sync
bridge, 16 matched a canonical message's folder pointer, and 35
matched the reconstructed root membership inventory. None of the
90 sources matched any of those inventories. The byte-36 link
therefore points toward the record used for folder identity in
these verified controls. It supplies neither a new sync ID nor a
parent edge for the uncataloged targets.

An exact display-name audit covered 50 alternate source copies and
70 target copies across the 45 catalog-linked pairs. The expected
catalog label appeared in only one source copy, as one UTF-16LE
sequence (also matched one byte earlier when searched as UTF-16BE).
No target copy contained its expected label in UTF-8 or UTF-16LE.
None of the 104 alternate source copies contained an exact binary
immutable folder ID from its root's verified catalog. The alternate
link provides a local record association, with no corroborated
display-name field or immutable-ID field on the source side.

A read-only attachment inventory compared unavailable descriptors with
local files using acknowledged download lengths and decoded section
filenames. The 48 unavailable descriptors for imported messages
included 30 with a verified path whose file was missing and 18 without
a verified path. Thirty-five had at least one same-size local file.
Fifteen had a same-size file without a cached message link. None
matched both size and the decoded descriptor filename.

Among 1,134 unavailable header-only descriptors, 969 had a same-size
local file and 340 had one without a cached message link. None matched
both size and filename. These comparisons include only exact lengths
and available decoded filename evidence. Neither branch supplied an
additional ownership-verified attachment link.

The attachment-retention audit found 1,719 exact-ID archived records
and eight path-keyed local archives. None matched an unavailable
descriptor by account and attachment ID, or by the exact known path
and expected size for the path-keyed archive. Two equivalent-byte
attachments were already served successfully from retention.

There were also 80 live, linked descriptors without an archived
record. All 80 used the non-exact file-identity path and agreed with
the acknowledged download length. None agreed with the descriptor
length or had corroborating typed section or HFL attachment ID
evidence. This accounts for the live-versus-archive coverage gap
without treating those paths as exact-ID archival candidates.

The category-pair inventory was joined against 252 physical sources
from the reconstructed folder roots and alternate folder record
links. One root slot carried four pair observations for the same
category ID. The slot held eight verified folder membership groups,
and every pair fell outside all eight repeated-field spans. None
of the four had a mailbox GUID or linked mail item. No alternate
folder source or target carried an observed category pair.

In the refreshed cache, 56 category-pair observations included 34
with a corroborated account and seven from the category catalog.
None was on a physical source linked to a canonical mail item or
calendar event. The root-slot observations supply no assignment
to an individual folder or message.

Revalidating the four category occurrences against the decoded root
slot found one identical 1,439-byte span around all four. Each span
contained the root ID and both ends of one verified alternate
folder-record link. The target appeared at all ten positions of
the known repeated folder membership layout. The source ID appeared
four times elsewhere in the span. No decoded local mail record ID
matched a four-byte window in the repeated span, and the root had
no sync-folder bridge. These are four copies of the same folder
context. The category field within it remains unverified as an
assignment.

An exact comparison of 5,637 decoded slots and 12,019 decoded blobs
found the 1,439-byte category-bearing span only in the original slot.
Its 780-byte folder portion and 90-byte category neighborhood likewise
occurred only in those four copies. At the category's displacement
from the first repeated folder field, 356 independently inventoried
root membership groups had enough bytes for comparison. Four had a
nonzero word paired with its byte reversal. All four words had only
one nonzero byte, and only one matched the known category and the
intervening bytes. The displacement and byte reversal alone would
therefore admit three unsupported category candidates.

All 16 observed `0x0288` records have one entry, a declared payload
size of 134, and the mixed envelope adjustment of eight bytes for
slots or 16 for blobs. The field at byte 48 resolves to three
validated `0x02a5` identities. Fifteen distinct targets were
corroborated in the reverse direction by 25 physical observations.
Each reverse group repeats the `0x0288` ID at relative offsets
0, 20, 112 and 140. Additional copies varied in placement. The
four-field matcher is specific to the `0x0288` target so the
`0x02bd` path continues to require its eight observed fields.

Seven `0x033c` records have one entry and the mixed envelope length
adjustment. All point at the same local ID through byte 48. Four
distinct, completely decoded `0x811f3` slots have that owning ID
and a 224,142-byte payload. Each contains four copies of all seven
`0x033c` IDs at relative offsets 0, 20, 120 and 148. This supplies
28 reciprocal physical observations. The container and member object
semantics remain unverified.

All four `0x811f3` container copies contain one known mailbox GUID.
They each contain three exact immutable folder IDs and ten exact
immutable mail item IDs, all from that mailbox. Each of the ten
51-byte item IDs appears twice, 1,206 bytes apart. Within each
copy of that list, the IDs occur at a stride of 116 bytes. The
ten items share one observed folder, whose immutable ID is absent
from the container. Nine appear in the sync folder page inventory
and one in sync search results. The item and folder ID fields
are outside all seven verified `0x033c` member groups.

None of the seven member payloads contains an exact known immutable
folder or mail item ID, mailbox GUID, Internet Message-ID, item
class marker, HTML body, or observed category ID pair. The same
checks on the container found the mailbox and immutable IDs above,
but no Internet Message-ID, item class marker, HTML body, or category
pair. The store can corroborate the container's mailbox and a
repeated item list while leaving the member semantics unresolved.

At three of the six exact immutable folder ID occurrences in each
`0x811f3` copy, a typed local pointer starts 102 bytes before the
immutable ID. All three pointers resolve to folder objects under an
account root independently bridged to the container's mailbox.
Two pairs agree with existing sync folder bridges. The third is
consistent across four copies, has no competing local or remote
bridge, and corresponds to eight synced messages in the current
cache. No catalog parent ID appears in this container.

The seven `0x033c` headers repeat their owning ID at byte 36 and
the verified container ID at byte 48. No other four-byte header
window matched a decoded typed object, slot ID, or blob ID. All
seven payloads exposed HTTPS URL-like text in UTF-16LE, yielding
11 distinct candidates across nine hosts. Three were complete
null-terminated strings beginning with the HTTPS scheme. No
consistent length prefix was found for the URL-like text.

Neither the full candidates nor their scheme, host, and path
without query or fragment matched cached message text or formatted
HTML. The full candidates also did not match text in every
container copy. The URL-like fields provide object-content evidence
without a verified item, attachment, or category association.

The four complete `0x811f3` container copies also corroborate two
`0x0172` and three `0x01b0` members. All five member headers
point back to the container ID at byte 48. The two `0x0172` members
have eight header entries and six repeated IDs at relative offsets
0, 20, 160, 188, 208 and 236 in each container. The three
`0x01b0` members have two entries and use offsets 0, 20, 160,
188, 296 and 324. Both types use the same envelope length
adjustment as the other mixed objects. These layouts give 20
additional reciprocal observations and do not establish item roles.

The shared root of the six `0x00aa` and seven `0x0049` identities
has 16 complete slot copies. All 16 repeat each `0x00aa` ID at
relative offsets 0, 20, 112 and 140. Fourteen copies with format
`0x607f1` also repeat each `0x0049` ID at offsets 0 and 28.
The two `0x06b0` copies lack these `0x0049` members. Both member
types have one header entry and the established slot or blob length
adjustment. The 28-byte pair can also occur inside a four-field
group, so the parser requires independently typed candidate IDs.

The `0x0049` word at byte 36 takes two distinct values across seven
member identities, with no disagreement across physical copies of an
identity. Four members point to the ID of the `0x811f3` container.
Its four complete copies contain none of those four member IDs.
The other three members share a value absent from the decoded slot
and blob ID inventories.

Both values occur in a separate prefix-one index entry. Each entry
repeats the target ID at byte 128 and the known `0x0049` root at
byte 136. The value at byte 120 differs from that root, so the
entries do not meet the verified folder-reference rule. Every
`0x0049` root observation also contains its byte-36 target within
250 bytes of the member's paired field. Together these observations
corroborate cross-container context and do not establish reciprocal
membership in the `0x811f3` container.

A raw-word audit of the unresolved alternate ID from the
`0x0049` references covered 5,674 slots and 12,019 decoded blobs.
The word occurred in 31 slots and 66 blobs. Before byte 64 it
occurred in three slots at the already verified byte-36 field,
and in one prefix-six blob at bytes 39 and 59. That 10,989-byte
blob contains 206 occurrences, but its address and identity lack
an independent index witness and no other full blob matched it.
It contains none of the three referring `0x0049` IDs, the verified
`0x811f3` members, known exact immutable mail or folder IDs, mailbox
GUIDs, or HTML. It is a concrete physical candidate, with the
target's owning identity still unverified.

The unique prefix-six candidate is the independently decoded OMC
category catalog, with six length-framed entries. All six IDs also
occur in one account's sync category list. The `0x811f3` branch of
the same `0x0049` root references mail items from a different
account. The two target references therefore do not establish a
single-owner mailbox root. They supply a catalog-level association
without a category assignment to a message or calendar item.

A content audit covered eight `0x0049` and 11 `0x00aa` copies.
None contained an exact observed immutable mail ID, mailbox GUID,
mail class marker, HTML body, or known catalog ID pair. Neither
the category catalog nor the four `0x811f3` container copies
contained any of those 13 local member IDs.

The two longer `0x00aa` blobs (declared size 1,208) each repeated
an ID at bytes 378 and 398 that resolved to a typed folder under
a different root. These two pairs were the only body matches to
other typed objects in the 19 audited records. Both source records
reference the same target folder. It did not appear in the mailbox
catalog or verified root membership inventory and contained neither
referring ID. The
cross-root references remain evidence without a verified folder
assignment.

The shared `0x00aa` folder target has three typed copies and one
prefix-one folder index entry. In nine complete copies of its root,
the target appears 12 bytes before an exact immutable folder ID
already bridged to a different local folder ID in that root. The
same 12-byte geometry (local ID, zero word, length 89) was present
in all 414 control observations for 46 verified bridges. The root
contains separate occurrences of the same immutable ID for the
established and alternate local IDs. This corroborates a local
alias and leaves canonical selection with the established bridge.

All 63 typed `0x0120` search-session records have one entry and
the verified mixed envelope length. Their byte-48 field points to
the same `0x811f3` container. All four container copies contain
the session IDs in an uninterrupted sequence of 63
18-byte rows starting with the ID and a zero word. One ID also
appears 22 bytes before its verified row, so its first literal
occurrence is outside the sequence. The search-session payloads did not expose observed exact
immutable mail or folder IDs, HTML, category keywords, or known
category ID pairs.

Eight top-level `0x016a` copies represent three logical records.
Each has one entry and a declared length of 134. Their payloads
contain no decoded UTF-16LE string, cached attachment path, exact
known attachment ID, or repeated attachment ID at the offsets
validated for nested `0x031e/0x016a` sections. The dedicated
attachment-section decoder does not apply to these records.

One `0x0219` blob has a verified byte-48 reference to a complete
`0x02b0` slot that owns a canonical cached message. The slot
repeats the blob's ID at several positions. One bounded group has
relative offsets 0, 20, 120 and 148. The blob has one entry and
778 declared bytes with the expected blob envelope adjustment.
It does not expose a decoded HTML body or local attachment path.
The reciprocal link establishes an association with the mail
slot, while the blob's role in that message remains unverified.

The linked `0x0219` blob has a null-terminated UTF-16LE address
at byte 380. The same address occurs in its parent slot in ASCII
and UTF-16LE. The independent exact-token recipient recovery
assigns that address to the message's To list. The adjacent text
also occurs in the parent but cannot be verified as the
recipient's display name. The blob field alone does not encode
a verified recipient role.

The latest recipient coverage contains 4,011 complete lists, two
messages missing one To address each, and 550 messages without
recipient metadata. The two unresolved tokens matched five typed
SyncRecipients observations. Each observation included a person,
reference, or MRI field, but every available identifier was
diagnostic-redacted. No same-account observation joined those exact
identity fields to a visible address. An exact UTF-8 and UTF-16LE
token scan of 5,937 decoded frames across two HFL companions found
zero matches. The two missing To addresses remain unresolved.

Two `0x00e8` objects resolve through byte 36 to independently
decoded prefix-one identities. Three `0x0150` slots and six blobs
corroborate the links. Three `0x01ae` objects resolve through byte
48 to a different prefix-one root, corroborated by nine copies
for each member. All 36 physical witnesses repeat their member ID
at a distance of 28 bytes. Each target's own ID is independently
verified by the prefix-one header. These links establish physical
relationships without an assigned mailbox role.

Two `0x01ae` records carry 15 length-framed immutable folder
ID occurrences. Each 89-byte value has a four-byte little-endian
length immediately before it and includes a known mailbox GUID
at relative byte four. Every occurrence agrees with the account
of its matching sync catalog ID. These records repeat already
known folders without a verified local folder pointer or decoded
display-name field. The third sampled `0x01ae` object has no
matching immutable folder ID.

Scanning length-framed 89-byte values against the catalog's
immutable ID layout found two values outside the mail folder
catalog. Both exactly match entries in the sync calendar catalog.
All 16 physical observations pair those IDs with two typed local
calendar objects in decoded prefix-one blobs. Ten observations
also agree with the object's typed root, and six occur under
other roots. Neither local object has a verified event identity
in the event-link inventory. The length-framed layout therefore
covers calendar references as well as mail folder references.

The two local calendar objects with verified catalog references have
1,146 declared bytes and expose no exact sync event item ID or
calendar name in their own slots. Two different typed calendar
objects with 1,194 declared bytes repeat a same-root `0x0172`
member ID at bytes 56 and 653 and at four additional positions.
The `0x0172` targets are independently verified members of the
same `0x811f3` root, but do not repeat the calendar object IDs.
These references do not identify calendar events.

Four `0x01ad` records have one entry and a declared length of 148.
The one observed `0x8008` blob has one entry and a declared length
of 340. Both have the established slot or blob envelope adjustment.
One `0x01ad` record also has an independently verified index
address. The `0x01ad` word at byte 48 has three distinct values.
None resolves through the slot, blob, prefix-one, or level-zero
index inventories. A raw co-occurrence scan did not establish an
owning record from those words. The `0x8008` word at byte 48
matches one complete `0x0150` slot, which does not contain the
`0x8008` ID. The envelope validation leaves object semantics and
ownership unverified.

A full decoded-payload scan found one additional blob containing
the `0x8008` ID beyond the object's own blob. The 25,952-byte
prefix-one payload agrees byte-for-byte with the independently
identified 25,670-byte `0x0150` slot at bytes 0–366 and
369–25,567. The root ID agrees at bytes 39 and 67. The additional
record begins at 25,664 and repeats the member ID at relative
offsets 0, 20, 112, 140, 250 and 272. The slot lacks those member
fields. The comparison establishes extended-copy membership
while leaving the object's mailbox role unverified.

A search for other extended copies compared 2,472 decoded
slots larger than 4,096 bytes with larger decoded blobs. It
required exact matches in two fixed header and body windows
and at least 99 percent agreement over the shorter payload
(except for a minimum 32-byte tolerance). Only the previously
verified `0x0150` extension passed these checks. Extensions
with shifted or differently encoded data remain untested.

All 469 top-level `0x00c9` records have one entry. The 140
slots and 329 blobs agree with the eight- and 16-byte envelope
adjustments, respectively. This validates their physical envelope
and does not assign an object role beyond the previously verified
folder-reference section.

All 63 search-session payloads declare 134 bytes and have no
decoded UTF-16LE strings. The complete 63-row list from the
`0x811f3` slots also occurs byte-for-byte in five decoded
prefix-eight blobs. Those 224,150-byte blobs are eight bytes
longer than the verified slots. Each agrees with a slot on the
root ID at bytes 39, 59 and 67 and differs in only 8–78 bytes
over the shorter payload when compared to its closest slot copy.
Other prefix-eight blobs contain subsets of session IDs without
the exact complete list. No verified query or category field
was established by this comparison.

All eight observed prefix-eight blobs contain a nonzero word
repeated at header bytes 39, 59 and 67 with the same header
padding. Five share the root ID independently verified against
the `0x811f3` slots. The three shorter blobs have distinct
header IDs absent from the slot and blob ID inventories. They
each contain a subset of known search-session IDs, but no exact
known mail item ID, folder ID, or category pair. The repeated
header IDs are retained separately from verified root ownership.

The parent reference in a `0x01ad` record is unaligned: the
same four bytes appear at offsets 46 and 54. The ordinary word
at byte 48 overlaps that ID and is unsuitable for root resolution.
Three of the four independently decoded objects point to the
three previously unclassified short prefix-eight blobs. The
fourth points to a complete 8,344-byte `0x08b0` slot with the
same prefix-eight header. Each target repeats the referring
object's ID at relative offsets 0, 263, 375 and 403. These
reciprocal fields establish four links without determining
their mailbox function.

The three shorter prefix-eight blobs linked through `0x01ad` each
contain one complete, null-terminated UTF-16LE search-refiner
JSON object. All three have ten typed refiners, including folder,
received date, sender, recipient, and attachment facets. They
contain 6, 9, and 5 refining-query objects, respectively. The
objects describe result facets. No category refiner or evidence
of an applied category filter was found. The fourth linked root,
an `0x08b0` slot, contains no such document.

The three short prefix-eight blobs also carry adjacent 18-byte
search-session rows with an ID and a zero word. Using the
independently validated `0x811f3` session list as the candidate set,
the short blobs have adjacent groups of four, 18, and two IDs.
The refiner JSON starts 3,079 to 7,810 bytes from the nearest
validated row. Neither that distance nor the session IDs establish
which search produced the facet document. No explicit query-text
or category fields were decoded from the eight prefix-eight blobs.

A search provenance check compared all four `0x01ad` roots with
20 distinct request GUIDs from parsed local SubstrateSearchQueryV2
diagnostics. None matched in UTF-8, UTF-16LE, or either binary
GUID byte order. The three facet-bearing blobs also lacked all
633 immutable search result IDs (265 outside canonical mail),
both search-folder IDs, and all 623 Internet Message-IDs from
typed search results. The facet bucket documents and their nearby
session rows remain independently recoverable, but these exact
checks do not associate them with a particular sync request,
message, or search result set.

A refreshed identity audit covered all 469 top-level `0x00c9`
records, representing 363 local IDs and 405 distinct payloads.
Ninety-eight physical copies were index-backed. None contained
an exact immutable mail ID from the canonical or search-only
inventory, an Internet Message-ID, a mail class marker, HTML,
or a known immutable folder ID. Their common header root is
present in the mailbox bridge. All six typed folder targets
of their 490 section references instead belong to one other
root without a verified sync bridge. None of their section GUIDs
matches a known mailbox GUID. The verified section references
are cross-root associations without corroborated message identity
or mailbox folder ownership.

The legacy SQLite catalog had 14 folder rows from one account.
None of its folder IDs equaled the six cross-root HxStore targets,
and none of its Exchange ID fields decoded as an exact immutable
sync folder ID in hex or base64. A case-folded standalone
UTF-16LE comparison found no exact legacy or modern catalog label
in the six typed folder payloads or the 96 nearby root spans.
The legacy catalog supplies no independent name or identity
witness for these folders.

### Current coverage and open checks

Counts below come from the refreshed local profile on December 5,
2026. They describe this profile and decoder build.

| Area | Verified in the cache | Open coverage |
| --- | --- | --- |
| Physical records | 5,674 inventoried slots across 35 formats. 5,831 mixed headers across 22 object types. All 1,186 unclassified headers across 18 types have validated envelopes. | Six unresolved slots and six unresolved blobs. The 18 unclassified types still require mailbox semantics. |
| Mail identity and folders | 4,563 canonical messages with distinct cache keys and resolved mailbox folders. | Uncataloged local folders still lack verified names or parent IDs. Cache key uniqueness alone cannot prove that every source duplicate was merged. |
| Bodies | 4,433 canonical rows have complete HTML. | 129 canonical previews, one absent external body file, 142 search-only headers, and 1,523 sync-only headers lack complete bodies in the current cache. |
| Recipients | 4,011 canonical messages have recovered recipient lists. | Two messages each lack one To address. Another 550 have no verified recipient metadata. |
| Attachments | 1,797 imported-message descriptors resolve to local files. Two have retained equivalent bytes. | 48 imported-message descriptors and 1,134 header-only descriptors remain unavailable. |
| Mail categories | 56 physical candidate pairs are inventoried. None is linked to a canonical mail source. | Message-level category assignments remain unverified. |
| Calendar and contacts | Four category observations link to cached calendar items. Typed local calendar references and their root agreements are queryable. | Individual event identity is incomplete. No typed contact object was observed in this profile. |

The corresponding live checks use `hxstore_mixed_object_coverage`,
`hxstore_decode_gap_coverage`, `explorer_messages`,
`explorer_body_coverage`, `explorer_recipient_metadata_coverage`,
`explorer_attachment_download_coverage`,
`explorer_header_only_attachment_download_coverage`,
`hxstore_category_candidate_coverage`, and
`explorer_linked_calendar_categories`. The decoder suite passed
351 tests, and the viewer on port 8766 returned HTTP 200 for a
canonical message. The response was checked without reporting
message contents.

### Conflicting sender fields in sibling records

Two remaining local header/body pairs share a primary decoded
Internet Message-ID and complete body, but both source records
supply different nonempty sender addresses. The exact candidate
Message-IDs returned no typed sync headers or search results.
No other physical message had a confirmed matching Message-ID,
none of the 32 typed quoted-header rows matched either pair's
decoded subjects, and neither disputed address appeared in either
pair's local recipient candidates. The importer keeps these
pairs separate pending an independently verified sender role.

### Framed references to top-level 0x016a records

Eight headers across three local IDs have the same byte-48 root
field. Four completely decoded 0x811f3 slots carry that root ID.
None contains any of the three member IDs in either byte order.

Four completely decoded prefix-one blobs across two payload lengths
independently carry the root ID in a field tagged 0x0167 at byte 37.
Each contains all three local IDs once in fields prefixed by 0x02f8
and followed by a zero word, for 12 physical links. The exact offsets
agree across both copies of each length and differ between lengths.
The importer exposes the corroborated references in
`hxstore_prefix_one_016a_references`. The references do not establish
that the blobs are copies of the slots or that the members represent
attachments, recipients, or categories.

A follow-up checked 12,019 decoded blobs for the framed member IDs.
Twelve blobs had the same tagged root field and none of the members.
The four earlier linked blobs had all three members. A single
prefix-two blob used a different layout and carried two of the same
member IDs in adjacent fields, bracketed by the same root ID at
relative offsets -24 and +90 from the first member. The prefix-two
blob supplies complete HTML for one canonical cached message. The
linked source has no observed category ID pair. The SQLite view
`explorer_016a_body_references` exposes this physical association
while the meaning of the member records is undetermined.

The two larger prefix-one payloads are byte-identical. The two
smaller copies differ by one byte at offset 6 in the prefix-one
self-ID field. The four prefix-one blobs contained no exact
observed mailbox GUID, immutable folder or item ID, confirmed
Internet Message-ID, or known category pair.

The same prefix-two body supplies a direct attachment association.
Each of the three known members occurs in two groups with member
repetitions at offsets 0, 20, 160 and 188 and root repetitions at
12, 28, 48, 76, 112 and 132. Both copies for a given member contain
the same terminated UTF-16LE attachment path at offset 1,111 or
1,113 from the group start. Each path independently resolves to
a distinct sync attachment ID through the existing rich-body
descriptor matcher. This links all three members to attachments
on one cached mail item, including the member outside the adjacent
pair. The cache exposes both group offsets and the corroborating
attachment ID in `explorer_016a_attachment_links`. The field
semantics inside the standalone top-level records remain open.

The eight standalone attachment-reference copies have one 134-byte
declared entry and the expected mixed envelope. All repeat the
local ID at offsets 20, 36, and 87, where byte 87 is unaligned.
The first 142 bytes agree exactly among copies of each ID. Comparing
the three IDs, only bytes 20, 36, 87, and 132 vary in that common
span. The word starting at 132 was absent from the linked body and
from cached slot and blob identity fields. Each word appeared only
at byte 132 of the two decoded blob copies for its own member
across the decoded blob inventory. Its semantics remain unknown.
The standalone records did not contain the verified attachment
descriptor ID or file-size fields. The decoder identifies the
standalone type as an attachment reference, and the cache requires
the repeated-ID envelope before accepting links from this layout.

The standalone layout exposes the unresolved word at byte 132 and
the 142-byte common core. All six blob copies have an eight-byte
zero trailer. A read-only SQLite audit found no exact match for the
word among indexed target addresses, indexed target IDs, index IDs,
index node addresses, or recorded physical slot and blob addresses.
The cache preserves eight physical observations in
`hxstore_016a_reference_copies`. Four slot-to-blob pairs across two
member IDs have byte-identical common cores and appear in
`hxstore_016a_slot_blob_copies`. The third member has two blob copies
and no observed slot. These pairs establish equivalent core content
without determining which offset Outlook currently uses.

### Category ID pairs inside decoded HFL companions

A read-only scan of 5,937 decoded frames found 77 complete category
ID pairs in 70 frames. Seventy-three pairs fell entirely inside
bounded inner records. Of these, 61 occurred in records whose
header words at 24, 28, and 36 were (3, 6, 327989), and 12 used
(4, 6, 327989). None carried the HxStore category-pair mailbox GUID
layout. Ten frames contained both a known mail item ID and a pair,
but no single bounded record held both. Frame-level co-occurrence
provides no mail category assignment. The cache preserves frame
and record provenance in `hfl_category_candidate_coverage`.

An independent context audit sampled 32-byte windows at offsets
-128, -96, -64, -32, +52, +84, +116, and +148 relative to each pair
outside the catalog. Requiring at least 12 distinct byte values
left 15 distinct windows from 27 physical sources. None matched
8,640 decoded mail-linked HxStore payloads. Across the full blob
inventory the windows appeared in 84 of 12,019 decoded blobs.
They also appeared in 845 HFL frames and 5,806 bounded inner
records, with zero of those inner records carrying a known item
ID. The flanking bytes recur independently of the category pairs.

The HFL inner header GUID also joins 25 pair observations to both
a typed Osa request and response. Seventeen pair observations join
a request GUID with at least one typed item ID. The operations
include ordinary message retrieval, flag and read-state changes,
folder enumeration, attachment retrieval, sync initialization,
and search suggestions. These matches establish request context.
There is no explicit category field for an identified mail item
in these matched observations.

A follow-up audited all 45,490 bounded records with the two HFL
header tuples that carry category pairs. Each record was long
enough to compare the little-endian word at body offset 3 with
the big-endian word at body offset 47. Exactly 73 nonzero pairs
agreed. They all used one known category ID at the same offset,
43 bytes after the inner-record header starts. The other four
raw hits straddle record boundaries. Each starts at byte 53 of
an 88-byte record, and its second word is inside the following
record's header. Those four hits lack bounded category evidence.

Joining by header GUID shows 12 pair observations with one HFL
item ID and six with one independently logged sync item ID.
Those sources provide request context without an explicit
category field for the item. `hfl_category_request_context`
reports distinct item and operation counts so a repeated item or
request and response do not inflate those counts.

The layout controls distinguish the bounded HFL hits from an
assignment field. All 45,490 records of the two observed header
tuples had a 56-byte body and the little-endian value 8 at
body offset 3. The big-endian word at body offset 47 varied
across 10,012 distinct values and equaled 8 only 73 times.
Thus the catalog ID match comes from an invariant word followed
by an independently varying word in this record layout.
All 73 bodies lacked the known exact immutable item, network
message, Internet Message-ID, conversation, and folder identifiers.
The cache marks these hits as fixed-field collisions and marks the
four boundary-crossing hits separately in
`hfl_category_request_context.pair_evidence`. Other bounded
layouts remain unclassified.

### Shared suffix in HxStore category candidate contexts

Seven unscoped pairs at decoded offset 1,252 share an identical
128-byte suffix immediately after the second category ID word.
The prefix leading to the pair differs in all seven sources.
Six pairs are in format 0x0190 slots and one is in a decoded blob.
Five of the six slots use recovered-tail decoding. The exact
suffix was checked across complete and recovered-tail slots and
decoded blobs. It appeared only at that offset in the same seven
sources, with no mail-linked occurrence. The seven payloads also
lack an exact observed mailbox GUID in either binary byte order,
ASCII, or UTF-16LE. These fields use a common context distinct from
the HFL fixed-field collision layout, and their item ownership
remains unverified. The cache exposes the full suffix fingerprint
as `hxstore_category_candidate_coverage.suffix_sha256`; a missing
fingerprint indicates fewer than 128 available bytes after the pair.

The seven same-suffix observations agree on one local record ID.
Each slot's physical ID agrees with the ID repeated at payload
offsets 39, 59, and 67, and the candidate blob agrees at all
three offsets. The common post-pair bytes extend for 167 bytes.
Five other decoded blobs share the same repeated self ID but
lack the pair at offset 1,252. Across all six blobs and six slots,
no observed exact immutable folder or item ID was present, and
none of the blobs contained the known mailbox GUID or the mail
class marker. The seven candidate sources also have no verified
folder listing, root membership, alternate folder ID, folder
section GUID, or address-and-ID index link. The cache exposes the
independent physical ID as
`hxstore_category_candidate_coverage.source_record_id`. A shared
local ID establishes which records to compare across versions.
It supplies no item or mailbox identity.

Comparing all twelve decoded copies of that identity separates
the two words at offsets 1,252 and 1,296. Eleven copies preserve
the same repeated-ID context, with the ID at 39, 59, 67, 1,227,
1,243, and 1,284. Seven contain matching opposite-endian words.
The four larger blob variants preserve the first word but have
a different second word and differ in the surrounding suffix.
The fifth blob without the pair uses a different local layout.
The integration keeps all twelve in
`hxstore_category_record_variants`, including the two word
values when the context validates. The variant difference
does not establish whether Outlook assigned a category.

### Subject fields misidentified as body previews

A read-only audit of 127 canonical preview-only messages found
76 where the recovered text was the same physical string field
already used for the subject. These comprised 67 format 0x108f1
slots and nine format 0x104f5 slots. Each fallback selected the
first string after the first IPM.Note marker in the slot. The
decoder now leaves the body unavailable when this compact-layout
fallback selects the subject field. The dedicated auto-reply
decoder retains its separately identified previews.

A scan of all 5,937 decoded HFL companion frames found no
literal or XML-escaped opening HTML document marker in ASCII
or UTF-16LE. The outstanding external body file had no exact
path or same-basename file under the active profile, and no
other cached message in the account shared the known body hash.

### Compact slot entries with independent folder and clock fields

The 76 compact slot rows whose body is unavailable contain 1,205
UTF-16LE IPM.Note markers and no exact binary match among 5,749
observed immutable mail item IDs. A read-only comparison also found
no exact subject, sender, folder, and display timestamp match to
a complete cached message.

At 1,182 markers, the timestamp starts at a bracketed sentinel
247 bytes after the mail class and repeats 456 bytes after that
sentinel. The local folder field at sentinel +316 is followed
by a zero word, tag 2, and a nonzero root ID that also appears
24 and eight bytes before the sentinel. In 1,174 observations
the root and folder match the parent slot's cached folder.
The other eight use a different pair. The integration preserves
the verified fields in `hxstore_compact_folder_time_entries`
without substituting their timestamps for message send time or
treating each occurrence as a distinct mail item.

The compact entries also contain two repeat-validated local IDs.
The first occurs at offsets 211, 231, 611, and 639 after the
mail class. The second occurs at 323, 343, 371, 391, 419, 439,
515, and 535. The first agrees with an independently recovered
mail record ID. The second agrees with a body-source record ID
or with the primary local record ID of an independently recovered
mail item. Agreement also requires the same root and folder and
an exact recovered timestamp. The importer exposes a link only
when these checks select one canonical message. Both references
matched in 111 entries, the first alone in 823, and the second
alone in 265. The remaining 33 lack a corroborated complete
message. The `explorer_compact_entry_message_links` view retains
which references matched without turning the enclosing record
into a copy of any one message.

For 16 of the 33 entries without direct canonical links, both
repeated references resolve to unique decoded blobs with no slot
claiming either ID. The first blob is a typed message header.
The second repeats its local body ID and contains complete HTML.
Both blobs carry the same independently decoded primary Internet
Message-ID and exactly the compact entry timestamp. The complete
body's sanitized HTML and the primary ID match one canonical
message in the same root and folder at that timestamp. One
timestamp and folder had an additional body candidate that did
not match the ID or HTML. The cache preserves the alternate
physical offsets in `explorer_compact_entry_blob_copy_links`
and combines the direct and alternate evidence in
`explorer_compact_entry_all_message_links`. The other 17 entries
have no observed slot or decoded blob with either local ID.

All 17 unmatched entries occur in one fully reconstructed
0x108f1 slot and each has a unique sync-header candidate in
the bridged folder with exact display and received timestamps.
None agrees with the sync send timestamp. The 17 sync bodies
are redacted. The bounded entries did not contain the exact
available immutable item ID, network ID, Internet Message-ID,
or body hash word for those candidates. The cache reports these
timestamp candidates in `explorer_compact_entry_sync_header_context`
without classifying them as verified item links.

Two level-zero index tail observations name one of the 17
body references. Both advertise the same address and size,
and the address is beyond the captured HxStore file. No other
reference matches a verified index link, an index rejection's
observed ID, or a partially decoded blob's recorded prefix ID.
The cache retains the two unusable index observations in
`hxstore_compact_entry_index_tail_evidence`.

The 16 alternate headers also carry the typed body pointer,
the same repeated folder and account root as the compact entry,
and exact send and receive timestamps corroborated by the
canonical cached message. Their complete bodies already appear
in the physical body source view. The importer adds the alternate
headers to `hxstore_mixed_header_message_links` with evidence kind
`compact_entry_and_complete_header`, so category provenance and
other header consumers see the same set of verified sources.
The header and body offsets carry no observed category pair.

### Leading compact entries

Compact slots also have a leading entry at the fixed clock
anchor of byte 311. This entry shares the embedded entries'
repeated timestamp, folder/root fields, and two local references.
It lacks the embedded class marker at byte 64, so the decoder
requires the prefix-one self ID to match the physical record
and both repeated references to validate before reporting it.
The cache records the leading entry at offset zero. All 76
compact rows with unavailable bodies have one such entry.

Of the 76 canonical compact parents with unavailable bodies,
74 have a verified leading-entry link to a complete message.
Two had byte-equivalent physical copies, yielding 76 physical
aliases for those 74 parents. The cache groups only bodyless
parents without independent message identity, local recipient
metadata, or attachments, and requires the leading entry to
match the parent's recorded root, folder, and display time.
The existing complete messages stay canonical. Both the
physical rows and the independently linked embedded entries
remain queryable. Two unresolved compact parents still appear
as separate logical rows.

One of the two remaining compact parents points to a unique
declared-length typed message header slot and a unique complete
body blob. The slot's explicit pointer names that blob. Both
sources independently carry the sync header's primary Internet
Message-ID, and the same folder, exact timestamps, and complete
sanitized body agree with one existing canonical message.
The integration records this slot-to-blob evidence in
`explorer_compact_entry_slot_header_links` and groups the
bodyless parent with the verified message. The other compact
parent still has only a timestamp-matched sync-header candidate.

### Completion gate for redacted and unavailable resources

Before declaring decoder and cache recovery complete, audit all
observed redacted or unavailable fields and resources, including
sender and all recipient roles (Reply-To included), headers,
folders, categories, bodies, attachments, and inline or remotely
hosted content. Every remaining gap must either resolve through
verified evidence or have a documented exhaustion result.
Record which available sources and representations were checked,
what those checks found, and what is absent, redacted, ambiguous,
or outside the authorized read-only scope. A placeholder or an
inferred value does not satisfy the gate. Record areas with no
coverage as open rather than assuming a zero count. Recheck
remaining gaps when new source data or decoder capabilities
become available.

The canonical mail cache currently has nine messages with one
unresolved Reply-To address each. The nine gaps use seven
distinct account-scoped tokens. None appears as a To, Cc, or
Bcc token on another cached sync item or in the local recipient
directory. Some recur in Reply-To on other items without exposing
a clear address. The reported example has a token shared with
one other unresolved item and no literal Reply-To marker in its
verified physical sources. These observations do not exhaust
all recoverable sources. The integration exposes canonical
Reply-To coverage through `explorer_reply_to_coverage`.

A profile-wide read-only audit parsed 10,105 compressed sync
responses. The nine unresolved Reply-To items each had exactly
one matching response with agreeing immutable IDs in its typed
header and message data. All nine address fields were redacted.
There were no local .eml, .emlx, .msg, or .mbox files under the
active profile. Ten decoded slots and eleven decoded blobs tied
to those nine items had no literal Reply-To field marker in ASCII
or UTF-16LE. These checks leave opaque binary fields and newly
available sources open. The cache exposes dated visible, redacted,
and omitted observations in `explorer_reply_to_history_coverage`.
Counts can overlap when one observation has both visible and
redacted entries. Address values and redaction tokens are excluded
from the history coverage table.

### Image resource availability

The read-only audit found 148 distinct Content-IDs referenced by
canonical cached bodies. Of these, 110 had linked local raster
files with recognized signatures (90 PNG and 20 JPEG). The
other 38 break down into 14 linked paths with a missing file,
seven uncorroborated attachment ownership claims, seven undecoded
paths, six missing candidate files, and four unmapped body-source
references. No retained inline image supplies these 38 IDs in
the audited cache. The per-ID path state is available through
`explorer_inline_image_coverage`.

The cache also tracks image resources for each rendered message
body in `explorer_mail_image_resource_counts`: external references,
embedded rasters, unsupported embedded images, distinct inline IDs,
and inline IDs with or without a verified serving path. External
references are counted separately from unavailable local resources.
The observed 3,084 external references across 438 bodies include
17 in the message reported by the user. This audit did not fetch
external images. An unsupported embedded image retains an HTML
placeholder with safe layout attributes and no original payload.

Six previously unresolved Content-IDs have an explicit path
candidate and a typed attachment path in their owning body blob.
For each ID, exactly one candidate matched all independently
linked files of the same Content-ID byte-for-byte across at
least two other messages and two distinct file paths. The
importer records the verified ownership and byte digest.
All six image routes returned HTTP 200 after the cache refresh,
leaving 116 locally available and 32 unresolved Content-IDs.

Seven previously undecoded inline IDs use a reversed attachment
layout. A contiguous filename and local path are followed by a
bounded separator, then the image name and exact Content-ID as
two consecutive UTF-16LE fields. The path basename repeats the
ID with a bracketed five-hex-digit suffix and the same image
extension. The decoder validates the observed separator lengths
and trailing markers, and treats the result as a path candidate
requiring independent ownership evidence. Three candidates share
a Content-ID with two independently linked local files. For two
of those IDs, the two linked copies have different sizes and
bytes, so Content-ID equality does not establish image identity.
The other four candidates have no independently linked file for
their ID. Where a newly decoded candidate competes with an
existing byte-verified path, the cache gives priority to the
unique byte-verified path.

Independent prefix-one metadata blobs also corroborate inline
file ownership. A repeated mail ID appears at offsets 0, 20, 28,
48, 68, and 554 relative to the start of a local reference group.
The attachment path follows at offset 674 or 676. The same blob
must independently decode the exact Content-ID, filename, and
path, and its prefix-one self ID must differ from the mail ID.
The integration requires an independently owned complete mail
body, a recognized local raster file, and an unambiguous path and
canonical owner before exposing the bytes. It records the
physical provenance in `hxstore_inline_attachment_blob_witnesses`.

The missing-file audit found no case-folded basename match among
the inventoried local attachments for the 14 missing linked files
or six missing path candidates. Eleven missing linked files have
an exact attachment ID and a paired full-download response. All
11 response bodies were redacted, and none had a known HFL
attachment-ID observation or a retained equivalent file. See
`explorer_inline_missing_file_download_context` for the
per-reference download evidence.

A separate issue affected four unmapped inline IDs on one body
recovered through an alias. The second canonical grouping pass
had removed the existing body-copy provenance after the preview
was replaced. A repeat refresh now retains that provenance only
while the donor remains in the alias group and its complete
formatted and plain-text bodies still agree with the canonical row.

The same bounded owner layout occurs in a recovered-tail
prefix-one 0x105f0 slot. Its prefix self ID agrees with the
physical slot ID, and the existing independent slot witness
matches the Content-ID, filename, and path in the complete body.
Its six owner repetitions identify the same local mail record.
The cache can therefore apply the owner check to a slot as well
as a blob and records the distinction as `witness_kind`.

A binary raster signature scan covered 12,019 complete blobs,
5,637 complete or recovered-tail slots, and 5,937 HFL frames.
It found no PNG, GIF, or WebP signatures and no complete JPEG.
The JPEG-like bytes occurred outside the unresolved inline
sources and had no closing JPEG marker. This audit covers raw
signatures in decoded payloads; other binary encodings remain open.

### Queryable recovery gap totals

The integration summarizes measurable gaps in
`explorer_recovery_gap_summary` with separate mail scopes and
units. It includes sender and subject availability, unresolved
folders, missing recipient metadata and addresses, Reply-To,
body states, attachment states, and inline and remote image
resources. Counts are scoped to the current cache snapshot.
They do not enumerate category assignments or other fields whose
presence is still unknown. A zero count for a measured field
does not establish overall completion.

An audit found 51 canonical messages without a sender address,
including 45 complete 0x03b0 slot bodies. Each of those bodies
contains an anchored primary Internet Message-ID and two
distinct standalone addresses, but no verified recipient list
that assigns their roles. Forty-three primary IDs were absent
from the typed sync header inventory, and the two linked
headers had no visible sender address. None of the 45 primary
IDs appeared in the sync search message inventory. These
addresses remain role-unverified and are excluded from sender
recovery.

A further physical-header audit found 35 typed headers with
explicit body pointers to the 45 complete sender-gap slots.
Thirty passed exact checks for the primary Internet Message-ID,
folder root and ID, and display, send, and receive timestamps
against a complete or recovered-tail slot. One already had
a corroborated header link. Two other headers matched the
identity and timestamps but pointed to slots with declared-length
mismatches, and three lacked an agreeing primary ID. The cache
records the verified header links in
`hxstore_mixed_header_message_links` with evidence kind
`local_header_body_pointer_primary_id_and_times`. The header's
standalone address agrees with one of the body's addresses,
but its role is unverified and is not used as a From field.

Both length-mismatched targets stopped at input exhaustion
nine bytes short of the declared length. Each retained a unique
closed HTML document followed by at least 5,800 decoded bytes.
The formatted body is byte-identical to the canonical cached
HTML after sanitization. Both slots independently expose the
same primary Internet Message-ID, folder root and ID, and
display, send, and receive timestamps as their typed headers.
The cache now includes these two links under
`local_header_and_closed_partial_slot_body`. The trailing
physical bytes remain unrecovered, and the addresses near the
header class marker remain role-unverified.

### Attachment download gap evidence

The attachment gap audit covers 48 unavailable descriptors on
cached messages and 1,134 on header-only messages. Each has
a paired full-download observation, and no response exposes
visible payload bytes. None has an exact retained file or an
exact HFL attachment-ID observation in the current cache.
Matching the full-download size and both local file timestamps
to within one second produced no paths for canonical mail.
Six header-only descriptors had candidates, all already linked
to cached mail. No independent same-item evidence ties those
paths to the missing descriptors. The verified sender-gap
headers also supplied no attachment reference rows.

The `explorer_attachment_gap_evidence` view records the per-item
download state, size-and-time candidate counts, whether those
paths are already linked, and exact retained and HFL coverage.
These are observations rather than attachment assignments.

### Message identifiers displayed as subjects

An audit found 776 canonical rows whose displayed subject was
an exact independently observed network message ID, plus 45
whose subject equaled the confirmed Internet Message-ID. The
fallback selected the string two positions after the first
IPM.Note marker. All 776 network IDs and 43 of the Internet
Message-IDs occurred only once in their source's decoded
strings. The decoder now suppresses that fallback when the
exact confirmed identifier appears only at that position,
while preserving independently observed subject metadata and
the identifier itself. Two Internet Message-ID strings also
occurred elsewhere in their source and remain ambiguous.

The subject recovery pass found 17 complete cached messages
with a missing subject and an agreeing title in corroborated
quoted headers. The quoted-envelope decoder independently
checks the account, conversation, thread, exact sent minute,
and the prefix of the quoted body against the known body
before it accepts a quote for a cached item. The cache uses
only a single agreeing explicit subject that differs from
the known message IDs. Existing subjects take precedence.
The recovery and corroborating quote count are queryable in
`explorer_quoted_subject_recovery`.

### Subjects from matched batch preview entries

The decoded 0x106f0 batch entries provide 132 exact
Internet Message-ID observations for 129 complete cached
messages without subjects. Every entry has a normalized
preview of at least 40 characters matching the beginning
of the complete body. Seventy-nine observations for 76
messages also have the same typed folder and root in the
timestamp-anchored member envelope. The accepted members
agree on one repeated subject per message. The importer
requires a unique canonical Internet Message-ID and those
body and folder checks before filling a missing subject.
It preserves the source slot, member offset, and number of
agreeing observations in `explorer_batch_subject_recovery`.
Batch sender addresses and timestamps are not used to
replace the canonical sender or timestamps in this path.

### Repeated subject field in rich mail envelopes

A read-only audit of canonical complete HTML bodies found a repeated
UTF-16LE field three printable runs after the second `IPM.Note`, with
exactly one UTF-16LE NUL between the copies. In the anchored shape, the
observed network identifier occurs two printable runs after the first
class marker, and the confirmed Internet Message-ID occurs in one of the
first two runs after the second class marker.

All 76 independently corroborated batch titles matched the anchored
field. Across labeled records, there were 90 exact matches and one
disagreement. The conflicting title was inferred from a quoted envelope
and did not occur among the printable runs in the physical blob. The
audit leaves this case unresolved. Without the identity anchors, 23
other repeated fields at the same relative position disagreed with
existing cache subjects, so positional repetition alone is insufficient.

The full anchored shape appeared on 577 canonical messages without a
subject: 527 `0x02b0` slots, 43 `0x02b0` blobs, three `0x02b1` slots,
three `0x0260` slots, and one `0x210f4` slot. These are candidate counts.
The printable-run scan covers ASCII text and cannot certify that an
apparent subject includes its complete Unicode content. A parser must
establish the physical field boundaries before promoting these values.

The decoder requires two physical class markers and the two confirmed
identities. It reads the four consecutive NUL-terminated UTF-16LE fields
after the second class marker and requires both complete subject copies
to agree. On the same snapshot this validated 575 missing subjects,
including one with non-ASCII characters, and agreed with 88 labeled
subjects. The one disagreement remains outside automatic updates because
the integration fills only missing subjects. Layouts with intervening
non-string data are left for separate verification.

The residual audit found 100 canonical source records with a candidate
repeated field one printable run later. In 48 records the second class,
two ID fields, an intervening string, and both candidate copies formed
a contiguous NUL-terminated sequence. In 52 records the confirmed ID
occupied the third printable run after the second class, with a binary
gap between the first and second runs. None of the 100 IDs had an
independent subject in the parsed batch preview index. Both variants
remain under investigation.

A follow-up read-only check found no subject corroboration for these 100
candidates in same-ID or aliased physical messages, exact quoted
subjects, or same-ID sync message headers. All 100 repeated pairs were
NUL-terminated and distinct from the cached sender and recovered body
prefix. The inter-run gap in the 52-record variant was 24 bytes in 50
records and 30 bytes in two. Treating the bytes after the first
terminator as part of the following UTF-16LE field failed strict
decoding in all 52 records. This is evidence of an intervening binary
field and rules out simply extending the contiguous-string decoder to
the third ID position. The 48-record contiguous variant still lacks an
independent subject witness.

Across all complete canonical bodies, relaxing the first-envelope
network ID anchor exposed 29 more contiguous examples with the same
second-envelope field order. Each had a different cached subject that
occurred once, at the first envelope's subject position. The two text
values did not differ merely by case or a conventional reply or forward
prefix. Among 18 account-scoped conversations with multiple occurrences
of an alternate layout, the repeated candidate was identical throughout
all 18. Six conversations contained distinct cached message subjects
while the repeated candidate stayed fixed. This supports a
conversation-level interpretation for the alternate field. Keep it out
of per-message subject recovery unless independent message-level
evidence establishes the value.

The original contiguous layout also had seven labeled counterexamples
outside the first-envelope network-ID guard. In each, the second
envelope's repeated text differed from the first envelope's subject.
Within the guard, the first-envelope subject position holds the
network ID, so that guard cannot establish that the repeated text
is the message subject. The 598 automatic subject assignments from
this field were withdrawn. The integration retains the decoded text
and physical provenance as evidence for future conversation research.
Independently corroborated batch and quoted subjects remain part of
the message cache.

### Category candidate audit across linked mail records

The decoded category-pair inventory contains 56 candidates. A read-only
join on physical source kind and offset found no candidate on either
endpoint of the 4,345 canonical mail metadata-to-body links. It also
found none on linked meeting-header copies, partial slot-to-blob
copies, or the 18 compact-entry header/body copy links. Separately,
none of the 95 batch preview source slots or 81 compact-entry source
slots overlapped a category candidate. The batch and compact-entry
checks are source-level only because those slots can contain multiple
items. The cache currently has 142 calendar category links, which
provide positive evidence for calendar decoding. Message category
assignment remains unverified, including the possibility that mail
uses a different field encoding.

### Reply-To physical positive control

The current cache has one item whose Reply-To was recovered through a
verified token mapping and nine with an unresolved address. No
canonical item has a directly visible sync Reply-To address in this
snapshot. The one positive control's address equals its sender address
and occurs in the decoded physical sources. This occurrence cannot
identify a distinct Reply-To field: the known sender was also present
in the verified physical sources for all nine unresolved messages
(21 decoded sources). None of the ten recovered HTML bodies contained a
mailto reference. These checks leave role-specific binary layouts open
and supply no address recovery for the nine unresolved items.

### Recipient metadata gaps across verified copies

Of 452 canonical messages without recipient metadata, 450 have complete
HTML bodies. Seventy-three have a matching account-scoped sync header
and a confirmed Internet Message-ID. None of those 73 sync headers has
a visible recipient count above zero or a redacted count, and none
has a second canonical message with the same confirmed Internet
Message-ID. Across all 452 messages, no verified physical alias carries
a visible or directly decoded recipient list. The recipient-history
coverage table has no entry for these items. These counts distinguish
recipient metadata gaps from body availability and leave role-specific
physical layouts and alternate representations open.

### Attachment download gaps and same-time file ownership

The current canonical cache has 48 unavailable attachment descriptors:
30 have a verified path whose file is absent and 18 have no verified
path. Each has a full-download observation whose payload was redacted.
There is no exact retained file, HFL attachment identity observation,
or same-size file with both timestamps within one second of the
download for these 48 descriptors.

The header-only cache has 1,134 unavailable descriptors. Six have
same-size, same-time file candidates. The 14 distinct candidate paths
all have a verified owner in the same account with a different
immutable item ID. This rules out promoting those matches on size and
time alone. The download records do not expose bytes for comparison,
and these observations cannot establish whether two attachments had
identical content.

### Address positions in sender-gap headers

A read-only control audit compared standalone addresses around the
first `IPM.Note` in verified mixed headers. At three printable runs
before the class marker, 32 sender-gap header observations had an
address, but no labeled control populated that position. Six gap
observations also populated the position two runs before the class.
At that position, labeled controls included 76 sender-only matches
and 256 recipient-only matches. All six gap observations at that
position lacked an exact control counterpart in the tested absolute
start offset and adjacent byte signatures. Neither address position
currently identifies a verified sender for the gap records.

### Compact batch behind the body-unavailable count

The single canonical `body_unavailable` row comes from a fully decoded
31,788-byte `0x108f1` slot. It contains 18 validated compact members,
including one at offset zero and 17 with mail class markers. All
members agree on account root and folder and have distinct, repeated
header and body references. The enclosing slot has no Internet
Message-ID candidate, HTML or RTF marker, or EFMData path.

All 18 member clocks map unambiguously to distinct sync-header
contexts when scoped to the bridged account and folder. None maps to
a body-backed canonical message. None of the referenced header or
body IDs has a decoded slot or blob target. One body reference has
two uncorroborated level-zero entries. This is evidence of a compact
batch being presented as one message and supplies no recoverable body.
Preserve the physical batch and member contexts when correcting its
canonical classification.

### Remaining missing external body after compact batch classification

The one canonical `external_file_absent` message has one explicit
EFMData reference. The path has no retained artifact and no alternate
path in the decoded EFMData path-pair inventory. Across all physical
mail rows, including other account scopes, no second row shares its
confirmed Internet Message-ID or non-truncated sync body hash. The
one matching sync header records 19 fragment bounds and exposes no
visible body value. The fragment bounds cannot reconstruct text
without a matching body. This audit found no verified recovery for
the missing file and leaves decoding of opaque representations open.

### Complete-body evidence for the remaining previews

The current cache has 51 preview-only messages. Forty-eight have a
confirmed Internet Message-ID and a non-truncated sync body hash.
All 48 sync bodies are redacted and include fragment bounds. No
complete cached or retained body has an agreeing hash. Forty-seven
previews have distinct typed body pointers. None of those pointers
resolves to a decoded slot or blob. Two references have level-zero
index entries whose target addresses are beyond the present store end.

Of the other three previews, two have separately decoded automatic
reply envelopes in compact slots. The third is in a batch whose
decoded members include two different Internet Message-IDs carrying
the same preview text. Matching that excerpt alone would not
establish which member owns a complete body.

### Inline image references outside ordinary image tags

A read-only scan of 4,405 decoded physical sources linked to canonical
bodies found 455 ordinary image `src` occurrences using Content-IDs, in
63 sources. These raw occurrence counts include repeated body markup.
The same scan found no literal Content-ID reference in CSS `url()`,
legacy HTML background attributes, or image `srcset`. It did not
inspect other encodings or external files for those forms.

The current 20 unresolved rendered message-and-Content-ID pairs consist
of 14 missing linked files and six missing candidate files. None has an
exact retained inline image, a same-ID image available on another
cached message, or a visible download payload. The audit found no
additional local image bytes to expose.

### Root-scoped references in 0x102F0 slots

All 194 sampled `0x102F0` slots verified the prefix-one self-ID. A
bounded decoder checks the independently mapped account root at
offsets 67, 83, 103, and 131, then reads the matching nonzero,
non-self reference words at offsets 55 and 75. On the current
read-only snapshot, this decoded 108 references. Of those, 47
identify typed message headers, four identify typed folders, and
57 have no typed target in the current inventory. Both category
candidate slots in this format reference a folder, and none of
the 47 slots referencing message headers carries a known pair.
These links establish structural references, without establishing
the semantics of category assignments.

The SQLite refresh accepted 107 of the 108 audit references. One
message-header reference occurs in a slot with a decoded-length
mismatch and is excluded from the view. The 57 untyped references
use 56 distinct IDs. None of those IDs appears in the decoded slot
or blob record inventories, the level-zero or prefix-one indexes,
compact member header/body references, mixed header body pointers,
or typed folder ID links.

The two category-bearing sources refer to the same alternate folder
ID and account root. Both references agree with one independently
decoded local-to-alternate folder ID link. The four candidate pairs
across the two slots share one category ID and mailbox GUID. These
are the only accepted `0x102F0` references to that alternate folder,
and neither source contains a mail class marker. The alternate ID
has no direct sync-folder bridge. This ties the candidates to a
folder-related record context while leaving the meaning of the pair
and message category assignment unresolved.

### Canonical folder membership and hierarchy coverage

The current 4,464 canonical messages map to 17 named folders in one
account. For 4,084 messages, the account-scoped sync item header
independently agrees with the selected folder. The other 380 use
local folder references joined to the verified account-and-folder
bridge. None of the canonical messages currently maps to an unnamed
or local-only viewer folder. Fourteen occupied folder names were
decoded from HxStore and three came from the sync catalog.

All 17 occupied folders reach one observed `MsgFolderRoot` through
the cached parent links. The root's own parent ID is recorded, but
its target is absent from the folder catalog. The audit establishes
the cached mailbox subtree and its memberships. It does not establish
the hierarchy above that root or the server's current state.

### Secondary witnesses for 0x102F0 references

In 13 of the 107 length-valid root-scoped records, the words at
offsets 175 and 203 equal the verified reference at 55 and 75.
All 13 point to typed message headers. The second pair corroborates
the first and adds no distinct target in this snapshot.

The 56 untyped target IDs have no decoded self-record identity.
A separate scan searched for those exact little-endian words in
decoded blobs and complete or recovered-tail slots outside
`0x102F0`. Thirty-six IDs occurred as pairs 20 bytes apart in
26 slots and 43 blobs. Repeated slot hits occur in rich mail,
compact slots, metadata slots, and typed mixed mail and folder
records. The repeated words are evidence of another representation
of the references. Their surrounding fields still need decoding
before they can identify an owning item or an object type.

The paired-reference decoder validates six leading zero bytes,
both target words, zero padding, and an independently known root
at two positions. This excludes 41 folder word matches that do not
have the verified framing. The decoder retained 269 references to
typed folders with raw tag 2 and 189 references to typed mail
headers with raw tag 322. The 72 references to 36 untyped IDs use
three other tags: 213 (26), 246 (44), and 260 (2). Those tags
distinguish these observations from the known folder and message
header controls. Their object semantics remain unverified.

Each of the 15 untyped IDs carrying tag 246 occurs in physical
sources linked to exactly one canonical message. Fourteen of the
messages have independent sync item IDs. Tag 246 occurs in typed
message headers, rich bodies, and metadata slots. None of its
frame sources carries a known category pair. No tag 213 or 260
target had an independently mail-linked frame source. The cache
exposes the unique source-to-message context separately from the
referenced object's type or ownership.

All 44 tag 246 frame sources contain a NUL-terminated path already
linked to the same canonical message. Fourteen frames, representing
13 distinct target IDs, are fully contained within a typed
`0x031e/0x016a` section with an explicit attachment ID and the
same independently owned path. Each of the 13 target IDs agrees on
one attachment ID and path across these witnesses. The integration
exposes this narrower, bounded association in
`hxstore_reference_attachment_section_links`. Co-occurrence
outside a typed section does not establish which attachment the
frame describes.

Two tag 246 targets remain outside the verified attachment-section
links. One appears in two blobs alongside the same independently owned
attachment path at a fixed +780-byte displacement from the frame.
The associated message has no immutable sync item ID, and the blobs
do not supply a typed attachment ID. The other target appears in a
slot and a blob with three independently owned paths and three
corroborated attachment ID fields. The frame has the same relative
position in both copies, between the second path and the third
descriptor. No decoded section boundary identifies which of the three
attachments the frame references. The cache leaves both associations
open rather than assigning by proximity.

### Three framed references in 0x011A/0x00D7 folder sections

All 333 complete sections in the current typed folder inventory have
the same size (353 bytes) and three independently root-checked frames.
The raw tags 213, 212, and 2 occur at section offsets 24, 144, and
216 respectively. Across physical copies, the first two fields form
213 distinct one-to-one ID pairs. Every third field identifies a
typed folder. Six of these sections account for two previously
untyped tag 213 targets from the `0x102F0` inventory. The decoder
preserves the ordered IDs and rejects mismatched root, framing,
length, or tag. The first two target types and their exact purpose
remain unverified.

### Physical targets of paired folder-section IDs

All 213 distinct tag 212 IDs appear in the decoded physical record
inventories: 48 have slot targets and 165 have blob targets. None of
the paired tag 213 IDs appears as a decoded self-ID. Through the
verified body source and alias inventories, 180 tag 212 IDs reach
181 canonical messages. All 181 links agree independently on the
account root and folder. Every linked message has complete HTML.

The remaining decoded targets include 30 complete meeting HTML
bodies. Sixteen have identical formatted HTML already in the cache,
although their extracted Internet Message-IDs have no matching
canonical or sync header identity. Fourteen have new formatted HTML.
Twelve blobs and one slot among those 14 pass the existing complete
prefix-five meeting decoder, and their own folder references agree
with the typed folder section. The remaining slot has the same
independent folder agreement but fails the complete meeting decoder.
The 13 validated bodies are candidates for a scoped import with
physical and folder provenance. Body equality alone does not resolve
the identities of the other 16.

The remaining complete `0x05B0` meeting slot preserves all five
repetitions of its outer slot ID, at offsets 39, 59, 67, 87, and
107. Its byte at offset 14 is zero, unlike the one used to
validate blob identity. The decoder now accepts that zero form
only for typed `0x05B0` slots, with all five copies agreeing.
The unique message ID, closed HTML, three timestamps, and
independent folder-section agreement remain required for import.

### Sender pairs in additional prefix-five meeting requests

Three otherwise complete meeting requests have the doubled class
envelope and the same sender at the two anchored positions, but
the label preceding the third copy differs. In all three, the
address occurs exactly three times, the display name exactly
twice, and the third address and name form one complete adjacent,
NUL-delimited UTF-16LE pair. Twenty earlier sender controls with
the same first two anchors also had this exact byte-pair pattern.
The decoder now accepts this corroboration independent of the
label match. A repeated or truncated byte pair is insufficient.

No title was present in the 170 retained calendar observations.
Only one of the 34 complete prefix-five meetings supplied a
decoded calendar reference, and it matched no calendar event in
the independently mapped account. Neither source verifies a
meeting subject in this snapshot.

### Remaining sender roles in complete prefix-five meetings

Four records still have no verified sender: one request, two
cancellations, and one positive response. None of the decoded
meeting records provides an independently visible sync From
address for use as a control. None of the four payloads contains
a literal iCalendar body marker, sender header, or mailto link.

The remaining request repeats one address at class-relative
positions -1, +8, and +12 and one name at +6, +13, and +19.
The complete NUL-delimited address/name pair occurs once. A scan
of decoded blobs and length-valid slots found exactly one
prefix-five request with this shorter envelope and no independent
sender witness. It remains a candidate layout. The cancellations
and response have multiple distinct standalone addresses and no
repeated address identifying a role. None was promoted to From.

### Display time in alternate automatic-reply envelopes

The two messages without a decoded send or receive time are compact
automatic replies. Both contain a clock bracketed by two .NET
sentinels at offset +303 from the unique out-of-office class marker.
That position is shared by the previously verified envelope and the
alternate envelope. The cache now reads the alternate envelope's
display time through the same bounded decoder. The clock does not
establish a send or receive time. Those roles remain separately
tracked in the SQLite recovery gap summary.

### Locally verified Internet Message-IDs

The sync-linked canonical cache has 4,084 verified Internet
Message-IDs. In a separate test of the single-primary-ID rule for
complete, folder-matched rich envelopes, all 663 candidates with an
independent sync ID agreed. The integration now records three
sets of locally verified IDs separately: anchored rich envelopes
with a matching folder reference, typed prefix-five meeting
envelopes, and headers and bodies whose independent pointers,
primary identity, and clocks agree. A length-mismatched slot is
eligible only when the dedicated complete-body/header link has
already been verified. Multiple unanchored message-ID strings are
still candidates. The locally decoded IDs are not written to the
sync-confirmed identity field and do not change message grouping.

### Adjacent IDs in three-envelope rich records

In the current snapshot, 137 complete rich bodies have three
`IPM.Note` markers and exactly two distinct Internet Message-ID
strings. Both IDs appear once in a NUL-delimited pair two and
three printable runs after the third marker. Across these
bodies the earlier slot has 51 distinct values. The later slot
has 137 distinct values and never shares a value with the earlier
slot. The one independently sync-confirmed control agrees with the
later position.

The cache accepts the later ID as local identity when the earlier
ID recurs on another separate record in the same verified account
root and the later ID is unique within the candidate population.
This preserves 116 additional IDs. Twenty records have singleton
earlier values and remain unverified by this rule. The recovered
IDs do not change sync-confirmed identities or message grouping.

### Primary IDs corroborated by linked complete bodies

Sixty-two additional message headers lacking a sync-confirmed
Internet Message-ID have a distinct decoded body source with the
same anchored primary ID. The source links comprise 36
preview-matched blobs, 17 sibling slots, and nine indexed blobs.
For each recovery, the primary ID appears in the header's existing
candidate list, independently decodes from the linked body, and
the body's unique complete HTML agrees with the canonical cached
HTML after sanitization. Fourteen other linked bodies expose an ID
without an agreeing primary anchor in the header. Those remain
outside this recovery rule.

Eight of the fourteen formerly unmatched linked bodies have a
typed `0x10013` message header with a unique, contiguous first
`IPM.Note` envelope. Its two adjacent identifiers are distinct,
and the fourth field is the same primary ID independently
decoded from the complete linked body. Later envelopes in the
header can carry other IDs, so whole-record uniqueness alone
would miss these cases. The six remaining sources are
`0x106f0` preview batches and lack the equivalent typed leading
header evidence. Their IDs remain unresolved by this rule.

The six remaining linked `0x106f0` batches have a distinct
corroboration path. The linked body's primary ID occurs exactly
once in the batch, in the first contiguous mail envelope. Three
are two printable runs after the class marker and three are
three runs after it. The batch, complete body, and canonical
folder agree on account root and folder. The two physical
records separately decode the same display, send, and receive
timestamps. The integration preserves the body ID only after
all of these checks and exact agreement with the cached HTML.
No other member ID is promoted.

### Physical peer witnesses for singleton paired IDs

A scan outside the canonical viewer population corroborated ten of
the twenty otherwise singleton paired-ID records. Their earlier IDs
occur in 15 other decoded physical sources with a different later
ID and display time. Each peer has complete HTML, decoded local
send and receive times, and the same independently decoded account
root and folder. The cache records the peer offsets in
`explorer_local_id_physical_witnesses`. These witnesses support
the distinct later ID without adding new canonical mail or
assigning a parent relationship to the earlier ID.

### Internet Message-IDs in additional rich slot formats

The same anchored and paired ID layouts recur in complete local
mail slots outside format `0x02B0`. Applying the established
checks to `0x03B0`, `0x0360`, `0x30FF1`, and `0x310F4`
yielded 33 additional IDs without withdrawing prior recoveries.
For a paired envelope, the cached candidate list may preserve
both fields or just the later field. The raw pair must still be
complete and the later value must satisfy the existing uniqueness
and peer checks. The added records consist of three singly anchored
IDs and 30 primary IDs in independently corroborated pairs.

### Local IDs in complete inline meeting slots

Ten older inline meeting rows lacked a verified Internet Message-ID
even though their complete slots pass the prefix-five decoder.
The repeated self-ID, meeting class, closed HTML and account
folder agree with the existing canonical row. Their previously
listed single candidate is now preserved as a typed local
identity. A length-mismatched meeting slot and a slot that fails
the full envelope check remain outside this recovery.

The two remaining inline `0x50FF1` meeting slots both preserve
all five self-ID words and the complete cached HTML. One uses
the same zero flag as the verified `0x05B0` slot variant. The
other has the standard prefix-five flag and stops at input
exhaustion nine bytes before its declared length. For that
partial slot, a typed three-reference folder section independently
identifies its record ID and folder. Both slots have the same
unique Internet Message-ID candidate as their complete meeting
envelope. The cache preserves their local IDs with separate
complete and partial evidence and leaves the short slot's
physical length mismatch recorded.

### Residual Internet Message-ID source coverage

Fifteen canonical messages still lack a verified Internet Message-ID.
Twelve expose a complete adjacent pair but lacked an independently
verified primary-ID witness in the original scan. Two automatic replies expose no
Internet Message-ID candidate. The remaining preview batch has 14
candidates, 11 of which appear in sync headers for different items.
None of those 11 headers agrees with the batch row's local send,
receive, or display time. Two independently parsed batch members
also share that row's preview text.

None of the 28 distinct unresolved candidate IDs appeared in
5,937 decoded HFL companion frames when scanned in UTF-8 or either
UTF-16 byte order. None appeared in the typed sync search inventory.
The 11 sync-header hits are confined to the ambiguous batch.
These checks leave opaque or newly available representations open.

### Batch subjects with a different folder reference

The expanded local Internet Message-ID inventory yielded one new
subject candidate from a batch preview. Its account root and
body prefix agree, but the typed folder reference differs. It
also lacks agreement on sender and the local clocks. A comparison
across the 52 remaining same-ID, same-root observations with a
matching body prefix found no candidate with matching sender,
send time, receive time and display time. None satisfies the
same-folder rule. The scope remains open for independently
verified message copies or moves that could corroborate a
subject across folders.

### Physical copies of the remaining short slots

The current snapshot contains 37 length-mismatched slots. A
same-record-ID comparison found nine complete slot or decoded
blob candidates. The two exact-length slot candidates disagree
with their source prefixes. One blob preserves the entire prefix
of a `0x02B0` bad-offset slot and contains complete HTML, but
extends 40 bytes beyond the slot's declared decoded size. The
existing exact body link already preserves its complete HTML
under a verified message, while the physical slot remains short.

The unrelated unowned HTML fragment is still unassigned. Its
nonempty body matches none of the 50 canonical preview prefixes
with at least 40 normalized characters. It has no recognized
repeated body hash, compact body pointer, or decoded folder
member reference. The fragment remains available as a physical
artifact with no verified message identity.

### Category label and color source coverage

All seven readable successful master category-list snapshots repeat
the same 13 account-scoped diagnostic IDs. All 91 observations have
redacted IDs and labels. The three successful account category-list
snapshots contain six distinct visible IDs and 18 redacted labels.
None of the retained snapshots has a visible label for those IDs.
All six labels independently agree between the OMC catalog and the
decoded HxStore catalog. None of the eight legacy labels overlaps
those six after case folding and trimming.

The latest master list's 13 color tokens are distinct and none
matches the account-list color values. The six OMC color codes
equal their respective numeric IDs, so they do not supply an
independent color crosswalk for the redacted master entries.
No additional master label or mail category assignment was
recovered from these catalog comparisons.

### Mailbox-GUID framing around category candidates

A read-only scan checked for the four-byte mailbox delimiter
immediately followed by a known mailbox GUID in complete decoded
slot and blob payloads. No such sequence occurred in 8,638
physical sources verified as mail, body, or message headers.
The 9,018 other sources contained 1,616 occurrences. Of these,
34 have the complete known category pair and its validated
mailbox framing. Another 57 carry a known category word only
on the trailing side of the candidate pair. None of those
57 occurs in a verified mail source. The scan covers the
observed mailbox framing and leaves alternate representations
of mail category assignments open.

The 57 partial mailbox-framed occurrences are repetitions of
three distinct intervening layouts across 23 physical sources.
They use three known trailing category words and three distinct
leading words. None of the leading words identifies a decoded
slot or blob. None of the three intervening layouts matches
the validated category framing. Fifty-six occurrences are in
prefix-one payloads. The remaining occurrence is in a typed
folder slot. These distinct shapes explain why the trailing
category number and mailbox GUID alone cannot identify a
category assignment.

### Sender gaps after meeting recovery

A read-only audit of the refreshed explorer found 52 canonical messages
without a sender address. The set comprises 46 inline 0x03b0 slots and
six inline 0x02b0 blobs. Four of the six blobs are typed meeting
messages, and one has a calendar reference. All 52 lack a visible
sender name and an observed From address. Three have a confirmed
Internet Message-ID and an observed item ID. An exact account-scoped
join on each identifier against the pre-canonical mail rows found zero
peers with a visible sender address for either join. This rules out a
sender backfill from those exact local peer joins for this snapshot.

The sync-header comparison also included corroborated local Internet
Message-IDs, covering 51 of the 52 sender gaps. Three exact IDs occur
in sync headers, all with matching accounts and all without sender
addresses. Zero exact IDs occur in sync search. The item-ID join
also matches three gaps without sender addresses, and the
account-scoped network-message-ID join matches zero.

### Physical peers for sender gaps

A read-only comparison of corroborated Internet Message-IDs against
physical candidate lists found 15 address-bearing peers in the same
mailbox root. Two agree on both local clocks and on the folder. One
is a compact batch whose matching ID is candidate 13 of 13 and
whose text differs. The other is a noncanonical 0x10013 slot with
an independently verified pointer to the sender-gap 0x03b0 slot.
This peer agrees on message class, all three clocks, HTML, plain
text, and body-record ID. Its subject differs, and it has no
independently observed From address. The body association is
verified. The role of the address from the noncanonical slot still
requires validation before it can fill the sender field.

The same explicit reference route is present in six physical
header/body pairs. Five have an extracted address on both sides.
Two agree and three disagree, including both controls linked to
0x02b0 bodies. No linked body contains the header address in
its decoded local or observed recipient lists. These controls
show that a verified body pointer does not establish the sender
role of the address carried by its referring slot.

### Descriptor metadata in attachment gaps

A read-only join by account, item and attachment ID found descriptors
for all 48 canonical and 1,134 header-only unavailable attachments.
All names are redacted, and none of those observations supplies a
media type or content ID. No attachment ID repeats under a different
item or account in the descriptor inventory. Each gap has one full,
redacted response and zero partial response observations. In all
1,182 cases the descriptor size is larger than the full-response
byte count, by at least 240 bytes. A local-file comparison for this
population therefore needs the response byte count as its size
witness. The available descriptor fields provide no independent
filename or content-ID witness to corroborate it.

The exact account-and-attachment-ID join to physical path witnesses
found 17 canonical gaps in rich-body evidence and 13 in typed sync
section identities. All point to their already recorded paths. The
combined file identity inventory covers 30 canonical gaps, with zero
alternate paths and zero files present at those paths. None of these
identity sources matches a header-only gap. Neither retained inventory
contains an exact missing attachment ID or recorded path.

### Alternate Content-ID coverage for missing inline bytes

All 20 missing inline image references have an observed item ID.
A read-only exact Content-ID join found no alternate canonical message
with a live file, no physical path candidate with a live file, and no
match in the retained local or equivalent-byte image inventories.
A second join after case folding and trimming angle brackets found
zero matching sync attachment descriptors or retained sync inline
images, even without scoping by item. These comparisons cover both
the 14 linked paths with missing files and the six missing path
candidates.

### Physical HTML matches for remaining previews

A read-only join found zero closed-HTML physical rows sharing an
exact confirmed or corroborated local Internet Message-ID with the
51 remaining previews. Fifty previews have at least 40 normalized
characters. Of those, 21 start at least one closed-HTML body's
normalized text within the same mailbox root, and 20 also share a
folder. The same-folder comparison produces 8,041 pairs. Zero of
those pairs has a matching display, send, or receive clock, a
matching observed conversation ID, or a matching account and item
ID. Reused opening text cannot establish ownership for this set.

### Exact identity and physical subject coverage

All 774 current canonical subject gaps have a confirmed or independently
corroborated local Internet Message-ID. Sync headers match 739 IDs and
supply zero nonempty subjects. Exact account and item ID joins supply
zero subjects in either the sync header or pre-canonical mail inventory.
Subject-bearing physical rows contain 168 of these IDs as candidates.
Eighty-one gaps also share the same mailbox root and folder with a
candidate. One of those has identical HTML and plain text. None has
an agreeing display, local send, or local receive clock, or an explicit
pointer from the candidate to the gap's physical body slot. Those
candidate associations do not establish message-level subject ownership.

### Calendar context for missing mail recipient lists

The refreshed cache has 473 canonical messages without recipient
metadata, including 52 typed meeting messages. Corroborated or
confirmed Internet Message-IDs cover all 52 meetings and 408 of
421 other messages. No same-root physical peer with a confirmed
matching ID supplies an observed or decoded recipient list. Seven
nonmeeting IDs appear in sync search, which has no role-bearing
recipient list, and zero gaps match an exact item in the recipient
history inventory. Two meeting gaps have verified calendar event
links and addressed calendar participants. Those event participants
remain available as calendar context. The event linkage supplies
no evidence about which participants received the particular mail
or whether mail recipients were omitted from the event.

### Same-clock neighbors of the automatic replies

Each of the two automatic replies with no send or receive clock
has one physical IPM.Note peer in the same mailbox root and
folder with both display and receive clocks equal to the reply's
display clock. Each peer has a different sender and different
body text. The reply sender appears in the locally decoded
recipient candidates of both peers, but neither occurrence has a
visible sync recipient witness. No other same-class physical
record in the mailbox root occurs within one minute of either
reply. These pairs are candidates for the messages that triggered
the automatic replies. The peers' clocks do not establish when
the replies themselves were sent or received.

A read-only decode of both compact replies found the candidate peer's
little-endian physical record ID repeated eight times inside each
reply slot. Each slot has exactly one out-of-office class marker.
In both layouts the peer ID occurs at byte offsets +379, +399, +427,
+447, +475, +495, +571 and +591 relative to that marker. The ID is
distinct from the reply's own record ID and its folder reference.
Neither peer's Internet Message-ID appears in the reply payload,
and neither peer contains the reply's record ID. This is evidence
of a directional physical reference. The exact semantic role of the
reference still requires controls before it can drive conversation
grouping.

The cached automatic-reply pairs also share the immediate framing
of each of the eight reference words. All 16 word-centered 28-byte
windows appear in their respective target slots. However, neither
target contains all eight words at the same relative spacing as its
reply, and neither contains an exact copy of the enclosing 244-byte
block. The reply-side reference group is therefore distinct from
the observed occurrences in the target. No third slot identifies
either target through its decoded metadata reference field. The
shared framing corroborates the physical record identity but leaves
the semantic relationship unclassified.

### Physical category controls from linked calendar events

The verified local-to-sync calendar links provide 29 distinct
physical-source and category pairs across 15 blobs and 14 slots.
The category token from each corresponding sync observation is
absent from its decoded source bytes in both UTF-8 and UTF-16LE.
None of the 29 sources appears in the physical category-pair
candidate inventory, even without requiring the same category ID.
The typed sync field and the exact event identity establish the
calendar assignment. The presence of the known physical category
framing is not required for a verified event link. Conversely, its
absence from mail sources cannot rule out a separate representation
of mail category assignments.

### Account category tags and identifier encodings

The account category list has six visible identifiers and one shared
tag value. Each identifier is a 16-character hexadecimal string
with 15 leading zeroes. A read-only scan of 4,983 complete physical
sources represented in the mail inventory found zero UTF-16LE
matches. Fifty-three sources contained ASCII matches. A separate
boundary check over the physical mail inventory found 54 ASCII
occurrences, all adjacent to additional hexadecimal characters and
none bounded by NUL bytes. Both binary byte orders matched every
complete mail source. The shared account tag and the unbounded
identifier matches supply no category-specific assignment evidence.

A refreshed standalone-label scan found all six account labels only
in the previously identified untyped 10,989-byte blob. None occurred
as a decoded standalone label in the 4,983 complete physical mail
sources checked. In the untyped blob the shared 23-byte label prefix
has 12 other occurrences, each with a distinct following 16-byte
sequence. Testing 1-, 2-, 4-, and 8-byte little-endian fields within
96 bytes of both ends of each label found zero common offsets that
encode the six corresponding local IDs. The observed prefix alone
is insufficient to pair the other entries with category labels.

The same blob was checked for little-endian 4- and 8-byte physical
record IDs at all byte positions in a 152-byte window around each
of its 18 repeated prefix boundaries. None matched a cached mail
record or a decoded blob prefix ID. Only two windows contained a
slot ID, both matching the same ID at different relative offsets.
That ID belongs to 14 slots of format 0x607f1 and two of
format 0x06b0. None has a mail marker or decoded metadata reference. The two occurrences supply
no unique physical target for a category assignment.

The shared ID is the previously corroborated folder root. Its
four-byte word occurs 45 times across the entire label-bearing
blob, including the two bounded-window hits. The blob also has
one independently decoded 0x0049 catalog link and seven category
pair candidates covering six distinct categories. None of the
seven candidates has a mail item, sync mail item, metadata body,
meeting header, or calendar event link. These observations tie
the source to catalog and folder-root structures without
identifying a message owner.

A cache-wide root membership join found zero of the 4,486 canonical
messages using that catalog-associated root as either a root or a
folder. Its 16 corroborated folder members match zero folder or
root references in the pre-canonical mail records and zero active
mailbox folder rows. The bounded folder-section inventory likewise
contains no section with that root or any of its members as a
folder target. The root has 13 independently typed mixed members
across two object types. Its folder and catalog structure is
verified locally, while a connection to the active mail hierarchy
remains unverified.

A literal scan across 17,656 completely decoded slots and blobs
found the missing EFMData basename and full relative path only as
UTF-16LE in the owning slot. Neither string appeared in UTF-8 or
in an alternate complete physical source. Exact joins found zero
matching search observations and zero retained body rows by either
Internet Message-ID or account and item ID. This rules out another
complete record carrying the same literal filename in this snapshot.

The incomplete-record pass covered all 37 length-mismatched slot
prefixes and all six available decoded prefixes from 13 incomplete
blobs. None contained the external body's path, basename, Internet
Message-ID, or network message ID in UTF-8 or UTF-16LE. Seven
page-overlap candidates expose no prefix through the ordinary scan.
Their full bytes were checked separately using the bounded read below.

### Preview candidates in incomplete record prefixes

The 37 length-mismatched slot prefixes and six readable incomplete
blob prefixes contain zero exact UTF-8 or UTF-16LE matches for the
48 verified Internet Message-IDs or 48 observed network IDs of
preview-only messages. Of 50 excerpts long enough for literal
comparison, six occur in 18 slot and preview pairs whose prefixes
contain closed HTML. All 18 agree on extracted sender, mailbox
root and folder. None agrees on display time, and none shares
either verified ID. The literal text can survive outside the
extracted message body. These pairs therefore do not supply an
ownership-verified body for any of the previews.

Byte-level placement confirms that the matching excerpts are
outside the unique closed-HTML spans in all 18 pairs. Each
occurs once as a standalone decoded UTF-16LE field. None occurs
in the HTML even after entity decoding, and no pair has a
matching nonempty subject or observed conversation ID. This
rules out using those literal matches as body prefixes.

All seven candidates without a decoded prefix are page-overlap
records. A bounded read using their inventoried offset and compressed
span returned the exact declared size for each. None contains the
missing external path or the verified preview-gap or external-body
Internet or network message IDs in UTF-8 or UTF-16LE. The ordinary
prefix inventory therefore understates readable byte coverage for
this group, even though overlapping records still need independent
ownership evidence before any recovered body can be exposed.

### Index coverage of length-mismatched slots

Eight of the 37 short slots have an exact-address index link with
matching size framing and record ID: five 0x0190 slots, one
0x102f0 slot, and two 0x02b0 slots. The first six exhaust the
compressed input. The two 0x02b0 slots stop at a truncated
offset with one compressed byte remaining each. Three additional
short slots share an index record ID without a matching physical
address. The exact links corroborate the affected stored spans
but supply no larger span for retrying the decode.

### Current canonical ownership of short metadata references

The refreshed physical-source map now gives each of the 19 short
0x0190 metadata records a unique canonical body owner, up from
the 16 observed in the earlier snapshot. Fifteen links reach
complete blobs, three reach complete slots, and one reaches a
partial slot whose closed HTML agrees with its canonical body.
Five target addresses have index corroboration. The 19 links
resolve to distinct messages with closed HTML and none belongs
to the remaining preview or external-file gaps. The other 18
short source slots have no typed metadata reference in the
current inventory.

### Category framing in incomplete payloads

The 37 length-mismatched slot prefixes, six readable incomplete
blob prefixes, and seven exact-length overlapping blob payloads
contain no complete local category ID pair or literal UTF-16LE
account category label. Three known mailbox-delimiter and GUID
sequences occur in one short 0x108f1 slot. That slot has neither a
canonical physical-body association nor a metadata body link.
The recognizable mailbox sequences supply no verified category
assignment for this group.

The three GUID sequences in the 4,348-byte short 0x108f1
prefix name the same mailbox. They are 1,383 and 1,391 bytes
apart. The 80 bytes starting at each delimiter agree exactly,
while 14 positions in the preceding 52-byte windows vary.
The compact folder-and-clock decoder finds zero bounded mail
entries in this prefix, and the string extraction finds zero
standalone mail classes or Internet Message-ID candidates.
The repeating structure is distinct from a verified compact
message envelope in the available bytes.

The short slot's 80-byte mailbox sequence also occurs in 29
complete slots and 82 complete blobs. The two 160-byte windows
including the preceding bytes match 14 complete physical sources
and produce 17 source-and-window matches. None is a verified
canonical body source. The longest contiguous match starting
at one of these extended windows is 1,595 bytes. Four complete
sources share the short slot's first 16 bytes, but the longest
leading match is 695 bytes. None preserves the entire 4,348-byte
prefix, so no complete source can yet replace this short slot.

Ten of the 14 extended-window sources have a prefix-one
payload. None has a decoded metadata reference, indexed target
address, or verified metadata-body or calendar link. Seven do
contain known category pairs, 14 in total, all with validated
mailbox framing. The category pairs occupy different windows
from the extended-window matches in every case. Co-occurrence
corroborates a shared mailbox context but does not make the
short slot's matching window a category assignment.

### Same-item physical copies for the Reply-To gaps

All nine remaining Reply-To gaps have a verified Internet
Message-ID and an observed item ID. Two messages have exact
same-account and same-item physical peers, four rows in total.
Those four peers also agree on Internet Message-ID, sync body
hash, and formatted HTML. Each repeats the redacted Reply-To
observation and supplies zero clear addresses. An Internet
Message-ID join without item scoping also yielded zero
address-bearing peers. The latest history remains nine
redacted and zero visible or omitted observations for these
items.

### Alternate physical sources for the two remaining To gaps

Both gaps have verified Internet Message-IDs and observed item
IDs. There are zero same-item physical mail peers and zero
other mail rows listing either ID even as a candidate. Each
retained sync history has one redacted and zero visible recipient
observations. A literal scan of complete physical payloads
nevertheless found two extra blobs carrying a gap's exact ID as
a standalone field. One is prefix two with closed HTML and four
standalone addresses. The other is prefix one with no closed
HTML and 27 standalone addresses. These sources warrant a
role and ownership comparison before any address is assigned.

The prefix-two blob agrees with its canonical peer on its single
standalone Internet Message-ID, sender, sanitized HTML, and both
local send and receive clocks. Its physical record ID differs.
It repeats one standalone non-sender address from the owning
payload and adds two others. The existing bounded prefix-two
recipient decoder returns zero To pairs for the expected count
of one. The prefix-one source contains 15 standalone message
IDs, disagrees on both clocks, and provides no closed HTML.
Neither source verifies a unique recipient role. The prefix-two
copy does corroborate the underlying message independently of
its address fields.

The prefix-two copy is already the canonical body's physical
source in SQLite. The ownership join uses its body-source field
even though its ID does not appear as a separate physical mail
row. The prefix-one candidate has no physical body owner.
In the authoritative prefix-two body source, all three
standalone non-sender addresses are after the verified rich
clock block. None is a standalone UTF-16LE field between the
HTML close and that block, where the bounded recipient decoder
expects the list. One distinct address occurs as ASCII in the
HTML region and one occurs in the intervening region. A typed
role would require validating a different field layout.

A bounded-recipient control comparison used 309 physical blobs
whose single decoded pre-clock recipient agrees with the cached
To role. Of those, 307 also have an address after the rich clock
anchor. For each of the three gap addresses, the comparison tested
the relative byte position and the eight bytes on either side.
One gap address has an exact position-and-framing control, and
the control address differs from its verified To address. The
other two gap addresses have no exact control. Partial boundary
matches also identified only non-To addresses in the tested
controls. The post-clock fields supply no verified To role here.

### Literal transport headers in incomplete and overlapping payloads

A case-insensitive byte scan required no line boundary around
Received, MIME-Version, Return-Path, Authentication-Results,
Reply-To, or Message-ID. It found none of those field markers
in ASCII or UTF-16LE across 17,656 complete sources, including
4,983 represented by physical mail rows. A second scan covered
37 short slots, six readable incomplete blob prefixes, and seven
exact-length overlapping blobs. It also checked UTF-16BE and
the Content-Transfer-Encoding, DKIM-Signature, and X-MS-Exchange
markers. All counts were zero. These checks cover literal
headers in the decoded bytes and leave structured properties
and other encodings open.

### Unclassified prefix-one 0x0190 variants

The refreshed inventory has 1,703 slots of format 0x0190.
There are 1,388 typed metadata references, of which 1,345
resolve to canonical body owners. The remaining 315 slots
have 57 distinct local IDs and all decode as prefix one.
The repeated self-ID checks pass in 309 slots. None passes
the current typed metadata-reference decoder or contains
unique closed HTML. Seventy-nine have exact-address index
links. None shares its local ID with decoded mail, the
verified local folder members, or the typed mixed-root
members. Nine slots do share a local ID with a target named
by a typed metadata reference. These are the first unresolved
variants to compare against the referring record layouts.

### Reciprocal references in nine unclassified 0x0190 targets

Each of the nine candidate IDs resolves to exactly one complete
0x0190 slot. Three referrers are blobs and six are slots. All nine
targets repeat their own decoded ID and the corresponding
referrer's physical ID. In every target the referring ID appears
at exactly six byte offsets: 199, 219, 227, 431, 451, and 459.
The targets span five decoded lengths from 2,046 to 3,160 bytes.
None contains a verified folder reference, standalone Internet
Message-ID, or closed HTML. None of the referring records has
a canonical metadata-body link. This establishes a reciprocal
physical relationship with a repeatable layout and leaves its
object semantics open.

The bounded back-reference decoder matches 49 of 1,703
physical 0x0190 slots. Nine of the 49 also have a forward
reference that independently resolves to the exact physical
slot. A repeated value alone is a candidate peer ID. It must
be joined to a uniquely resolved forward reference before
being reported as a reciprocal edge.

### HTML-bearing peers of unresolved metadata back-references

Of 40 back-reference candidates without a typed forward edge,
17 resolve to distinct, unique 0x02b0 slot IDs. Each peer contains
the originating 0x0190 ID and unique closed HTML. Five peers
decode to their declared length directly and 12 use verified
slot-tail reconstruction. None has a standalone Internet
Message-ID or a recognized calendar global object ID. The
17 bodies have nonempty text and 11 distinct sanitized HTML
values, none of which is present as canonical HTML. No peer
has a canonical body owner. These pairs establish a separate
HTML-bearing group whose mail or non-mail role remains open.

All 17 HTML peers have prefix two; five have exact-address
index links. None supplies a recognized class, rich mail clock
block, folder reference, quoted mail header, or inline image.
The readable bodies range from 147 to 3,466 characters of
plain text. None contains any of the 50 normalized canonical
preview excerpts of at least 40 characters, even as a
substring. These results separate this object group from the
currently unresolved canonical previews.

### Calendar identity on the HTML peers' metadata side

Although the 17 HTML-bearing slots have no recognized GlobalObjectId,
all 17 reciprocal metadata slots do. The metadata inventory contains
34 GlobalObjectId fields and 18 distinct values across the group.
Six metadata slots have independently verified event links in the
same account and calendar. They resolve to six distinct event items
and carry two distinct sanitized HTML values. The other 11 slots
lack a verified event link. None of the 34 ID fields supplies a
validated adjacent interval through the current clock decoder.
This establishes calendar ownership for six bodies through their
metadata links and leaves the other bodies unassigned.

### Local identity of the remaining calendar HTML records

The 11 records without verified event links have 12 distinct full
GlobalObjectIds. None matches a retained calendar event observation,
a verified local event link, or a mail-to-calendar candidate. Two
have exception dates and share a clean identifier with the local
calendar ID inventory, but neither resolves to a retained series
or an exact exception event. All 11 have at least one separate
physical witness carrying the same full ID. The matching sources
include 35 decoded blobs and records in six slot formats in
addition to 0x0190. Only two of the 11 records gain a candidate
interval from these witnesses. The exact IDs verify local calendar
context without supplying the missing event ownership.

Case-normalized joins confirm that none of the 11 remaining
local bodies has a retained event or series owner. Each of the
two interval-bearing records has three physical witnesses across
slots and blobs. For each record the three candidate intervals
share a duration but begin on different dates. They cannot
supply a unique event instance under the current evidence.

Neither interval-bearing record has an exception date on the
exact ID used by its clock witnesses. Conversely, the two
unresolved dated exception IDs have zero exact interval witnesses.
One dated exception has three candidate intervals on a different
full ID with the same clean ID. None starts on its exception
date. The clean-ID relationship therefore cannot select an
interval for either dated exception.

### Blob peers of the remaining 0x0190 back-references

All 23 remaining peer IDs resolve through the repeated-ID
blob decoder. Each has one distinct decoded prefix-two blob
and repeats its referring 0x0190 ID. All 23 blobs contain
closed HTML, yielding 21 distinct sanitized bodies. Two
physical copies share HTML values already preserved in the
cache. None is a canonical mail body source or exposes a
standalone Internet Message-ID. The metadata side contains
a recognized GlobalObjectId for every pair and verified
calendar event links for two. These records extend the
calendar HTML group beyond the slot-backed bodies.

### Clock placement in eight linked calendar HTML records

Each verified event link has one independently matched start/end
pair in its reciprocal metadata slot. All eight slots hold the
full GlobalObjectId as UTF-16LE, and two also hold it as ASCII.
Six event clock pairs are separated by 580 bytes. Their start
offsets relative to the UTF-16LE ID are -1,366 in five slots
and -1,370 in one. The other two pairs have adjacent 8-byte
fields at distinct positions. The six wider pairs have three
different 16-byte start-boundary signatures and six different
end-boundary signatures. A single fixed offset and exact
boundary pattern cannot cover this group. The wider layout
warrants a bounded decoder only after testing its distinguishing
fields against unrelated records.

Across all 1,703 format 0x0190 slots, the common start and
end boundary bytes from the six wide interval controls match
exactly six ordered pairs at the two observed offsets from a
validated UTF-16LE GlobalObjectId. All six reproduce the
known event clocks and none belongs to an unlinked recovered
body. This layout explains the wide intervals already verified
in the cache and supplies no interval for the remaining gaps.

### Resource coverage of the recovered calendar bodies

A read-only scan of all 40 complete HTML peers and their 40
reciprocal metadata slots found no attachment or EFMData path,
Content-ID marker, or literal embedded data image in ASCII
or UTF-16LE. The typed slot attachment inventory also contains
no paths for these records. None of the eight verified event
items has a retained calendar observation asserting attachments.
These results cover the observed file and inline-image layouts.
They supply no attachment bytes for the recovered calendar group.

### Verified calendar categories on recovered HTML bodies

All eight verified calendar events with recovered HTML have an
exact event-interval category link. The history contains 68
observations across two distinct category identities. Both IDs
and names are redacted in the master catalog. Neither identity
nor its color has an exact match in the visible account list.
None of the eight events has a verified message-to-calendar link.
These verified event assignments provide neither category
labels nor a category assignment for any canonical mail item.

### Small 0x0150 variants outside the metadata-reference decoder

The current inventory contains five 0x0150 slots without a
typed metadata reference. One is the already corroborated
25,670-byte extended root. The other four consist of one
720-byte slot and three 1,185-byte slots, the latter with
two distinct self IDs and payloads. All four have verified
self IDs and no closed HTML. Three slots repeat the known
0x811f3 root ID at bytes 87 and 107. All three 1,185-byte
slots repeat a second value at bytes 199 and 227. In two
physical copies that value resolves to the same typed
0x00e8 object. The third resolves to no 0x10013 slot.
No peer links to canonical mail.

The unmatched 1,185-byte slot's repeated object ID actually
resolves through an exact address, size, and ID index link to
a 246-byte decoded 0x00e8 blob. That blob names the referring
slot at byte 36, the same reciprocal field as the slot-backed
copies. All three 1,185-byte physical slots therefore have
reciprocal 0x00e8 object links. The unmatched slot's repeated
root value occurs in 66 decoded blobs but has no verified
self-ID target or exact index link. The 0x00e8 relationship
can be verified independently of that unresolved root.

The unresolved root value from the third compact slot has one
self-framed peer among the 66 complete blobs carrying that value.
The peer is the known 10,989-byte category-bearing blob. It is
prefix six and repeats the candidate self ID at bytes 39, 59,
67, 87, 107, and 139. No other prefix-six blob in the 41-record
population has six agreeing nonzero words at those positions.
The peer retains its independent 0x0049 catalog link. The
compact slot therefore connects the indexed 0x00e8 object to
this catalog-bearing structure, with no verified edge to mail.

### Mail ownership of prefix-six catalog root references

The verified prefix-six catalog ID occurs as a little-endian
word in 31 complete slots and 66 complete blobs. The blob
sources comprise 41 prefix-six and 25 prefix-one records.
None of the 97 sources is a physical mail row, a canonical
body source, a metadata-to-mail link, or a decoded calendar
identity source. Two have independently recognized category
pairs: one slot and one blob. This establishes the scope of
literal root references in the snapshot without identifying
a message-level owner.

The two prefix-six root witnesses with recognized category pairs
have different roles in the physical inventory. The catalog
blob contains seven pairs covering six categories, with a root
word eight or 16 bytes from each pair start. The other witness
is a 35,250-byte 0x0190 slot with four copies of one category
pair. Its nearest root words are 380 or 390 bytes from those
pair starts. The slot has no index link, decoded metadata
target, rich folder reference, standalone mail class, or closed
HTML. The pair repetition does not identify a canonical item.

### Catalog label placement relative to category pairs

For all six independently matched catalog labels, the nearest
local ID pair belongs to the corresponding category and occurs
before the NUL-terminated UTF-16LE label. The pair-to-label
distance minus the encoded label byte length is exactly 57 for
all six entries. A seventh pair repeats one ID farther away
without supplying another label. None of the catalog pairs meets
the separate mailbox-GUID pair framing. The label-adjusted
placement corroborates the existing six local catalog mappings
but provides no crosswalk to the redacted master IDs.

The category catalog blob contains 12 occurrences of the parser's
entry length marker. Six have a valid positive, even label byte
length and all six pass the remaining length, tail, and nonzero
ID-pair checks. The other six fail the length check. Separately,
none of the 12 extra shared-prefix positions begins a printable
UTF-16LE string recognized by the string extractor within 48
bytes, and none has a nearby category pair with the mailbox
framing. The alternate regions therefore yield no additional
label through either of the verified entry layouts.

The refreshed exact-token scan included all 13 redacted master
category identities in UTF-8, UTF-16LE, and UTF-16BE. It found
zero matches across 5,674 slot payloads and prefixes, 12,019
complete blobs, seven exact-length overlapping blobs, and six
readable incomplete blob prefixes. The observed diagnostic
values supply no direct crosswalk to the decoded catalog data.

### Header identity checks for unassigned external HTML files

Ten retained EFMData artifacts with complete HTML have no
verified mail body, corroborated slot copy, or identical
canonical HTML. Five have no decoded path reference. The
other five participate in 50 reference rows across 12
distinct blobs. Nine blobs refer to all five paths, two
refer to two paths apiece, and one refers to one path.
Each referenced path has two candidate Internet Message-IDs
and one candidate display time. Across the five paths,
none of the six distinct IDs matches a retained sync header,
search observation, or confirmed physical mail ID. These
many-to-many path references do not establish which item
owns any of the external bodies.

The ten unassigned EFMData bodies contain none of the 50
usable canonical preview excerpts, either at the beginning
or as a substring after normalization. Four bodies contain
55 decoded quoted headers, of which 49 have parseable sent
minutes. Eight minutes occur in the retained sync header
inventory. None also agrees with a visible subject or
sender address. Six bodies reference inline images by
Content-ID. The quoted envelopes and inline references
provide no verified ownership for the external bodies.

Six unassigned external bodies reference 29 distinct Content-IDs
across 31 body-and-ID pairs. Five pairs have same-ID candidate
paths elsewhere in the mail inventory, and none has a same-ID
retained image. Two pairs match unique live paths in descriptors
for other external messages. A direct scan checked 30 physical
source-and-body-path pairs. One source repeats a literal
Content-ID from the external HTML, but none decodes a typed local
image path for that body and ID. The cross-message candidates
cannot establish which image bytes belong to the unassigned HTML.

### Topic and participant checks for compact automatic replies

Both physical reply targets lack a verified subject. Removing
the display prefix from each automatic reply title yields a
topic that is absent from its target payload in UTF-8 and
UTF-16LE. Neither topic agrees with the target's corroborated
repeated envelope text. The target recipient candidates include
the reply sender in both pairs. The reverse comparison, between
the reply's local recipient list and the target sender, agrees
in neither pair. The two pairs also have distinct conversation
keys. These checks supply no independent conversation edge
beyond the physical reference already exposed in Cache details.

### Additional copy checks for the three search-only candidates

The three exact account and Internet Message-ID body candidates
all agree with their search headers on attachment, replied, and
forwarded flags. None agrees on reported size or local send time.
The search rows have no comparable receive time. The sync action
inventory contains no action for either item ID in any of the
three pairs, including no recorded move connecting their different
folders. These checks add no verified body-copy relationship.

### Envelope coverage of unresolved sync-only hash candidates

After excluding the one verified cross-item body copy, 14
sync-only headers have 26 same-account, non-truncated body-hash
candidates. All 26 share a folder. None agrees on Internet
Message-ID, send or receive time, conversation ID, thread ID,
or a visible sender address. One agrees on reported size.
No retained move action connects either item in any pair.
The hash matches therefore remain body-content evidence
without a verified identity for these 14 headers.

### Primary-ID controls for the three-envelope pair layout

Among 4,031 canonical physical body sources with confirmed sync
Internet Message-IDs, the exact three-envelope adjacent-pair
decoder matches only three controls, two slots and one blob.
All three use the second field as their independently confirmed
primary ID. This agrees with the previously verified pairs that
have separate local witnesses, but supplies only three direct
sync controls for the exact layout. The residual pairs without
an independent witness remain unresolved.

### Physical witnesses for unverified Message-ID pairs

The queryable set of 12 pairs has 86 NUL-bounded ID matches in
other complete sources. Sixty-two contain only the earlier ID.
The remaining 24 repeat the adjacent pair, and none contains
the later ID by itself. No matching incomplete prefix or
overlapping blob was found. Eleven additional complete blobs
agree on mailbox root, folder, and both local clocks, but
none reproduces the canonical HTML. Nine of those have prefix
zero and expose the later ID in the anchored envelope fields.
The other two have prefix one and lack the anchored primary
layout. The earlier negative conclusion was too broad:
literal standalone earlier-ID matches exist. The prefix-zero
records now offer a concrete envelope-witness layout to validate.

### Shifted record references in the remaining prefix-one witnesses

Of the remaining paired IDs, one has a prefix-one witness that
repeats the exact adjacent pair, locates the same mailbox folder,
and agrees on send, receive and display time. All 12 physical
body-ID fields from the verified prefix-zero layout recur at a
uniform shift of -227 bytes. The witness contains five distinct
Internet Message-ID fields across three mail markers. The
matching pair is in an earlier sub-envelope rather than the
one recognized by the existing primary-ID decoder. The
physical link is strong, but selecting the primary field
requires locating the correct bounded sub-envelope first.

### Remaining paired ID in an external-body message

The last unresolved adjacent ID pair belongs to an external-body
message. Two other complete blobs repeat the pair. One agrees on
folder but has all three timestamps shifted by 74,204 seconds.
The other differs on folder and shifts the times by more than
10,000 seconds. Neither reproduces the canonical HTML or has an
anchored primary ID. One typed metadata blob independently
points to the exact original physical slot, but carries neither
Internet Message-ID nor the external path. No mixed-header body
pointer names that original slot. The corroborated metadata
address supplies no additional primary-ID evidence.

### Physical copies of the two Message-ID-less automatic replies

A read-only scan found 27 complete records carrying the UTF-16LE
out-of-office marker. For each of the two automatic replies
without an ID, exactly one separate decoded blob agrees on the
topic, sender and bounded display clock. Each also contains the
corresponding reply's physical record ID once. Neither copy
contains a standalone Internet Message-ID or closed HTML, and
neither is a separate canonical mail row. These copies
corroborate the recovered envelope fields without supplying
the missing IDs.

### Member coverage of the remaining 0x106f0 preview batch

The recovered-tail slot has 12 standalone mail-class markers,
14 candidate IDs, and no complete HTML. The bounded batch
decoder recognizes nine members. All nine already have a
complete canonical body with the exact confirmed ID. Splitting
the decoded strings at the 12 class markers yields 11 segments
with one ID immediately after the marker, and one segment
with two adjacent IDs after an intervening field. Every
segment has exactly one ID that resolves to a complete
canonical body, including one locally verified ID. The
unrepresented IDs do not identify additional segments. The
preview excerpt overlaps two decoded members, so assigning one
member ID to the enclosing slot would misrepresent the batch.

### Search-only headers matched by newly recovered local IDs

The locally verified Internet Message-IDs match five distinct
search-only item IDs with five complete canonical bodies.
Every pair has the same bridged account and folder, send time,
message class, and display second. The retained raw display
ticks in the local bodies are whole seconds. The search
observations differ by 0.302 to 0.983 seconds within that same
second, so this is a source precision difference rather than
a formatting artifact. No body currently has an observed
account or item ID and no matching item appears in sync headers.
These pairs are distinct from the older three cross-folder
search-only candidates. No confirmed In-Reply-To field in
canonical mail or the sync header inventory names a locally
verified ID in this snapshot.

### Literal category-search field coverage

The three retained search-refiner documents have 20 refining
query objects across their ten observed facet types. No key in
those documents names a category facet or category filter. A
case-insensitive scan of 5,674 slot payloads and 12,032 blob
payloads, including incomplete and overlapping records where
readable, found no literal category query operators or
category-filter, category-refiner, category-ID list, or item
category field markers in UTF-8, UTF-16LE, or UTF-16BE.
This rules out these literal search representations in the
decoded snapshot and leaves the diagnostic-redacted queries open.

### Standalone IDs from the sync-only headers in physical records

A scan tested all 1,523 distinct sync-only Internet Message-IDs
against standalone UTF-16LE fields in decoded slots, blobs,
and available incomplete prefixes. Nine IDs occur in 12
complete sources. Six sources contain closed HTML. Five of
those already have canonical owners. The sixth has identical
HTML to a cached body and matches its complete item's folder
bridge and clocks. The sync-only item sharing that ID already
has the independently verified cross-item body copy. The
literal scan therefore adds no newly recoverable sync-only body.

### Repeated subject-like fields in prefix-zero envelope copies

A read-only comparison matched prefix-zero envelope copies to
canonical messages by verified Internet Message-ID, mailbox
folder, and both mail clocks. In 2,566 matches the ID is the
first field after the mail marker and the third and fourth
fields repeat one value. Among those, 2,003 of 2,010 known
subjects exactly match the repeated value. Seven disagree even
after whitespace, case, HTML entity, and reply-prefix
normalization. None of those seven known subjects occurs as
another standalone field in its copy. There are 556 missing
subjects in that matched layout. The seven controls demonstrate
why their repeated text still needs an independent subject
witness before it can be used as the message subject.

All seven repeated-text disagreements are inline 0x02b0
canonical slots, the same group that contains 527 of the
556 subject gaps. Within that group only 63 of 70 known
subjects agree. Five disagreements have an existing
UUID-shaped subject, but two do not. Requiring the sender
address somewhere in the copy still admits five disagreements.
No disagreement or agreeing control in this group has an
explicit observed In-Reply-To field. The higher overall
agreement is dominated by a different source group, so it
cannot justify backfilling these inline subjects.

All 597 matches in the inline-slot group have the same contiguous
UTF-16LE envelope structure, including all seven disagreements.
Comparing the exact 12 bytes immediately before and after the
envelope yields 586 distinct signatures. None of the signatures
shared by missing-subject copies also appears in a known-subject
control. Exact surrounding bytes therefore provide no validated
selector for filling these 527 gaps.

A read-only cross-check used only canonical peers with a confirmed
or independently corroborated local Internet Message-ID. One
missing-subject slot shares an ID with a subject-bearing peer.
The mailbox root, observed account, thread, class, local sent
clock, and nonempty rendered HTML agree. The observed item,
folder, local received clock, display clock, and sender address
differ. This is a candidate for further identity investigation.
The shared ID and rendered body alone leave the ownership of the
subject unresolved.

Two decoded blobs contain both the exact Message-ID and the peer's
title and agree with the missing-subject slot's mailbox root,
folder, and both local clocks. One blob has prefix zero and the
other prefix one. Both contain the title five string fields before
and four string fields after the ID, among other occurrences.
Both contain multiple mail markers. The existing rich subject
decoder yields a different result, and neither blob matches the
contiguous repeated-title envelope above. The shared relative
positions are a candidate layout to compare against independently
known subjects before assigning field semantics.

The relative-position rule was checked against decoded prefix-zero
and prefix-one blobs using the first exact Message-ID field and
requiring the same mailbox root, folder, and both local mail
clocks. Among inline 0x02b0 slots, only the original gap matches.
Across all canonical formats, prefix zero also matches one
additional gap and three known subjects; prefix one matches two
known subjects. All five known-subject controls disagree with the
candidate. The original gap is the only record with both prefix
types. The field positions alone do not validate its subject.

A subject-specific pass checked 12,019 decoded blobs for
`Subject:`, `Thread-Topic:`, `InternetMessageHeaders`,
`message/rfc822`, `PR_SUBJECT`, and `PidTagSubject` in ASCII
and both UTF-16 byte orders. Only `Subject:` occurred.
All 21 ASCII hits occur in blobs containing HTML, and five
share an exact ID field with a canonical subject gap. Five
UTF-16LE hits share an exact ID field with a gap. The UTF-16BE
search returns the same count and can also match shifted
UTF-16LE text. Zero ASCII or UTF-16LE hits start the payload
or a newline-delimited field, and none shares its encoding
with a literal `Message-ID:` or `Thread-Topic:` marker in
the same blob. This provides no verified transport subject
for any gap.

### Packed subject property tags in decoded blobs

A read-only scan checked decoded blobs for the four-byte
little-endian MAPI property tags for subject (0x0037),
conversation topic (0x0070), normalized subject (0x0e1d),
and message class (0x001a), each with string types 0x001e
and 0x001f. None of the eight packed tags occurs anywhere in
the scan, including 7,368 blobs with an exact UTF-16LE string
matching a known canonical subject of at least eight characters.
This rules out this packed tag representation in the decoded
blobs. Implicit layouts and other property encodings remain open.

### Category candidate coverage in the current SQLite cache

The cache records 56 structured category-pair candidates spanning
six category IDs. Thirty-four have a corroborated mailbox account,
and seven have catalog context. None has a canonical mail owner,
metadata body link, or calendar event link. The seven distinct
available physical self IDs have no exact local-record-ID match
even in the pre-canonical mail inventory. The sync field audit
checked 6,957 mail and mail-action request or response documents
and reports zero category fields and zero named-property fields.
Mailbox context and catalog membership therefore remain separate
from verified message assignment.

An exact binary comparison decoded 5,749 distinct immutable item
IDs from sync and search observations. None occurs in the 28
decoded payloads that contain structured category-pair candidates
(15 blobs and 13 slots). This rules out a direct join through
complete binary item IDs in the candidate-bearing records.

The same 28 sources were checked for shortened identifiers. No
8-, 12-, 16-, or 24-byte prefix uniquely identifies an item in
the observed ID set. All 5,749 suffixes are unique at each of
those lengths, with zero hits. Comparing the 22,165 eight-byte
windows that identify exactly one item anywhere in a cached
binary ID also yields zero hits in either byte order. These
results cover exact contiguous slices and leave shorter,
transformed, or indirect references unresolved.

The 28 sources also contain zero standalone UTF-16LE matches
among 6,130 known Internet Message-IDs and 5,488 sync network
message IDs. Neither binary GUID byte order for the network IDs
occurs, and neither the standard mail nor automatic-reply
class marker occurs as a standalone field. None of the 4,484
distinct canonical local record IDs occurs as an exact
little-endian 32-bit word at any byte position. These checks
exclude direct references through the tested mail identifiers.

### Exact retained file identity for unavailable attachments

A read-only cache join checked the 48 canonical and 1,134
header-only attachment descriptors with unavailable bytes.
No descriptor has a downloadable peer with the same account
and attachment ID, or a retained file matching that pair or
the stricter account, item, and attachment tuple. There are
32 linked paths with absent files (30 canonical, two
header-only) and 1,150 observed downloads with unverified
paths (18 canonical, 1,132 header-only). Exact cache identity
therefore supplies no additional files for these gaps.

All 32 absent linked files remain missing on a direct filesystem
read. Their 32 paths resolve within the profile, and each parent
directory exists. The local file inventory contains zero
case-insensitive basename matches. Each descriptor has a recorded
full download with redacted bytes, and none has visible download
bytes, a same-size-and-download-time path candidate, or an exact
retained file. This leaves no verified local replacement for the
32 linked paths in the current snapshot.

### Download range coverage for missing attachment bytes

The cached response-range inventory has 2,981 full download
observations with redacted payloads. It contains zero partial
ranges and zero visible payloads. An exact account-and-attachment
join finds one full redacted response for each of the 48
canonical and 1,134 header-only gaps. Range assembly can recover
zero files from this snapshot. All 1,182 descriptor lengths
exceed their response lengths, with 74 different deltas, so
descriptor length also cannot serve as a fixed adjustment
for finding substitute bytes.

### Folder assignment and folder tree coverage

The canonical cache contains 4,485 messages. Every message has a
folder key that resolves to a named entry in the viewer folder
table. Of 55 folder entries, 52 have verified names and contain
all canonical messages. Two empty entries have no tagged-name
evidence and one empty entry is absent from the sync catalog.
One navigable sync folder references a parent missing from the
folder table, and it contains zero canonical messages. These
counts distinguish complete canonical folder placement in the
current snapshot from the remaining folder catalog gaps.

The missing parent has no exact account-and-folder match in
the catalog, well-known folder observations, search folder
observations, local folder bridge, message headers, or search
message observations. Its supplied immutable ID also occurs
zero times as ASCII, UTF-16LE, or decoded binary in 12,019
decoded blobs and 5,674 decoded slots. The child retains its
observed parent reference while the parent name and placement
remain unverified.

The unnamed entry absent from the sync catalog has three distinct
search-observed item IDs and zero sync headers. Its immutable
folder ID has zero matches as ASCII, UTF-16LE, or decoded binary
in 12,019 decoded blobs and 5,674 decoded slots. The other two
unnamed entries have a combined sync-reported count of 216 and
zero cached message headers or search results. Their empty
canonical lists reflect local coverage, while the reported counts
describe the original folder observations.

Each of the three search-observed items in that unnamed folder
has an exact verified Internet Message-ID peer among canonical
messages. All three peers have closed HTML, the same observed
account and mail class, and a local send time within one second.
None shares the immutable item ID, folder ID, exact send
timestamp, or display time within one second. There are zero
verified search-to-body ownership links for these items. The
peers supply related-message evidence, with the actual body
ownership and original folder name still unresolved.

### Mail identity inside slots without the standard marker

A read-only audit checked 3,016 complete or recovered-tail slots
without the standard mail marker or an imported physical mail
row. Nine contain an exact standalone known Internet Message-ID.
One of those nine, a 0x02b0 slot, contains unique closed HTML and
two known Message-IDs. Its formatted HTML exactly matches one
canonical mail body. The slot also contains the canonical owner's
verified Message-ID and matches its mailbox root, folder, send
time, and receive time. The slot currently lacks an explicit
physical body link, giving a corroborated candidate for
preserving the additional source.

The verified copy is now queryable in the integration cache as
`hxstore_unmarked_mail_body_copies`. Its owner already has a subject,
sender address, recipient metadata with zero missing addresses, and
an observed item ID. The second Internet Message-ID in the slot
resolves to one other canonical message in the same account,
conversation, and thread. It does not match the owner's observed
In-Reply-To value. These observations corroborate shared
conversation context and leave the second field's specific role
unverified.

### Subject coverage in the corroborated prefix-two copies

The 30 blob copies linked in
`hxstore_corroborated_blob_mail_body_copies` all have prefix two.
All 30 canonical owners have sender addresses, recipient
metadata with zero missing addresses, and observed item IDs.
Two owners lack a subject. The existing rich field extractor
produces a candidate for both gaps, but neither repeats. Among
the 28 known-subject controls the extractor produces 26
candidates, with only one exact agreement. The verified subject
is present as a standalone field in 27 controls and repeated
in 21. This supports investigating the prefix-two field layout
while withholding subject assignments from the generic extractor.

The known subject occurs two fields after the first exact
Message-ID in 21 controls and three fields after it in 22.
Requiring equal second and third fields in a contiguous,
NUL-separated UTF-16LE run yields 21 agreements, one
disagreement, and both gaps. The disagreeing control's known
subject appears elsewhere in the same blob. Its candidate is
neither UUID-shaped nor repeated more often than the two
candidates for missing subjects. This layout provides
subject-like text, with one counterexample to its use as
the message subject without independent evidence.

Neither of the two prefix-two subject gaps has a canonical reply
whose observed In-Reply-To matches its verified Message-ID.
An independent scan of parsed quoted envelopes in the same
account finds zero with the same sender and sent minute for
either gap. Both messages also have zero other canonical
members in their explorer conversations. Quoted headers
therefore provide no independent subject witness here.

For both gaps, the repeated candidate is absent from the cached
rendered body text and recovered plain text. The same is true in
the 22 known-subject controls with that repeated layout.
A physical cross-check finds the exact candidate alongside its
owner's verified Message-ID in seven other blobs and three slots.
Four prefix-zero blobs and two prefix-two slots also agree on
mailbox root, folder, and both clocks. All four prefix-zero blobs
return the candidate through the existing rich field extractor.
The two prefix-two slots do not. This supplies cross-layout
corroboration to validate against known subjects before promoting
either candidate.

Across the 22 known-subject controls with the contiguous repeated
prefix-two field, 17 agreeing controls also have a matching
prefix-zero extractor result, and the one disagreeing control
passes that same cross-layout check. For each of the two gaps,
the two matching prefix-zero records are byte-identical to each
other and neither corroborates the known sender address through
the same extractor. Deduplicating by full payload therefore
leaves one prefix-zero witness per gap, the same count as for
the counterexample. Cross-format agreement alone does not
verify the original message subject.

The disagreeing control has its verified subject seven
string fields before the Message-ID. Neither subject starts
with a reply or forward prefix, and prefix normalization
does not reconcile the disagreement. Both gaps instead have
an address at that earlier position.

A broader prefix-two blob audit required the same verified
Message-ID, mailbox root, folder, and both clocks, plus the
contiguous repeated field. When seven fields before the ID
is an email address, the rule has 1,350 agreeing known-subject
messages, zero disagreements, and 18 gaps. The preceding
address equals the known sender in only 48 controls and one
gap, so the evidence supports a layout discriminator without
assigning an address role. Without that address-shaped field,
there are 1,265 agreements, 24 disagreements, and 59 gaps.
This separates a promising subject layout from the ambiguous
one and gives a set to validate for conflicts before import.

The integration now applies the address-delimited layout only to
missing subjects, requires a unique canonical owner for the
verified ID and clock tuple, and rejects conflicting title values
across eligible blobs. All 18 gaps passed the conflict check.
The separate cache records their source offsets and witness
counts in `explorer_prefix_two_subject_recovery`.

### Prefix-zero subjects outside inline 0x02b0 slots

A current read-only replay matched contiguous prefix-zero
mail envelopes by verified Internet Message-ID, mailbox root,
folder, and both local clocks. Requiring an email address
three string fields before the ID admits 1,908 known subjects
with zero disagreements outside the inline 0x02b0 slot group.
There are 22 remaining gaps in that scope with one distinct
title each: 15 0x02b0 blobs, three 0x0260 slots, three
0x02b1 slots, and one 0x210f4 slot. The same address boundary
inside inline 0x02b0 slots admits seven known disagreements
and 514 gaps, so that physical source group still requires a
different discriminator.

### Subject recovery from the original inline slot

The repeated title also appears in the original inline slot for
all seven disagreements in the prefix-zero comparison. Repetition
across physical copies alone therefore does not fix that case.
The original slots use prefix two, and their address-delimited
subject decoder matches 42 existing subjects with zero
disagreements when the verified Message-ID, mailbox root, folder,
and both local clocks agree. That check resolves 260 previously
blank subjects. The integration records the original slot offset
in `explorer_inline_slot_subject_recovery`.

A second prefix-two slot layout places the independently
observed network message ID seven fields before the verified
Internet Message-ID, with a mail class at minus nine and an
address at minus five. The network ID must occur exactly once.
This excludes the controls whose apparent GUID is their real
subject. It matches all 10 known-subject controls and fills
116 additional gaps with the same mailbox, folder, and
dual-clock checks. The original slot provenance table now
contains 376 recoveries.

The same network boundary is insufficient for a message whose
canonical source is an inline blob. With the exact local clocks
and folder also required, the network-only branch yields seven
agreeing subjects, one disagreement, and five gaps in that
population. The network-anchored recovery is therefore applied
to original record slots only.

A third inline slot layout starts with the mail class, has the
unique verified network ID as its third string field and an
address as its fifth, and places the verified Internet Message-ID
as its eighth. The two subject fields follow the same contiguous
structure. With the same physical folder and clocks, this
layout matches 17 independently known subjects with zero
disagreements and recovers 141 more. Requiring the class to lead
the string sequence excludes shifted envelopes where a prior
subject appears before the network ID.

### Leading envelopes with a second Internet Message-ID

Thirteen remaining inline slot gaps have the leading network
identity but also a second Internet Message-ID immediately
before the verified primary ID. It appears after one or two
address fields and shifts the primary ID to string index 8 or
10. None matches the recorded In-Reply-To or a canonical
message in the same account, so its role remains unverified.
A wider scan of prefix-two blobs requires both verified
identities, exact mailbox and folder, both clocks, and the
contiguous repeated title. The two positions yield 34
agreeing known-subject controls, zero disagreements, and 34
missing-subject candidates before conflict checks. This
establishes a separate layout to validate for recovery.

The conflict check additionally requires an alternating address
run at the expected leading field positions. It finds one
distinct title for each of 34 blob-backed gaps and 13 separate
original-slot gaps, with all 34 known blob controls agreeing.
The cache records blob provenance in
`explorer_dual_id_subject_recovery` and direct-slot provenance
in `explorer_inline_slot_subject_recovery`. The second Internet
Message-ID field is not used as identity or reply evidence.

### Subjects before the primary ID in a doubled mail-class envelope

A separate prefix-two layout repeats text immediately after the
primary Internet Message-ID. Although it covers many remaining
gaps, the repeated text disagrees with 161 known canonical
subjects in the matched blob population. In the two regular
variants, the actual subject appears two fields after the second
mail-class marker, one or two fields before the primary ID.
After deduplicating by canonical message and checking both
verified IDs, mailbox, folder, and both clocks, that earlier
field matches 156 known subjects with zero disagreements.
It supplies one distinct candidate for each of 35 blank
subjects. The variant with the class only two fields before
the primary ID is outside that verified layout.

The verified blob layout is now imported via
`explorer_pre_id_subject_recovery`. It restores 35 subjects
and keeps one agreed title per canonical identity. A separate
read-only check finds 22 still-blank original inline slots
with the same earlier field layout. All 22 also have a
prefix-zero blob matching both local clocks, mailbox, folder,
verified Internet Message-ID, and the extracted title.
Two also have matching prefix-one copies. No known-subject
original-slot control passes this branch in the current cache,
so the 22 are tracked separately from the verified blob import.

### Remaining mixed-format subjects and body blobs

Thirty-six subject gaps in canonical 0x10013 messages have
linked prefix-two body blobs, all containing the verified
Internet Message-ID. Each yields a title through the generic
extractor, but none passes the verified subject decoders.
In the prevailing variant the second mail-class marker sits
two fields before the primary ID. Thirty-five gaps have a
contiguous repeated field immediately after that ID. Of those,
20 also have a prefix-zero copy matching the verified ID,
mailbox, folder, and both clocks. Its extracted text differs
from both the field immediately before the primary ID and the
repeated field after it. The other 15 have no such prefix-zero
witness. The body links are verified, while these title
candidates still conflict across layouts.

The conflicting prefix-zero extractor value is the primary
Internet Message-ID itself, which is a placeholder rather
than independent title evidence. Across all canonical formats,
31 gaps (including 20 mixed-format messages) have this exact
prefix-zero layout and no known-subject controls. The layout
places the mail-class marker two fields before the primary ID,
an address four fields before it, and a repeated value in the
first two fields after it. The value before the ID appears
in the rendered or recovered body for seven gaps. The repeated
value appears in neither body representation for all 31.
This separates the identifier placeholder from the unresolved
repeated field without establishing that field's role.

All 31 gaps are single-member explorer conversations, so no
canonical conversation peer supplies a verified title. Requiring
an exact contiguous mail marker, intervening field, primary ID,
and repeated text in both prefix-zero and prefix-two copies
finds five gaps with the same single value. The cross-format
match also requires the exact mailbox, folder, both clocks,
and the observed network ID in the prefix-two copy. There are
zero known-subject controls with the same dual-layout match.
This confirms shared text across physical layouts without
verifying its subject role.

### Address fields in prefix-three sender gaps

All 46 canonical 0x03b0 mail slots have prefix three, complete
HTML, and two distinct standalone address-shaped fields. In
40 slots each address occurs once; in six one address repeats.
No canonical 0x03b0 slot has an independently known sender or
recipient list for control. Two have a synced sender-is-self
flag, both false. A within-mailbox comparison finds zero
addressed peers with identical HTML or identical subject and
recovered text. One gap has an addressed conversation peer,
which alone cannot assign the sender role. The address fields
remain available as physical evidence without role assignment.

### Sender boundary in prefix-three envelopes

A broader prefix-three blob comparison required a verified
Internet Message-ID, matching mailbox root and folder, and
both local clocks. In three address layouts, the first
address is five fields after the second mail-class marker and
a later address immediately follows the primary ID. The first
address agrees with all known sender controls in these layouts.
For 21 controls with an independent canonical 0x10013 slot,
the original slot's sender extractor also agrees. The sync
headers have no visible From address in this control set.

Eighteen of the 46 sender-gap slots have one of these three
layouts with the same two mail-class marker positions.
Other address arrangements are ambiguous: for the common
two-address layout with both addresses before the ID, either
address can be the sender in known controls. The independently
corroborated boundary provides 18 candidates for a separate
original-slot validation and import.

Of the 18 original-slot candidates, 17 have a supported
record decode status and agree on local record ID, verified
Internet Message-ID, mailbox and folder, and both local
clocks. The integration restores only those sender addresses
and records their original offsets in
`explorer_prefix_three_sender_recovery`. The remaining
candidate has a decoded-length mismatch and is withheld.

The withheld prefix-three sender slot decodes nine bytes short
with zero compressed bytes left and no decoder structural error.
The compressed record ends exactly at the slot boundary, so
there are zero padding bytes available to corroborate a tail.
Five mismatches in three formats share this nine-byte
input-exhaustion pattern. The affected slot contains closed
HTML, but no other slot shares its local ID and no decoded
blob supplies its exact missing tail. Two blobs contain the
verified Internet Message-ID and the address. Only one agrees
on the mailbox, folder, and both clocks. The generic sender
extractors disagree across the two copies. This leaves the
sender outside the verified import.

### Address-role ambiguity in remaining prefix-three mail

Known controls with both addresses before the primary ID can
have either address as the sender, even when the adjacent
text repetition counts and address offsets are the same.
The text immediately following the verified sender often
matches its known display name in controls. The missing
records do not have an independent sender name to use for
that comparison. One remaining slot has an observed
sender-is-self flag of false, but one of its two addresses
appears as both self and non-self on other messages in the
same account. This rules out assigning either address using
that flag and the observed account address set alone.

The 21 independent control slots also agree with the display
name immediately following the sender address (after the
second copy when the address repeats). All 17 recovered slots
contain a complete NUL-delimited address and display-name pair,
and each pair also occurs in other cached sender metadata.
The integration records both fields, retaining a preexisting
display name when available.

### Packed Reply-To properties in decoded payloads

A read-only scan checked 12,019 decoded blobs and 5,674 decoded
slots for little-endian packed MAPI reply-recipient entry and
name tags and their textual property names in ASCII and
UTF-16LE. All hits were zero, including 19 blobs and 12 slots
containing an exact UTF-16LE Message-ID for one of the nine
Reply-To gaps. This rules out that packed representation in
the decoded snapshot while leaving implicit layouts open.
The scanned tags follow Microsoft's specifications for
[reply recipient entries](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/d20b33fe-4392-4f66-a267-4da3e7198dcb)
and [reply recipient names](https://learn.microsoft.com/en-us/office/client-developer/outlook/mapi/pidtagreplyrecipientnames-canonical-property).

### Address intersections for repeated redacted Reply-To tokens

The nine gaps include two tokens shared by two messages each
and five singleton tokens. Across 15 blobs and ten slots
matched by Internet Message-ID, mailbox, folder, and both
clocks, each shared-token group has one common address after
excluding verified sender and recipient addresses. One group's
address repeats after the Message-ID in both prefix-two blobs,
but at different positions. The other group mixes a repeated
post-ID field with the address selected by the generic physical
sender extractor in a different copy. Neither intersection
establishes a Reply-To role. The sole recovered Reply-To
control equals its verified From address, so it cannot
independently validate a field position for Reply-To.

Neither of the two remaining To gaps is referenced by a cached
reply with the exact observed In-Reply-To value. In the same
observed account, zero parsed quoted headers match either
message's sent minute, even before requiring the sender,
subject, or a visible To field. The 17 newly recovered
prefix-three senders provide only one observed sync item ID;
they do not add a role-bearing To list for either gap.

### Account-root reference coverage in unclassified 0x0190 slots

The current cache retains 315 0x0190 slots without a typed
metadata reference, including 139 declared-length decodes and
176 recovered tails. A read-only pass compared their bytes
against the verified local mailbox root and 4,538 associated
folder or canonical mail record IDs. None contains the root
as a little-endian word at any byte position, and none passes
the repeated root-scoped reference decoder. This rules out the
known account-root framing for these slots. Reciprocal
metadata references retain their separate physical evidence.

The 309 slots with corroborated embedded IDs represent 55
distinct IDs and 309 distinct decoded payloads. Fourteen IDs
have multiple payload variants; ten also vary in length.
Removing trailing padding zeros does not collapse any of the
variants. The other six slots lack a corroborated embedded ID.
The integration preserves the decoded hash and ID agreement
for each physical slot in
`hxstore_unclassified_metadata_variants`, joinable to the
slot inventory by source offset.

Among the 14 embedded IDs with distinct variants, three
have exactly one index-backed slot, seven have multiple
index-backed slots, and four have none. The backing links
verify address, compressed size, and record identity. They
can distinguish a physical copy but cannot select a unique
variant for the seven multiply indexed IDs.

### Inner size field in prefix-one metadata

The little-endian word at offset 4 equals decoded payload
length minus eight in 1,360 typed and 298 unclassified
0x0190 slots with corroborated embedded IDs. In 13 of
14 unclassified IDs with multiple variants, the difference
between decoded length and that word stays constant within
the ID. The other 11 unclassified slots use different
boundaries. In all 19 length-mismatched 0x0190 slots, the
inner word plus eight agrees with the outer declared
payload length. Eighteen are four bytes short and one is
seven bytes short. This independently corroborates the
declared size for those shortfalls and suggests a bounded
inner payload section for the common layout.

All 19 short slots were checked for recoverable padding inside
their allocated slot boundary. Sixteen have one byte of slack
and three have none. Trying the in-slot byte where available
produces zero valid extensions to the inner declared boundary.
No complete decoded slot or sequential blob has the same
embedded ID and matching declared payload length. The typed
reference still decodes in all 19 available prefixes, and all
19 link to verified canonical owners. Eighteen also have a
target that decodes completely. These links preserve ownership
while the short physical records remain marked incomplete.

The sole incomplete target among these links is the same
prefix-three mail slot that decodes nine bytes short. Its
available bytes contain the closed HTML already used by the
viewer. There is no separate physical body source for that
canonical row, and neither blob carrying its Message-ID
contains matching closed HTML. The referring metadata slot
contains no standalone address or Internet Message-ID. The
same address and HTML scan across all nine metadata slots
linked to sender-gap messages yields zero hits. These
references verify ownership without adding sender or body
bytes for the short target.

### Category coverage for calendar events linked to mail

Six canonical messages have verified calendar links in the
current cache. Four have an observed category on the exact
linked event interval, representing 30 observations of one
account-scoped category identity. Its master ID and name are
redacted, and it has no exact match in the verified local
label crosswalk. The viewer can show this under the linked
calendar event. It is evidence about the event rather than
an assignment on the corresponding Outlook mail item.
These four links are separate from the eight calendar events
with recovered standalone HTML and no verified mail link.

A numeric color comparison produces one apparent local-catalog
candidate for the redacted category on the four linked
calendar events. The six local labels with exact category-ID
controls belong to a different observed account from the 13
redacted master categories. The two account sets have no
overlap. Pairing the color name reported by sync with the
numeric code from the exact-ID local catalog yields zero
matches for the linked category or any master category, even
before requiring account agreement. A numeric color match
alone therefore supplies no verified label.

The account identifier for the six verified local labels has
zero mailbox-GUID, folder-bridge, folder-catalog, sync-header,
or canonical-message identity entries. The master category
account has one verified mailbox GUID and a populated folder
and mail inventory. Neither identifier is redacted. The one
OMC category directory name and seven bounded configuration
or text files in that directory contain neither account
identifier in the tested text or binary forms. No stable
identity bridge supports treating these catalog scopes as one
mailbox.

### Bounded tail replay across the remaining mismatched slots

The current slot inventory contains 37 length mismatches.
Twenty-eight have bytes between the compressed record end
and the allocation boundary. Nine have none. Testing each
available in-slot extension produced zero complete decodes
that preserve the existing prefix and reach the declared
length or a supported short overrun. Eight mismatched slots
have exact address, size, and ID index links. Four have a
sequential blob with the same embedded ID. Two have a
complete slot with the same ID and declared length, but the
decoded prefixes differ. No identical extending copy was
found. Eight mismatched slots already supply a canonical
body, and 19 preserve a verified metadata-owner reference.

### Filesystem recheck of unresolved rendered Content-IDs

The 20 unresolved rendered IDs have 20 distinct observed or
candidate local paths. All 20 paths resolve within the active
profile and have an existing parent directory. None holds a
file, and the local attachment inventory has zero alternative
paths with the same case-insensitive basename. Eleven of the
14 missing linked files have an exact attachment ID and a
full download observation, with zero visible payloads. The
six missing candidate files remain without verified byte
ownership. No file was opened or requested from Outlook.

### Local HTTP cache check for remote message images

The reading pane inventory contains 3,084 remote image
references. The active Outlook profile and Outlook sandbox
cache and WebKit directories contain no recognized HTTP
network-cache files. A schema-only, immutable SQLite read
checked three profile databases and six WebKit databases.
None contains a recognized HTTP response-cache table.
This pass found no local response bytes to associate with
the remote image references. It made zero remote requests.

### Embedded attachment bytes in decoded mail records

A read-only scan looked for ZIP, OLE, PDF, PNG, and JPEG
payloads of the exact recorded download length in decoded
records containing the owning message's standalone Internet
Message-ID. For the 48 canonical attachment gaps, 24 blobs
and nine slots contained a matching Message-ID. Payload length
alone leaves 13 candidate descriptors in blobs and three in
slots. Among 1,134 header-only attachment gaps, five decoded
sources match a Message-ID, covering 13 descriptors. Four
descriptors could fit within their source payloads. No
candidate in either group passed the file-type and length
boundary checks. The scan covers these five file types in
decoded records, not every possible embedded encoding.

The exact-length scan also checked Base64 signatures for
the same five file types, including line-wrapped runs and
both byte alignments of UTF-16 text. No run decodes to a
recorded attachment download length. Across the matched
sources, one slot contains the UTF-16LE media type
`application/octet-stream` outside the HTML body. None
contains a literal Content-Transfer-Encoding or
Content-Disposition header or a multipart/mixed marker.
The isolated media type supplies metadata without file bytes.

### Repeated attachment ID beside the isolated media type

The `application/octet-stream` marker occurs in one recovered
0x02b0 mail slot containing the verified Message-ID and one
attachment path. The exact 72-byte sync attachment ID occurs
twice, starting 72 bytes before and 70 bytes after the media
type. The recorded download length occurs as a little-endian
word 302 bytes before that marker. The path follows the second
ID, and its file is absent. The slot has no recognized mixed
attachment section, and the text before the path does not
have a corroborating filename extension. The independently
matched IDs and length support preserving the descriptor
path and media type while the filename and bytes remain
unavailable.

The repeated-ID descriptor also occurs with longer media-type
strings. The second 72-byte ID starts after the terminated
UTF-16LE media type and a 20-byte field. The recorded size is
a little-endian 64-bit word 230 bytes before the first ID.
The decoder requires an exact sync ID and size, plus the
independently owned path as the first attachment path within
the bounded region following the second ID. Replaying the
current cache adds 85 exact path links without losing any
previous exact links. The rich descriptor supplies media
types for 1,809 verified paths. The 48 canonical file gaps
now include 34 linked paths with absent bytes and 14
downloads with unverified paths.

### Filenames in rich attachment descriptors

In the verified rich descriptors, the NUL-delimited filename
immediately precedes the exact path. It must be a basename
with the same extension as the path. That rule matches all
1,688 independently decoded filenames in the control set.
It supplies one agreeing filename for each of 96 previously
unnamed attachments: 80 with available bytes and 16 with
missing files. Twenty-five other descriptor paths do not
have a corroborated adjacent filename. The integration uses
the rich filename only when the typed section has no name
and eligible copies agree.

### Attachment metadata remaining after filename recovery

Of 42 still-unnamed canonical descriptors, 25 have a verified
rich descriptor with an extensionless preceding field and
extensionless cache path. Twenty of those fields are
GUID-shaped. Three other unnamed descriptors have exact,
locally available files but no recorded media type. A
size-verified read of their leading file signatures identifies
two PNGs and one JPEG. SQLite exposes these types with
`verified_local_signature` provenance in
`explorer_attachment_media_coverage`. The original filenames
remain unresolved.

### Root-scoped reference frames on category candidates

A read-only SQLite cross-check found repeated reference frames on 15 of
the 28 physical sources bearing a structured category pair. None of the
56 pairs occurs on a source with a frame whose root, target ID, and tag
match the unique-mail context for untyped references. Comparing the
candidate sources' own record IDs against those mail targets also yielded
zero matches. None of the recorded alternate physical category copies
had a repeated reference frame in the evidence table. These results rule
out assignment through the currently decoded single-mail frame contexts.

The 15 sources contain 43 repeated frames, all using tag 2 and
one account root. The frames resolve to two typed folder IDs,
and seven sources reference both. None of the 43 frames occurs
on a category catalog source. The folder references establish
folder context for these candidate payloads. They provide
neither a unique folder per source nor a message assignment.

One of the two folder IDs has a direct, account-root-scoped
sync-folder bridge backed by 12 corroborating items. Sixteen
canonical messages currently match that sync folder. Neither
target reaches an additional bridged folder through the decoded
local-to-alternate ID links, checked in both directions. The 16
messages are verified folder members, with no per-item evidence
connecting them to a candidate category pair.

All 16 canonical members of the bridged folder have immutable item
IDs. In a read-only SQLite check, none appears in the decoded HFL
item observations. None of the category-pair observations shares
a frame with those items or a request GUID with an HFL or sync-request
observation of those items. Across all HFL category observations,
the 73 bounded hits are the known fixed-field collision. The four
unbounded hits lack any item context in the same frame or under the
same request GUID.

### Current preview body reference coverage

The canonical count is now 50 preview-only messages. Forty-seven
have typed body record references. The SQLite coverage view has
zero verified blob or slot targets, zero unverified targets carried
into the joined index-link table, and zero external file references
for those previews. The out-of-file level-zero address observations
described earlier are raw index evidence and are outside that
index-link join. Neither complete local bodies nor retained bodies
have a matching hash for any of the 50 previews.

Of the 47 distinct preview body pointers, none matches an inventoried
slot or blob record ID, including failed slot decodes, a verified index
link, or any of the three ID fields in the prefix-one index entries.
The two level-zero targets are beyond the current store size. A third
pointer matches an ordinary index ID word, but its address was rejected
as `address_not_decoded` with zero verified alternate candidates. Its
address is within a complete, nonzero page with no inventoried slot or
blob starting anywhere in that page. This is a physical lead for further
decoding, without verified body bytes or a verified object identity.

The in-file rejected address falls inside a decoded blob that starts
before the address. The blob's verified record ID differs from the
preview pointer, and its body provenance links it to one different
canonical message. The target page has no byte-identical copy elsewhere
in the store. This explains the nonzero bytes at the address and rules
out using the overlapping blob to fill the preview's missing body.

A separate reverse-reference audit found 12 of the 47 pointers as
reference values in other decoded records: ten blobs with metadata
references and two tail-recovered slots. None of those sources is
linked to a canonical mail owner. The blobs have no typed object
header or inventoried unowned body, and neither slot has a mail
marker. No pointer appeared in both families. These records preserve
additional references to the missing IDs without supplying the target
or an independently attributable body. The retained-body table also
contained zero same-account item-ID or Internet Message-ID matches
for the canonical body gaps.

All 12 reverse-reference sources were reopened read-only and decoded.
Neither HTML extractor found a fragment or a unique closed body. A
separate boundary-marker check likewise returned no matches. All 12
previews had a confirmed Internet Message-ID, with zero exact
occurrences in their respective reverse-reference payloads in UTF-8,
UTF-16LE, or UTF-16BE. The body pointer remains the only observed
connection in these records.

### Subject gaps and alternate physical copies

The separate cache has 113 canonical blank subjects, 80 with sync
item IDs. None has a nonempty subject from an exact account/item
join to a sync header or quoted sync header. One canonical message
has a nonempty generic title in a physical alias, but the entire
value is email-address-shaped and the alias has no sync item ID.
That value supplies no independent evidence for a subject field.

The refreshed cache has 35 unresolved canonical sender addresses.
Two of those messages have sync item IDs, and neither exact
account/item join supplies a sender in the sync or quoted header
tables. The only address-bearing physical alias is the
previously identified mixed-format slot for an inline 0x03b0
message. The HTML, folder reference, and three clocks still agree.
The address role remains unverified against the earlier
header/body controls.

Ten of the 113 blank-subject messages share an explorer
conversation with a titled canonical peer. Eighty have an
observed conversation and thread ID. None has a visible sync
subject under that exact account, conversation, and thread.
For the 45 exact account/conversation/thread groups with at
least two titled canonical messages, 32 contain different
titles. Twenty-four still differ after case folding, trimming,
and removing leading English reply, forward, or automatic
reply prefixes. Conversation membership alone cannot verify
an individual title for the ten messages with titled peers.

### Current unresolved physical decode coverage

The separate cache classifies 50 physical decode gaps. Twelve
have no separately corroborated payload or owner: six invalid-LZ4
blob candidates and six short slots. Four of the blobs and none
of the slots preserve a decoded prefix record ID. Ten of these
12 gaps have unconsumed compressed bytes; the two without
remaining bytes are slots with exhausted input or a truncated
match length. Treat the blob candidates as unresolved evidence
until their framing and identity can be independently verified.
The other 38 physical gaps have additional evidence of varying
strength in `hxstore_decode_gap_coverage`, which does not imply that
their underlying physical records decode completely.

For the four unresolved blob prefix IDs, two also occur in
complete decoded blobs. One pair shares only 16 leading decoded
bytes of the 1,255-byte failed prefix. The other shares 1,928
leading bytes of the 1,958-byte failed prefix, the same shared
length previously measured against a decoded slot. Neither
complete blob contains the entire failed prefix at its start.
The one verified index link on these four IDs targets a
different physical address from the failed candidate. These
comparisons preserve the shared-ID evidence without treating
either complete blob as a byte-for-byte replacement.

The matching leading-byte count in the earlier slot comparison
does not identify the same failed record. There are two unresolved
blob prefixes of 1,958 bytes with different record IDs. One has
the previously measured same-ID slot and no complete same-ID
blob. The other has a complete same-ID blob and no same-ID slot.
Both complete same-ID blob spans are on separate pages from, and
do not overlap, their respective failed candidates. One complete
blob has cached-body provenance; neither has an exact index link
at its address.

### Short-slot envelope IDs and index evidence

The six unresolved short slots all have an envelope ID in
`hxstore_slot_inventory.local_record_id`. The NULL prefix-ID
column in `hxstore_decode_gap_coverage` is reserved for the slot
branch and does not imply an absent envelope ID. One slot has
a complete same-ID slot elsewhere, but its full decoded prefix
does not match. Five blob ID observations across three slot IDs
have no corresponding complete blob in the ordinary blob
inventory. One short slot has an index link corroborating the
address, size, and envelope ID. It has no corroborated decoded
message payload or alternate target. Keep structural identity
and payload completeness separate for this case.

The cache exposes this distinction as `slot_envelope_record_id` and
`has_exact_index_address` in `hxstore_decode_gap_coverage`. Across
all 37 short slots, eight have exact index addresses. Two have cached
bodies, four have unique metadata targets, one has a verified metadata
target, and one has no separately corroborated payload or owner.
None of the 13 incomplete blob observations has an exact index
address under its own prefix identity in this snapshot. Two still
have independently corroborated indexed payload evidence.

The one unresolved slot with an exact index address declares a
31,970-byte decoded payload. Both ordinary and index-bounded
reading return the same 31,966-byte prefix with exhausted input.
The compressed length is 3,552 bytes and the index span is
3,592 bytes, consistent with the observed index size adjustment.
The physical compressed payload ends on a slot boundary, so
there are zero bytes of in-slot slack to test as a continuation.
The index evidence gives no additional bytes for this decode.

Across all 194 inventoried 0x102f0 slots, the inner length rule
observed in 0x0190 does not apply: the word at offset four plus
eight matches neither the decoded length nor outer declaration
in any slot. A bounded check of little-endian 2-, 4-, and 8-byte
words in the first 128 decoded bytes found no position and
constant adjustment within 64 bytes supported by more than
two of the 192 complete controls. This excludes that specific
short-header length pattern for the two incomplete 0x102f0
slots, leaving other encodings and offsets open.

The repeated root-scoped reference in one of the two short
0x102f0 slots is intact. Its target resolves to one typed message
header and one canonical cached message with a sync item ID
and closed HTML. No category-pair observation belongs to that
partial slot. The second short slot does not pass the repeated
root-scoped reference decoder. The integration exposes the
verified relationship separately from the 107 complete-slot
references and keeps the short slot's physical length mismatch.

### Interval evidence for local-only calendar series

Of 70 locally observed clean Global Object IDs, six match
synced events, two have mail references only, and 62 have
neither. Four of the 62 contain dated exception IDs. Two
other groups have seven distinct candidate intervals between
them, with two alternatives for one Global Object ID and
five for the other. One interval per ID occurs in multiple
physical sources, but both IDs also have conflicting interval
candidates and neither has an exception date on those
observations. Keep those intervals as candidates rather than
promoting either interval to an event instance.

The current interval view has 12 candidates across four full
Global Object IDs. Two candidates share one full ID with
synced event observations. Both agree with an observed event
duration, but neither starts on the same UTC weekday or
at the same UTC time of day as any observation for that ID.
No candidate matches both synced endpoints. Duration
agreement alone leaves the local timestamp fields' event
semantics unverified.

The 13 corroborated calendar exceptions all carry one shared
account-scoped category token. All 13 observations join to the
same master catalog entry, whose ID and name are redacted.
None resolves to a visible name in sync, the master catalog,
or the exact OMC-to-sync label mapping. The viewer can report
the observed calendar category count on each exception without
assigning a category name or a mail category.

Of the 42 attachment rows still missing a verified section
filename, 23 have retained bytes under the exact account,
item, and attachment identity. None of the 42 has a visible
sync filename, a matched HFL attachment observation, or a
nonempty filename in the exact owner/path descriptor evidence.
Retaining an attachment payload therefore does not resolve its
original filename in this snapshot.

Comparing the 23 retained unnamed files with same-account
retained attachments by exact size and complete byte equality
found three with a named counterpart. Every one of the three
has more than one distinct verified counterpart filename.
The matching payloads establish duplicate content while the
conflicting names rule out filename backfill by content.

All 14 remaining canonical media-type gaps have exact sync
descriptor observations but no visible media type. Each has
a download observation without a verified path. None has
retained bytes for its exact attachment identity or an
account-scoped equivalent file in the cache. The raster
signature fallback therefore has no verified input for this
remaining group.

Among the path-unverified downloads, neither the 14 canonical
attachments nor the 1,132 header-only attachments has an exact
account/item/attachment HFL GetAttachment observation. Widening
the size-and-two-timestamp audit from one to 30 seconds still
finds zero canonical candidates. It yields 1,598 attachment/path
pairs for 88 header-only attachment IDs. Every candidate path
already belongs to a cached message. The wider window adds
collisions without supplying an independently verified path.

### Reproducible category pair counts

The read-only `hxdecode audit --binary-categories` command counts
payloads containing a pair, individual pair observations, and pairs
with a structurally decoded adjacent mailbox GUID. The latter counts
describe physical evidence and do not establish message ownership.
A fresh run found 27 pairs in 18 slot payloads and 119 pairs in 82
blob payloads, with zero adjacent GUIDs in the recognized layout.
This audit includes complete sequentially decoded payloads and local
catalog definitions available to the CLI at the time of the run.

The audit also counts pairs outside exact catalog entry offsets,
the subset with an adjacent mailbox GUID, and distinct category
IDs among those pairs. A payload can contain both a catalog entry
and a separate candidate pair. Count the individual offsets
when estimating which references still need an ownership link.

A follow-up pass classified the 146 pairs by their containing
payloads. Seven fall in blobs with recognized embedded category
catalog framing. The other 139 have no such framing, and none
of the 146 belongs to a typed mixed-header payload. One catalog
ID accounts for 134 observations. Several exact combinations of
pair offset and intervening bytes recur 16 or 17 times. The
concentration makes those repeated byte layouts a priority for
classification before interpreting the raw pair count as
item-level evidence.

The eight most frequent pair layouts account for 103 observations.
Across the complete sequential payload inventory, each exact
36-byte interior at the same offset occurs only with its observed
pair. The four largest groups contain 17, 17, 16, and 16 distinct
full payloads. Within each of those four groups the 180-byte
neighborhood beginning 64 bytes before the pair is identical.
That distinguishes repeated local framing from duplicate whole
records. The shared neighborhood supplies no item identity for
distinguishing the different records in each group.

The eight largest groups each resolve to one local record ID,
using slot envelopes and the existing repeated-ID blob decoders.
All 103 observations in these groups are prefix-one payloads.
Seven of the eight groups have both slot and blob witnesses.
The distinct full payloads are therefore variants within each
record ID, and the repeated pair counts cannot be interpreted
as counts of distinct item assignments.

The category audit also reports distinct local record IDs per
source kind and counts pair-bearing payloads without a known ID.
The current read-only run found five IDs among the slots and
five among the blobs, with one additional blob lacking a
decoded ID. These are per-kind counts: the same record ID
can occur in both counts.

Across both physical source kinds the identified observations
reduce to six distinct record IDs. None is a typed mixed header.
A separate read-only pass found zero incoming or outgoing references
using the small-metadata and reciprocal prefix-one reference
decoders. These checks leave other reference layouts and ownership
semantics open.

A later read-only snapshot had 87 pair-bearing decoded blobs.
The one without a decoded self ID was the only one with
recognized catalog framing. All six embedded ID/name entries
matched the OMC catalog exactly. Its framed reference points
to an ID absent from both the complete slot IDs and the
recognized blob IDs, including the IDs of pair-bearing blobs.
The remaining 86 blobs have decoded IDs and do not have the
recognized catalog framing.

A raw index pass found no match for the catalog reference in
2,167 ordinary Cola nodes or in incomplete blob prefix IDs.
The level-zero decoder found no admissible tail nodes in that
snapshot. One of the 92 decoded fixed-stride prefix-one index
entries does carry the catalog reference ID. This independently
corroborates the identifier within index metadata. It does not
yet establish a physical target or a message owner.

The catalog reference matches all three record-ID positions
in its fixed-stride index entry. Its words at offsets 120 and
136 disagree, unlike the corroborated account-root controls
described above. The entry verifies repeated identity but
does not support an account-root assignment under the
existing rule.

The category audit counts pair-bearing payloads with recognized
catalog framing and pairs at exact decoded catalog entry offsets.
The latter excludes other pair-shaped words in the same payload.
The counts-only scan found one catalog-bearing blob and six exact
catalog-entry pairs, with zero catalog entries in slots.

A fresh typed sync audit parsed 10,035 request and 14,605
response documents. Its mail scopes covered 2,577 requests
and 4,541 responses, and its mail-action scopes covered 190
requests and 190 responses. None exposed category fields in
those scopes or in an adjacent context in the same documents.
Calendar fields were visible in 15 requests and 203 responses,
which provides a positive control for detecting category
fields. All 26 master catalog IDs in this run were redacted.

Classifying the category-bearing sync documents by capture
operation accounts for the hits outside typed item contexts.
All 15 requests were master catalog reads. The 49 responses
were Initialize (18), GetMasterCategoryList (15),
GetCalendarInfo (13), and GetCategoryList (3). The other
category-bearing documents were appointment body or header
responses and event update requests. This leaves no
category-bearing mail operation among the parsed captures.

The sync category audit now reports the capture-file denominator
and skipped XML captures, including skipped files with recognized
mail operation names. The live read-only run parsed all 10,035
request and 14,605 response captures with supported suffixes.

The object audit retries overlapping blob candidates at their
declared compressed span and reports bounded payloads, recognized
IDs, and closed HTML separately from sequential decode status.
A current read-only run found four overlap candidates. Three
decoded within their bounds and had recognized IDs, with zero
closed HTML bodies. Three invalid-LZ4 candidates remained
outside this overlap classification.

None of the three bounded overlap decodes has a same-ID copy
in the complete sequential slot or blob inventory. Two carry
a verified prefix-one metadata reference. One of those
references reaches a complete decoded record, but the target
has no recognized typed mixed header. The overlap scan
therefore adds physical identity and reference evidence
without establishing a message owner.

In the refreshed C# SQLite archive, one of the two overlap
metadata references matches exactly one canonical mail row on
both its local record ID and body-source record ID. That target
is a slot with closed HTML and has no observed sync item ID.
Neither overlap source offset is selected as a canonical body
source. This corroborates the cached target of one reference
while leaving the role and mailbox ownership of the referring
record unresolved.

The bounded overlap payload for the cached target contains
neither its independently observed local folder ID nor its
account root as a literal little-endian word. The decoded
target slot does not point back to the overlap ID in either
of the two recognized metadata-reference layouts checked.
Neither of the two overlap records has a known category
pair. The reference supplies a physical link without
independent folder, account, or category evidence.

The second overlap reference's unresolved target ID has no
match in the decoded Cola entries, level-zero tails,
prefix-one index entries, or incomplete blob prefix IDs.
A literal little-endian scan found the word in six complete
slots and 14 complete blobs, including one typed slot.
None of those occurrences passes the checked structured
metadata-reference decoders for that target. The literal
hits leave the identifier's role in those records open.

The typed slot containing the unresolved overlap target is a
message header. The ID occurs at offsets 334 and 354, plus
13 later positions. The words at 334 and 354 agree in 1,239
of 1,241 decoded message headers. In none do those matching
words equal the recognized body pointer at 294, the header's
own ID, or its account root. This gives the unresolved target
a consistent location in a second record family and rules
out interpreting those fields as any of those three known IDs.

Across 1,239 headers with matching nonzero words at 334 and
354, the field identifies 1,236 distinct IDs. Of those, 696
resolve to complete decoded slots or blobs. None resolves to a
typed mixed object. For 694 IDs, a decoded copy shares an
Internet Message-ID candidate with a referring header. For 692
IDs there is also a complete HTML copy. This strongly supports
testing the repeated field as an additional body reference.
A recovery rule still needs to require agreement on the same
physical copy and reject competing candidates.

The repeated reference decoder checks the typed header, both equal
nonzero words, and separation from the primary pointer, envelope ID,
and account root. It exports the value as
`repeated_body_record_pointer` alongside the existing pointer.

The same-copy audit found 694 headers whose candidate has both
complete HTML and a matching Internet Message-ID. No audited header
had multiple distinct HTML candidates under that check. Of the 542
sources linked by exact physical identity and confirmed Internet
Message-ID to the running archive, eight lack complete HTML there.
A trial restricted to the existing rich-blob resolver produced
zero linked body exports through the alternate pointer. Further
recovery needs to cover slot candidates and validate the candidate
against the archive's ownership rules.

The mail exporter now uses the repeated reference as a fallback
for a complete, unambiguous slot with exactly the corroborated
Internet Message-ID and one complete HTML body. The fallback
preserves the target slot offset and record ID. A counts-only
export verified one complete slot body through this path.

The C# watcher published one complete mail body using the repeated
slot reference. Reopening the physical source verified the header
ID, both reference words, the target slot offset and ID, and exact
recovered text. The stored HTML differs from the raw decoded markup,
so this check establishes provenance and text equality rather than
byte-identical HTML.

The alternate-pointer audit found three incomplete archive rows
whose referenced rich blob has the expected Internet Message-ID
and matching display clock. One blob has that ID alone and two
carry a second ID also present in their headers. All three are
classified as network-only by the existing body index and are
rejected by its ordinary resolver. A complete counts-only export
produced no linked blob bodies through the alternate pointer.
These cases still require independent network/body corroboration.

All three network-only candidates have exact account/item/Internet
Message-ID sync headers. Only one has all fields required by the
network resolver. For that candidate the message class, network ID,
and sent and received clocks agree, but the observed body hash does
not occur in the supported body-hash fields. None passes the existing
resolver. The other two have incomplete sync corroboration.

The missing observed key appears twice as adjacent signed
little-endian words at offsets 1687 and 1691 in the prefix-four
meeting blob. Eight independently matched Internet Message-ID
and network-ID controls with that duplicate field all agree
with the observed sync key. The meeting decoder accepts the
new offset only for a nonzero repeated word in the prefix-four
layout. Existing recovery still checks item identity, class,
network ID, and clocks. On the live archive's incomplete meeting
rows, the same read-only resolver comparison finds zero matches
without the field and three with it.

A full isolated C# import using the updated decoder produced
four complete network-matched meeting bodies with physical blob
offsets. The running archive still held one under the same
criteria at the time of verification, while its watcher was
retrying source refresh. The isolated result verifies the
decoder-to-importer path. Live publication is tracked separately.

### Category pair counts on a completed watcher snapshot

An aggregate-only audit of the copied profile examined 4,936 slot
payloads and 11,443 blob payloads. It found 13 slot pairs and 49
blob pairs. Six blob pairs match exact catalog entry offsets.
The other 56 pairs, 13 in slots and 43 in blobs, include two
distinct category IDs in each scope. None carries an adjacent
mailbox GUID in the recognized layout. There are five distinct
record IDs among payloads containing any pair. One blob payload
with a pair has no decoded record ID. These counts do not
establish category ownership for any message.

A read-only cross-check of the next copied profile found seven
slot payloads and 25 blob payloads with a pair outside an exact
catalog entry. All seven slots and 24 of the blobs have the
prefix-one marker. None of their decoded local record IDs occurs
as a local record ID in the contemporaneous published 4,200-row
mail archive. This compares consecutive snapshots and tests only
direct local ID equality. It leaves alternate references and
account-scoped ownership unresolved.

The prefix-one context at pair offset 1252 independently repeats
the containing record ID in six positions. Of the 32 candidate
payloads, two slots and ten blobs had a catalog pair in that
context. None of the 32 had an Internet Message-ID candidate
under the existing string decoders. The new counts-only metric
makes the repeated-ID context reproducible and leaves the
relationship from its containing record to a mail item open.

### Catalog reference resolution on the refreshed profile

The refreshed copied profile yielded one distinct catalog reference.
It did not match a decoded self ID in any complete sequential slot
or blob. Scanning the fixed-stride prefix-one index regions using
only containing record IDs from the slot envelopes and the two
existing blob ID decoders also found zero matching entries. The
earlier positive index observation remains evidence from its own
snapshot. A complete target or a cross-snapshot link is still
unverified. This pass did not cover index regions without a decoded
containing record ID.

Starting from the verified catalog reference and working backward
from the three target-ID positions found one fixed-stride blob
index entry and zero slot entries in a subsequent copied profile.
The four containing-ID words agree and a neighboring entry
corroborates the 193-byte stride. The index entry's words at
offsets 120 and 136 disagree, so it supplies no verified account
root or message owner. The reverse lookup does not require a
containing ID decoded from the payload envelope.

The catalog reference is in a contiguous index run with 95
neighboring entries. Of those, 88 target decoded local folder
IDs and zero target local mail record IDs in the contemporaneous
archive. For all 88 folder controls, the word at offset 136
matches a typed root for the corresponding folder ID. In 76
controls both words match, and in 12 only offset 136 matches.
The catalog entry likewise has a known typed root at offset
136 only, but that root has zero observed account mappings in
the published folder bridge. This supports a folder-index
context and a candidate local root without proving a mailbox
or message-level category assignment. The comparison uses a
copied profile and the last published archive, which can differ.

The candidate root has 24 typed local folders. The published
archive has zero rows for that root in physical mail, canonical
mail, unidentified mail fragments, mailbox folders, folder bridges,
prefix-one folder bridges or aliases, compact folder time entries,
folder listing evidence, and decoded folder reference sections.
None of its 24 folder IDs has a bridge under a different root.
The catalog's local folder-index context therefore supplies no
verified observed account or message relationship through these
archive paths. This audit uses a copied profile and the last
published archive.

After the watcher resumed publication, the 4,200-row live
archive had 32 physical scheduling-message rows. All 32 had
closed HTML: 13 with calendar-matched blobs, 18 inline, and one
from message data. Thirty had a physical blob offset. The
network-matched source label did not occur among those rows.
These live totals show complete HTML for that publication's
physical scheduling rows. They do not demonstrate that those
rows are the same candidates as the isolated network-recovery
fixture or that other scheduling items have complete bodies.

The same published archive had 2,329 sync headers with no
physical mail row joined by exact account and item IDs. The
sync header schema does not expose the physical message-class
field. A scheduling-only count for these headers is therefore
unverified, and the 32-record physical coverage check cannot
supply that denominator.

### Remaining physical body pointers after publication

The live archive contained 111 physical rows without closed
HTML. Eighteen had nonzero body pointers, which reduced to
four distinct target IDs. Twelve of those rows had both a
confirmed Internet Message-ID and an observed account/item
identity. None of the four targets matched another archived
mail record, an archived complete body source ID, or an
inventoried unowned blob body. A separate read-only pass over
the next copied profile found zero slot or blob self-ID
matches using the sequential decoders. Index-only targets and
unrecognized layouts remain open.

A subsequent copied profile had 1,978 recognized ordinary Cola
nodes and no recognized level-zero tails. None of their index
record-ID fields matched the four unresolved body pointers.
The reverse fixed-stride index search also found zero matches
in complete slots and blobs. This covers the currently decoded
index layouts and leaves unsupported nodes, alternate identity
fields, and bytes absent from the local cache unresolved.

The four unresolved IDs occur in the primary body-reference
field of 1,214 decoded mixed-header slots. The counts per
value are 7, 7, 15, and 1,185, corresponding to 7, 7, 15,
and 1,181 distinct local header IDs. None of those values
matches a typed account root or the matching header's root.
No matching repeated alternate body references or framed small
metadata references were found, and none of the matching slots
contained a unique closed HTML body. These shared values are
not sufficient evidence for assigning one body to a header.
Their role and physical targets remain unverified.

### Retained attachments on sync-only headers

A live archive had 937 header-only attachment descriptors, with
925 download observations and zero verified current local paths.
An exact account, item, and attachment ID join found 675 retained
files with an intact stored byte length. For 669 of these, that
length also matched the current unambiguous recorded download
length. The Outlook viewer exposes these files from the retained
SQLite payloads. The remaining six fail the current length
corroboration and are not offered by that download path. A
loopback test against a copy of the archive verified a rendered
download link, byte-for-byte payload parity, a HEAD response, and
rejection of a mismatched identity token.

All six excluded retained files had zero current download
observations for their account and attachment ID. None had a
conflicting recorded length. Their stored byte lengths are
internally consistent, but this download path requires a
current corroborating length as well as the exact identity.

All six retained paths also existed in a completed copied profile.
Each copied file was byte-for-byte identical to the corresponding
retained payload. No current typed attachment section, owner-evidence
row, or response range supplied the missing length. The integration
can now use exact retained identity plus a fresh snapshot byte
match when no download observation exists. A conflicting recorded
length continues to disqualify that fallback.

After excluding attachments with retained payloads, 262
header-only descriptors remained. Of these, 196 had multiple
unowned local files of the recorded download length, 58 had
none, and eight had a single size match. The eight descriptors
had no visible filename. None of their candidate paths supplied
a typed attachment ID or a matching section filename. Size
alone does not establish ownership for those eight files.

Of the remaining header attachment descriptors, 16 match
verified retained inline-image identities by exact account,
item, and attachment ID. Fifteen also agree with the recorded
download length and the header's body hash. An isolated viewer
using a copy of the live archive served all 15 byte for byte,
raising the eligible header attachment count to 690 in that test.
The unmatched descriptor was excluded by the length check.

The excluded inline descriptor had zero observed downloads,
no agreement between the descriptor length and retained byte
length, and no current local file of the retained length at
the known path. The missing download length is an absence of
corroboration, not a recorded conflicting download length.

### Header-only attachment path witnesses

A later publication had five size-only candidates after
excluding files already downloadable. Two candidates had
one decoded blob each with an exact length-prefixed attachment
descriptor at the candidate path and the expected Internet
Message-ID. Both attachment IDs also include the exact sync
item ID prefix. Neither the other three candidates nor the
slot inventory supplied comparable framing. The decoder
witness export now reports these blob offsets when the
message-ID and layout agree and the witness is unique.
The integration still needs to verify and expose the files
under these header identities.

A broader read-only search compared 7,338 same-length path
candidates for 190 exact attachment IDs against decoded rich
blobs. It first matched the expected Internet Message-ID, then
checked the framed attachment ID beside each candidate path.
Two single-path descriptors and nine descriptors with multiple
same-length paths had exactly one framed witness. The latter
nine are outside the integration's current single-size-path
prefilter. They remain candidates pending file validation and
cross-attachment path-ownership checks in the importer.

In a later live publication, the persisted category audit
reported 5,301 typed mail documents and 212 mail-action
documents with zero category fields. The calendar control
had 157 category-bearing documents out of 594, and the
archive contained 914 calendar category links. The archive
had 26 New Outlook catalog entries. None of these checks
verifies a mail category assignment.

### Recipient evidence in the C# archive

The decoder exports visible sync recipients and Reply-To
observations alongside corroborated rich-blob recipient sets.
The archive joins them by exact account and item IDs. An
unambiguous blob set can supply addresses, and a role is
reported only when the evidence gives one. A direct sync role
takes precedence over a role-free blob observation of the
same address. Conflicting blob sets are excluded. A copied
profile audit found corroborated rich-blob recipient evidence
for 294 item identities, with zero directly visible recipient
roles in that sync capture. The scoped archive views are
`explorer_item_recipients` and `explorer_message_recipients`.

### Redacted recipient tokens corroborated across items

The decoder now applies the account-scoped recipient-token
resolver to agreeing rich-blob recipient lists. A witness
must supply the complete set of addresses for a redacted
item, and each token assignment requires observations on
at least two distinct items. The export contains the
corroborated address and the observed role, without the
diagnostic token. A read-only copied-profile test added
177 distinct item/address pairs beyond direct blob evidence:
176 To entries and one Cc entry. The test does not measure
addresses missing from sync observations or unresolved tokens.

The live archive subsequently published 178 token-corroborated
recipient entries: 177 To and one Cc. Its sync headers reported
6,367 redacted To/Cc/Bcc slots across 1,508 items. Counting
distinct recovered addresses per message, capped at its
reported slot count, left 4,952 slots unfilled across 1,079
items. That count includes recovered addresses with unknown
roles and does not establish per-role completeness. A
separate copied-profile scan found 27 items with redacted
Reply-To values and zero matches among the verified tokens.

### Recipient recovery from decoded rich slots

The recipient decoder now applies the same exact sync
Internet Message-ID and timestamp checks to complete rich
slots as to rich blobs, using the slot's actual record format.
A copied profile produced agreeing slot recipient sets for
94 item identities, covering 422 distinct item/address pairs.
Of those, 399 were absent from the preceding live recipient
view. The slot path skips items with existing blob evidence
and items with conflicting slot sets. Verified slot addresses
can also supply independent witnesses for the account-scoped
token resolver.

The first live publication using rich-slot recipients retained
422 entries across 94 physical mail records. The archive had
6,373 observed redacted To/Cc/Bcc slots and 1,819 recovered
addresses after capping each item's distinct address count by
its reported slot count. That leaves 4,554 slots unfilled.
A repeated copied-profile check still found zero corroborated
matches among 27 redacted Reply-To items after adding slot
witnesses to the token resolver.

For quoted-recipient evidence, 30 parsed quote headers were
present in the live archive, including 17 with a matched
source item and thread. Fifteen shared a sent minute with a
candidate sync header, but none had independently verified
fragment bounds. A separate pass over 35 retained same-item
bodies with multiple sync fragment ranges found 31 with
parsed quoted headers and zero with a corroborated quote.
The retained HTML may differ from the original used to
record fragment offsets. No quoted recipient addresses were
promoted by these checks.

The archive query `explorer_recipient_address_coverage`
reports the observed redacted slot count, corroborated
address count, addresses whose roles remain unknown, and
unfilled slots per item. An item without a positive observed
redaction count is outside this view's denominator.

### Standalone Categories marker in metadata

A read-only text-field audit of a copied profile found one
complete format `0x190` slot with a standalone UTF-16
`Categories` marker. No complete blob had a standalone
category-property marker in the same scan. The slot's framed
metadata reference matched one decoded blob and the same
physical blob offset in the published mail archive. The
blob also contained the archive's confirmed Internet
Message-ID. The property-bearing slot had no known category
label, catalog ID pair, closed HTML, or Internet Message-ID.
The target blob also had no known category label. This
establishes a metadata-to-mail reference but does not yet
identify the marker's field semantics or any category value.

A follow-up comparison found the exact word Categories in
the linked message's rendered body. All four neighboring
metadata strings around the standalone marker also occur
in the body, as do 22 of 88 distinct metadata strings
of eight or more characters. None matches the subject.
The marker has neither the tested UTF-16 length framing
nor paired NUL delimiters. These observations support the
existing body-text interpretation of variable-length
`0x0190` metadata and remove this marker as independent
category-assignment evidence.

### Folder placement from typed message-header account roots

The live archive had 167 unfiled canonical format-`0x10013`
slots. None had a verified folder pointer. A copied-profile
audit matched the source offsets and local IDs to typed
message headers and found one physical account root shared
by those slots. Independently filed headers uniquely
corroborated the root's observed account. Within that
account, 153 local primary Internet Message-IDs matched
unique sync items and 151 also matched both the observed
display clock and either the sent or received clock. The
importer applies this last, narrower rule, rejects
conflicting visible senders, and requires an existing
observed folder. A disposable archive test placed 151
previously unfiled physical rows.

The deployed rule placed 151 canonical messages in the
live archive and left 16 unfiled. Fourteen lacked a verified
local primary Internet Message-ID. Thirteen of those had
sync candidates at matching clocks, but none was unique
across accounts and item IDs before root scoping. A
read-only probe found no exact candidate network ID in
those 14 slots and no filed sibling sharing their body
blob offset. These remaining placements need independent
item evidence beyond a candidate ID found in the payload.

Of the 16 unfiled messages, the two with unique primary
Internet Message-IDs lack a local display timestamp,
closed HTML, retained body, and a matching search
observation. Of the 14 without primary IDs, 13 have a
candidate sync item at the matching display clock under
the corroborated account root. None of those candidate
headers supplies a body-hash key or network ID. Ten of the
14 have a matched body blob, but none of those blobs yields
a unique Internet Message-ID or a verified primary ID
under the current decoder. The importer leaves these rows
unfiled because the candidate fields cannot independently
identify the owning item.

### Reciprocal mixed-record links in the C# archive

The decoder exports a link only when a child has one verified
type and parent backlink across its validated physical variants,
and a validated parent repeats the child ID at the offsets
required by the existing layout. On a copied profile this
produced 71 physical witnesses: 37 with child type `0x02bd`
and 34 with child type `0x0288`. The C# importer stores them
in `hxstore_mixed_chain_member_links` with their source offsets.
The records' application-level semantics remain unverified.

For the upstream `0x02a9` to `0x02a8` segment, a copied
profile had 15 distinct children with one validated parent
backlink. Seven also appeared in the required repeated-ID
fields of their parent: one slot witness and six blob
witnesses. The eight backlink-only children lack reciprocal
corroboration in this snapshot. This scan does not identify
a relationship to a mail item or to category assignments.

The first live C# publication of this table contained 16
verified blob-source links with child type `0x02bd`. There
were no slot-source links or `0x0288` links in that
publication. The earlier 71-witness result came from a
different copied profile. The live database passed SQLite
`quick_check`.

### Typed references to the prefix-six category catalog

The optional catalog stream in `mixed-chain-jsonl --include-catalogs`
requires a complete typed 0x0049 source, agreement across its physical
copies, and one decoded prefix-six catalog target. The target's repeated
self ID must agree with the independently validated category-entry
envelope. A copied-profile scan found seven typed alternate references
and exported three references to the unique catalog alongside 29 mixed
member links. Two compact 1,185-byte slots were present in that snapshot,
with no exact indexed reciprocal 0x00e8 blob. Those counts describe a
different snapshot from the compact-slot findings above.

The reference establishes a physical catalog relationship. Its account-root
word remains a local record ID. Mailbox ownership and message-category
assignment require additional independent evidence.

### Physical decode inventory in the C# archive

`mail-jsonl --include-inventory` emits one metadata row per yielded data
slot and scanned blob candidate, including incomplete decodes and rows
without an established record ID. An offset is scoped by source kind.
The inventory reports compressed size, declared decoded size, observed
decoded bytes, status, and any available failure detail. Decoded prefixes
remain incomplete. Mixed object types come from recognized envelopes.
The stream contains no raw bytes in these inventory rows.

The C# archive stores these rows in `hxstore_physical_inventory`.
`hxstore_physical_decode_coverage` provides grouped counts, while
`hxstore_decode_gap_coverage` retains each incomplete observation and flags
separately corroborated slot HTML or cached bodies. Completeness here
describes a decoder result for the observed physical framing. Coverage
does not establish undiscovered slot or blob framing or object semantics.

A bounded overlap retry is stored independently in
`hxstore_bounded_blob_decodes` when the declared compressed span produces
exactly the declared output length. It records any recognized embedded
ID and whether an exact index entry agrees with that ID. An overlap
remains incomplete in the sequential inventory even when this bounded
retry succeeds. The gap view also shows framed metadata target IDs from
short slots and overlapping blobs, with the number of complete physical
records matching each reference. These are physical observations. They
do not by themselves establish a canonical message, mailbox, or category
assignment.

A later read-only archive cross-check found 25 incomplete sources whose
framed metadata reference reached one complete physical record and one
canonical cached message. A source qualifies through the message's
physical row or the exact physical offset of its selected body. The
viewer exposes these cached targets from
`hxstore_partial_metadata_mail_targets` on the physical records page.
Exact slot index links have their own flag in the gap view.

A copied-profile check revalidated 28 referring payloads and 27 distinct
target payloads by physical address and embedded ID. None contained a
complete ID pair from the six local OMC category IDs checked. The
cached-target relationship supplies no new category assignment.

### Category pair candidates in complete physical records

The optional `mixed-chain-jsonl --include-category-pairs` stream records
both-word hits against local OMC category IDs. It preserves the source
and pair offsets and flags recognized catalog entries and mailbox
framing. SQLite exposes the observations in
`hxstore_category_pair_candidates`. A copied-profile check against six
local IDs found hits in 11 complete slots and 22 complete blobs. None of
the pair-bearing records matched a published mail source on physical
offset and embedded ID. Message assignment still requires independent
item-level evidence.

`mixed-chain-jsonl --include-category-folders` also exports repeated
root-scoped folder frames on sources with a pair outside a catalog entry.
A frame must name a complete typed folder under the same repeated root.
Targets with conflicting observed object types are excluded. One copied
profile produced 798 frames across 27 sources. Each of the 27 referred
to several folders, and no frame matched a published folder bridge in
the accompanying read-only comparison. The SQLite table
`hxstore_category_candidate_folder_frames` preserves the evidence for
future cross-checks. Folder context alone supplies no item assignment.

### Media types from downloadable header attachment bytes

The C# archive can recover absent PNG, JPEG, GIF, and WebP media types
from the signatures of size-verified retained attachments already
eligible for a header download. SQLite records that provenance as
`verified_retained_signature` in `explorer_retained_header_attachment_media`.
The viewer uses the recovered value in the attachment details and
download response. A read-only preflight found 430 qualifying files
whose sync descriptors had no media type. The classification describes
the file signature and does not establish filename or content beyond
the recognized format.

The retained header attachment pass also recognizes PDF version headers
when a PDF end marker occurs in the final 1,024 bytes of the verified
payload. A preflight found 14 previously untyped files meeting that
condition. The separate `explorer_retained_header_attachment_format_gaps`
view records generic compound-document and ZIP signatures for still
untyped downloads. The preflight found 233 compound files, one ZIP
container, and four remaining files without either signature. Container
signatures do not establish a specific document subtype or filename.

### Filenames next to verified header attachment paths

An attachment witness request can include `include_filename`. The
decoder first requires the existing message ID, exact attachment ID and
cache-path framing, and unique physical blob. It then requires a single
UTF-16 filename immediately before the path, with its terminator at the
path boundary and a suffix matching the cache file. The filename must
differ from the cache basename. A copied-profile check recovered a
filename for all 14 previously verified header attachment witnesses.
The C# archive stores provenance in `hxstore_header_attachment_names`
and retains the name across refreshes when account, item, attachment,
path and file bytes still agree.

### Competing complete copies of incomplete blob prefixes

`hxdecode audit --blob-copies` compares incomplete blobs carrying a
verified prefix ID with complete slots and blobs. A candidate must have
the same embedded ID, reach the source's exact declared decoded length,
and preserve every available prefix byte. Matching physical copies are
counted separately from distinct full payloads.

A read-only copied-profile run found three eligible prefixes. One had
nine matching physical copies with competing full payloads. The other
two had no matching copy. No prefix had one agreeing continuation in
this snapshot. An independent inventory comparison also found four
prefix matches for short slots, all with a different declared length.
These cases remain incomplete.

The copy audit also checks exact Cola index address, stored compressed
size, and record ID for each incomplete source and matching complete
copy. It counts distinct indexed continuations separately. The copied
profile had zero exact index matches for the three sources or their
nine matching copies. An exact index entry can corroborate a physical
copy, while selecting an incomplete source's continuation still requires
evidence tying that copy to the source.

The counts-only audit also checks whether every distinct competing
continuation independently supplies the same framed prefix-one metadata
reference or the same closed HTML, where the original prefix lacks that
field. The nine matching copies supplied zero new unanimous metadata
references and zero new unanimous HTML bodies in the copied profile.

### Time-corroborated slot bodies behind repeated message-header references

A read-only check of 16 preview headers found that none of their four
primary offsets named a decoded body. Their repeated alternate fields
identified 15 complete physical targets, 14 with unique closed HTML.
Seven `0x0290` slots independently agreed with the header preview and
the display, sent and received clocks. Mail export can recover those
bodies when the repeated pointer resolves unambiguously, the alternate
record has no conflicting message-ID evidence, and the complete body
starts with the normalized preview. SQLite records the source as
`timed_referenced_slot` and retains the body slot offset.

A blob fallback accepts the repeated alternate reference only when its
rich body target is unique and has closed HTML, a sole Internet
Message-ID matching the header, and an exact normalized preview prefix.
The importer also requires one complete physical target for the body
record ID across slots and blobs. A copied-profile check found one
additional candidate that passed all these checks.

### Structurally verified compact batches in the C# viewer

A read-only check of the published archive found 59 physical batch
containers with 989 framed members. Fifty-six containers had been
shown as canonical messages with unavailable bodies. A copied-profile
check confirmed multiple compact entries within each of those 56
containers, without an HTML body, RTF marker, external body path, or
Internet Message-ID in the enclosing payload.

The C# archive keeps these records in
`hxstore_structural_compact_mail_batches` and lists them on the recovered
physical records page. The structural rule requires a complete record,
an anchored first member, distinct header and body references, and one
root and folder across members. The enclosing record must lack its own
message identity and body evidence. The individual member records and
their observed links remain queryable. This classification does not
resolve individual member bodies or sync identities.

Compact member body export requires unique complete physical header
and body copies, a repeated alternate body ID in the typed header, an
exact primary Internet Message-ID in both payloads, and agreement on
the compact entry's display clock. A broad copied-profile comparison
found 950 matches by persisted inventory offsets. The production
exporter revalidated 577 with its stricter unique-copy and raw-ID
checks, including 372 blob bodies and 205 slot bodies. The archive
retains sanitized HTML and both physical source offsets in
`hxstore_compact_member_bodies`. The enclosing batch's folder is not
used for placement. These witnesses do not create additional
canonical rows or supply category assignments.

The missing compact bodies primarily used the separately verified rich
mail blob self-ID layout. The repeated-reference export now accepts that
layout when it repeats the expected body ID and passes the same primary
Message-ID and display-clock checks. A copied-profile replay exported
949 member bodies, comprising 744 blobs and 205 slots. The original
primary-pointer export still requires its existing ID layout.

The compact-batch viewer links a member to a canonical message only
when its exact body offset and Internet Message-ID agree with one cached
message. For members without that link, the archive compares sync
headers by exact Internet Message-ID and display time. If several
items match, one must independently agree with the decoded member's
sanitized body through an existing retained body. A unique item without
a retained body can use the recovered member body. A retained
disagreement precludes that fallback. This preserves separate accounts
and does not infer a category assignment from any body match.

### Folder bridges from verified compact members

A batch's local folder can be corroborated independently through members
whose exact physical body and Message-ID link to canonical messages
with observed immutable item and folder IDs. The archive requires at
least two distinct agreeing items, a typed local folder, an observed
remote folder, and no conflicting root or folder bridge. A live-archive
preflight found four qualifying folders with 842 supporting items.
A fifth folder with one item remains unverified. The verified bridges
are stored in `hxstore_compact_member_folder_bridges`.

Sixteen category-candidate reference frames pointed into those four
local folders. The bridges identify folder context for those frames.
They do not identify which messages have a category.

The live archive's `hxstore_category_candidate_folder_context` view
resolves candidate source frames through verified folder bridges. A
read-only check found 28 frames on seven sources referencing two
bridged folders. The nearest verified folder frame was 3,218 decoded
bytes from a category pair on the same source. A copied-profile scan
revalidated all seven category-pair sources and found neither a
root-scoped reference to a compact member header or body nor the
literal immutable item IDs of cached messages in those folders.
This evidence supports folder context for the source records only.

### Comparing category-bearing records across captures

`hxdecode category-pair-delta BEFORE/HxStore.hxd AFTER/HxStore.hxd`
reports aggregate additions, removals and unchanged observations.
It uses the union of available local OMC category IDs for both scans
and excludes known catalog-entry pairs. An observation is keyed by
the decoded local record ID and category ID, so moving a payload or
storing another physical copy does not count as a new observation.

The same copied profile compared against itself reported six catalog
IDs and seven unchanged non-catalog observations, with no changes.
The synthetic fixture covers relocation, duplicate copies, addition
and removal. A changed pair on its own still does not establish
message ownership. Controlled captures need an independently known
item and observed category action before making that inference.

`hxdecode audit --category-mailbox-context` counts initialization GUID
witnesses on category-pair records and distinguishes literal matches
from validated mailbox framing. In a copied profile, successful
initializations associated one mailbox GUID with two distinct
observed account IDs. Of 50 pair-bearing sources, 26 contained that
GUID literally and zero contained it in the validated category-pair
mailbox frame. No initialization GUID had a unique owner in this
snapshot. The diagnostic preserves the ambiguity while the account
resolver continues requiring a single owner.

### Bounded compact members in a clipped source slot

A copied `0x108f1` batch slot ends at a truncated LZ4 offset with one
compressed byte remaining and 17 missing decoded bytes. Its available
prefix contains 18 compact members with complete repeated clocks,
root, folder, header and body fields. Each header reference resolves
to a complete typed message header and each body reference has a
complete physical target. The repeated-reference verifier recovered
12 blob bodies and six slot bodies from those targets.

The archive inventories the bounded member entries while preserving
the enclosing slot's length mismatch. It treats the clipped source
as a batch only when every emitted member has a complete typed header
and a complete body target, in addition to the ordinary batch guards.

### Compact members with multiple physical copies

The repeated-reference export may examine multiple complete header and
body copies under the same record IDs. Every indexed physical copy in
the candidate set must be readable. A pair qualifies only under the
same repeated pointer, exact Message-ID, and display clock checks as
a unique copy. The decoder emits a representative physical pair only
if all qualifying pairs agree on the Message-ID and closed HTML.
Conflicting qualifying HTML remains unresolved. The older primary
pointer path still requires its original unique-copy evidence.

A copied-profile check across 67 members without a previously verified
body recovered 48 additional bodies: 46 blobs and two slots.

### Compact member identity corroborated by a sync header

A complete header and body with an exact repeated body reference and
matching display clocks can both contain several Message-ID candidates.
When neither copy identifies its primary ID independently, the decoder
intersects their candidate sets and requires exactly one shared ID with a
sync header at that exact display time. It preserves the evidence as
`shared_id_sync_display` on the recovered body. Competing matches, clock
disagreements and incomplete physical candidate sets remain unresolved.
The sync identity identifies a message ID, while account-item and folder
links still require the archive's separate matching checks.

A read-only replay over 20 previously unmatched members recovered 13
bodies with this identity rule. Five other members had complete physical
pairs without a bracketed clock matching the compact entry. The remaining
two lacked a complete pair under the physical-copy checks.

A subsequent read-only scan found no bracketed display clock in either
record of those five pairs. Each had one unique complete typed header and
body, a repeated body pointer, matching independently decoded primary
Message-IDs, and closed HTML. A sync header corroborated that primary ID
at the compact entry's exact display time, with no competing shared ID at
that time. The decoder recovered all five with `physical_id_sync_display`
provenance. This path requires a unique physical pair and does not emit
evidence for the older primary-pointer alias path.

The two remaining bodies both have a complete header. One has a
truncated slot with closed HTML, a corroborated repeated pointer, and
matching primary identity in both physical records and the sync header
at the compact display time. This is a bounded body candidate. The
other has a complete blob and a bad-offset slot with the same local
record ID. The partial slot is not an exact prefix of the complete blob;
it provided no independently closed HTML with which to verify equivalence.

### Closed HTML in a truncated compact body slot

For the unique 0x02B0 body slot with a one-byte truncated LZ4 offset and a
17-byte decoded shortfall, the decoder may preserve the closed HTML
without repairing the physical record. It requires a complete typed
header, an exact repeated body pointer, agreeing primary Message-IDs
and display times in both records, and a unique shared identity at that
display time in sync headers. The copied-profile replay recovered one
body with `bounded_slot_sync_display` provenance. The inventory continues
to record the length mismatch. The conflicting bad-offset copy remains
outside this recovery path.

The complete blob in the remaining case independently matches the typed
header's repeated body pointer, primary Message-ID and exact compact
display time, and has a corroborating sync header. The index contains
one exact address, compressed length and self-ID match for that blob.
No verified index observation targets the bad-offset slot. The index
evidence distinguishes the complete target and leaves physical-copy
equivalence unverified.

The decoder now exports the complete blob as `indexed_blob_sync_display`
when the only competing slot stops at a bad offset and has no verified
index link, conflicting primary identity, or conflicting closed HTML.
The selected blob still requires an independently decoded primary ID in
both records, matching display clocks and a unique same-time sync
identity. The incomplete slot remains separate in the physical inventory.

### Direct Message-ID check for category-pair sources

A copied-profile scan found 81 non-catalog category-ID pair observations
across 51 complete slot and blob sources. The UTF-16LE Message-ID candidate
decoder found zero Internet Message-ID candidates in those sources and
zero matches to observed sync Message-IDs. The live sync field audit also
showed zero mail-category fields across 2,051 mail requests, 3,538 mail
responses and 212 mail-action documents. These counts leave the binary
relationship between the category references and mail items unverified.

The framed-reference check was also expanded beyond the compact batches
to include canonical local mail records and their body source IDs. A
copied-profile check of 51 non-catalog category-bearing sources found no
repeated root-scoped reference frame matching any of 4,859 distinct
root-and-mail-record pairs from the archive. This tests the known
repeated-root frame layout. Other pointer encodings remain unverified.

### Remaining typed header peer check

The bad-offset 0x10013 slot has one readable complete same-ID peer in the
copied profile. Both expose a typed 0x00BF message-header envelope and
the same account root. The decoded source is not an exact prefix of its
peer, and the pair yielded no shared Internet Message-ID candidate.
The peer has no closed HTML. The common envelope and local ID identify a
comparison candidate, while its message identity remains unverified.

### Complete targets without closed mail bodies

The archive contained 18 effective preview-only messages. Seventeen
had a populated `body_source_record_id` resolving to one complete
physical record each. All 17 records were readable in the copied profile, and five
contained the canonical Message-ID. None contained uniquely closed HTML.
The remaining message had no body-record reference. A complete target
can therefore support physical inventory coverage while leaving the mail
body incomplete.

A subsequent copied-store replay inspected 18 referenced preview targets.
Each contained the archived excerpt as an exact normalized string. None
contained a longer matching string, recognizable paragraph or document
HTML, or an RTF marker. One compact 0x104FD target exposed the subject
as the same fallback string. The decoder now applies the existing compact
subject-field guard to 0x104FD, leaving that message's body unavailable
while preserving its subject.


The later archive had 19 effective preview-only messages. In all 18
cases with a complete physical record under the body-source ID, that
record was the message's own physical source. The body index records
the preview's originating record under `body_source_record_id`, so this
field does not establish a separate body target. Six of the 19 had a known primary Message-ID. None of those IDs matched
another canonical message with complete HTML.

Eight of the 19 previews had a decoded body pointer distinct from the
message's local record ID. None resolved to a separate complete physical
record in that archive snapshot.

### Repeated body pointers on preview-only mail

A later replay checked 18 readable preview sources and found eight
typed repeated body pointers distinct from the primary pointer. Two
resolve to complete 0x0290 slots with closed HTML, the same display
time and an exact normalized preview prefix. Neither pair independently
selects a primary Message-ID or provides matching send and receive
clocks. Both share multiple Message-ID candidates. Exact display-time
sync corroboration selected one shared identity for one pair in the
first capture and for both pairs in the following capture. This evidence
supports a separate corroborated recovery path. The current timed-slot
rule continues requiring independent send and receive clocks.

In the latter capture neither resolved Message-ID/display-time pair
identified a single sync item. The corroboration is for message
identity and body content; it does not establish account-item ownership.

The decoder now emits `sync_display_referenced_slot` for a complete
0x0290 body reached through a typed repeated pointer when the source
and target display times agree, the closed HTML starts with the known
preview, and exactly one shared Message-ID has same-time sync evidence.
An independently decoded primary ID or clock may veto a conflicting
match. A copied-profile replay recovered two bodies. The emitted body
source retains its physical slot offset, and the sync corroboration
does not populate or change the original item's ownership fields.

The decoder exports the selected Message-ID as `body_sync_message_id`
separately from the message's locally decoded primary ID. The C# archive
can use this evidence for item placement only when an independently
corroborated typed mailbox root limits the account, the exact display
time and expected sender checks agree, and a folder bridge supported by
multiple items confirms the candidate's folder. It rejects duplicate
claims to the same item. Replaying the placement rules on a temporary
copy of the archive resolved both recovered bodies to distinct items
under the single corroborated account.

Both recovered items need folder bridges derived from verified compact
members. The C# importer resolves those bridges before evaluating
body-derived item placement, then rebuilds canonical aliases for any
new links. Withholding the compact bridges in a temporary archive
produced zero placements; restoring them produced two.

### Reply-To evidence in the current archive export

The sync export preserves the observed redacted Reply-To count. Exact
account-scoped token mappings established on at least two independent
items can supply Reply-To addresses. Complete typed To, Cc, or Bcc
address sets can corroborate tokens for their own role even when
another role is incomplete. Ambiguous mappings and overlap with a
visible Reply-To address leave the placeholder unresolved. The export
emits recovered addresses and counts while keeping diagnostic tokens
internal to the decoder.

A current read-only Reply-To audit found no visible history for 27
redacted sync items. Those items represent 26 distinct Internet
Message-IDs. Five IDs occurred across 15 decoded physical sources,
and none of those sources carried a literal Reply-To header or element
in ASCII or UTF-16LE. No other observed sync item with the same
Message-ID and display time supplied a visible Reply-To address.

A retained-header preflight found three previously unclassified
attachments whose full payloads were valid multiline UTF-8 text.
The archive can now preserve a generic plain-text media type for these
files. Original filenames are still unavailable. In the same snapshot,
all seven verified names shared the extension of their retained storage
paths, but none matched the storage basename. All 235 unclassified
compound-document payloads had an `.xlsx` storage suffix. This suffix
is recorded in the path and is insufficient to verify the payload's
specific subtype or original name.

### Protected Office packages among retained attachments

A read-only audit found 240 retained compound bodies with both protected
Office stream names among the root directory's stream entries. The
classifier follows the bounded directory chain and reads directory
metadata only. The archive exports the verified container kind and
preserves the original file bytes and unresolved inner subtype.
[Compound-file directory entry](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/60fe8611-66c3-496b-b70d-a504c94c9ace)
[Office compound stream name](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-offcrypto/fdfee56f-5ce1-46bd-ab2f-f62d5b4768fb)

A separate same-size, exact-byte comparison found no retained attachment
whose filename was missing and whose payload matched a retained copy
with a verified filename.

### Unavailable retained header attachment bytes

The C# archive preflight found 239 header attachments without verified
downloadable bytes. Of those, 233 had a full redacted download response
and six had no observed download. Size and both local file timestamps
within one second of the response yielded 26 candidate path observations
across nine attachments. Nine candidate paths already belonged to cached
messages. Replaying the typed attachment witness check over all 26
attachment/path pairs found no exact ownership witness. These cases
remain unavailable in the archive.

### Redacted reply references in typed sync headers

The copied-profile audit found a typed `InReplyTo_Substrate` field in
message headers even when the separate message-data parent IDs were
empty. The decoder exports the latest explicit field's state and
observation time per account and item, keeping the diagnostic token
private. In one replay, 733 observed items had a redacted header
reference and none of those items supplied a visible message-data
parent ID. The observed state does not create a parent link.

All 5,834 populated ConversationIndex fields in another read-only
capture were opaque diagnostic tokens. Equality grouped 77 items into
18 account-scoped groups. The groups did not disagree on the available
conversation or thread IDs, but the tokens supplied no visible parent
structure. The viewer's verified relationship rules remain in force.

### Sender addresses with longer domain suffixes

A typed 0x10013 message header contained one standalone address in the
sender field sequence, two strings before the mail class. Its
nine-character domain suffix exceeded the decoder's former six-character
limit. Replaying the sender extractor across 2,040 cached slots with
the widened limit changed only this missing sender. The recovery uses
the typed header field; addresses in the linked body were not used.

### Space-padded titles following a repeated sender

A complete, recovered-tail `0x02B0` slot contains two copies of the title,
each terminated by three UTF-16LE spaces and a null code unit. The string
extractor strips the spaces, so the earlier contiguous-byte check missed
the title. The decoder now verifies both padded copies in a contiguous
envelope that includes the repeated sender pair, the second `IPM.Note`
class, the independently identified Internet Message-ID, and the preview.
The leading network ID must also match and occur exactly once.

In a read-only archive replay, one of two missing canonical subjects
matched the padded envelope in a complete slot. The other source slot
had a decoded-length mismatch and remains outside the inline slot
subject recovery gate.

### Complete subject fields inside a bounded slot prefix

One inline `0x02B0` slot stops at a truncated match offset with one
compressed byte remaining and a 17-byte decoded deficit. The compressed
data reaches the slot boundary. The decoded prefix contains a closed HTML
body and two identical, null-terminated subject fields following the
second `IPM.Note` class and corroborated Internet Message-ID. Its local
sent and received times match the sync metadata, and its leading network ID
matches the sync observation.

The exporter can emit subject evidence for this bounded layout. The
archive still joins on the Internet Message-ID, network ID, folder pointer
and both clocks before applying it. The physical record remains a length
mismatch because the missing bytes were never decoded.

### Account scope of category candidates after folder bridging

A read-only audit of the published archive found 100 category ID pairs
across 64 physical sources. Six pairs belonged to one catalog source.
The other 94 pairs represented three distinct category IDs across 63
complete sources. All 94 matched category IDs in both the local OMC
catalog and the sync catalog when compared without account scope.

Of the 63 non-catalog sources, 21 had one corroborated folder, 12 had
three corroborated folders within one account, and 30 had no corroborated
folder. For the 45 pairs on sources with corroborated folder accounts,
every category ID matched a catalog entry from a different account and
zero matched an entry from the corroborated folder account. This
comparison uses exact decoded IDs and confirmed sync-folder bridges.
Multiple folders within an account do not establish which folder owns
the category pair.

No non-catalog source matched a canonical or noncanonical mail source
offset, a canonical slot or blob body offset, a metadata reference to a
canonical local record ID, or a mixed-chain child with a canonical local
record ID. Three catalog references shared a typed root with zero
canonical messages and zero verified folder bridges. Sync category
field coverage found zero category fields in 5,635 mail and 212 mail-action
documents. The calendar control had category fields in 175 of 650
documents and 1,102 persisted category links.

The cross-account difference makes a catalog ID alone insufficient to
assign these pairs to messages. A message-level link requires independent
mail ownership and category evidence for the same account.

### Generic sync content and nested category property names

The sync audit uses the capture operation to classify generic top-level
`Content` for recognized mail, mail-action and calendar operations.
Explicit item types within the payload can override that context. The
audit also recognizes an exact category property name carried in a
`Name` child of a property descriptor. Arbitrary message text and
`Name` children on unrelated elements are excluded.

A before-and-after audit of the same copied profile parsed 18,756
captures. Both versions found zero category fields across 5,641 mail
and 212 mail-action documents, including zero named category properties.
The calendar control recorded 175 category-bearing documents out of
650. The new parser paths are covered by fixtures. This snapshot
contains no newly verified mail category assignments.

### Root-scoped 0x102F0 references in the native archive

The decoder exports repeated root and target IDs from complete
`0x102F0` slots and from readable prefixes. The native archive exposes
the references in `hxstore_102f0_reference_coverage` when the root also
has a verified folder bridge. The recorded decode status distinguishes
complete slots from bounded prefixes.

`explorer_102f0_message_references` requires a unique complete physical
target, a typed message header, and an unambiguous canonical message
with closed HTML and a sync identity in the corroborated account.
`explorer_partial_102f0_message_references` queries the same verified
relationships from incomplete sources. None of these joins interprets a
reference as a category assignment.

A copied-profile replay found 87 complete references with bridged roots
and one partial reference with a bridged root. The complete references
supplied 27 corroborated canonical message links. The partial reference
had no decoded physical target in that snapshot.

Four category-pair observations in two `0x102F0` slots overlap the
native reference coverage. Both slots identify the same unique complete
physical target. Its typed header is `0x004D` (folder), it has no canonical
mail record under that local ID, and it does not match a catalog-reference
target. The category ID has no catalog match in the root's bridged account
and matches a catalog in another account for all four observations.
The folder target does not supply message category ownership.

The native reference view exposes the physical source kind, offset and
object type only for a unique complete target. The observed distribution
was 39 unique message-header targets, two unique folder targets, three
references with multiple complete targets, and 48 with no complete target.
The canonical message view continues to require a unique message-header
target and the independently corroborated account.

The three references with multiple complete targets all name one local
folder ID. The copied profile replayed all 39 targets, comprising six
slots and 33 blobs. Every target decoded as a folder with the same
account root as the references. All 39 payloads were byte-distinct.
No target was a cached mail source, and the folder had no verified
sync-folder bridge or prefix-one alias.

The archive now exposes an agreed physical object type when every
complete target has the same known type. It still exposes a unique
source address only for a single complete target. A null or conflicting
type on any complete target suppresses the agreed type. This preserves
the folder classification without selecting one physical revision.

### Indexed and paired targets for absent 0x102F0 references

A copied-profile replay checked 43 distinct IDs from 48 references
without complete direct targets. None appeared as a target record ID in
ordinary Cola nodes, admissible level-zero tails, or the fixed-stride
prefix-one index entries. The same IDs had no physical inventory
record, root-scoped typed folder, folder alias, compact header/body
reference, or canonical mail pointer.

Two IDs appeared as the tag 213 field of independent decoded
`0x011A/0x00D7` folder sections under the same root. Each had one
unambiguous tag 212 counterpart with a unique complete physical blob.
Both sections named a typed folder and both blobs contained closed HTML.
Neither blob passed the prefix-five meeting identity decoder. The native
archive exposes these indirect physical relationships in
`hxstore_102f0_folder_section_targets`. The view excludes conflicting
section pairs and physical targets with multiple complete copies.

A second replay identified the paired blobs as prefix two and prefix
four. Each has one Internet Message-ID and two decoded clocks that
match exactly one header-only sync item in the reference root's
observed account. Both blobs independently corroborate the section's
local folder. Neither source slot nor paired blob carries a category
pair. These are candidates for a separately scoped body recovery path
that can retain the existing sync item and folder identities.
