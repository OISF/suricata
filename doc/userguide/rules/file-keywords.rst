.. _File Rule Keywords:

File Keywords
=============

Suricata comes with several rule keywords to match on various file
properties. They depend on properly configured
:doc:`../file-extraction/file-extraction`.

file.data
---------

The ``file.data`` sticky buffer matches on contents of files that are
seen in flows that Suricata evaluates. The various payload keywords can
be used (e.g. ``startswith``, ``nocase`` and ``bsize``) with ``file.data``.

.. container:: example-rule

  alert smtp any any -> any any (msg:"smtp app layer file.data example"; \
  file.data; content:"example file content"; sid:1; rev:1;)

.. container:: example-rule

  alert http any any -> any any (msg:"http app layer file.data example"; \
  file.data; content:"example file content"; sid:2; rev:1;)

.. container:: example-rule

  alert http2 any any -> any any (msg:"http2 app layer file.data example"; \
  file.data; content:"example file content"; sid:3; rev:1;)

.. container:: example-rule

  alert nfs any any -> any any (msg:"nfs app layer file.data example"; \
  file.data; content:" "; sid:5; rev:1;)

.. container:: example-rule

  alert ftp-data any any -> any any (msg:"ftp app layer file.data example"; \
  file.data; content:"example file content"; sid:6; rev:1;)

.. container:: example-rule

  alert tcp any any -> any any (msg:"tcp file.data example"; \
  file.data; content:"example file content"; sid:4; rev:1;)

**Note** file_data is the legacy notation but can still be used.


file.name
---------

``file.name`` is a sticky buffer that is used to look at filenames
that are seen in flows that Suricata evaluates. The various payload
keywords can be used (e.g. ``startswith``, ``nocase`` and ``bsize``)
with ``file.name``.

Example::

  file.name; content:"examplefilename";

``file.name`` supports multiple buffer matching, see :doc:`multi-buffer-matching`.

**Note** ``filename`` can still be used. A notable difference between
``file.name`` and ``filename`` is that ``filename`` assumes ``nocase``
by default. In the example below the two signatures are considered
the same.

Example::

  filename:"examplefilename";

  file.name; content:"examplefilename"; nocase;

fileext
--------

``fileext`` is used to look at individual file extensions that are
seen in flows that Suricata evaluates.

Example::

  fileext:"pdf";

**Note:** ``fileext`` does not allow partial matches. For example, if
a PDF file (.pdf) is seen by a Suricata signature with
fileext:"pd"; the signature will not produce an alert.

**Note:** ``fileext`` assumes ``nocase`` by default. This means
that a file with the extension .PDF will be seen the same as if
the file had an extension of .pdf.

**Note:** ``fileext`` and ``file.name`` can both be used to match on
file extensions. In the example below the two signatures are
considered the same.

Example::

  fileext:"pdf";

  file.name; content:".pdf"; nocase; endswith;

**Note**: While ``fileeext`` and ``file.name`` can both be used
to match on file extensions, ``file.name`` allows for partial
matching on file extensions. The following would match on a file
with the extension of .pd as well as .pdf.

Example::

  file.name; content:".pd";

file.magic
----------

Matches on the information libmagic returns about a file.

Example::

  file.magic; content:"executable for MS Windows";

**Note** ``filemagic`` can still be used. The only difference between
``file.magic`` and ``file.magic`` is that ``filemagic`` assumes ``nocase``
by default. In the example below the two signatures are considered
the same.

Example::

  filemagic:"executable for MS Windows";

  file.magic; content:"executable for MS Windows"; nocase;

Note: Suricata currently uses its underlying operating systems
version/implementation of libmagic. Different versions and
implementations of libmagic do not return the same information.
Additionally there are varying Suricata performance impacts
based on the version and implementation of libmagic.
Additional information about Suricata and libmagic can be found
here: https://redmine.openinfosecfoundation.org/issues/437

``file.magic`` supports multiple buffer matching, see :doc:`multi-buffer-matching`.

filestore
---------

Stores files to disk if the signature matched.

Syntax::

  filestore:<direction>,<scope>;

direction can be:

* request/to_server: store a file in the request / to_server direction
* response/to_client: store a file in the response / to_client direction
* both: store both directions

scope can be:

* file: only store the matching file (for filename,fileext,filemagic matches)
* tx: store all files from the matching HTTP transaction
* ssn/flow: store all files from the TCP session/flow.

If direction and scope are omitted, the direction will be the same as
the rule and the scope will be per file.

filemd5
-------

Match file :ref:`MD5 <md5>` against list of MD5 checksums.

Syntax::

  filemd5:[!]filename;

The filename is expanded to include the rule dir. In the default case
it will become /etc/suricata/rules/filename. Use the exclamation mark
to get a negated match. This allows for white listing.

Examples::

  filemd5:md5-blacklist;
  filemd5:!md5-whitelist;

*File format*

The file format is simple. It's a text file with a single md5 per
line, at the start of the line, in hex notation. If there is extra
info on the line it is ignored.

Output from md5sum is fine::

  2f8d0355f0032c3e6311c6408d7c2dc2  util-path.c
  b9cf5cf347a70e02fde975fc4e117760  util-pidfile.c
  02aaa6c3f4dbae65f5889eeb8f2bbb8d  util-pool.c
  dd5fc1ee7f2f96b5f12d1a854007a818  util-print.c

Just MD5's are good as well::

  2f8d0355f0032c3e6311c6408d7c2dc2
  b9cf5cf347a70e02fde975fc4e117760
  02aaa6c3f4dbae65f5889eeb8f2bbb8d
  dd5fc1ee7f2f96b5f12d1a854007a818

*Memory requirements*

Each MD5 uses 16 bytes of memory. 20 Million MD5's use about 310 MiB of memory.

See also: https://blog.inliniac.net/2012/06/09/suricata-md5-blacklisting/

filesha1
--------

Match file SHA1 against list of SHA1 checksums.

Syntax::

  filesha1:[!]filename;

The filename is expanded to include the rule dir. In the default case
it will become /etc/suricata/rules/filename. Use the exclamation mark
to get a negated match. This allows for white listing.

Examples::

  filesha1:sha1-blacklist;
  filesha1:!sha1-whitelist;

*File format*

Same as md5 file format.

filesha256
----------

Match file SHA256 against list of SHA256 checksums.

Syntax::

  filesha256:[!]filename;

The filename is expanded to include the rule dir. In the default case
it will become /etc/suricata/rules/filename. Use the exclamation mark
to get a negated match. This allows for white listing.

Examples::

  filesha256:sha256-blacklist;
  filesha256:!sha256-whitelist;

*File format*

Same as md5 file format.

filesize
--------

Match on the size of the file as it is being transferred.

filesize uses an :ref:`unsigned 64-bit integer <rules-integer-keywords>`.

Syntax::

  filesize:<value>;

Possible units are KB, MB and GB, without any unit the default is bytes.

Examples::

  filesize:100; # exactly 100 bytes
  filesize:100<>200; # greater than 100 and smaller than 200
  filesize:>100MB; # greater than 100 megabytes
  filesize:<100MB; # smaller than 100 megabytes

**Note**: For files that are not completely tracked because of packet
loss or stream.reassembly.depth being reached on the "greater than" is
checked. This is because Suricata can know a file is bigger than a
value (it has seen some of it already), but it can't know if the final
size would have been within a range, an exact value or smaller than a
value.

exec.windows
------------

The ``exec.windows`` keyword is used for detecting Windows Portable Executable (PE) files
in network traffic. PE files are the standard executable format for Windows operating
systems and include .exe, .dll, .sys and other executable file types.

**Structure of Windows PE Files**

A valid Windows PE file consists of:

1. The DOS header, starting with the "MZ" signature (0x4D 0x5A)
2. The DOS stub, a legacy DOS program
3. The PE header, starting with the "PE\\0\\0" signature (0x50 0x45 0x00 0x00)
4. The COFF header: machine type, number of sections and other metadata
5. The optional header: entry point, subsystem, data directories and more
6. The section headers, one per section (.text, .data, .rsrc, etc.)
7. The sections: the code and data

**Syntax**::

  exec.windows;
  exec.windows: [arch <arch>][, size <uint32>][, sections <uint16>]...;

**Options**:

* ``arch``: CPU architecture filter - ``x86``, ``x86_64``, ``arm``, ``arm64``
  (optional, matches any if omitted). ``arm`` matches both the ARM (0x01c0) and
  ARMNT (0x01c4, Windows on ARM32) machine types
* ``size``: Match SizeOfImage field (total mapped bytes) - uint32 with comparison operators
* ``sections``: Match NumberOfSections field (section count) - uint16 with comparison operators
* ``entry_point``: Match AddressOfEntryPoint RVA - uint32 with comparison operators
* ``subsystem``: Match PE subsystem type - uint16 value (2=GUI, 3=Console, 1=Native, etc.)
* ``characteristics``: Match COFF characteristics field - uint16 with comparison
  operators and bitmask tests (e.g., ``&0x2000=0x2000`` for the DLL flag)
* ``dll_characteristics``: Match DLL characteristics field - uint16 with
  comparison operators and bitmask tests (e.g., ``&0x0040=0`` for DYNAMIC_BASE
  not set)
* ``pe_type``: Match PE type - ``pe32`` (32-bit) or ``pe32+``/``pe64`` (64-bit)
* ``timestamp``: Match COFF TimeDateStamp field (Unix epoch seconds) - uint32
  with comparison operators
* ``checksum``: Match optional header Checksum field - uint32 with comparison operators
* ``size_of_headers``: Match SizeOfHeaders field (combined header size) - uint32
  with comparison operators
* ``num_imports``: Match number of imported DLLs - uint16 with comparison
  operators. Does not match when the import table is outside the data Suricata
  inspects from the start of the file
* ``num_exports``: Match number of exported functions - uint32 with comparison
  operators. Does not match when the export directory is outside the data
  Suricata inspects from the start of the file
* ``section_name``: Match if any section has the given name (case-insensitive,
  e.g., ``.text``, ``.UPX0``)
* ``export_name``: Match the internal DLL name from the export directory (case-insensitive)
* ``section_wx``: Flag - match if any section has both WRITE and EXECUTE
  permissions (no value needed)
* ``signature``: Flag - match if the PE is Authenticode-signed (has a non-empty
  Certificate Table). Presence only; the signature is not cryptographically
  verified (no value needed)
* ``cert_thumbprint``: Match the SHA-1 thumbprint of an embedded signing
  certificate - exact match, separator-insensitive (e.g. ``29D492AD...`` or
  ``29:D4:92:AD:...``)
* ``cert_serial``: Match the serial number of an embedded signing certificate -
  exact match, separator-insensitive. A ``0x`` prefix and leading ``00`` bytes
  are ignored, so a serial copied from a TLS log (which keeps the DER sign byte)
  matches
* ``cert_subject``: Match the subject of an embedded signing certificate -
  case-insensitive substring
* ``cert_issuer``: Match the issuer of an embedded signing certificate -
  case-insensitive substring
* ``file_version``: Match the FileVersion from the VERSIONINFO resource - dotted
  ``major.minor.build.revision`` with comparison operators and ranges (e.g.
  ``>6.1.0.0``, ``6.0.0.0-11.0.0.0``). A range excludes both ends. Only matches
  files that carry a version resource
* ``version_info``: Match a VERSIONINFO StringFileInfo string (``CompanyName``,
  ``ProductName``, ``OriginalFilename``, ``FileVersion``, etc.). Each entry is
  matched as ``Key: Value``, so the value can match a key, a value, or both. The
  value is a case-insensitive substring, or a regex when written
  ``/pattern/flags`` (flags ``i``/``s``/``m``/``x``)
* DLL names can be specified directly to match imported DLLs from the PE Import
  Directory Table - case-insensitive exact match, AND logic. Multiple DLLs can
  be comma-separated: ``ws2_32.dll, wininet.dll``. Does not match when the
  import table is outside the data Suricata inspects from the start of the file

All numeric options support comparison operators (``<``, ``>``), range notation
(e.g., ``1000<>5000`` or ``1000-5000``) and bitmask tests written ``&mask=value``
(match when ``field & mask == value``) or ``&mask!=value``. Use a bitmask test,
not ``<`` or ``>``, to check a single flag in ``characteristics`` or
``dll_characteristics``.

.. note::

   The ``cert_*`` filters match the identity of a certificate *carried* by the
   file; they do not verify the signature, so a matched thumbprint or serial only
   tells you which certificate the file claims. This is the mechanism for tracking
   files signed with a known-revoked or stolen code-signing certificate. The
   Certificate Table and the ``.rsrc`` resource both typically sit near the end of
   a PE, so ``cert_*``, ``file_version`` and ``version_info`` only match once the
   buffer that starts at offset 0 reaches that data; the bare ``signature`` flag
   reads the header only and works on a partial capture.

.. note::

   A ``version_info`` filter matches if *any* StringFileInfo entry matches.
   Multiple ``version_info`` options are ANDed (each must match some entry, possibly
   a different one), while a single regex with alternation gives OR
   (``exec.windows: version_info "/(CompanyA|CompanyB)/i";``). A regex is matched per entry, so it
   cannot require two different fields at once (the ``regex`` crate has no
   lookaround/backreferences); use two ``version_info`` options for that. For full
   PCRE, use the ``pcre`` keyword on ``file.data``.

.. note::

   ``cert_*``, ``file_version`` and ``version_info`` read data near the end of
   the file, so the buffer that starts at offset 0 must reach it.
   ``num_imports``, ``num_exports``, ``export_name`` and DLL names read tables
   that a large PE can keep far from its start. While an ``exec.windows`` rule
   is loaded, Suricata keeps the start of the file until those tables are
   parsed, up to the end of the last section and at most 1 MiB, but only within
   the limits below. With the default settings,
   these options do not match when their data lies past the limits, and no
   error is logged. Raise each setting to at least the size of
   the largest PE you want to inspect (each adds memory per concurrent file, so
   size them to your environment):

   * ``app-layer.protocols.http.libhtp.default-config.response-body-limit``
     (default 100 KiB): caps how much of the HTTP body is reassembled.
   * ``app-layer.protocols.http.libhtp.default-config.response-body-minimal-inspect-size``
     (default 40 KiB): defers inspection until this many bytes are buffered, so
     the file is inspected in one pass from offset 0 instead of a sliding window.
   * ``stream.reassembly.depth``: caps TCP stream reassembly.

   For example, to inspect PEs up to 8 MB, set each of the three to ``8mb``. The
   ``signature`` presence flag needs none of this. (SMTP file transfers have the
   analogous ``content-inspect-min-size``/``content-inspect-window`` settings.)

The keyword is typically used in conjunction with ``file.data`` and content matches to
detect PE file characteristics.

A rule can also use ``exec.windows`` without ``file.data``. The file is then
inspected while it is still arriving: header fields are decided once the COFF
and optional headers have arrived, and options whose data has not arrived yet are
inspected again as more of the file comes in. Once the file is complete, or
the start of its buffer has been discarded, an option whose data was never
seen does not match.

**Unified Keyword Syntax**

The ``exec.windows`` keyword consolidates all PE metadata filtering into a single
comma-separated option list.
With no options, use the keyword alone (``exec.windows;``). With options, use
``key value`` pairs separated by commas.
Put a ``cert_subject``, ``cert_issuer`` or ``version_info`` value that
contains a comma in double quotes (``cert_subject "CN=Acme, O=Acme Corp"``).
Each option may
appear once, except ``version_info`` and DLL names; a repeated option is a rule error::

  exec.windows: arch x86_64, size >1000000, sections <8;

To match a PE that imports a specific DLL::

  exec.windows: ws2_32.dll;

To match a PE that imports multiple DLLs (all must be present)::

  exec.windows: ws2_32.dll, wininet.dll;

**Examples**

Detect any Windows PE file download::

  alert http any any -> any any (msg:"Windows PE file detected"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows; \
      sid:1; rev:1;)

Detect x86_64 PE files::

  alert http any any -> any any (msg:"x86_64 PE detected"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch x86_64; \
      sid:2; rev:1;)

Detect PE file with specific size constraints::

  alert http any any -> any any (msg:"Medium-sized PE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: size 100000<>500000; \
      sid:3; rev:1;)

Detect PE files with few sections (possibly packed)::

  alert http any any -> any any (msg:"Packed PE detected"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: sections <4; \
      sid:4; rev:1;)

Detect PE files with low entry point::

  alert http any any -> any any (msg:"Low entry point PE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: entry_point <4096; \
      sid:5; rev:1;)

Detect PE files with subsystem::

  alert http any any -> any any (msg:"Console PE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: subsystem 3; \
      sid:6; rev:1;)

Detect PE DLL files (DLL flag set in characteristics)::

  alert http any any -> any any (msg:"PE DLL download"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: characteristics &0x2000=0x2000; \
      sid:7; rev:1;)

Detect PE files without ASLR (DYNAMIC_BASE flag not set)::

  alert http any any -> any any (msg:"PE without ASLR"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: dll_characteristics &0x0040=0; \
      sid:8; rev:1;)

Detect PE files that import WS2_32.dll (Winsock networking)::

  alert http any any -> any any (msg:"PE imports Winsock"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: ws2_32.dll; \
      sid:10; rev:1;)

Detect PE files that import WININET.dll (HTTP/FTP client)::

  alert http any any -> any any (msg:"PE imports WinINet"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: wininet.dll; \
      sid:11; rev:1;)

Combined metadata example (all constraints in one keyword)::

  alert http any any -> any any (msg:"Packed x64 PE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch x86_64, size >100000, sections <4, entry_point <4096; \
      sid:9; rev:1;)

Detect 64-bit PE files only::

  alert http any any -> any any (msg:"64-bit PE detected"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: pe_type pe32+; \
      sid:12; rev:1;)

Detect PE with zero checksum (not integrity-verified)::

  alert http any any -> any any (msg:"PE with zero checksum"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: checksum 0; \
      sid:13; rev:1;)

Detect PE with writable+executable section (code injection indicator)::

  alert http any any -> any any (msg:"PE with W+X section"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: section_wx; \
      sid:14; rev:1;)

Detect PE with many imports (potentially complex or suspicious)::

  alert http any any -> any any (msg:"PE with many imports"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: num_imports >20; \
      sid:15; rev:1;)

Detect PE with a specific section name (packer indicator)::

  alert http any any -> any any (msg:"PE with UPX section"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: section_name .UPX0; \
      sid:16; rev:1;)

Detect PE with exports (likely a DLL)::

  alert http any any -> any any (msg:"PE with exports"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: num_exports >0; \
      sid:17; rev:1;)

Detect PE with a specific export DLL name (case-insensitive)::

  alert http any any -> any any (msg:"PE exports as mydll.dll"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: export_name mydll.dll; \
      sid:18; rev:1;)

Detect any Authenticode-signed PE (presence only)::

  alert http any any -> any any (msg:"Signed PE download"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: signature; \
      sid:19; rev:1;)

Track a file signed with a known-bad certificate (by thumbprint)::

  alert http any any -> any any (msg:"PE signed with revoked cert"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: cert_thumbprint 29D492AD11646EB10B9F0BC7CB816D4318C7F4D6; \
      sid:20; rev:1;)

Match a PE signed by a specific vendor (subject substring)::

  alert http any any -> any any (msg:"PE signed by Acme"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: cert_subject "Acme Corp"; \
      sid:21; rev:1;)

Detect a PE whose FileVersion is below a patched build::

  alert http any any -> any any (msg:"Outdated PE version"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: file_version <6.1.7601.17514; \
      sid:22; rev:1;)

Detect a PE claiming a specific vendor in its version info::

  alert http any any -> any any (msg:"PE version info vendor"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: version_info "CompanyName: Acme Software"; \
      sid:23; rev:1;)

Detect a screensaver original filename via regex (masquerading)::

  alert http any any -> any any (msg:"PE OriginalFilename .scr"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: version_info "/OriginalFilename: .*\.scr$/i"; \
      sid:24; rev:1;)

**Threat Hunting Examples**

Detect 64-bit native (kernel driver) executables::

  alert http any any -> any any (msg:"x86_64 native PE download"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch x86_64, characteristics &0x0002=0x0002, subsystem 1; \
      sid:100; rev:1;)

Detect x86 executables built without DEP/NX support (NX_COMPAT flag not set)::

  alert http any any -> any any (msg:"x86 PE without DEP/NX"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch x86, dll_characteristics &0x0100=0; \
      sid:101; rev:1;)

Detect large DLLs (possible backdoor or trojan library)::

  alert http any any -> any any (msg:"Abnormally large DLL download"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: characteristics &0x2000=0x2000, size >50000000; \
      sid:102; rev:1;)

Detect ARM64 executables in HTTP traffic::

  alert http any any -> any any (msg:"ARM64 executable in HTTP traffic"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch arm64; \
      sid:103; rev:1;)

Detect file with suspicious low entry point (code injection indicator)::

  alert http any any -> any any (msg:"PE with suspicious low entry point"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: entry_point <512; \
      sid:104; rev:1;)

Detect all x86_64 PE files with ASLR disabled (DYNAMIC_BASE flag not set)::

  alert http any any -> any any (msg:"x86_64 PE without ASLR/DYNAMIC_BASE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: arch x86_64, dll_characteristics &0x0040=0; \
      sid:105; rev:1;)

Detect PE with writable+executable section and networking imports (likely malware)::

  alert http any any -> any any (msg:"W+X PE with Winsock"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: section_wx, ws2_32.dll; \
      sid:106; rev:1;)

Detect PE files with old timestamps (potentially backdated or anomalous)::

  alert http any any -> any any (msg:"PE with old timestamp"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: timestamp <1000000000; \
      sid:107; rev:1;)

Detect packed PE with UPX section name::

  alert http any any -> any any (msg:"UPX-packed PE"; \
      flow:established,to_client; \
      file.data; content:"MZ"; startswith; \
      exec.windows: section_name .UPX0; \
      sid:108; rev:1;)

**Validation Requirements**

A file counts as a PE when it starts with "MZ", is at least 64 bytes long, and
the little-endian offset at bytes 60-63 is no larger than 1 MiB and points to
"PE\\0\\0" inside the file.

**Understanding PE Metadata in Logs**

When a PE file is detected, the following metadata fields are logged to eve.json for analysis:

* ``type`` - Executable format type identifier (always ``"windows_pe"`` for this keyword)
* ``arch`` - The machine type/CPU architecture as a hex string (e.g., ``"0x014c"`` for x86)
* ``arch_name`` - Human-readable architecture name (e.g., ``"x86"``,
  ``"x86-64"``, ``"ARM"``, ``"ARMNT"``, ``"ARM64"``, or ``"unknown"``)
* ``subsystem`` - Human-readable application subsystem name (e.g.,
  ``"WINDOWS_GUI"``, ``"WINDOWS_CUI"``, ``"NATIVE"``)
* ``subsystem_id`` - Numeric subsystem value
* ``sections`` - Number of sections in the file
* ``characteristics`` and ``characteristics_names`` - COFF flags (EXECUTABLE_IMAGE, DLL, etc.)
* ``dll_characteristics`` - Raw DLL characteristics value
* ``security_features`` - Array of human-readable security feature names decoded
  from dll_characteristics (HIGH_ENTROPY_VA, DYNAMIC_BASE, NX_COMPAT, NO_SEH,
  GUARD_CF)
* ``entry_point`` - AddressOfEntryPoint RVA
* ``size_of_image`` - Total mapped size
* ``pe_offset`` - Location of PE signature in file (unusual values may
  indicate malformed or tampered files)
* ``pe_type`` - PE type: ``"PE32"`` (32-bit) or ``"PE32+"`` (64-bit)
* ``magic`` - Optional header magic value (267=PE32, 523=PE32+)
* ``timestamp`` - TimeDateStamp from the COFF header (Unix epoch seconds)
* ``checksum`` - Checksum from the optional header (0 when not set)
* ``size_of_headers`` - Combined size of DOS stub, PE header, and section headers
* ``num_imports`` - Number of imported DLLs (left out when the import table is
  outside the data Suricata inspects from the start of the file)
* ``num_exports`` - Number of exported functions (left out when the export
  directory is outside the data Suricata inspects from the start of the file)
* ``has_wx_section`` - Boolean: true if any section has both WRITE and EXECUTE permissions
* ``signed`` - Boolean: true if the Certificate Table entry of the data directory is set
* ``cert_subject``, ``cert_issuer``, ``cert_serial``, ``cert_thumbprint`` - The
  signing certificate, when the Certificate Table was parsed
* ``file_version`` - FileVersion from the VERSIONINFO resource
* ``version_info`` - Array of VERSIONINFO StringFileInfo name/value pairs
* ``export_name`` - Internal DLL name from the export directory table (when present)
* ``imports`` - Array of the imported DLL names (lowercase), each listed once, at most the
  first 256; the DLL name options and ``num_imports`` use every import
* ``sections_detail`` - Array of per-section details for at most the first 96 sections
  (name, virtual_size, virtual_address, raw_data_size, characteristics, wx flag)

Not every event carries every field. The fields marked [optional] in
:ref:`eve-format-executable`, such as ``imports``, ``export_name`` and
``sections_detail``, are left out when the file has no such data or it was not parsed.

``pe_offset`` is logged but is of little use in rules. Unusually large values
are rare and mostly help when analyzing polyglot files or suspected packing.

**Use Cases**

Use ``exec.windows`` to flag or block executable downloads, to find PEs with
traits common in malware (packer section names, W+X sections, networking
imports, known-bad signing certificates), to track executable transfers between
hosts, and to log PE metadata for later analysis.

**Performance Considerations**

* Use ``exec.windows`` with ``file.data`` buffer for optimal performance
* Combine with ``content:"MZ"; startswith;`` so the multi-pattern matcher (MPM)
  selects candidate files before PE validation runs
**Supported Protocols**

The ``exec.windows`` keyword can be used with any protocol that supports file extraction:

* HTTP and HTTP/2 (HTTPS only when the traffic is decrypted before Suricata sees it)
* SMTP
* FTP
* SMB
* NFS

---

**Related Keywords**

* ``file.data`` - The buffer containing file data to inspect
* ``file.name`` - Match on the filename
* ``file.magic`` - Match on libmagic file type information
* ``filesize`` - Match on file size
* ``filestore`` - Store matched files to disk
* ``fileext`` - Match on file extension
* ``entropy`` - Analyze entropy of buffered data (can be used with executable metadata)
