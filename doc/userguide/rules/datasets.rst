.. _datasets:

Datasets
========

Using the ``dataset`` and ``datarep`` keyword it is possible
to match on large amounts of data against any sticky buffer.

For example, to match against a DNS black list called ``dns-bl``::

    dns.query; dataset:isset,dns-bl;

These keywords are aware of transforms. So to look up a DNS query against
a MD5 black list::

    dns.query; to_md5; dataset:isset,dns-bl;

Global config (optional)
------------------------

Datasets can optionally be defined in the main config. Sets can also be
declared from the rule syntax.

Example of sets for tracking unique values::

    datasets:
      ua-seen:
        type: string
        state: ua-seen.lst
      dns-sha256-seen:
        type: sha256
        state: dns-sha256-seen.lst

Rules to go with the above:

.. container:: example-rule

    alert dns any any -> any any (msg:"dns list test"; dns.query; to_sha256; dataset:isset,dns-sha256-seen; sid:123; rev:1;)

.. container:: example-rule

    alert http any any -> any any (msg: "http user-agent test"; http.user_agent; dataset:set,ua-seen; sid:234; rev:1;)

It is also possible to optionally define global default memcap and hashsize.

Example::

    datasets:
      defaults:
        memcap: 100mb
        hashsize: 2048
      ua-seen:
        type: string
        load: ua-seen.lst

or define memcap and hashsize per dataset.

Example::

    datasets:
      ua-seen:
        type: string
        load: ua-seen.lst
        memcap: 10mb
        hashsize: 1024

.. note:: The `hashsize` should be close to the amount of entries in the dataset to avoid collisions. If it's set too low, this could result in rather long startup time.

.. _datasets_default_memcap:

.. note:: This note does not apply to ``cidr`` datasets, which are
   described below. A dataset with no memcap in the rule, its yaml entry or
   ``datasets.defaults.memcap`` uses a memcap of 32 MiB. A dataset with no
   memcap that loads a file with ``load`` or ``state`` loads the whole file,
   and its memcap is then 32 MiB or the memory in use after the load,
   whichever is larger. Once the memcap is reached, existing entries,
   including loaded ones, are removed to make room for new values. The
   hash table counts toward the memcap, so a large ``hashsize`` needs a
   ``memcap``.

Rule keywords
-------------

dataset
~~~~~~~

Datasets are binary: something is in the set or it's not.

Syntax::

    dataset:<cmd>,<name>,<options>;

    dataset:<set|unset|isset|isnotset>,<name> \
        [, type <string|md5|sha256|ipv4|ip|cidr>, save <file name>, load <file name>,
         state <file name>, memcap <size>, hashsize <size>
         , format <csv|json|ndjson>, context_key <output_key>, value_key <json_key>, array_key <json_path>,
         remove_key, match subdomain];

type <type>
  the data type: string, md5, sha256, ipv4, ip, cidr
load <file name>
  file name for load the data when Suricata starts up
state
  sets file name for loading and saving a dataset
save <file name>
  advanced option to set the file name for saving the in-memory data
  when Suricata exits.
memcap <size>
  maximum memory limit for the respective dataset. See the note above
  for the limit used when no memcap is set. A memcap of 0, or a value
  that cannot be parsed, counts as no memcap.
hashsize <size>
  allowed size of the hash for the respective dataset
format <type>
  the format of the file: csv, json. Defaut to csv. See
  :ref:`dataset with json format <datasets_json>` for json
  and ndjson option
context_key <key>
  the key to use for the enrichment of the alert event
  for json format
value_key <key>
  the key to use for the value of the alert
  for json format
array_key <key>
  the key to use for the array of the alert
  for json format
remove_key
  if set, the JSON object pointed by value key will be removed
  from the alert event
match subdomain
  if set to ``subdomain``, enables hierarchical domain matching.
  On lookup, the dataset walks up the domain label hierarchy until
  a match is found. Only valid with ``isset``/``isnotset`` commands
  and ``type string``. Best used with the ``dotprefix`` transform.

.. note:: 'type' is mandatory and needs to be set.

.. note:: 'load' and 'state' or 'save' and 'state' cannot be mixed.

Example rules could look like:

1. Detect unique User-Agents:

.. container:: example-rule

    alert http any any -> any any (msg:"LOCAL HTTP new UA"; http.user_agent; dataset:set,http-ua-seen, type string, state http-ua-seen.csv; sid:8000001; rev:1;)

2. Detect unique TLDs:

.. container:: example-rule

    alert dns $HOME_NET any -> any any (msg:"LOCAL DNS unique TLD"; dns.query; pcrexform:"\\.([^\\.]+)$"; dataset:set,dns-tld-seen, type string, state dns-tld-seen.csv; sid:8000002; rev:1;)

Following image is a pictorial representation of how the ``pcrexform`` works
on domain names to find TLDs in the dataset ``dns-tld-seen``:

.. image:: dataset-examples/detect-unique-tlds.png

3. Block domains and all their subdomains using a blocklist dataset:

.. container:: example-rule

    reject dns any any -> any any (msg:"Blocked domain"; dns.query; dotprefix; dataset:isset,blocked-domains, type string, match subdomain, load blocked-domains.lst; sid:8000003; rev:1;)

The ``match subdomain`` option walks up the domain hierarchy on each
lookup. Combined with ``dotprefix``, a query for ``mail.evil.com``
becomes ``.mail.evil.com`` and is checked against the dataset as:
``.mail.evil.com``, ``.evil.com``, ``.com``. If ``.evil.com`` is in the
dataset, the rule matches.

The dataset file should contain entries with a leading dot::

    LmV2aWwuY29tCg==

which is the base64 encoding of ``.evil.com``.

When using ``ndjson`` format, use the raw dotted value in the JSON::

    {"domain": ".evil.com"}

Notice how it is not possible to do certain operations alone with datasets
(example 2 above), but, it is possible to use a combination of other rule
keywords. Keep in mind the cost of additional keywords though e.g. in the
second example rule above, negative performance impact can be expected due
to ``pcrexform``.

CIDR datasets
~~~~~~~~~~~~~

The ``cidr`` dataset type holds IPv4 and IPv6 network ranges. A rule
checks whether the packet's address falls in any of them by using
``dataset`` with ``isset`` or ``isnotset`` after the ``ip.src`` or
``ip.dst`` sticky buffer. Other buffers, and ``set`` and ``unset``, are
rejected at rule load.

The set is filled from its ``load`` file at startup and changed at
runtime with the ``dataset-add``, ``dataset-remove`` and
``dataset-clear`` unix socket commands.

The file holds one range per line. A bare address is a single host
(``/32`` or ``/128``). A prefix length of 0 is not accepted. Blank
lines are skipped; comment lines are not supported. A line with an
invalid address or prefix length is skipped with a warning, and makes
``suricata -T`` fail; the message gives the line number::

    192.168.0.0/16
    10.0.0.0/8
    8.8.8.8
    fc00::/7
    2001:4860:4860::8888

Example rules:

.. container:: example-rule

    alert ip any any -> any any (msg:"Traffic from RFC1918 range"; ip.src; dataset:isset,rfc1918,type cidr,load rfc1918.lst; sid:1; rev:1;)

.. container:: example-rule

    alert ip any any -> any any (msg:"Traffic to non-allowlisted destination"; ip.dst; dataset:isnotset,allowed-nets,type cidr,load allowed-nets.lst; sid:2; rev:1;)

A stored ``192.168.0.0/16`` matches a source of ``192.168.1.5``.

An IPv4 range written in IPv6 form in the file or in a unix socket
command, such as ``::ffff:192.168.1.0/120``, is stored as the IPv4 range,
here ``192.168.1.0/24``, and matches IPv4 packets. ``::ffff:0:0/96`` and
wider ranges are stored as IPv6.

``dataset-add`` and ``dataset-remove`` take a range or a bare address.
``dataset-remove`` removes only a range stored with the same prefix
length. ``dataset-lookup`` takes one address and reports whether any
stored range covers it.

On rule reload, a set defined in a rule with a ``load`` file is rebuilt
from that file, and entries added over the unix socket are lost.
Other sets keep their entries.

Each ``dataset-add`` or ``dataset-remove`` takes longer as the set grows:
about 2 ms with 10,000 entries and 0.4 s with a million. It also needs
memory for a second copy of the set until it finishes. To change many
entries in a large set that is defined in a rule, edit the ``load`` file
and reload the rules instead.

.. note:: ``save``, ``state``, ``datarep`` and the ``json`` and
   ``ndjson`` formats are not supported for CIDR datasets.

.. note::

   ``memcap`` applies to IPv4 and IPv6 entries separately and covers
   entries from the ``load`` file as well as ones added at runtime. A
   ``load`` file that does not fit fails to load. Each entry counts as
   128 bytes (IPv4) or 192 bytes (IPv6); some memory used by the tree
   is not counted, so memory use can be somewhat higher. Once the cap
   is reached, ``dataset-add`` fails and existing entries are kept. Unlike
   other dataset types, a CIDR dataset with no ``memcap`` and no
   ``datasets.defaults.memcap`` has no memory limit.

datarep
~~~~~~~

Data Reputation allows matching data against a reputation list.

Syntax::

    datarep:<name>,<operator>,<value>, \
        [, load <file name>, type <string|md5|sha256|ipv4|ip>, memcap <size>, hashsize <size>];

Example rules could look like::

    alert dns any any -> any any (dns.query; to_md5; datarep:dns_md5, >, 200, load dns_md5.rep, type md5, memcap 100mb, hashsize 2048; sid:1;)
    alert dns any any -> any any (dns.query; to_sha256; datarep:dns_sha256, >, 200, load dns_sha256.rep, type sha256; sid:2;)
    alert dns any any -> any any (dns.query; datarep:dns_string, >, 200, load dns_string.rep, type string; sid:3;)

In these examples the DNS query string is checked against three different
reputation lists. A MD5 list, a SHA256 list, and a raw string (buffer) list.
The rules will only match if the data is in the list and the reputation
value is higher than 200.


.. _datasets_json:

dataset with JSON
~~~~~~~~~~~~~~~~~

Dataset with JSON allows matching data against a set and output data attached to the matching
value in the event.

There are two formats supported: ``json`` and ``ndjson``. The difference is that
``json`` format is a single JSON object, while ``ndjson`` is handling file with
one JSON object per line. The ``ndjson`` format is useful for large files
as the parsing is done line by line.

Syntax::

    dataset:<cmd>,<name>,<options>;

    dataset:<isset|isnotset>,<name> \
        [, type <string|md5|sha256|ipv4|ip>, load <file name>, format <json|ndjson>, memcap <size>, hashsize <size>, context_key <json_key> \
         , value_key <json_key>, array_key <json_path>, match subdomain];

Example rules could look like::

    alert http any any -> any any (msg:"IP match"; ip.dst; dataset:isset,bad_ips, type ip, load bad_ips.json, format json, context_key bad_ones, value_key ip; sid:8000001;)

In this example, the match will occur if the destination IP is in the set and the
alert will have an ``alert.content.bad_ones`` subobject that will contain the JSON
data associated to the value (``bad_ones`` coming from ``context_key`` option).

When format is ``json`` or ``ndjson``, the ``value_key`` is used to get
the value in the line (``ndjson`` format) or in the array (``json`` format).
At least one single element needs to have the ``value_key`` present in the data file to
have a successful load.
If ``array_key`` is present, Suricata will extract the corresponding subobject that has to be
a JSON array and search for element to add to the set in this array. This is only valid for ``json`` format.

If you don't want to have the ``value_key`` in the alert, you can use the
``remove_key`` option. This will remove the key from the alert event.

See :ref:`Dataset with JSON format <datajson_data>` for more information.

Rule Reloads
------------

Sets that are defined in the yaml, or sets that only use `state` or `save`, are
considered `dynamic` sets. These are not reloaded during rule reloads.

Sets that are defined in rules using only `load` are considered `static` tests.
These are not expected to change during runtime. During rule reloads these are
reloaded from disk. This reload is effective when the complete rule reload
process is complete.


Unix Socket
-----------

dataset-add
~~~~~~~~~~~

Unix Socket command to add data to a set. On success, the addition becomes
active instantly.

Syntax::

    dataset-add <set name> <set type> <data>

set name
  Name of an already defined dataset
type
  Data type: string, md5, sha256, ipv4, ip, cidr
data
  Data to add in serialized form (base64 for string, hex notation for md5/sha256, string representation for ipv4/ip)
  or, for cidr, a range or a bare address

Example adding 'google.com' to set 'myset'::

    dataset-add myset string Z29vZ2xlLmNvbQ==

dataset-remove
~~~~~~~~~~~~~~

Unix Socket command to remove data from a set. On success, the removal becomes
active instantly.

Syntax::

    dataset-remove <set name> <set type> <data>

set name
  Name of an already defined dataset
type
  Data type: string, md5, sha256, ipv4, ip, cidr
data
  Data to remove in serialized form (base64 for string, hex notation for md5/sha256, string representation for ipv4/ip)
  or, for cidr, a range or a bare address

dataset-clear
~~~~~~~~~~~~~

Unix Socket command to remove all data from a set. On success, the removal becomes
active instantly.

Syntax::

    dataset-clear <set name> <set type>

set name
  Name of an already defined dataset
type
  Data type: string, md5, sha256, ipv4, ip, cidr

dataset-lookup
~~~~~~~~~~~~~~

Unix Socket command to test if data is in a set. 

Syntax::

    dataset-lookup <set name> <set type> <data>

set name
  Name of an already defined dataset
type
  Data type: string, md5, sha256, ipv4, ip, cidr
data
  Data to test in serialized form (base64 for string, hex notation for md5/sha256, string notation for ipv4/ip)
  or, for cidr, a single address

Example testing if 'google.com' is in the set 'myset'::

    dataset-lookup myset string Z29vZ2xlLmNvbQ==

dataset-dump
~~~~~~~~~~~~

Unix socket command to trigger a dump of datasets to disk.

Syntax::

    dataset-dump

dataset-add-json
~~~~~~~~~~~~~~~~

Unix Socket command to add data to a set. On success, the addition becomes
active instantly.

Syntax::

    dataset-add-json <set name> <set type> <data> <json_info>

set name
  Name of an already defined dataset
type
  Data type: string, md5, sha256, ipv4, ip
data
  Data to add in serialized form (base64 for string, hex notation for md5/sha256, string representation for ipv4/ip)

Example adding 'google.com' to set 'myset'::

    dataset-add-json myset string Z29vZ2xlLmNvbQ== {"city":"Mountain View"}


File formats
------------

Datasets use a simple CSV format where data is per line in the file.

data types
~~~~~~~~~~

string
  in the file as base64 encoded string
md5
  in the file as hex encoded string
sha256
  in the file as hex encoded string
ipv4
  in the file as string
ip
  in the file as string, it can be IPv6 or IPv4 address (standard notation or IPv4 in IPv6 one)
cidr
  in the file as a CIDR block in standard notation (e.g. ``192.168.0.0/16``, ``fc00::/7``);
  a bare address without a prefix length is a single host (``/32`` or ``/128``)


dataset
~~~~~~~

Datasets have a simple structure, where there is one piece of data
per line in the file.

Syntax::

    <data>

e.g. for ua-seen with type string::

    TW96aWxsYS80LjAgKGNvbXBhdGlibGU7ICk=

which when piped to ``base64 -d`` reveals its value::

    Mozilla/4.0 (compatible; )


datarep
~~~~~~~

The datarep format follows the dataset, except that there are 1 more CSV
field:

Syntax::

    <data>,<value>

.. _datajson_data:

dataset with JSON enrichment
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

If ``format json`` is used in the parameters of a dataset keyword, then the loaded 
file has to contain a valid JSON object.

If ``value_key``` option is present then the file has to contain a valid JSON
object containing an array where the key equal to ``value_key`` value is present.

For example, if the file ``file.json`` is like the following example (typical of return of REST API call) ::

    {
        "time": "2024-12-21",
        "response": {
            "threats":
                [
                    {"host": "toto.com", "origin": "japan"},
                    {"host": "grenouille.com", "origin": "french"}
                ]
        }
    }

then the match to check the list of threats using dataset with JSON can be defined as ::

    http.host; dataset:isset,threats,load file.json, context_key threat, value_key host, array_key response.threats;

If the signature matches, it will result in an alert with the following ::

    {
        "alert": {
            "context": {
                "threat": {
                    "host": "toto.com",
                    "origin": "japan"
                }
            }
        }
    }

.. _datasets_file_locations:

File Locations
--------------

Dataset filenames configured in the ``suricata.yaml`` can exist
anywhere on your filesytem.

When a dataset filename is specified in rule, the following *rules*
are applied:

- For ``load``, the filename is opened relative to the rule file
  containing the rule. Absolute filenames and parent directory
  traversals are allowed.
- For ``save`` and ``state`` the filename is relative to
  ``$LOCALSTATEDIR/suricata/data``. On many installs this will be
  ``/var/lib/suricata/data``, but run ``suricata --build-info`` and
  check the value of ``--localstatedir`` to verify this location onn
  your installation.

  - Absolute filenames, or filenames containing parent directory
    traversal (``..``) are not allowed unless the configuration
    paramater ``datasets.allow-absolute-filenames`` is set to
    ``true``.

.. _datasets_security:

Security
--------

As datasets potentially allow a rule distributor write access to your
system with ``save`` and ``state`` dataset rules, the locations
allowed are strict by default, however there are two dataset options
to tune the security of rules utilizing dataset filenames::

  datasets:
    rules:
      # Set to true to allow absolute filenames and filenames that use
      # ".." components to reference parent directories in rules that specify
      # their filenames.
      allow-absolute-filenames: false

      # Allow datasets in rules write access for "save" and
      # "state". This is enabled by default, however write access is
      # limited to the data directory.
      allow-write: true

By setting ``datasets.rules.allow-write`` to false, all ``save`` and
``state`` rules will fail to load. This option is enabled by default
to preserve compatiblity with previous 6.0 Suricata releases, however
may change in a future major release.

Pre-Suricata 6.0.13 behavior can be restored by setting
``datasets.rules.allow-absolute-filenames`` to ``true``, however
allowing so will allow any rule to overwrite any file on your system
that Suricata has write access to.
