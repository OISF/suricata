.. _eve-json-format:

Eve JSON Format
===============

Example:

::

  {
    "timestamp": "2017-04-07T22:24:37.251547+0100",
    "flow_id": 586497171462735,
    "pcap_cnt": 53381,
    "event_type": "alert",
    "src_ip": "192.168.2.14",
    "src_port": 50096,
    "dest_ip": "209.53.113.5",
    "dest_port": 80,
    "proto": "TCP",
    "metadata": {
      "flowbits": [
        "http.dottedquadhost"
      ]
    },
    "tx_id": 4,
    "alert": {
      "action": "allowed",
      "gid": 1,
      "signature_id": 2018358,
      "rev": 10,
      "signature": "ET HUNTING GENERIC SUSPICIOUS POST to Dotted Quad with Fake Browser 1",
      "category": "Potentially Bad Traffic",
      "severity": 2
    },
    "app_proto": "http"
  }

Common Section
--------------

All the JSON log types share a common structure:

::


  {"timestamp":"2009-11-24T21:27:09.534255","flow_id":ID_NUMBER, "event_type":"TYPE", ...tuple... ,"TYPE":{ ... type specific content ... }}

Field: flow_id
~~~~~~~~~~~~~~

Correlates the network protocol,  flow logs EVE data and any evidence that
Suricata has logged to an ``alert`` event and that alert's metadata, as well as
to ``fileinfo``/file transaction and anomaly logs, if available. The same correlation
and logs are produced regardless if there is an alert, for any session/flow.

The ability to correlate EVE logs belonging to a specific session/flow was
introduced in 2014 (see `commit f1185d051c21 <https://github.com/OISF/suricata/
commit/f1185d051c210ca0daacdddbe865a51af24f4ea3>`_).

Further below, you can see several examples of events logged by Suricata: an
:ref:`alert<eve-format-alert>` for an ``HTTP`` rule, ``fileinfo``, :ref:`http<eve-format-http>`,
:ref:`anomaly<eve-format-anomaly>`, and :ref:`flow<eve-format-flow>` events, all
easily correlated using the ``flow_id`` EVE field::

    $ jq 'select(.flow_id==1676750115612680)' eve.json

Event type: ``alert``::

    {
      "timestamp": "2023-09-18T06:13:41.532140+0000",
      "flow_id": 1676750115612680,
      "pcap_cnt": 130,
      "event_type": "alert",
      "src_ip": "142.11.240.191",
      "src_port": 35361,
      "dest_ip": "192.168.100.237",
      "dest_port": 49175,
      "proto": "TCP",
      "pkt_src": "wire/pcap",
      "ether": {
        "src_mac": "52:54:00:36:3e:ff",
        "dest_mac": "12:a9:86:6c:77:de"
      },
      "tx_id": 1,
      "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 2045001,
        "rev": 1,
        "signature": "ET ATTACK_RESPONSE Win32/LeftHook Stealer Browser Extension Config Inbound",
        "category": "A Network Trojan was detected",
        "severity": 1,
        "metadata": {
          "affected_product": [
            "Windows_XP_Vista_7_8_10_Server_32_64_Bit"
          ],
          "attack_target": [
            "Client_Endpoint"
          ],
          "created_at": [
            "2023_04_17"
          ],
          "deployment": [
            "Perimeter"
          ],
          "former_category": [
            "ATTACK_RESPONSE"
          ],
          "signature_severity": [
            "Major"
          ],
          "updated_at": [
            "2023_04_18"
          ]
        }
      },
      "http": {
        "hostname": "142.11.240.191",
        "http_port": 35361,
        "url": "/",
        "http_content_type": "text/xml",
        "http_method": "POST",
        "protocol": "HTTP/1.1",
        "status": 200,
        "length": 5362
      },
      "files": [
        {
          "filename": "/",
          "gaps": false,
          "state": "CLOSED",
          "stored": false,
          "size": 5362,
          "tx_id": 1
        }
      ],
      "app_proto": "http",
      "direction": "to_client",
      "flow": {
        "pkts_toserver": 13,
        "pkts_toclient": 12,
        "bytes_toserver": 1616,
        "bytes_toclient": 8044,
        "start": "2023-09-18T06:13:33.324862+0000",
        "src_ip": "192.168.100.237",
        "dest_ip": "142.11.240.191",
        "src_port": 49175,
        "dest_port": 35361
      }
    }

Event type: ``fileinfo``::

    {
      "timestamp": "2023-09-18T06:13:33.903924+0000",
      "flow_id": 1676750115612680,
      "pcap_cnt": 70,
      "event_type": "fileinfo",
      "src_ip": "192.168.100.237",
      "src_port": 49175,
      "dest_ip": "142.11.240.191",
      "dest_port": 35361,
      "proto": "TCP",
      "pkt_src": "wire/pcap",
      "ether": {
        "src_mac": "12:a9:86:6c:77:de",
        "dest_mac": "52:54:00:36:3e:ff"
      },
      "http": {
        "hostname": "142.11.240.191",
        "http_port": 35361,
        "url": "/",
        "http_content_type": "text/xml",
        "http_method": "POST",
        "protocol": "HTTP/1.1",
        "status": 200,
        "length": 212
      },
      "app_proto": "http",
      "fileinfo": {
        "filename": "/",
        "gaps": false,
        "state": "CLOSED",
        "stored": false,
        "size": 137,
        "tx_id": 0
      }
    }

Event type: ``HTTP``::

    {
      "timestamp": "2023-09-18T06:13:33.903924+0000",
      "flow_id": 1676750115612680,
      "pcap_cnt": 70,
      "event_type": "http",
      "src_ip": "192.168.100.237",
      "src_port": 49175,
      "dest_ip": "142.11.240.191",
      "dest_port": 35361,
      "proto": "TCP",
      "pkt_src": "wire/pcap",
      "ether": {
        "src_mac": "12:a9:86:6c:77:de",
        "dest_mac": "52:54:00:36:3e:ff"
      },
      "tx_id": 0,
      "http": {
        "hostname": "142.11.240.191",
        "http_port": 35361,
        "url": "/",
        "http_content_type": "text/xml",
        "http_method": "POST",
        "protocol": "HTTP/1.1",
        "status": 200,
        "length": 212,
        "request_headers": [
          {
            "name": "Content-Type",
            "value": "text/xml; charset=utf-8"
          },
          {
            "name": "SOAPAction",
            "value": "\"http://tempuri.org/Endpoint/CheckConnect\""
          },
          {
            "name": "Host",
            "value": "142.11.240.191:35361"
          },
          {
            "name": "Content-Length",
            "value": "137"
          },
          {
            "name": "Expect",
            "value": "100-continue"
          },
          {
            "name": "Accept-Encoding",
            "value": "gzip, deflate"
          },
          {
            "name": "Connection",
            "value": "Keep-Alive"
          }
        ],
        "response_headers": [
          {
            "name": "Content-Length",
            "value": "212"
          },
          {
            "name": "Content-Type",
            "value": "text/xml; charset=utf-8"
          },
          {
            "name": "Server",
            "value": "Microsoft-HTTPAPI/2.0"
          },
          {
            "name": "Date",
            "value": "Mon, 18 Sep 2023 06:13:33 GMT"
          }
        ]
      }
    }

Event type: ``anomaly``::

    {
      "timestamp": "2023-09-18T06:13:58.882971+0000",
      "flow_id": 1676750115612680,
      "pcap_cnt": 2878,
      "event_type": "anomaly",
      "src_ip": "192.168.100.237",
      "src_port": 49175,
      "dest_ip": "142.11.240.191",
      "dest_port": 35361,
      "proto": "TCP",
      "pkt_src": "wire/pcap",
      "ether": {
        "src_mac": "12:a9:86:6c:77:de",
        "dest_mac": "52:54:00:36:3e:ff"
      },
      "tx_id": 3,
      "anomaly": {
        "app_proto": "http",
        "type": "applayer",
        "event": "UNABLE_TO_MATCH_RESPONSE_TO_REQUEST",
        "layer": "proto_parser"
      }
    }


Event type: ``flow``::

    {
      "timestamp": "2023-09-18T06:13:21.216460+0000",
      "flow_id": 1676750115612680,
      "event_type": "flow",
      "src_ip": "192.168.100.237",
      "src_port": 49175,
      "dest_ip": "142.11.240.191",
      "dest_port": 35361,
      "proto": "TCP",
      "app_proto": "http",
      "flow": {
        "pkts_toserver": 3869,
        "pkts_toclient": 1523,
        "bytes_toserver": 3536402,
        "bytes_toclient": 94102,
        "start": "2023-09-18T06:13:33.324862+0000",
        "end": "2023-09-18T06:14:13.752399+0000",
        "age": 40,
        "state": "closed",
        "reason": "shutdown",
        "alerted": true,
        "exception_policy": [
          {
            "target": "stream_midstream",
            "policy": "ignore"
          }
        ]
      },
      "ether": {
        "dest_macs": [
          "52:54:00:36:3e:ff"
        ],
        "src_macs": [
          "12:a9:86:6c:77:de"
        ]
      },
      "tcp": {
        "tcp_flags": "1e",
        "tcp_flags_ts": "1e",
        "tcp_flags_tc": "1a",
        "syn": true,
        "rst": true,
        "psh": true,
        "ack": true,
        "state": "closed",
        "ts_max_regions": 1,
        "tc_max_regions": 1
      }
    }

.. note::
   It is possible to have even more detailed alert records, by enabling for
   instance logging http-body, or alert metadata (:ref:`alert output<eve-output-alert>`).

Examples come from pcap found at https://app.any.run/tasks/ce7ca983-9e4b-4251-a7c3-fefa3da02ebe/.


Event types
~~~~~~~~~~~

The common part has a field "event_type" to indicate the log type.

::


  "event_type":"TYPE"

When an application layer protocol event is detected, the common section will
have an ``app_proto`` field.

::

    "app_proto": "http"


PCAP fields
~~~~~~~~~~~

If Suricata is processing a pcap file, additional fields are added:

::

    "pcap_cnt": 123

``pcap_cnt`` contains the packet number in the pcap. This can be used to look
up a packet in Wireshark for example.

::

    "pcap_filename":"/path/to/file.pcap"

``pcap_filename`` contains the file name and location of the pcap that
generated the event.

.. note:: the pcap fields are only available on "real" packets, and are
          omitted from internal "pseudo" packets such as flow timeout
          packets.

.. _eve-format-alert:

Event type: Alert
-----------------

This field contains data about a signature that matched, such as
``signature_id`` (``sid`` in the rule) and the ``signature`` (``msg`` in the
rule).

It can also contain information about Source and Target of the attack in the
``alert.source`` and ``alert.target`` field if target keyword is used in
the signature.

In firewall mode, the ``alert.engine`` field identifies which rule engine
generated the alert: ``fw`` for firewall rules and ``td`` for threat detect
rules. This field is omitted outside of firewall mode.

This event will also have the ``pcap_cnt`` field, when running in pcap mode, to
indicate which packet triggered the signature.

::

  "alert": {
    "action": "allowed",
    "gid": 1,
    "signature_id": 2024056,
    "rev": 4,
    "signature": "ET MALWARE Win32/CryptFile2 / Revenge Ransomware Checkin M3",
    "category": "Malware Command and Control Activity Detected",
    "severity": 1,
    "metadata": {
      "affected_product": [
        "Windows_XP_Vista_7_8_10_Server_32_64_Bit"
      ],
      "attack_target": [
        "Client_Endpoint"
      ],
      "created_at": [
        "2017_03_15"
      ],
      "deployment": [
        "Perimeter"
      ],
      "former_category": [
        "MALWARE"
      ],
      "malware_family": [
        "CryptFile2"
      ],
      "performance_impact": [
        "Moderate"
      ],
      "signature_severity": [
        "Major"
      ],
      "updated_at": [
        "2020_08_04"
      ]
    }
  },

Action field
~~~~~~~~~~~~

Possible values: "allowed" and "blocked".

Example:

::

  "action":"allowed"

Action is set to "allowed" unless a rule used the "drop" action and Suricata is
in IPS mode, or when the rule used the "reject" action. It is important to note
that this does not necessarily indicate the final verdict for a given packet or
flow, since one packet may match on several rules.

.. _verdict-alert:

Verdict
~~~~~~~

An object containing info on the final action that will be applied to a given
packet, based on all the signatures triggered by it and other possible events
(e.g., a flow drop). For that reason, it is possible for an alert with
an action ``allowed`` to have a verdict ``drop``, in IPS mode, for instance, if
that packet was dropped due to a different alert.

* Action: ``alert``, ``pass``, ``drop`` (this latter only occurs in IPS mode)
* Reject-target: ``to_server``, ``to_client``, ``both`` (only occurs for 'reject' rules)
* Reject: an array of strings with possible reject types: ``tcp-reset``,
  ``icmp-prohib`` (only occurs for 'reject' rules)

Example:

::

    "verdict": {
       "action": "drop",
       "reject_target": "to_client",
       "reject": "[icmp-prohib]"
     }


Pcap Field
~~~~~~~~~~

If pcap log capture is active in `multi` mode, a `capture_file` key will be added to the event
with value being the full path of the pcap file where the corresponding packets
have been extracted.

.. _eve-format-anomaly:

Event type: Anomaly
-------------------

Events with type "anomaly" report unexpected conditions such as truncated
packets, packets with invalid values, events that render the packet invalid
for further processing or unexpected behaviors.

Networks which experience high occurrences of anomalies may experience packet
processing degradation when anomaly logging is enabled.

Fields
~~~~~~

* "type": Either "decode", "stream" or "applayer". In rare cases, type will be
  "unknown". When this occurs, an additional field named "code" will be
  present. Events with type
  "applayer" are detected by the application layer parsers.
* "event" The name of the anomalous event. Events of type "decode" are prefixed
  with "decoder"; events of type "stream" are prefixed with "stream".
* "code" If "type" is "unknown", than "code" contains the unrecognized event
  code. Otherwise, this field is not present.

The following field is included when "type" has the value "applayer":

* "layer" Indicates the handling layer that detected the event. This will be
  "proto_parser" (protocol parser), "proto_detect" (protocol detection) or
  "parser."

When ``packethdr`` is enabled, the first 32 bytes of the packet are included
as a byte64-encoded blob in the main part of record. This applies to events
of "type" "packet" or "stream" only.

Examples
~~~~~~~~

::

    "anomaly": {
      "type": "decode",
      "event": "decoder.icmpv4.unknown_type"
    }

    "anomaly": {
      "type": "decode",
      "event": "decoder.udp.pkt_too_small"
    }

    "anomaly": {
      "type": "decode",
      "event": "decoder.ipv4.wrong_ip_version"
    }

    "anomaly": {
      "type": "stream",
      "event": "stream.pkt_invalid_timestamp"
    }

    {
      "timestamp": "1969-12-31T16:04:21.000000-0800",
      "pcap_cnt": 9262,
      "event_type": "anomaly",
      "src_ip": "208.21.2.184",
      "src_port": 0,
      "dest_ip": "10.1.1.99",
      "dest_port": 0,
      "proto": "UDP",
      "packet": "////////AQEBAQEBCABFAAA8xZ5AAP8R1+DQFQK4CgE=",
      "packet_info": {
        "linktype": 1
      },
      "anomaly": {
        "type": "decode",
        "event": "decoder.udp.pkt_too_small"
      }
    }

    {
      "timestamp": "2016-01-11T05:10:54.612110-0800",
      "flow_id": 412547343494194,
      "pcap_cnt": 1391293,
      "event_type": "anomaly",
      "src_ip": "192.168.122.149",
      "src_port": 49324,
      "dest_ip": "69.195.71.174",
      "dest_port": 443,
      "proto": "TCP",
      "app_proto": "tls",
      "anomaly": {
        "type": "applayer",
        "event": "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION",
        "layer": "proto_detect"
      }
    }

    {
      "timestamp": "2016-01-11T05:10:52.828802-0800",
      "flow_id": 201217772575257,
      "pcap_cnt": 1391281,
      "event_type": "anomaly",
      "src_ip": "192.168.122.149",
      "src_port": 49323,
      "dest_ip": "69.195.71.174",
      "dest_port": 443,
      "proto": "TCP",
      "tx_id": 0,
      "app_proto": "tls",
      "anomaly": {
        "type": "applayer",
        "event": "INVALID_RECORD_TYPE",
        "layer": "proto_parser"
      }
    }

.. _eve-format-fileinfo:

Event type: fileinfo
--------------------

Note that the checksum values for ``md5``, ``sha1``, and ``sha256`` are
available when

* The command line option ``disable-hashing`` was not used
* There are no gaps (areas missing)

Fields
~~~~~~


* "end: The offset of the last byte captured
* "file_id": Integer value representing the id of a file that has been stored
* "filename": Name of the file as observed in network traffic
* "gaps": Boolean value indicating if there were gaps in the file
* "magic": [optional, requires libmagic] The magic value for the file
* "md5": Iff closed, md5 sum
* "sha1": Iff closed, sha1 sum
* "sha256": The sha256 value for the file, if available
* "sid": One or more signature ids that triggered a `filestore`
* "size": The observed size of the file, in bytes
* "start": The offset of the first byte captured
* "state": The state of the file when the record is written
* "stored": Boolean value indicating whether the file has been stored
* "storing": Boolean value indicating whether the file is in the process of being stored;
  true when not yet stored
* "tx_id": The transaction id in effect


Offset values
^^^^^^^^^^^^^

This example shows the offset values from a ``fileinfo`` event -- note the ``http`` content
range `start` and `end` value are replicated in the ``fileinfo`` fields::

        http.content_range.raw: bytes 500-1000/146515
        http.content_range.start: 500
        http.content_range.end: 1000
        http.content_range.size: 146515
        fileinfo.start: 500
        fileinfo.end: 1000

.. _eve-format-http:

Event type: HTTP
----------------

Fields
~~~~~~

* "hostname": The hostname this HTTP event is attributed to
* "url": URL at the hostname that was accessed
* "http_user_agent": The user-agent of the software that was used
* "http_content_type": The type of data returned (ex: application/x-gzip)
* "cookie"

In addition to these fields, if the extended logging is enabled in the
suricata.yaml file the following fields are (can) also included:

* "length": The content size of the HTTP body
* "status": HTTP status code
* "protocol": Protocol / Version of HTTP (ex: HTTP/1.1)
* "http_method": The HTTP method (ex: GET, POST, HEAD)
* "http_refer": The referer for this action

In addition to the extended logging fields one can also choose to enable/add
from more than 50 additional custom logging HTTP fields enabled in the
suricata.yaml file. The additional fields can be enabled as following:

::


    - eve-log:
        enabled: yes
        type: file #file|syslog|unix_dgram|unix_stream
        filename: eve.json
        # the following are valid when type: syslog above
        #identity: "suricata"
        #facility: local5
        #level: Info ## possible levels: Emergency, Alert, Critical,
                     ## Error, Warning, Notice, Info, Debug
        types:
          - alert
          - http:
              extended: yes     # enable this for extended logging information
              # custom allows additional http fields to be included in eve-log
              # the example below adds three additional fields when uncommented
              #custom: [Accept-Encoding, Accept-Language, Authorization]
              custom: [accept, accept-charset, accept-encoding, accept-language,
              accept-datetime, authorization, cache-control, cookie, from,
              max-forwards, origin, pragma, proxy-authorization, range, te, via,
              x-requested-with, dnt, x-forwarded-proto, accept-range, age,
              allow, connection, content-encoding, content-language,
              content-length, content-location, content-md5, content-range,
              content-type, date, etags, expires, last-modified, link, location,
              proxy-authenticate, referer, refresh, retry-after, server,
              set-cookie, trailer, transfer-encoding, upgrade, vary, warning,
              www-authenticate, x-flash-version, x-authenticated-user]


The benefits here of using the extended logging is to see if this action for
example was a POST or perhaps if a download of an executable actually returned
any bytes.

It is also possible to dump every header for HTTP requests/responses or both
via the keyword ``dump-all-headers``.


Examples
~~~~~~~~

Event with non-extended logging:

::


  "http": {
      "hostname": "www.digip.org",
      "url" :"\/jansson\/releases\/jansson-2.6.tar.gz",
      "http_user_agent": "<User-Agent>",
      "http_content_type": "application\/x-gzip"
  }

In case the hostname shows a port number, such as in case there is a header "Host: www.test.org:1337":

::


  "http": {
      "http_port": 1337,
      "hostname": "www.test.org",
      "url" :"\/this\/is\/test.tar.gz",
      "http_user_agent": "<User-Agent>",
      "http_content_type": "application\/x-gzip"
  }



Event with extended logging:

::


  "http": {
      "hostname": "direkte.vg.no",
      "url":".....",
      "http_user_agent": "<User-Agent>",
      "http_content_type": "application\/json",
      "http_refer": "http:\/\/www.vg.no\/",
      "http_method": "GET",
      "protocol": "HTTP\/1.1",
      "status":"200",
      "length":310
  }

Event with ``dump-all-headers`` set to "both":

::

  "http": {
      "hostname": "test.co.uk",
      "url":"\/test\/file.json",
      "http_user_agent": "<User-Agent>",
      "http_content_type": "application\/json",
      "http_refer": "http:\/\/www.test.com\/",
      "http_method": "GET",
      "protocol": "HTTP\/1.1",
      "status":"200",
      "length":310,
      "request_headers": [
          {
              "name": "User-Agent",
              "value": "Wget/1.13.4 (linux-gnu)"
          },
          {
              "name": "Accept",
              "value": "*/*"
          },
      ],
      "response_headers": [
          {
              "name": "Date",
              "value": "Wed, 25 Mar 2015 15:40:41 GMT"
          },
      ]
  }


Event type: DNS
---------------

DNS has 2 logging style that can be used together or independently:

* "detailed": "rrname", "rrtype", "rdata" and "ttl" fields are logged for each answer
* "grouped": answers logged are aggregated by their type (A, AAAA, NS, ...)

If no format is chosen, "detailed" will be used by default.

It will be still possible to use the old DNS logging format, you can control it
with "version" option in dns configuration section.

Suricata 8.0.0 introduces version 3 of the DNS logging format. This
update unifies the DNS logging style used by ``dns`` events as well as
the ``dns`` object in ``alert`` records. See :doc:`DNS Logging Changes
for 8.0 <../../upgrade/8.0-dns-logging-changes>` for more details on the
changes to logging format.

.. note:: Suricata 7 style DNS logging can be retained by setting the
          ``version`` field to 2, however this will be removed in
          Suricata 9.

Fields
~~~~~~

Outline of fields seen in the different kinds of DNS events:

* "type": Indicating DNS message type, can be "request" or "response".
* "id": Identifier field
* "version": Indicating DNS logging version in use
* "flags": Indicating DNS answer flag, in hexadecimal (ex: 8180 , please note 0x is not output)
* "qr": Indicating in case of DNS answer flag, Query/Response flag (ex: true if set)
* "aa": Indicating in case of DNS answer flag, Authoritative Answer flag (ex: true if set)
* "tc": Indicating in case of DNS answer flag, Truncation flag (ex: true if set)
* "rd": Indicating in case of DNS answer flag, Recursion Desired flag (ex: true if set)
* "ra": Indicating in case of DNS answer flag, Recursion Available flag (ex: true if set)
* "z": Indicating in case of DNS answer flag, Reserved bit (ex: true if set)
* "rcode": (ex: NOERROR)
* "ttl": Time-To-Live for this resource record
* "queries": A list of query objects
* "answers": A list of answer objects
* "authorities": A list of authority objects
* "additionals": A list of additional objects

More complex DNS record types may log additional fields for resource data:

* "soa": Section containing fields for the SOA (start of authority) record type

  * "mname": Primary name server for this zone
  * "rname": Authority's mailbox
  * "serial": Serial version number
  * "refresh": Refresh interval (seconds)
  * "retry": Retry interval (seconds)
  * "expire": Upper time limit until zone is no longer authoritative (seconds)
  * "minimum": Minimum ttl for records in this zone (seconds)

* "sshfp": section containing fields for the SSHFP (ssh fingerprint) record type

  * "fingerprint": Hex format of the fingerprint (ex: ``12:34:56:78:9a:bc:de:...``)
  * "algo": Algorithm number (ex: 1 for RSA, 2 for DSS)
  * "type": Fingerprint type (ex: 1 for SHA-1)

* "srv": section containing fields for the SRV (location of services) record type

  * "target": Domain name of the target host (ex: ``foo.bar.baz``)
  * "priority": Target priority (ex: 20)
  * "weight": Weight for target selection (ex: 1)
  * "port": Port on this target host of this service (ex: 5060)

One can control which RR types are logged by using the "types" field in the
suricata.yaml file. If this field is not specified, all RR types are logged.
More than 50 values can be specified with this field as shown below:

Configuration::

    - eve-log:
        enabled: yes
        type: file #file|syslog|unix_dgram|unix_stream
        filename: eve.json
        # the following are valid when type: syslog above
        #identity: "suricata"
        #facility: local5
        #level: Info ## possible levels: Emergency, Alert, Critical,
                     ## Error, Warning, Notice, Info, Debug
        types:
          - alert
          - dns:

            # Logging format. In 8.0 version 3 is the default. Can be
            # set to 2 to keep compatibility with Suricata 7.0.
            # version: 3

            # Control logging of requests and responses:
            # - requests: enable logging of DNS queries
            # - responses: enable logging of DNS answers
            # By default both requests and responses are logged.
            requests: yes
            responses: yes
            # DNS record types to log, based on the query type.
            # Default: all.
            #types: [a, aaaa, cname, mx, ns, ptr, txt]
            types: [a, ns, md, mf, cname, soa, mb, mg, mr, null,
            wks, ptr, hinfo, minfo, mx, txt, rp, afsdb, x25, isdn,
            rt, nsap, nsapptr, sig, key, px, gpos, aaaa, loc, nxt,
            srv, atma, naptr, kx, cert, a6, dname, opt, apl, ds,
            sshfp, ipseckey, rrsig, nsec, dnskey, dhcid, nsec3,
            nsec3param, tlsa, hip, cds, cdnskey, spf, tkey,
            tsig, maila, any, uri]


Examples
~~~~~~~~

Example of a DNS query for the IPv4 address of "twitter.com" (resource record type 'A')::

  "dns": {
      "version": 3,
      "type": "request",
      "id": 16000,
      "queries": [
        {
          "rrname": "twitter.com",
          "rrtype": "A"
        }
      ]
  }

Example of a DNS answer with "detailed" format::

  "dns": {
      "version": 3,
      "type": "answer",
      "id": 45444,
      "flags": "8180",
      "qr": true,
      "rd": true,
      "ra": true,
      "rcode": "NOERROR",
      "queries": [
        {
          "rrname": "www.suricata.io",
          "rrtype": "A"
        }
      ],
      "answers": [
        {
          "rrname": "www.suricata.io",
          "rrtype": "CNAME",
          "ttl": 3324,
          "rdata": "suricata.io"
        },
        {
          "rrname": "suricata.io",
          "rrtype": "A",
          "ttl": 10,
          "rdata": "192.0.78.24"
        },
        {
          "rrname": "suricata.io",
          "rrtype": "A",
          "ttl": 10,
          "rdata": "192.0.78.25"
        }
      ]
  }

Example of a DNS answer with "grouped" format::

  "dns": {
      "version": 3,
      "type": "answer",
      "id": 18523,
      "flags": "8180",
      "qr": true,
      "rd": true,
      "ra": true,
      "rcode": "NOERROR",
      "grouped": {
        "A": [
          "192.0.78.24",
          "192.0.78.25"
        ],
        "CNAME": [
          "suricata.io"
        ]
      }
  }

Event type: LLMNR
-----------------

LLMNR (Link-Local Multicast Name Resolution, RFC 4795) is a protocol
that allows hosts on the same local link to perform name resolution.
It uses DNS message format, but operates on multicast (224.0.0.252 for
IPv4, ff02::1:3 for IPv6) over UDP and TCP port 5355.

Suricata logs both requests and responses as separate events. For UDP,
queries are sent to multicast and responses come back as unicast from
the responder's IP, resulting in separate flows.

Fields
~~~~~~

Outline of fields seen in LLMNR events:

* "type": Indicating LLMNR message type, can be "request" or "response"
* "id": On-wire LLMNR transaction identifier
* "queries": A list of query objects, each containing "rrname" and "rrtype"
* "answers": A list of answer objects, each containing "rrname", "rrtype" with "rdata"
* "authorities": A list of authority objects
* "additionals": A list of additional objects

Examples
~~~~~~~~

Example of an LLMNR request for the A record of "hs2011"::

  "llmnr": {
      "type": "request",
      "tx_id": 0,
      "id": 49985,
      "opcode": 0,
      "queries": [
        {
          "rrname": "hs2011",
          "rrtype": "a"
        }
      ]
  }

Example of an LLMNR response with an A record answer::

  "llmnr": {
      "type": "response",
      "tx_id": 0,
      "id": 49985,
      "opcode": 0,
      "queries": [
        {
          "rrname": "hs2011",
          "rrtype": "a"
        }
      ],
      "answers": [
        {
          "rrname": "HS2011",
          "a": "192.168.10.101"
        }
      ]
  }

Example of an LLMNR NXDOMAIN response::

  "llmnr": {
      "type": "response",
      "tx_id": 0,
      "id": 12345,
      "opcode": 0,
      "rcode": "NXDOMAIN",
      "queries": [
        {
          "rrname": "unknown-host",
          "rrtype": "a"
        }
      ]
  }

Example of an LLMNR response with NS authority and additional records::

  "llmnr": {
      "type": "response",
      "tx_id": 0,
      "id": 54321,
      "opcode": 0,
      "queries": [
        {
          "rrname": "server.local",
          "rrtype": "a"
        }
      ],
      "answers": [
        {
          "rrname": "server.local",
          "a": "192.168.1.100"
        }
      ],
      "authorities": [
        {
          "rrname": "local",
          "ns": "ns.local"
        }
      ],
      "additionals": [
        {
          "rrname": "ns.local",
          "a": "192.168.1.200"
        }
      ]
  }

Event type: FTP
---------------

Fields
~~~~~~

* "command": The FTP command.
* "command_data": The data accompanying the command.
* "reply": The command reply, which may contain multiple lines, in array format.
* "completion_code": The 3-digit completion code. The first digit indicates whether the response is good, bad or incomplete. This
  is also in array format and may contain multiple completion codes matching multiple reply lines.
* "dynamic_port": The dynamic port established for subsequent data transfers, when applicable, with a "PORT" or "EPRT" command.
* "mode": The type of FTP connection. Most connections are "passive" but may be "active".
* "reply_received": Indicates whether a response was matched to the command. In some non-typical cases, a command may lack a response.


Examples
~~~~~~~~

Example of regular FTP logging:

::

  "ftp": {
    "command": "RETR",
    "command_data": "100KB.zip",
    "reply": [
      "Opening BINARY mode data connection for 100KB.zip (102400 bytes).",
      "Transfer complete."
    ],
    "completion_code": [
      "150",
      "226"
    ],

Example showing all fields:

::

  "ftp": {
    "command": "EPRT",
    "command_data": "|2|2a01:e34:ee97:b130:8c3e:45ea:5ac6:e301|41813|",
    "reply": [
      "EPRT command successful. Consider using EPSV."
    ],
    "completion_code": [
      "200"
    ],
    "dynamic_port": 41813,
    "mode": "active",
    "reply_received": "yes"
  }

Event type: FTP_DATA
--------------------

Fields
~~~~~~

* "command": The FTP command associated with the event.
* "filename": The name of the involved file.

Examples
~~~~~~~~

Example of FTP_DATA logging:

::

  "ftp_data": {
    "filename": "temp.txt",
    "command": "RETR"
  }

Event type: TLS
---------------

Fields
~~~~~~

* "subject": The subject field from the TLS certificate
* "issuer": The issuer field from the TLS certificate
* "session_resumed": This field has the value of "true" if the TLS session was resumed via a session id. If this field appears, "subject" and "issuer" do not appear, since a TLS certificate is not seen.

If extended logging is enabled the following fields are also included:

* "serial": The serial number of the TLS certificate
* "fingerprint": The (SHA1) fingerprint of the TLS certificate
* "sni": The Server Name Indication (SNI) extension sent by the client
* "version": The SSL/TLS version used
* "notbefore": The NotBefore field from the TLS certificate
* "notafter": The NotAfter field from the TLS certificate
* "ja3": The JA3 fingerprint consisting of both a JA3 hash and a JA3 string
* "ja3s": The JA3S fingerprint consisting of both a JA3 hash and a JA3 string
* "ja4": The JA4 client fingerprint for TLS
* "client_alpns": array of strings with ALPN values
* "server_alpns": array of strings with ALPN values

JA3 and JA4 must be enabled in the Suricata config file (set 'app-layer.protocols.tls.ja3-fingerprints'/'app-layer.protocols.tls.ja4-fingerprints' to 'yes').

In addition to this, custom logging also allows the following fields:

* "certificate": The TLS certificate base64 encoded
* "chain": The entire TLS certificate chain base64 encoded
* "client_handshake": structure containing "version", "ciphers" ([u16]), "exts" ([u16]), "sig_algs" ([u16]),
  for client hello supported cipher suites, extensions, and signature algorithms,
  respectively, in the order that they're mentioned (ie. unsorted)
* "server_handshake": structure containing "version", "chosen cipher", "exts" ([u16]), for server hello
  in the order that they're mentioned (ie. unsorted)

Examples
~~~~~~~~

Example of regular TLS logging:

::

  "tls": {
      "subject": "C=US, ST=California, L=Mountain View, O=Google Inc, CN=*.google.com",
      "issuerdn": "C=US, O=Google Inc, CN=Google Internet Authority G2"
  }

Example of regular TLS logging for resumed sessions:

::

  "tls": {
      "session_resumed": true
  }

Example of extended TLS logging:

::

  "tls": {
      "subject": "C=US, ST=California, L=Mountain View, O=Google Inc, CN=*.google.com",
      "issuerdn": "C=US, O=Google Inc, CN=Google Internet Authority G2",
      "serial": "0C:00:99:B7:D7:54:C9:F6:77:26:31:7E:BA:EA:7C:1C",
      "fingerprint": "8f:51:12:06:a0:cc:4e:cd:e8:a3:8b:38:f8:87:59:e5:af:95:ca:cd",
      "sni": "calendar.google.com",
      "version": "TLS 1.2",
      "notbefore": "2017-01-04T10:48:43",
      "notafter": "2017-03-29T10:18:00"
  }

Example of certificate logging using TLS custom logging (subject, sni, certificate):

::

  "tls": {
      "subject": "C=US, ST=California, L=Mountain View, O=Google Inc, CN=*.googleapis.com
      "sni": "www.googleapis.com",
      "certificate": "MIIE3TCCA8WgAwIBAgIIQPsvobRZN0gwDQYJKoZIhvcNAQELBQAwSTELMA [...]"
   }

Event type: TFTP
----------------

Fields
~~~~~~

* "packet": The operation code, can be "read" or "write" or "error"
* "file": The filename transported with the tftp protocol
* "mode": The mode field, can be "octet" or "mail" or "netascii" (or any combination of upper and lower case)

Example of TFTP logging:

::

  "tftp": {
      "packet": "write",
      "file": "rfc1350.txt",
      "mode": "octet"
   }

Event type: KRB5
----------------

KRB5 Fields
~~~~~~~~~~~

* "cname" (string): The client PrincipalName
* "encryption" (string): Encryption used (only in AS-REP and TGS-REP)
* "error_code" (string): Error code, if request has failed
* "failed_request" (string): The request type for which the response had an error_code
* "msg_type" (string): The message type: AS-REQ, AS-REP, etc...
* "realm" (string): The server Realm
* "sname" (string): The server PrincipalName
* "ticket_encryption" (string): Encryption used for ticket
* "ticket_weak_encryption" (boolean): Whether the encryption used for ticket is a weak cipher
* "weak_encryption" (boolean): Whether the encryption used in AS-REP or TGS-REP is a weak cipher

Examples of KRB5 logging:

Pipe open::

    "krb5": {
      "msg_type": "KRB_TGS_REP",
      "cname": "robin",
      "realm": "CYLERA.LAB",
      "sname": "ldap/dc01",
      "encryption": "aes256-cts-hmac-sha1-96",
      "weak_encryption": false,
      "ticket_encryption": "aes256-cts-hmac-sha1-96",
      "ticket_weak_encryption": false
    }

Event type: SMB
---------------

SMB Fields
~~~~~~~~~~

smb.access
^^^^^^^^^^

**Field:** The access mask or permission type (e.g., read, write, execute) requested for the file or directory in the SMB operation.

**Reference:** `MS-SMB2 §2.2.13 — SMB2 CREATE Request (DesiredAccess) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997>`_

**Network Monitoring:**
Track access permission types requested on SMB shares to build access pattern baselines and detect shifts in how users interact with file resources over time.

**Threat Hunting:**
Hunt for SMB sessions where write or execute access is requested on shares that should be read-only, which may indicate ransomware staging, malware deployment, or unauthorized file modification.

smb.accessed
^^^^^^^^^^^^

**Field:** The timestamp recording when the file or directory was last accessed, as reported in the SMB response.

**Reference:** `MS-FSCC §2.4.7 — FileBasicInformation (LastAccessTime) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/16023025-8a78-492f-8b96-c873b042ac50>`_

**Network Monitoring:**
Monitor file last-accessed timestamps to detect stale files being read after long periods of inactivity, which may indicate scheduled data collection or unauthorized archival processes.

**Threat Hunting:**
Look for bulk access to files where ``smb.accessed`` timestamps cluster tightly in time across many files, a pattern consistent with automated crawling or data staging prior to exfiltration.

smb.changed
^^^^^^^^^^^

**Field:** The timestamp recording when the file's metadata (e.g., attributes, permissions) was last changed, as reported in the SMB response.

**Reference:** `MS-FSCC §2.4.7 — FileBasicInformation (ChangeTime) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/16023025-8a78-492f-8b96-c873b042ac50>`_

**Network Monitoring:**
Track file change timestamps on critical directories to detect unexpected modification activity outside of authorized maintenance windows, supporting change management compliance.

**Threat Hunting:**
Identify files where ``smb.changed`` timestamps do not align with known deployment or patch cycles, which may reveal unauthorized file replacement, backdoor installation, or log tampering via SMB.

smb.client_dialects
^^^^^^^^^^^^^^^^^^^

**Field:** The array of SMB protocol dialects offered by the client during the NEGOTIATE request.

**Reference:** `MS-SMB2 §2.2.3 — SMB2 NEGOTIATE Request (Dialects) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-b004-1a2cebaa3425>`_

**Keyword Reference:** :ref:`smb.version <smb-keyword-version>`

**Network Monitoring:**
Inventory the full set of SMB dialects advertised by clients to identify legacy systems still offering SMBv1, supporting deprecation and vulnerability remediation programs.

**Threat Hunting:**
Detect clients that advertise an unusually narrow or spoofed dialect list, which may indicate a non-standard SMB implementation such as a toolset (e.g., Impacket) used for exploitation or lateral movement.

smb.client_dialects.0
^^^^^^^^^^^^^^^^^^^^^

**Field:** The first (highest-priority) SMB dialect offered by the client in the NEGOTIATE request.

**Reference:** `MS-SMB2 §2.2.3 — SMB2 NEGOTIATE Request (Dialects) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-b004-1a2cebaa3425>`_

**Network Monitoring:**
Identify the highest-priority dialect offered by SMB clients to assess whether modern dialect negotiation is occurring and flag clients stuck on older protocol versions.

**Threat Hunting:**
Hunt for clients whose leading dialect is SMBv1 (``NT LM 0.12``) in environments where SMBv1 is disabled, as this may indicate EternalBlue-style exploit attempts or non-compliant attacker tooling.

smb.client_guid
^^^^^^^^^^^^^^^

**Field:** The globally unique identifier sent by the client during SMB2 session negotiation to identify itself to the server.

**Reference:** `MS-SMB2 §2.2.3 — SMB2 NEGOTIATE Request (ClientGuid) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e14db7ff-763a-4263-b004-1a2cebaa3425>`_

**Network Monitoring:**
Track unique client GUIDs over time to maintain an inventory of SMB clients connecting to each server, enabling rapid detection of new or unrecognized endpoints joining the environment.

**Threat Hunting:**
Identify client GUIDs that appear on multiple source IPs within a short window, which may indicate GUID spoofing or a single attacker tool rotating source addresses while reusing the same client identity.

smb.command
^^^^^^^^^^^

**Field:** The SMB command or operation type (e.g., SMB2_CREATE, SMB2_READ) being executed in the transaction.

**Reference:** `MS-SMB2 §2.2.1.2 — SMB2 Packet Header (Command) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4>`_

**Network Monitoring:**
Aggregate SMB command frequencies to establish normal workload profiles for file servers and detect sudden changes in command mix that may indicate application issues.

**Threat Hunting:**
Search for rare or dangerous SMB commands such as NT_CREATE targeting sensitive paths, or SESSION_SETUP anomalies, which are often part of exploitation frameworks performing reconnaissance or persistence.

smb.created
^^^^^^^^^^^

**Field:** The timestamp recording when the file or directory was originally created, as reported in the SMB response.

**Reference:** `MS-FSCC §2.4.7 — FileBasicInformation (CreationTime) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/16023025-8a78-492f-8b96-c873b042ac50>`_

**Network Monitoring:**
Monitor file creation timestamps on shared directories to audit new file additions, supporting data lifecycle management and storage capacity tracking.

**Threat Hunting:**
Identify files created via SMB with timestamps that predate the session (timestamp manipulation), or new executables and scripts created in unusual paths, which may indicate malware dropping or webshell placement.

smb.dcerpc
^^^^^^^^^^

**Field:** The container object holding all DCE/RPC-over-SMB named pipe transaction details for the session.

**Reference:** `MS-RPCE — Remote Procedure Call Protocol Extensions <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Detect DCE/RPC-over-SMB activity to ensure only authorized remote procedure call traffic is flowing on the network, supporting audits of administrative tool usage such as PsExec and WMI.

**Threat Hunting:**
Hunt for SMB sessions containing DCE/RPC sub-events, particularly from workstations to workstations rather than to domain controllers, which is a strong indicator of lateral movement via remote service execution.

smb.dcerpc.call_id
^^^^^^^^^^^^^^^^^^

**Field:** The numeric identifier used to match a DCE/RPC request with its corresponding response within a session.

**Reference:** `MS-RPCE §2.2.2.4 — rpcconn_request_hdr_t (call_id) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Use ``call_id`` to correlate multi-fragment DCE/RPC requests and responses within an SMB session, enabling accurate reconstruction of RPC call sequences for protocol analysis and troubleshooting.

**Threat Hunting:**
Track ``call_id`` sequences for anomalies such as out-of-order or duplicate IDs, which may indicate fragmentation-based evasion techniques used by exploit payloads to bypass RPC inspection.

smb.dcerpc.interfaces
^^^^^^^^^^^^^^^^^^^^^

**Field:** The array of DCE/RPC interface bindings negotiated at the start of the RPC session over SMB.

**Reference:** `MS-RPCE §2.2.2.3 — rpcconn_bind_hdr_t (p_context_elem) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Inventory all DCE/RPC interfaces negotiated over SMB to document which remote management interfaces are actively in use, supporting attack surface reduction efforts.

**Threat Hunting:**
Detect negotiation of high-risk DCE/RPC interfaces such as IRemoteActivation (DCOM) or SVCCTL (Service Control Manager) over SMB, which are commonly abused for remote code execution and lateral movement.

smb.dcerpc.interfaces.0
^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The first DCE/RPC interface entry in the interfaces array, representing the primary binding negotiated.

**Reference:** `MS-RPCE §2.2.2.3 — rpcconn_bind_hdr_t (p_context_elem) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Track the primary DCE/RPC interface established per SMB session to classify sessions by their administrative function (file sharing, print, registry, etc.) and measure usage trends.

**Threat Hunting:**
Alert on sessions where the leading DCE/RPC interface is associated with known exploitation targets such as MS-RPRN (Print Spooler) or MS-EFSR (Encrypting File System), which are linked to PrintNightmare and PetitPotam.

smb.dcerpc.interfaces.0.ack_reason
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The reason code returned by the server explaining why a DCE/RPC bind request was accepted or rejected.

**Reference:** `MS-RPCE §2.2.2.4 — rpcconn_bind_ack_hdr_t (p_reason_t) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Monitor DCE/RPC bind acknowledgment reasons to detect interface negotiation failures that may indicate misconfigured services or incompatible client and server versions.

**Threat Hunting:**
Identify sessions where ``ack_reason`` indicates rejection of a bind attempt followed by immediate retry on a different interface UUID, a pattern consistent with automated tools probing for exploitable RPC interfaces.

smb.dcerpc.interfaces.0.ack_result
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The numeric result code indicating whether the DCE/RPC interface bind was accepted (0) or rejected (non-zero).

**Reference:** `MS-RPCE §2.2.2.4 — rpcconn_bind_ack_hdr_t (p_result_t) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Baseline the ratio of accepted versus rejected DCE/RPC interface binds to detect service degradation or configuration drift across the server infrastructure.

**Threat Hunting:**
Hunt for high volumes of failed ``ack_result`` (non-zero) values from a single source, which indicates systematic enumeration or brute-force probing of DCE/RPC interfaces, a common pre-exploitation reconnaissance step.

smb.dcerpc.interfaces.0.uuid
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The universally unique identifier (UUID) that identifies the specific DCE/RPC interface being bound in the session.

**Reference:** `MS-RPCE §2.2.2.3 — p_syntax_id_t (if_uuid) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Maintain a whitelist of approved DCE/RPC interface UUIDs and alert when sessions negotiate interfaces outside that list, supporting change control for remote management capabilities.

**Threat Hunting:**
Match negotiated UUIDs against threat intelligence databases of known exploitable RPC interfaces (e.g., ``12345778-1234-abcd-ef00-0123456789ab`` for LSA) to identify exploitation attempts targeting authentication services.

smb.dcerpc.interfaces.0.version
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The major/minor version number of the DCE/RPC interface being negotiated in the bind request.

**Reference:** `MS-RPCE §2.2.2.3 — p_syntax_id_t (if_version) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Track DCE/RPC interface version numbers to identify outdated interface versions in use that may correspond to unpatched or legacy protocol implementations.

**Threat Hunting:**
Detect requests for unusually old interface versions that correspond to known vulnerable implementations, which may indicate an attacker deliberately downgrading the interface version to trigger a specific vulnerability.

smb.dcerpc.opnum
^^^^^^^^^^^^^^^^

**Field:** The operation number identifying which specific procedure or method is being called on the bound DCE/RPC interface.

**Reference:** `MS-RPCE §2.2.2.7 — rpcconn_request_hdr_t (opnum) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Profile the distribution of DCE/RPC operation numbers per interface to understand which remote operations are routinely invoked, establishing a baseline for operational anomaly detection.

**Threat Hunting:**
Alert on DCE/RPC opnum values mapped to dangerous operations such as CreateService (opnum 12 on SVCCTL) or DRSGetNCChanges (opnum 3 on DRSUAPI), which are used in PsExec-style attacks and DCSync credential theft.

smb.dcerpc.req
^^^^^^^^^^^^^^

**Field:** The sub-object containing metadata about the DCE/RPC request, including fragment count and stub data size.

**Reference:** `MS-RPCE §2.2.2.7 — rpcconn_request_hdr_t <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Inspect DCE/RPC request metadata to measure payload sizes and fragment counts for capacity planning and to detect excessively large RPC requests that may cause performance issues.

**Threat Hunting:**
Identify DCE/RPC requests with abnormally large stub data that may carry shellcode or exploit payloads, especially when sent to sensitive interfaces like NETLOGON or SAMR.

smb.dcerpc.req.frag_cnt
^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The number of PDU fragments used to transmit the DCE/RPC request payload.

**Reference:** `MS-RPCE §2.2.2.1 — Common Header Fields (PFC_LAST_FRAG / frag_length) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Monitor fragment counts for DCE/RPC requests to detect fragmentation patterns that deviate from normal application behavior, which may affect reassembly performance on the server.

**Threat Hunting:**
Detect unusually high fragment counts for DCE/RPC requests, a technique used to split malicious payloads across many fragments to evade IDS signatures that inspect individual fragments.

smb.dcerpc.req.stub_data_size
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The size in bytes of the stub data (serialized call parameters) carried in the DCE/RPC request.

**Reference:** `MS-RPCE §2.2.2.7 — rpcconn_request_hdr_t (stub data) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Track stub data sizes for common RPC operations to establish size norms and quickly flag sessions where request payloads are anomalously large or small compared to historical data.

**Threat Hunting:**
Hunt for ``stub_data_size`` values that far exceed the norm for a given opnum, as oversized stubs may contain exploit code, encoded payloads, or data being staged for exfiltration via RPC.

smb.dcerpc.request
^^^^^^^^^^^^^^^^^^

**Field:** The human-readable name of the DCE/RPC operation being requested, derived from the interface UUID and opnum.

**Reference:** `MS-RPCE — Remote Procedure Call Protocol Extensions <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Log the human-readable DCE/RPC request name alongside the opnum to simplify audits of remote administrative operations and produce compliance-friendly reports of who called what RPC method.

**Threat Hunting:**
Search for DCE/RPC request names associated with credential access such as ``SamrGetGroupsForUser`` or ``LsarEnumeratePrivileges``, which indicate an attacker performing Active Directory reconnaissance via SMB.

smb.dcerpc.res
^^^^^^^^^^^^^^

**Field:** The sub-object containing metadata about the DCE/RPC response, including fragment count and stub data size.

**Reference:** `MS-RPCE §2.2.2.8 — rpcconn_response_hdr_t <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Examine DCE/RPC response metadata to correlate request and response sizes, helping to identify chatty applications or misbehaving services that generate excessive RPC traffic.

**Threat Hunting:**
Flag sessions where the DCE/RPC response stub data is unexpectedly large for operations that should return minimal data (e.g., a service start confirmation), which may indicate data injection or response manipulation.

smb.dcerpc.res.frag_cnt
^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The number of PDU fragments used to transmit the DCE/RPC response payload from the server.

**Reference:** `MS-RPCE §2.2.2.1 — Common Header Fields (PFC_LAST_FRAG / frag_length) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Measure server-side response fragmentation to identify network conditions or MTU settings that cause excessive fragmentation, impacting SMB/RPC performance.

**Threat Hunting:**
Detect high response fragment counts from servers as a potential indicator of large data responses being streamed back to a client, which could represent bulk credential or data harvesting via RPC.

smb.dcerpc.res.stub_data_size
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The size in bytes of the stub data (return values) carried in the DCE/RPC response.

**Reference:** `MS-RPCE §2.2.2.8 — rpcconn_response_hdr_t (stub data) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Monitor response stub data sizes to detect unusually large return payloads from RPC servers, which could indicate application errors or unexpected data being returned.

**Threat Hunting:**
Hunt for large response stubs from LSASS-targeting RPC operations, as oversized responses to credential-related calls may indicate successful credential enumeration or pass-the-hash preparation.

smb.dcerpc.response
^^^^^^^^^^^^^^^^^^^

**Field:** The human-readable name of the DCE/RPC response, corresponding to the operation that was called.

**Reference:** `MS-RPCE — Remote Procedure Call Protocol Extensions <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/b6090550-aa3f-4fa2-a729-45b9d38c0552>`_

**Network Monitoring:**
Capture DCE/RPC response names to audit successful completions of remote operations and build an activity log of administrative actions performed over SMB.

**Threat Hunting:**
Correlate DCE/RPC response names with threat intelligence to identify successful execution of dangerous operations (e.g., a successful ``DRSGetNCChanges`` response confirming a DCSync attack completed).

smb.dialect
^^^^^^^^^^^

**Field:** The SMB protocol dialect mutually agreed upon by client and server after the NEGOTIATE exchange completes (e.g., SMB 2.1, SMB 3.1.1).

**Reference:** `MS-SMB2 §2.2.4 — SMB2 NEGOTIATE Response (DialectRevision) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5>`_

**Keyword Reference:** :ref:`smb.version <smb-keyword-version>`

**Network Monitoring:**
Inventory the negotiated SMB dialects across all sessions to identify the prevalence of SMBv1, SMBv2, and SMBv3 in the environment, guiding protocol hardening and deprecation timelines.

**Threat Hunting:**
Detect sessions where SMBv1 (dialect ``NT LM 0.12``) is negotiated in environments where it is supposed to be disabled, as this may indicate EternalBlue exploitation attempts or deliberate downgrade attacks.

smb.directory
^^^^^^^^^^^^^

**Field:** The name of the directory being accessed or created in the SMB file operation.

**Reference:** `MS-SMB2 §2.2.13 — SMB2 CREATE Request (FileName) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997>`_

**Network Monitoring:**
Track which directories are accessed most frequently over SMB to identify hot paths for storage optimization and to ensure critical directories have appropriate access controls in place.

**Threat Hunting:**
Hunt for SMB access to sensitive directories such as ``SYSVOL``, ``NETLOGON``, or ``C$\Windows\System32``, which are commonly targeted during group policy tampering, credential harvesting, and lateral movement.

smb.disposition
^^^^^^^^^^^^^^^

**Field:** The file disposition flag indicating how the server should handle the file if it already exists (e.g., create, open, overwrite, supersede).

**Reference:** `MS-SMB2 §2.2.13 — SMB2 CREATE Request (CreateDisposition) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997>`_

**Network Monitoring:**
Monitor file disposition flags to track file lifecycle events on shares and generate accurate file audit logs for compliance reporting.

**Threat Hunting:**
Identify sessions where file disposition indicates overwrite or supersede on executable or configuration files, which may indicate malware replacement of legitimate binaries or DLL hijacking via SMB.

smb.filename
^^^^^^^^^^^^

**Field:** The name of the file being accessed, created, read, written, or deleted in the SMB transaction.

**Reference:** `MS-SMB2 §2.2.13 — SMB2 CREATE Request (FileName) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997>`_

**Keyword Reference:** :ref:`file.name <smb-keyword-file-name>`

**Network Monitoring:**
Audit filenames accessed over SMB to enforce data governance policies, identify access to restricted file types, and generate file access reports for compliance audits.

**Threat Hunting:**
Search for SMB access to filenames matching known malware artifacts or credential files (e.g., ``ntds.dit``, ``SAM``, ``SYSTEM``) or reconnaissance tools (e.g., ``mimikatz.exe``, ``psexesvc.exe``) being transferred or executed remotely.

smb.fuid
^^^^^^^^

**Field:** An internal Suricata-assigned unique identifier for the file handle within an SMB session, used to correlate file-related events.

**Reference:** `OISF/suricata — SMB parser source <https://github.com/OISF/suricata/tree/master/rust/src/smb>`_

**Network Monitoring:**
Use file unique IDs to track a single file across multiple SMB operations within a session, enabling accurate per-file access counting and duration measurement for file server analytics.

**Threat Hunting:**
Correlate ``fuid`` values across read, write, and close events to reconstruct the full access history of a suspicious file, particularly when the filename is obfuscated or accessed through multiple handles.

smb.function
^^^^^^^^^^^^

**Field:** The high-level SMB function name (e.g., SMB2_NEGOTIATE, SMB2_SESSION_SETUP) describing the type of operation being performed.

**Reference:** `OISF/suricata — SMB parser source <https://github.com/OISF/suricata/tree/master/rust/src/smb>`_

**Network Monitoring:**
Profile the distribution of SMB functions invoked per session to compare against application-specific baselines and detect shifts caused by software updates or configuration changes.

**Threat Hunting:**
Detect unusual SMB function sequences such as NEGOTIATE followed immediately by NT_CREATE on admin shares without any prior authentication event, which is indicative of pass-the-hash or token impersonation attacks.

smb.id
^^^^^^

**Field:** The SMB message ID (MID) that uniquely identifies a request/response pair within a multiplexed SMB session.

**Reference:** `MS-SMB2 §2.2.1.2 — SMB2 Packet Header (MessageId) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4>`_

**Network Monitoring:**
Use SMB transaction IDs to correlate multi-part SMB exchanges within a session, enabling accurate reassembly of compound requests for protocol analysis and performance troubleshooting.

**Threat Hunting:**
Detect anomalous transaction ID patterns (e.g., sequential IDs resetting unexpectedly) that may indicate session hijacking or injection of forged SMB packets into an existing session.

smb.kerberos
^^^^^^^^^^^^

**Field:** The container object holding Kerberos authentication details extracted from the SMB session setup exchange.

**Reference:** `MS-KILE — Kerberos Protocol Extensions <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/2a32282e-dd48-4ad9-a542-609804b02cc9>`_

**Network Monitoring:**
Monitor the presence of Kerberos authentication in SMB sessions to ensure that domain-joined clients are authenticating correctly and that NTLM fallback is not occurring unexpectedly across the environment.

**Threat Hunting:**
Identify SMB sessions using Kerberos with unusual ticket attributes (e.g., forged PAC, unexpected realm) that may indicate Golden Ticket or Silver Ticket attacks being used to authenticate via SMB.

smb.kerberos.realm
^^^^^^^^^^^^^^^^^^

**Field:** The Kerberos realm (domain) name presented in the service ticket during SMB Kerberos authentication.

**Reference:** `RFC 4120 §6.1 — The Kerberos Version 5 Protocol (Realm) <https://www.rfc-editor.org/rfc/rfc4120#section-6.1>`_

**Network Monitoring:**
Track Kerberos realm values in SMB sessions to ensure all authentication is occurring within expected domains and to detect cross-realm ticket usage that may indicate multi-domain deployments or misconfigurations.

**Threat Hunting:**
Hunt for SMB sessions where the Kerberos realm does not match the organization's known domains, which may indicate forged tickets using a fabricated realm or cross-forest pass-the-ticket attacks.

smb.kerberos.snames
^^^^^^^^^^^^^^^^^^^

**Field:** The array of service principal name (SPN) components from the Kerberos ticket used during SMB authentication.

**Reference:** `RFC 4120 §6.2 — The Kerberos Version 5 Protocol (PrincipalName / sname) <https://www.rfc-editor.org/rfc/rfc4120#section-6.2>`_

**Network Monitoring:**
Inventory Kerberos service names (SPNs) requested during SMB sessions to maintain an accurate SPN inventory and detect orphaned or unauthorized service accounts being used for file access.

**Threat Hunting:**
Search for SMB sessions requesting Kerberos tickets for SPNs associated with high-value targets (e.g., ``krbtgt``, ``MSSQL``, ``HTTP``) over SMB, which may indicate Kerberoasting or SPN abuse for lateral movement.

smb.kerberos.snames.0
^^^^^^^^^^^^^^^^^^^^^

**Field:** The first component of the Kerberos service principal name, typically the service class (e.g., ``cifs``, ``host``).

**Reference:** `RFC 4120 §6.2 — The Kerberos Version 5 Protocol (PrincipalName / sname) <https://www.rfc-editor.org/rfc/rfc4120#section-6.2>`_

**Network Monitoring:**
Extract the primary service name from each SMB Kerberos exchange to classify sessions by target service, simplifying capacity and access reporting per service type.

**Threat Hunting:**
Alert on the primary SPN targeting administrative services (e.g., ``cifs/DC01``) from non-administrative workstations, which may indicate unauthorized privilege escalation or lateral movement toward domain controllers.

smb.max_read_size
^^^^^^^^^^^^^^^^^

**Field:** The maximum number of bytes the client is willing to receive in a single SMB READ response, negotiated during session setup.

**Reference:** `MS-SMB2 §2.2.4 — SMB2 NEGOTIATE Response (MaxReadSize) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5>`_

**Network Monitoring:**
Track negotiated maximum read sizes to understand the data transfer capabilities of clients and servers, and to identify clients requesting non-standard buffer sizes that may indicate compatibility issues.

**Threat Hunting:**
Detect clients negotiating unusually large maximum read sizes that deviate significantly from the environment norm, which may indicate a custom SMB implementation (e.g., Impacket) configured for high-speed data exfiltration.

smb.max_write_size
^^^^^^^^^^^^^^^^^^

**Field:** The maximum number of bytes the client is willing to send in a single SMB WRITE request, negotiated during session setup.

**Reference:** `MS-SMB2 §2.2.4 — SMB2 NEGOTIATE Response (MaxWriteSize) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5>`_

**Network Monitoring:**
Monitor negotiated maximum write sizes to baseline SMB upload capacity across client types and detect clients with degraded write buffer sizes that may experience performance issues.

**Threat Hunting:**
Identify clients negotiating very large write buffer sizes to file servers that do not normally receive large uploads, which could indicate bulk data staging or ransomware encrypting files across a network share.

smb.modified
^^^^^^^^^^^^

**Field:** The timestamp recording when the file's content was last modified, as reported in the SMB response.

**Reference:** `MS-FSCC §2.4.7 — FileBasicInformation (LastWriteTime) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/16023025-8a78-492f-8b96-c873b042ac50>`_

**Network Monitoring:**
Track file modification timestamps on monitored shares to support integrity monitoring workflows and detect unauthorized changes to critical configuration or executable files.

**Threat Hunting:**
Hunt for files where ``smb.modified`` is set to a date far in the past or future compared to the actual transaction time, which is a classic timestamp manipulation technique used by attackers to hide malware implants.

smb.named_pipe
^^^^^^^^^^^^^^

**Field:** The name of the named pipe being accessed over SMB, used as the transport layer for DCE/RPC communications.

**Reference:** `MS-SMB2 §2.2.13 — SMB2 CREATE Request (Named Pipe) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997>`_

**Keyword Reference:** :ref:`smb.named_pipe <smb-keyword-named-pipe>`

**Network Monitoring:**
Inventory named pipes used in SMB sessions to document legitimate inter-process communication channels and detect deviations from the expected set of named pipes in use.

**Threat Hunting:**
Detect SMB connections to named pipes associated with known attack frameworks, such as ``\PIPE\svcctl`` (PsExec), ``\PIPE\atsvc`` (at.exe scheduler), or randomly named pipes used by Cobalt Strike and Metasploit.

smb.ntlmssp
^^^^^^^^^^^

**Field:** The container object holding NTLM Security Support Provider (NTLMSSP) authentication details extracted from the SMB session.

**Reference:** `MS-NLMP — NT LAN Manager Authentication Protocol <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4>`_

**Network Monitoring:**
Monitor NTLM SSP authentication events in SMB sessions to track the prevalence of NTLM usage versus Kerberos, supporting efforts to reduce NTLM exposure and enforce modern authentication.

**Threat Hunting:**
Detect SMB sessions using NTLM authentication where Kerberos should be used, particularly targeting domain controllers, which may indicate NTLM relay attacks (e.g., Responder, ntlmrelayx) in progress.

smb.ntlmssp.domain
^^^^^^^^^^^^^^^^^^

**Field:** The Windows domain name provided by the client in the NTLMSSP authentication exchange.

**Reference:** `MS-NLMP §2.2.1.3 — AUTHENTICATE_MESSAGE (DomainName) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d87b8-3b8b-4d76-bbc8-f1b91971bfd7>`_

**Keyword Reference:** :ref:`smb.ntlmssp_domain <smb-keyword-ntlmssp-domain>`

**Network Monitoring:**
Track NTLM domain names in SMB authentications to inventory which domains are actively authenticating to file servers and detect accounts from unexpected domains accessing internal resources.

**Threat Hunting:**
Hunt for NTLM authentications with domain names that do not match the organization's Active Directory domains, which may indicate forged NTLM challenges, captured hashes being replayed, or rogue domain injection.

smb.ntlmssp.host
^^^^^^^^^^^^^^^^

**Field:** The hostname of the client machine as declared in the NTLMSSP authentication exchange.

**Reference:** `MS-NLMP §2.2.1.3 — AUTHENTICATE_MESSAGE (Workstation) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d87b8-3b8b-4d76-bbc8-f1b91971bfd7>`_

**Network Monitoring:**
Collect NTLM host identifiers from SMB sessions to maintain an inventory of systems authenticating via NTLM and correlate with known asset lists to detect unmanaged or shadow IT devices.

**Threat Hunting:**
Identify NTLM host values that do not correspond to any known hostname in the environment, which may indicate hash relay attacks where the attacker's machine is masquerading as a legitimate host.

smb.ntlmssp.user
^^^^^^^^^^^^^^^^

**Field:** The username of the account being authenticated via NTLMSSP in the SMB session.

**Reference:** `MS-NLMP §2.2.1.3 — AUTHENTICATE_MESSAGE (UserName) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/033d87b8-3b8b-4d76-bbc8-f1b91971bfd7>`_

**Keyword Reference:** :ref:`smb.ntlmssp_user <smb-keyword-ntlmssp-user>`

**Network Monitoring:**
Audit the list of users authenticating over SMB via NTLM to enforce account usage policies and detect service accounts or administrator accounts being used for interactive file access.

**Threat Hunting:**
Detect privileged accounts (domain admins, service accounts) authenticating via NTLM over SMB from unusual source hosts, which may indicate credential theft and reuse through pass-the-hash attacks.

smb.ntlmssp.version
^^^^^^^^^^^^^^^^^^^

**Field:** The Windows OS version information embedded in the NTLMSSP negotiate or authenticate message, indicating the client's platform.

**Reference:** `MS-NLMP §2.2.2.10 — VERSION (ProductMajorVersion / ProductMinorVersion) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4>`_

**Network Monitoring:**
Track NTLM protocol version usage (NTLMv1 vs NTLMv2) across the environment to identify systems still using the weak NTLMv1 protocol that must be upgraded or reconfigured for security compliance.

**Threat Hunting:**
Alert on SMB sessions using NTLMv1, which is trivially crackable and indicates either a misconfigured system or an attacker deliberately triggering a downgrade to capture easily crackable challenge-response hashes.

smb.rename
^^^^^^^^^^

**Field:** The container object holding the source and destination filenames for an SMB file rename operation.

**Reference:** `MS-FSCC §2.4.34 — FileRenameInformation <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1d2673a8-8fb9-4868-920a-775ccaa30cf8>`_

**Network Monitoring:**
Track file rename operations on SMB shares to audit file lifecycle events, support change management compliance, and detect unexpected renaming of application or system files.

**Threat Hunting:**
Detect executables or scripts being renamed to benign-looking filenames (e.g., ``.exe`` renamed to ``.txt``) immediately after transfer, a common technique to evade file-type-based endpoint controls after staging malware over SMB.

smb.rename.from
^^^^^^^^^^^^^^^

**Field:** The original filename or path of the file before it was renamed in the SMB operation.

**Reference:** `MS-FSCC §2.4.34 — FileRenameInformation (FileName — source) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1d2673a8-8fb9-4868-920a-775ccaa30cf8>`_

**Network Monitoring:**
Log the original filename in rename operations to maintain a complete file audit trail on shares, enabling reconstruction of file history for compliance or incident investigations.

**Threat Hunting:**
Identify renames originating from known malware filenames or suspicious paths, which may indicate an attacker renaming a dropped payload to disguise it as a legitimate file before execution.

smb.rename.to
^^^^^^^^^^^^^

**Field:** The new filename or path assigned to the file as a result of the SMB rename operation.

**Reference:** `MS-FSCC §2.4.34 — FileRenameInformation (FileName — destination) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1d2673a8-8fb9-4868-920a-775ccaa30cf8>`_

**Network Monitoring:**
Record the destination filename in rename operations to ensure renamed files remain within naming policy and to detect unexpected changes to protected filenames in critical directories.

**Threat Hunting:**
Hunt for renames where the destination filename matches a legitimate system binary (e.g., ``svchost.exe``, ``lsass.exe``), which may indicate DLL hijacking, binary masquerading, or persistence via filename spoofing.

smb.request
^^^^^^^^^^^

**Field:** The container object holding request-specific fields from the SMB session setup, such as native OS and LanManager strings sent by the client.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Request (NativeOS / NativeLanMan) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Log SMB request metadata to support full session reconstruction, enabling detailed protocol auditing and troubleshooting of failed file operations by replaying the exact request context.

**Threat Hunting:**
Analyze SMB request fields for anomalies such as unusually large security blobs, malformed headers, or out-of-spec values that may indicate exploit attempts targeting SMB parsing vulnerabilities.

smb.request.native_lm
^^^^^^^^^^^^^^^^^^^^^

**Field:** The LanManager software string self-reported by the client in the SMB session setup request.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Request (NativeLanMan) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Collect the native LanManager string from SMB requests to inventory client software versions connecting to file servers and identify outdated or unsupported LanManager implementations.

**Threat Hunting:**
Detect SMB clients claiming LanManager strings inconsistent with their stated OS (``smb.request.native_os``), or claiming generic strings like ``"Samba"`` or empty values, which is common with Impacket-based tools used in attacks.

smb.request.native_os
^^^^^^^^^^^^^^^^^^^^^

**Field:** The operating system string self-reported by the client in the SMB session setup request.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Request (NativeOS) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Aggregate native OS strings from SMB requests to maintain a software inventory of file server clients and flag systems reporting outdated operating system versions requiring upgrade or decommission.

**Threat Hunting:**
Identify SMB clients reporting OS strings inconsistent with the environment (e.g., ``"Unix"`` or ``"Windows 6.1"`` in a Windows 11 fleet), as attack tools like Impacket use non-standard OS strings that stand out from legitimate clients.

smb.response
^^^^^^^^^^^^

**Field:** The container object holding response-specific fields from the SMB session setup, such as native OS and LanManager strings sent by the server.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Response (NativeOS / NativeLanMan) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Capture SMB response metadata to monitor server-side behavior, detect error rates, and validate that servers are responding correctly to client requests across the file serving infrastructure.

**Threat Hunting:**
Correlate SMB error responses (e.g., ``STATUS_ACCESS_DENIED``) with preceding requests to identify systematic access probing, where an attacker tests permissions across multiple shares or paths before finding a writable target.

smb.response.native_lm
^^^^^^^^^^^^^^^^^^^^^^

**Field:** The LanManager software string self-reported by the server in the SMB session setup response.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Response (NativeLanMan) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Inventory LanManager versions reported by SMB servers to ensure servers are running current software versions and to detect legacy servers that may lack modern security features.

**Threat Hunting:**
Detect servers reporting LanManager strings that suggest rogue or unauthorized SMB servers in the environment, such as Samba on unexpected hosts, which may be used for NTLM relay or credential capture.

smb.response.native_os
^^^^^^^^^^^^^^^^^^^^^^

**Field:** The operating system string self-reported by the server in the SMB session setup response.

**Reference:** `MS-CIFS §2.2.4.52 — SMB_COM_NEGOTIATE Response (NativeOS) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Track server OS strings in SMB responses to validate that all file servers are running approved operating system versions and to trigger alerts when new server OS versions appear without change management records.

**Threat Hunting:**
Identify SMB responses from servers claiming OS versions inconsistent with deployed infrastructure, as rogue SMB servers used in relay or man-in-the-middle attacks often reveal themselves through mismatched OS strings.

smb.server_guid
^^^^^^^^^^^^^^^

**Field:** The globally unique identifier assigned to the SMB server, returned during the NEGOTIATE response to uniquely identify the server instance.

**Reference:** `MS-SMB2 §2.2.4 — SMB2 NEGOTIATE Response (ServerGuid) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/63abf97c-0d09-47e2-88d6-6bfa552949a5>`_

**Network Monitoring:**
Use server GUIDs to uniquely identify SMB servers across sessions and correlate traffic to specific server instances, even when IP addresses change due to load balancing or failover.

**Threat Hunting:**
Detect changes in ``server_guid`` for a known IP address, which may indicate a rogue SMB server has replaced or is impersonating a legitimate server, a technique used in SMB relay and man-in-the-middle attacks.

smb.service
^^^^^^^^^^^

**Field:** The SMB service type being connected to, such as a disk share, named pipe (IPC$), or printer share.

**Reference:** `MS-SMB2 §2.2.9 — SMB2 TREE_CONNECT Request (Path / ShareType) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/652e0c14-5014-4470-999d-b175a9e028bb>`_

**Network Monitoring:**
Track SMB service types accessed per session to understand whether connections are for file sharing, printing, or inter-process communication, enabling service-level capacity and usage reporting.

**Threat Hunting:**
Identify SMB sessions connecting to ``IPC$`` or ``ADMIN$`` services from unexpected clients, as these administrative shares are commonly used as footholds for lateral movement and remote execution.

smb.service.request
^^^^^^^^^^^^^^^^^^^

**Field:** The service type string sent by the client when requesting a tree connection (e.g., ``"IPC"``, ``"?????"``, ``"A:"``).

**Reference:** `MS-CIFS §2.2.4.7 — SMB_COM_TREE_CONNECT_ANDX Request (Service) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Log the service requested by SMB clients to audit access patterns and ensure that only authorized service types are being requested from each server segment.

**Threat Hunting:**
Alert on SMB service requests for ``IPC$`` immediately following failed authentication attempts, as this pattern is consistent with pass-the-hash tooling that probes ``IPC$`` after obtaining a valid hash.

smb.service.response
^^^^^^^^^^^^^^^^^^^^

**Field:** The service type string returned by the server confirming the type of resource granted in the tree connection response.

**Reference:** `MS-CIFS §2.2.4.7 — SMB_COM_TREE_CONNECT_ANDX Response (Service) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/c2158eb6-303a-4519-8c0e-8bece5bb9896>`_

**Network Monitoring:**
Monitor service response confirmations to detect cases where service access is unexpectedly granted or denied, supporting access control validation and audit compliance.

**Threat Hunting:**
Correlate service responses granting access to ``ADMIN$`` or ``C$`` with the source accounts and IPs involved, flagging cases where non-administrative users gain access to administrative shares, indicating privilege escalation.

smb.session_id
^^^^^^^^^^^^^^

**Field:** The numeric identifier assigned by the server to uniquely identify an authenticated SMB user session.

**Reference:** `MS-SMB2 §2.2.1.2 — SMB2 Packet Header (SessionId) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4>`_

**Network Monitoring:**
Use session IDs to group all SMB transactions belonging to a single authenticated session, enabling per-user activity reporting and accurate session duration and volume metrics.

**Threat Hunting:**
Track session IDs across events to detect session ID reuse or unexpected session ID changes mid-flow, which may indicate session hijacking or forged session tokens in SMB attacks.

smb.set_info
^^^^^^^^^^^^

**Field:** The container object holding details of an SMB SET_INFO operation used to modify file or directory metadata.

**Reference:** `MS-SMB2 §2.2.39 — SMB2 SET_INFO Request <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ee9614c4-be54-4a3c-98f1-769a7032a0e4>`_

**Network Monitoring:**
Monitor SMB SET_INFO operations to track file and directory attribute changes on shares, providing visibility into metadata modifications that complement file content change auditing.

**Threat Hunting:**
Detect SET_INFO operations targeting file timestamps, permissions, or security descriptors on sensitive files, which attackers use to cover tracks after modifying or planting files on a share.

smb.set_info.class
^^^^^^^^^^^^^^^^^^

**Field:** The information class category specified in the SET_INFO request, defining the type of metadata being set (e.g., FileBasicInfo, FileSecurityInfo).

**Reference:** `MS-SMB2 §2.2.39 — SMB2 SET_INFO Request (InfoType / FileInformationClass) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ee9614c4-be54-4a3c-98f1-769a7032a0e4>`_

**Network Monitoring:**
Log the information class of SET_INFO requests to categorize the type of metadata being changed and build per-class baselines for normal administrative activity.

**Threat Hunting:**
Alert on SET_INFO requests using ``FileBasicInfo`` to overwrite timestamps on recently written files, a classic anti-forensics technique used after malware is dropped to make it appear older than the compromise.

smb.set_info.info_level
^^^^^^^^^^^^^^^^^^^^^^^

**Field:** The specific information level within the SET_INFO class, further defining which file or directory attributes are being written.

**Reference:** `MS-FSCC §2.4 — File Information Classes <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/4718fc6a-9c4d-47e0-acfb-b1594c4f8d3f>`_

**Network Monitoring:**
Track the specific info level within each SET_INFO class to produce granular audit logs of attribute changes, supporting compliance requirements for file integrity monitoring on regulated shares.

**Threat Hunting:**
Hunt for info levels associated with security descriptor or ACL modification (e.g., ``FileSecurityInfo``), which may indicate an attacker weakening file permissions to enable persistent access or privilege escalation via a shared resource.

smb.share
^^^^^^^^^

**Field:** The name of the SMB network share being accessed (e.g., ``\\server\share``, ``C$``, ``IPC$``).

**Reference:** `MS-SMB2 §2.2.9 — SMB2 TREE_CONNECT Request (Path) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/652e0c14-5014-4470-999d-b175a9e028bb>`_

**Keyword Reference:** :ref:`smb.share <smb-keyword-share>`

**Network Monitoring:**
Monitor which shares are being accessed and by whom to enforce data access policies, generate compliance access reports, and identify under-used or over-accessed shares that need reconfiguration.

**Threat Hunting:**
Hunt for access to sensitive administrative shares (``C$``, ``ADMIN$``, ``IPC$``) from non-administrative workstations, which is a primary indicator of lateral movement and remote execution attempts across the network.

smb.share_type
^^^^^^^^^^^^^^

**Field:** The type of the SMB share being connected to: disk (file storage), pipe (named pipe/IPC), or print (printer).

**Reference:** `MS-SMB2 §2.2.10 — SMB2 TREE_CONNECT Response (ShareType) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dd34e26c-a75e-47fa-aab2-6efc27502e96>`_

**Network Monitoring:**
Classify SMB sessions by share type to generate accurate breakdowns of file sharing versus administrative versus printing traffic volumes for network planning.

**Threat Hunting:**
Detect unexpected pipe-type share connections from non-server hosts, as named pipe connections are the primary transport for DCE/RPC-based attack techniques including remote service installation and LSASS access.

smb.size
^^^^^^^^

**Field:** The size in bytes of the file being accessed or the data being transferred in the SMB operation.

**Reference:** `MS-FSCC §2.4.41 — FileStandardInformation (EndOfFile) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/5afa7f66-619c-48f3-955f-68d4b6f9d34b>`_

**Network Monitoring:**
Track file sizes transferred over SMB to identify large file movements that may impact network performance and to enforce data transfer limits defined by data governance policies.

**Threat Hunting:**
Identify unusually large file writes or reads to shares that do not normally handle large files, which may indicate bulk data exfiltration, ransomware encryption activity, or large malware payload staging.

smb.status
^^^^^^^^^^

**Field:** The human-readable NTSTATUS string describing the outcome of the SMB operation (e.g., ``STATUS_SUCCESS``, ``STATUS_ACCESS_DENIED``).

**Reference:** `MS-ERREF §2.3.1 — NTSTATUS Values <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55>`_

**Network Monitoring:**
Monitor SMB status messages to detect elevated error rates on file servers that indicate service degradation, misconfiguration, or exhausted resources.

**Threat Hunting:**
Analyze patterns of ``STATUS_LOGON_FAILURE`` and ``STATUS_ACCESS_DENIED`` errors from a single source, as repeated failures followed by success are characteristic of brute-force or credential-stuffing attacks against SMB.

smb.status_code
^^^^^^^^^^^^^^^

**Field:** The raw numeric NTSTATUS code returned by the server indicating the result of the SMB operation.

**Reference:** `MS-ERREF §2.3.1 — NTSTATUS Values <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55>`_

**Network Monitoring:**
Track numeric SMB status codes to build error rate dashboards, correlate error spikes with change events, and feed alerting pipelines with structured, machine-readable status information.

**Threat Hunting:**
Hunt for specific status codes associated with known attack behaviors, such as ``0xC000006D`` (STATUS_LOGON_FAILURE) in bulk, or ``0x00000000`` following a series of failures, indicating a successful brute-force completion.

smb.tree_id
^^^^^^^^^^^

**Field:** The numeric identifier assigned by the server to a specific share connection (tree connect) within an SMB session.

**Reference:** `MS-SMB2 §2.2.1.2 — SMB2 Packet Header (TreeId) <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4>`_

**Network Monitoring:**
Use tree IDs to track individual share connections within a multiplexed SMB session, allowing per-share activity attribution even when a single session accesses multiple shares simultaneously.

**Threat Hunting:**
Detect sessions that open an unusually high number of tree connections within a short time, which may indicate automated share enumeration tools scanning for accessible resources across a server.


One can restrict which transactions are logged by using the "types" field in the
suricata.yaml file. If this field is not specified, all transactions types are logged.
9 values can be specified with this field as shown below:

Configuration::

    - eve-log:
        enabled: yes
        type: file
        filename: eve.json
        types:
          - smb:
              types: [file, tree_connect, negotiate, dcerpc, create,
                session_setup, ioctl, rename, set_file_path_info, generic]

Examples of SMB logging:

Pipe open::

    "smb": {
      "id": 1,
      "dialect": "unknown",
      "command": "SMB2_COMMAND_CREATE",
      "status": "STATUS_SUCCESS",
      "status_code": "0x0",
      "session_id": 4398046511201,
      "tree_id": 1,
      "filename": "atsvc",
      "disposition": "FILE_OPEN",
      "access": "normal",
      "created": 0,
      "accessed": 0,
      "modified": 0,
      "changed": 0,
      "size": 0,
      "fuid": "0000004d-0000-0000-0005-0000ffffffff"
    }

File/pipe close::

  "smb": {
    "id": 15,
    "dialect": "2.10",
    "command": "SMB2_COMMAND_CLOSE",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 4398046511121,
    "tree_id": 1,
  }

Tree connect (share open)::

  "smb": {
    "id": 3,
    "dialect": "2.10",
    "command": "SMB2_COMMAND_TREE_CONNECT",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 4398046511121,
    "tree_id": 1,
    "share": "\\\\admin-pc\\c$",
    "share_type": "FILE"
  }

Dialect negotiation from SMB1 to SMB2 dialect 2.10::

  "smb": {
    "id": 1,
    "dialect": "2.??",
    "command": "SMB1_COMMAND_NEGOTIATE_PROTOCOL",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 0,
    "tree_id": 0,
    "client_dialects": [
      "PC NETWORK PROGRAM 1.0",
      "LANMAN1.0",
      "Windows for Workgroups 3.1a",
      "LM1.2X002",
      "LANMAN2.1",
      "NT LM 0.12",
      "SMB 2.002",
      "SMB 2.???"
    ],
    "server_guid": "aec6e793-2b11-4019-2d95-55453a0ad2f1"
  }
  "smb": {
    "id": 2,
    "dialect": "2.10",
    "command": "SMB2_COMMAND_NEGOTIATE_PROTOCOL",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 0,
    "tree_id": 0,
    "client_dialects": [
      "2.02",
      "2.10"
    ],
    "client_guid": "601985d2-aad9-11e7-8494-00088bb57f27",
    "server_guid": "aec6e793-2b11-4019-2d95-55453a0ad2f1"
  }

SMB1 partial SMB1_COMMAND_SESSION_SETUP_ANDX::

    "request": {
      "native_os": "Unix",
      "native_lm": "Samba 3.9.0-SVN-build-11572"
    },
    "response": {
      "native_os": "Windows (TM) Code Name \"Longhorn\" Ultimate 5231",
      "native_lm": "Windows (TM) Code Name \"Longhorn\" Ultimate 6.0"
    }

DCERPC fields
~~~~~~~~~~~~~

* "request" (string): command. E.g. REQUEST, BIND.
* "response" (string): reply. E.g. RESPONSE, BINDACK or FAULT.
* "opnum" (integer): the opnum
* "call_id" (integer): the call id
* "frag_cnt" (integer): the number of fragments for the stub data
* "stub_data_size": total stub data size
* "interfaces" (array): list of interfaces
* "interfaces.uuid" (string): string representation of the UUID
* "interfaces.version" (string): interface version
* "interfaces.ack_result" (integer): ack result
* "interfaces.ack_reason" (integer): ack reason
* "interfaces.service" (string): service name for the UUID
* "interfaces.procedure" (string): procedure name for the UUID and opnum


DCERPC REQUEST/RESPONSE::

  "smb": {
    "id": 4,
    "dialect": "unknown",
    "command": "SMB2_COMMAND_IOCTL",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 4398046511201,
    "tree_id": 0,
    "dcerpc": {
      "request": "REQUEST",
      "response": "RESPONSE",
      "opnum": 0,
      "req": {
        "frag_cnt": 1,
        "stub_data_size": 136
      },
      "res": {
        "frag_cnt": 1,
        "stub_data_size": 8
      },
      "call_id": 2
    }
  }

DCERPC BIND/BINDACK::

  "smb": {
    "id": 53,
    "dialect": "2.10",
    "command": "SMB2_COMMAND_WRITE",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 35184439197745,
    "tree_id": 1,
    "dcerpc": {
      "request": "BIND",
      "response": "BINDACK",
      "interfaces": [
        {
          "uuid": "12345778-1234-abcd-ef00-0123456789ac",
          "service": "samr",
          "version": "1.0",
          "ack_result": 2,
          "ack_reason": 0
        },
        {
          "uuid": "12345778-1234-abcd-ef00-0123456789ac",
          "service": "samr",
          "version": "1.0",
          "ack_result": 0,
          "ack_reason": 0
        },
        {
          "uuid": "12345778-1234-abcd-ef00-0123456789ac",
          "service": "samr",
          "version": "1.0",
          "ack_result": 3,
          "ack_reason": 0
        }
      ],
      "call_id": 2
    }

NTLMSSP fields
~~~~~~~~~~~~~~

* "domain" (string): the Windows domain.
* "user" (string): the user.
* "host" (string): the host.
* "version" (string): the client version.

Example::

    "ntlmssp": {
      "domain": "VNET3",
      "user": "administrator",
      "host": "BLU",
      "version": "60.230 build 13699 rev 188"
    }

More complete example::

  "smb": {
    "id": 3,
    "dialect": "NT LM 0.12",
    "command": "SMB1_COMMAND_SESSION_SETUP_ANDX",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 2048,
    "tree_id": 0,
    "ntlmssp": {
      "domain": "VNET3",
      "user": "administrator",
      "host": "BLU",
      "version": "60.230 build 13699 rev 188"
    },
    "request": {
      "native_os": "Unix",
      "native_lm": "Samba 3.9.0-SVN-build-11572"
    },
    "response": {
      "native_os": "Windows (TM) Code Name \"Longhorn\" Ultimate 5231",
      "native_lm": "Windows (TM) Code Name \"Longhorn\" Ultimate 6.0"
    }
  }

Kerberos fields
~~~~~~~~~~~~~~~

* "kerberos.realm" (string): the Kerberos Realm.
* "kerberos.snames (array of strings): snames.

Example::

  "smb": {
    "dialect": "2.10",
    "command": "SMB2_COMMAND_SESSION_SETUP",
    "status": "STATUS_SUCCESS",
    "status_code": "0x0",
    "session_id": 35184439197745,
    "tree_id": 0,
    "kerberos": {
      "realm": "CONTOSO.LOCAL",
      "snames": [
        "cifs",
        "DC1.contoso.local"
      ]
    }
  }


Event type: BITTORRENT-DHT
--------------------------

Common fields:
~~~~~~~~~~~~~~

* "transaction_id" (hex): the unique id of the transaction, generated by node making the request (a.k.a the querying node). Same transaction_id is echoed back by responding nodes.
* "client_version" (hex): identifies the type and version of the bittorrent-dht client. Some implementations may be missing this field.

Extra fields:
~~~~~~~~~~~~~
Packets should also contain one of either the fields:

| error

* "error": details of an error which occurred while processing the request
   * "error.num" (num): the error code
   * "error.msg" (string): the error message

| request_type and request

* "request_type" (string): the type of the request (a.k.a. the query). Included if this packet was a request
* "request": a request (a.k.a. a query) sent by the bittorrent-dht client
   * "request.id" (hex): the node ID of the node which sent the request (20 bytes in network byte order)
   * "request.target" (hex): the target node ID. Used by the find_node request_type
   * "request.info_hash" (hex): info hash of target torrent (20 bytes). Used by the get_peers and announce_peer request_types
   * "request.token" (hex): token key received from previous get_peers request. Used by the announce_peer request type
   * "request.implied_port" (num): 0 or 1, if 1 ignore provided port and use source port of UDP packet. Used by the announce_peer request_type
   * "request.port" (num): port on which peer will download torrent. Used by the announce_peer request_type

| response

* "response": a response to the client's request
   * "response.id" (hex): the node ID of the node which sent the response (20 bytes in network byte order)
   * "response.nodes" (array): find_node/get_peers - a list of info objects for target node or K(8) closest good nodes in routing table
   * "response.nodes6" (array): find_node/get_peers - a list of info objects for target node or K(8) closest good nodes in routing table (ipv6)
   * "response.values" (array): list of compact peer info strings. Used by the get_peers request_type
   * "response.token" (hex): token key required for sender's future announce_peer query

| node object

* "id" (hex): node ID
* "ip" (string): IPv4 or IPv6 address of node
* "port" (integer): node port

| peer object (values array)

* "ip" (string): IPv6 or IPv6 address of node
* "port" (integer): node port

Examples:
~~~~~~~~~

Ping and response::

  "bittorrent_dht": {
    "transaction_id": "0c17",
    "client_version": "4c540126",
    "request_type": "ping",
    "request": {
      "id": "41aff1580119f074e2f537f231f12adf684f0d1f"
    }
  }

  "bittorrent_dht": {
    "transaction_id": "0c17",
    "client_version": "5554b50c",
    "response": {
      "id": "42aeb304a0845b3b9ee089327b48967b8e87b2e2"
    }
  }

Find_node and response::

  "bittorrent_dht": {
    "transaction_id": "420f0000",
    "client_version": "5554b50c",
    "request_type": "find_node",
    "request": {
      "id": "37579bad1bad166af4329508096fae8c553c6cf4",
      "target": "37579bad1bad166af4329508096fae8c553c6cf4"
    }
  }

Get_peers and response with values param::

  "bittorrent_dht": {
    "transaction_id": "05e4",
    "client_version": "4c540126",
    "request_type": "get_peers",
    "request": {
      "id": "41aff1580119f074e2f537f231f12adf684f0d1f",
      "info_hash": "19a6fcfcba6cc2c6d371eb754074d095adb5d291"
    }
  }
  "bittorrent_dht": {
    "transaction_id": "05e4",
    "client_version": "555462d6",
    "response": {
      "id": "19a6f98be177e32e7b5bd77276d529f03e3ba8a9",
      "values": [
        {
          "ip": "45.238.190.2",
          "port": 6881
        },
        {
          "ip": "185.70.52.245",
          "port": 51215
        },
        {
          "ip": "45.21.238.247",
          "port": 55909
        },
        {
          "ip": "62.28.248.195",
          "port": 6881
        }
      ],
      "token": "c17094641ca8844d711120baecb2b5cf25435614"
    }
  }

Get_peers and response with nodes param::

   "bittorrent_dht": {
    "transaction_id": "44e6",
    "client_version": "4c540126",
    "request_type": "get_peers",
    "request": {
      "id": "41aff1580119f074e2f537f231f12adf684f0d1f",
      "info_hash": "19a6fcfcba6cc2c6d371eb754074d095adb5d291"
    }
  }

  "bittorrent_dht": {
    "transaction_id": "44e6",
    "response": {
      "id": "19a7c8f4f6d14d9f87a67671720633e551f30cb7",
      "values": [
        {
          "ip": "45.22.252.153",
          "port": 36798
        },
        {
          "ip": "94.41.206.37",
          "port": 30850
        },
        {
          "ip": "84.228.120.50",
          "port": 6881
        },
        {
          "ip": "178.81.206.84",
          "port": 12373
        },
        {
          "ip": "110.188.93.186",
          "port": 22223
        }
      ],
      "token": "c897ee539e02a54595b4d7cfb6319ad48e71b282"
    }
  }

Announce_peer and response::

  "bittorrent_dht": {
    "transaction_id": "aa",
    "request_type": "announce_peer",
    "request": {
      "id": "abcdefghij0123456789",
      "info_hash": "mnopqrstuvwxyz123456",
      "token": "aoeusnth",
      "port": 6881
    }
  }
  "bittorrent_dht": {
    "transaction_id": "aa",
    "response": {
      "id": "mnopqrstuvwxyz123456"
    }
  }

Announce_peer with implied_port param and response::

  "bittorrent_dht": {
    "transaction_id": "7fe9",
    "client_version": "4c540126",
    "request_type": "announce_peer",
    "request": {
      "id": "51bc83f53417a62a40e8a48170cad369a13fef3c",
      "info_hash": "19a6fcfcba6cc2c6d371eb754074d095adb5d291",
      "token": "cacbef35",
      "implied_port": 1,
      "port": 54892
    }
  }

  "bittorrent_dht": {
    "transaction_id": "7fe9",
    "client_version": "4c54012f",
    "response": {
      "id": "19a66dece45e0288ab75d141e0255738a1ce8508"
    }
  }

Sample error responses::

  "bittorrent_dht": {
    "transaction_id": "aa",
    "error": {
      "num": 201,
      "msg": "A Generic Error Ocurred"
    }
  }
  "bittorrent_dht": {
    "transaction_id": "aa",
    "error": {
      "num": 203,
      "msg": "Malformed Packet"
    }
  }

Event type: SSH
----------------

Fields
~~~~~~

* "proto_version": The protocol version transported with the ssh protocol (1.x, 2.x)
* "software_version": The software version used by end user
* "hassh.hash": MD5 of hassh algorithms of client or server
* "hassh.string": hassh algorithms of client or server
* "error": (per direction) unrecoverable parse failure: "invalid_banner" or
  "invalid_record". Present only when the direction failed; a failed
  direction is logged even when it parsed no banner, so the error field
  may be the only content of the direction object.
* "state": (per direction) the state the failure occurred in (banner,
  kex or session). Present only alongside the error field.

Hassh must be enabled in the Suricata config file (set 'app-layer.protocols.ssh.hassh' to 'yes').

Example of SSH logging:

::

  "ssh": {
    "client": {
        "proto_version": "2.0",
        "software_version": "OpenSSH_6.7",
        "hassh": {
            "hash": "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
            "string": "curve25519-sha256,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1,ext-info-c",
        }
     },
    "server": {
        "proto_version": "2.0",
        "software_version": "OpenSSH_6.7",
        "hassh": {
            "hash": "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
            "string": "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256",
        }
     }
  }

.. _eve-format-flow:

Event type: Flow
----------------

Fields
~~~~~~

* "pkts_toserver": total number of packets to server, include bypassed packets
* "pkts_toclient": total number of packets to client
* "bytes_toserver": total bytes count to server
* "bytes_toclient": total bytes count to client
* "bypassed.pkts_toserver": number of bypassed packets to server
* "bypassed.pkts_toclient": number of bypassed packets to client
* "bypassed.bytes_toserver": bypassed bytes count to server
* "bypassed.bytes_toclient": bypassed bytes count to client
* "start": date of start of the flow
* "end": date of end of flow (last seen packet)
* "age": duration of the flow
* "bypass": if the flow has been bypassed, it is set to "local" (internal bypass) or "capture"
* "state": display state of the flow (include "new", "established", "closed", "bypassed")
* "reason": mechanism that did trigger the end of the flow (include "timeout", "forced" and "shutdown")
* "alerted": "true" or "false" depending if an alert has been seen on flow
* "action": "pass" or "drop" depending if flow was PASS'ed or DROP'ed (no present if none)
* "tx_cnt": number of transactions seen in the flow (only present if flow has an application layer)
* "exception_policy": array consisting of exception policies that have been triggered by
  the flow:

    * "target": if an exception policy was triggered, what setting exceptions
      led to this (cf. :ref:`Exception Policy - Specific Settings<eps_settings>`).
    * "policy": if an exception policy was triggered, what policy was applied
      (to the flow or to any packet(s) from it).

Example ::

  "flow": {
    "pkts_toserver": 23,
    "pkts_toclient": 21,
    "bytes_toserver": 4884,
    "bytes_toclient": 7392,
    "bypassed": {
      "pkts_toserver": 10,
      "pkts_toclient": 8,
      "bytes_toserver": 1305,
      "bytes_toclient": 984
    },
    "start": "2019-05-28T23:32:29.025256+0200",
    "end": "2019-05-28T23:35:28.071281+0200",
    "age": 179,
    "bypass": "capture",
    "state": "bypassed",
    "reason": "timeout",
    "alerted": false,
    "action": "pass",
    "exception_policy": [
      {
        "target": "stream_midstream",
        "policy": "pass_flow"
      }
    ]
  }

Event type: RDP
---------------

Initial negotiations between RDP client and server are stored as transactions and logged.

Each RDP record contains a per-flow incrementing "tx_id" field.

The "event_type" field indicates an RDP event subtype. Possible values:

* "initial_request"
* "initial_response"
* "connect_request"
* "connect_response"
* "tls_handshake"

RDP type: Initial Request
~~~~~~~~~~~~~~~~~~~~~~~~~

The optional "cookie" field is a string identifier the RDP client has chosen to provide.

The optional "flags" field is a list of client directives. Possible values:

* "restricted_admin_mode_required"
* "redirected_authentication_mode_required"
* "correlation_info_present"

RDP type: Initial Response
~~~~~~~~~~~~~~~~~~~~~~~~~~

In the event of a standard initial response:

The "protocol" field is the selected protocol. Possible values:

* "rdp"
* "ssl"
* "hybrid"
* "rds_tls"
* "hybrid_ex"

The optional "flags" field is a list of support server modes. Possible values:

* "extended_client_data"
* "dynvc_gfx"
* "restricted_admin"
* "redirected_authentication"

Alternatively, in the event of an error-indicating initial response:

There will be no "protocol" or "flags" fields.

The "error_code" field will contain the numeric code provided by the RDP server.

The "reason" field will contain a text summary of this code. Possible values:

* "ssl required by server" (error code 0x1)
* "ssl not allowed by server" (error code 0x2)
* "ssl cert not on server" (error code 0x3)
* "inconsistent flags" (error code 0x4)
* "hybrid required by server" (error code 0x5)
* "ssl with user auth required by server" (error code 0x6)

RDP type: Connect Request
~~~~~~~~~~~~~~~~~~~~~~~~~

The optional "channel" field is a list of requested data channel names.

Common channels:

* "rdpdr" (device redirection)
* "cliprdr" (shared clipboard)
* "rdpsnd" (sound)

The optional "client" field is a sub-object that may contain the following:

* "version": RDP protocol version. Possible values are "v4", "v5", "v10.0", "v10.1", "v10.2", "v10.3", "v10.4", "v10.5", "v10.6", "v10.7", "unknown".
* "desktop_width": Numeric desktop width value.
* "desktop_height": Numeric desktop height value.
* "color_depth": Numeric color depth. Possible values are 4, 8, 15, 16, 24.
* "keyboard_layout": Locale identifier name, e.g., "en-US".
* "build": OS and SP level, e.g., "Windows XP", "Windows 7 SP1".
* "client_name": Client computer name.
* "keyboard_type": Possible values are "xt", "ico", "at", "enhanced", "1050", "9140", "jp".
* "keyboard_subtype": Numeric code for keyboard.
* "function_keys": Number of function keys on client keyboard.
* "ime": Input method editor (IME) file name.
* "product_id": Product id string.
* "serial_number": Numeric value.
* "capabilities": List of any of the following: "support_errinfo_pdf", "want_32bpp_session", "support_statusinfo_pdu", "strong_asymmetric_keys", "valid_connection_type", "support_monitor_layout_pdu", "support_netchar_autodetect", "support_dynvc_gfx_protocol", "support_dynamic_time_zone", "support_heartbeat_pdu".
* "id": Client product id string.
* "connection_hint": Possible values are "modem", "low_broadband", "satellite", "high_broadband", "wan", "lan", "autodetect".
* "physical_width": Numeric physical width of display.
* "physical_height": Numeric physical height of display.
* "desktop_orientation": Numeric angle of orientation.
* "scale_factor": Numeric scale factor of desktop.
* "device_scale_factor": Numeric scale factor of display.

RDP type: Connect Response
~~~~~~~~~~~~~~~~~~~~~~~~~~

With this event, the initial RDP negotiation is complete in terms of tracking and logging.

RDP type: TLS Handshake
~~~~~~~~~~~~~~~~~~~~~~~

With this event, the initial RDP negotiation is complete in terms of tracking and logging.

The session will use TLS encryption.

The "x509_serials" field is a list of observed certificate serial numbers, e.g., "16ed2aa0495f259d4f5d99edada570d1".

Examples
~~~~~~~~

RDP logging:

::

  "rdp": {
    "tx_id": 0,
    "event_type": "initial_request",
    "cookie": "A70067"
  }

  "rdp": {
    "tx_id": 1,
    "event_type": "initial_response"
  }

  "rdp": {
    "tx_id": 2,
    "event_type": "connect_request",
    "client": {
      "version": "v5",
      "desktop_width": 1152,
      "desktop_height": 864,
      "color_depth": 15,
      "keyboard_layout": "en-US",
      "build": "Windows XP",
      "client_name": "ISD2-KM84178",
      "keyboard_type": "enhanced",
      "function_keys": 12,
      "product_id": 1,
      "capabilities": [
        "support_errinfo_pdf"
      ],
      "id": "55274-OEM-0011903-00107"
    },
    "channels": [
      "rdpdr",
      "cliprdr",
      "rdpsnd"
    ]
  }

  "rdp": {
    "tx_id": 3,
    "event_type": "connect_response"
  }


RDP logging, with transition to TLS:

::

  "rdp": {
    "tx_id": 0,
    "event_type": "initial_request",
    "cookie": "AWAKECODI"
  }

  "rdp": {
    "tx_id": 1,
    "event_type": "initial_response",
    "server_supports": [
      "extended_client_data"
    ],
    "protocol": "hybrid"
  }

  "rdp": {
    "tx_id": 2,
    "event_type": "tls_handshake",
    "x509_serials": [
      "16ed2aa0495f259d4f5d99edada570d1"
    ]
  }

Event type: RFB
---------------

Fields
~~~~~~

* "server_protocol_version.major", "server_protocol_version.minor": The RFB protocol version offered by the server.
* "client_protocol_version.major", "client_protocol_version.minor": The RFB protocol version agreed by the client.
* "authentication.security_type": Security type agreed upon in the logged transaction, e.g. ``2`` is VNC auth.
* "authentication.vnc.challenge", "authentication.vnc.response": Only available when security type 2 is used. Contains the challenge and response byte buffers exchanged by the server and client as hex strings.
* "authentication.security_result": Result of the authentication process (``OK``, ``FAIL`` or ``TOOMANY``).
* "screen_shared": Boolean value describing whether the client requested screen sharing.
* "framebuffer": Contains metadata about the initial screen setup process. Only available when the handshake completed this far.
* "framebuffer.width", "framebuffer.height": Screen size as offered by the server.
* "framebuffer.name": Desktop name as advertised by the server.
* "framebuffer.pixel_format": Pixel representation information, such as color depth. See RFC6143 (https://tools.ietf.org/html/rfc6143) for details.


Examples
~~~~~~~~

Example of RFB logging, with full VNC style authentication parameters:

::

  "rfb": {
    "server_protocol_version": {
      "major": "003",
      "minor": "007"
    },
    "client_protocol_version": {
      "major": "003",
      "minor": "007"
    },
    "authentication": {
      "security_type": 2,
      "vnc": {
        "challenge": "0805b790b58e967f2b350a0c99de3881",
        "response": "aecb26faeaaa62179636a5934bac1078"
      },
      "security_result": "OK"
    },
    "screen_shared": false,
    "framebuffer": {
      "width": 1280,
      "height": 800,
      "name": "foobar@localhost.localdomain",
      "pixel_format": {
        "bits_per_pixel": 32,
        "depth": 24,
        "big_endian": false,
        "true_color": true,
        "red_max": 255,
        "green_max": 255,
        "blue_max": 255,
        "red_shift": 16,
        "green_shift": 8,
        "blue_shift": 0
      }
    }

Event type: MQTT
----------------

EVE-JSON output for MQTT consists of one object per MQTT transaction, with some common and various type-specific fields.

Transactions
~~~~~~~~~~~~

A single MQTT communication can consist of multiple messages that need to be exchanged between broker and client.
For example, some actions at higher QoS levels (> 0) usually involve a combination of requests and acknowledgement
messages that are linked by a common identifier:

   * ``CONNECT`` followed by ``CONNACK``
   * ``PUBLISH`` followed by ``PUBACK`` (QoS 1) or ``PUBREC``/``PUBREL``/``PUBCOMP`` (QoS 2)
   * ``SUBSCRIBE`` followed by ``SUBACK``
   * ``UNSUBSCRIBE`` followed by ``UNSUBACK``

The MQTT parser merges individual messages into one EVE output item if they belong to one transaction. In such cases,
the source and destination information (IP/port) reflect the direction of the initial request, but contain messages
from both sides.

Example for a PUBLISH at QoS 2:

::

  {
    "timestamp": "2020-05-19T18:00:39.016985+0200",
    "flow_id": 1454127794305760,
    "pcap_cnt": 65,
    "event_type": "mqtt",
    "src_ip": "0000:0000:0000:0000:0000:0000:0000:0001",
    "src_port": 60105,
    "dest_ip": "0000:0000:0000:0000:0000:0000:0000:0001",
    "dest_port": 1883,
    "proto": "TCP",
    "mqtt": {
      "publish": {
        "qos": 2,
        "retain": false,
        "dup": false,
        "topic": "house/bulbs/bulb1",
        "message_id": 3,
        "message": "OFF"
      },
      "pubrec": {
        "qos": 0,
        "retain": false,
        "dup": false,
        "message_id": 3
      },
      "pubrel": {
        "qos": 1,
        "retain": false,
        "dup": false,
        "message_id": 3
      },
      "pubcomp": {
        "qos": 0,
        "retain": false,
        "dup": false,
        "message_id": 3
      }
    }
  }

Note that some message types (aka control packet types), such as ``PINGREQ`` and ``PINGRESP``, have no type-specific
data, nor do they have information that facilitate grouping into transactions. These will be logged as single items
and only contain the common fields listed below.


Common fields
~~~~~~~~~~~~~

Common fields from the MQTT fixed header:

* "\*.qos": Quality of service level for the message, integer between 0 and 2.
* "\*.retain": Boolean value of the MQTT 'retain' flag.
* "\*.dup": Boolean value of the MQTT 'dup' (duplicate) flag.

MQTT CONNECT fields
~~~~~~~~~~~~~~~~~~~

* "connect.protocol_string": Protocol string as defined in the spec, e.g. ``MQTT`` (MQTT 3.1.1 and later) or ``MQIsdp`` (MQTT 3.1).
* "connect.protocol_version": Protocol version as defined in the specification:

   * protocol version ``3``: MQTT 3.1
   * protocol version ``4``: MQTT 3.1.1
   * protocol version ``5``: MQTT 5.0

* "connect.flags.username", "connect.flags.password":  Set to `true` if credentials are submitted with the connect request.
* "connect.flags.will": Set to `true` if a will is set.
* "connect.flags.will_retain": Set to `true` if the will is to be retained on the broker.
* "connect.will.clean_session": Set to `true` if the connection is to made with a clean session.
* "connect.client_id": Client ID string submitted my the connecting client.
* "connect.username", "connect.password":  User/password authentication credentials submitted with the connect request. Passwords are only logged when the corresponding configuration setting is enabled (``mqtt.passwords: yes``).
* "connect.will.topic": Topic to publish the will message to.
* "connect.will.message": Message to be published on connection loss.
* "connect.will.properties": (Optional, MQTT 5.0) Will properties set on this request. See `3.1.3.2 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901060>`_ for more information on will properties.
* "connect.properties": (Optional, MQTT 5.0) CONNECT properties set on this request. See `3.1.2.11 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901046>`_ for more information on CONNECT properties.

Example of MQTT CONNECT logging:

::

  "connect": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "protocol_string": "MQTT",
    "protocol_version": 5,
    "flags": {
      "username": true,
      "password": true,
      "will_retain": false,
      "will": true,
      "clean_session": true
    },
    "client_id": "client",
    "username": "user",
    "password": "pass",
    "will": {
      "topic": "willtopic",
      "message": "willmessage",
      "properties": {
        "content_type": "mywilltype",
        "correlation_data": "3c32aa4313b3e",
        "message_expiry_interval": 133,
        "payload_format_indicator": 144,
        "response_topic": "response_topic1",
        "user_properties": [{"key": "userprop", "value": "uservalue"}],
        "will_delay_interval": 200
      }
    },
    "properties": {
      "maximum_packet_size": 11111,
      "receive_maximum": 222,
      "session_expiry_interval": 555,
      "topic_alias_maximum": 666,
      "user_properties": [{"key": "userprop1", "value": "userval1"}, {"key": "userprop2", "value": "userval2"}]
    }
  }

MQTT CONNACK fields
~~~~~~~~~~~~~~~~~~~

* "connack.session_present": Set to `true` if a session is continued on connection.
* "connack.return_code": Return code/reason code for this reply. See `3.2.2.2 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901079>`_ for more information on these codes.
* "connect.properties": (Optional, MQTT 5.0) CONNACK properties set on this request. See `3.2.2.3 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901080>`_ for more information on CONNACK properties.

Example of MQTT CONNACK logging:

::

  "connack": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "session_present": false,
    "return_code": 0,
    "properties": {
      "topic_alias_maximum": 10
    }
  }

MQTT PUBLISH fields
~~~~~~~~~~~~~~~~~~~

* "publish.topic": Topic this message is published to.
* "publish.message_id": (Only present if QOS level > 0) Message ID for this publication.
* "publish.message": Message to be published.
* "publish.properties": (Optional, MQTT 5.0) PUBLISH properties set on this request. See `3.3.2.3 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901109>`_ for more information on PUBLISH properties.

Example of MQTT PUBLISH logging:

::

  "publish": {
    "qos": 1,
    "retain": false,
    "dup": false,
    "topic": "topic",
    "message_id": 1,
    "message": "baa baa sheep",
    "properties": {
      "content_type": "mytype",
      "correlation_data": "3c32aa4313b3e",
      "message_expiry_interval": 77,
      "payload_format_indicator": 88,
      "response_topic": "response_topic1",
      "topic_alias": 5,
      "user_properties": [{"key": "userprop", "value":"userval"}]
    }
  }

MQTT PUBACK/PUBREL/PUBREC/PUBCOMP fields
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* "[puback|pubrel|pubrec|pubcomp].message_id": Original message ID this message refers to.
* "[puback|pubrel|pubrec|pubcomp].reason_code": Return code/reason code for this reply. See the spec for more information on these codes.
* "[puback|pubrel|pubrec|pubcomp].properties": (Optional, MQTT 5.0) Properties set on this request. See the spec for more information on these properties.

Example of MQTT PUBACK/PUBREL/PUBREC/PUBCOMP logging:

::

  "puback": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "message_id": 1,
    "reason_code": 16
  }

MQTT SUBSCRIBE fields
~~~~~~~~~~~~~~~~~~~~~

* "subscribe.message_id": (Only present if QOS level > 0) Message ID for this subscription.
* "subscribe.topics": Array of pairs describing the subscribed topics:

  * "subscribe.topics[].topic": Topic to subscribe to.
  * "subscribe.topics[].qos": QOS level to apply for when subscribing.

* "subscribe.properties": (Optional, MQTT 5.0) SUBSCRIBE properties set on this request. See `3.8.2.1 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901164>`_ for more information on SUBSCRIBE properties.

Example of MQTT SUBSCRIBE logging:

::

  "subscribe": {
    "qos": 1,
    "retain": false,
    "dup": false,
    "message_id": 1,
    "topics": [
      {
        "topic": "topicX",
        "qos": 0
      },
      {
        "topic": "topicY",
        "qos": 0
      }
    ]
  }

MQTT SUBACK fields
~~~~~~~~~~~~~~~~~~

* "suback.message_id": Original message ID this message refers to.
* "suback.qos_granted": Array of QOS levels granted for the subscribed topics, in the order of the original request.
* "suback.properties": (Optional, MQTT 5.0) SUBACK properties set on this request. See `3.9.2.1 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901174>`_ for more information on SUBACK properties.

Example of MQTT SUBACK logging:

::

  "suback": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "message_id": 1,
    "qos_granted": [
      0,
      0
    ]
  }

MQTT UNSUBSCRIBE fields
~~~~~~~~~~~~~~~~~~~~~~~

* "unsubscribe.message_id": (Only present if QOS level > 0) Message ID for this unsubscribe action.
* "unsubscribe.topics": Array of topics to be unsubscribed from.
* "unsubscribe.properties": (Optional, MQTT 5.0) UNSUBSCRIBE properties set on this request. See `3.10.2.1 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901182>`_ for more information on UNSUBSCRIBE properties.

Example of MQTT UNSUBSCRIBE logging:

::

  "unsubscribe": {
    "qos": 1,
    "retain": false,
    "dup": false,
    "message_id": 1,
    "topics": [
      "topicX",
      "topicY"
    ]
  }

MQTT UNSUBACK fields
~~~~~~~~~~~~~~~~~~~~

* "unsuback.message_id": Original message ID this message refers to.

Example of MQTT UNSUBACK logging:

::

  "unsuback": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "message_id": 1
  }

MQTT AUTH fields (MQTT 5.0)
~~~~~~~~~~~~~~~~~~~~~~~~~~~

* "auth.reason_code": Return code/reason code for this message. See `3.15.2.1 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901220>`_ for more information on these codes.
* "auth.properties": (Optional, MQTT 5.0) Properties set on this request. See `3.15.2.2 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901221>`_ for more information on these properties.

Example of MQTT AUTH logging:

::

  "auth": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "reason_code": 16
  }

MQTT DISCONNECT fields
~~~~~~~~~~~~~~~~~~~~~~

* "auth.reason_code": (Optional) Return code/reason code for this message. See `3.14.2.1 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901208>`_ for more information on these codes.
* "auth.properties": (Optional, MQTT 5.0) Properties set on this request. See `3.14.2.2 in the spec <https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html#_Toc3901209>`_ for more information on DISCONNECT properties.

Example of MQTT DISCONNECT logging:

::

  "disconnect": {
    "qos": 0,
    "retain": false,
    "dup": false,
    "reason_code": 4,
    "properties": {
      "session_expiry_interval": 122,
    }
  }

Truncated MQTT data
~~~~~~~~~~~~~~~~~~~

Messages exceeding the maximum message length limit (config setting ``app-layer.protocols.mqtt.max-msg-length``)
will not be parsed entirely to reduce the danger of denial of service issues. In such cases, only reduced
metadata will be included in the EVE-JSON output. Furthermore, since no message ID is parsed, such messages
can not be placed into transactions, hence, they will always appear as a single transaction.

These truncated events will -- besides basic communication metadata -- only contain the following
fields:

* "truncated": Set to `true` if the entry is truncated.
* "skipped_length": Size of the original message.

Example of a truncated MQTT PUBLISH message (with 10000 being the maximum length):

::

  {
    "timestamp": "2020-06-23T16:25:48.729785+0200",
    "flow_id": 1872904524326406,
    "pcap_cnt": 107,
    "event_type": "mqtt",
    "src_ip": "0000:0000:0000:0000:0000:0000:0000:0001",
    "src_port": 53335,
    "dest_ip": "0000:0000:0000:0000:0000:0000:0000:0001",
    "dest_port": 1883,
    "proto": "TCP",
    "mqtt": {
      "publish": {
        "qos": 0,
        "retain": false,
        "dup": false,
        "truncated": true,
        "skipped_length": 100011
      }

Event type: HTTP2
-----------------

Fields
~~~~~~

There are the two fields "request" and "response" which can each contain the same set of fields :
* "settings": a list of settings with "name" and "value"
* "headers": a list of headers with either "name" and "value", or "table_size_update", or "error" if any
* "error_code": the error code from GOAWAY or RST_STREAM, which can be "NO_ERROR"
* "priority": the stream priority.


Examples
~~~~~~~~

Example of HTTP2 logging, of a settings frame:

::

  "http2": {
    "request": {
      "settings": [
        {
          "settings_id": "SETTINGSMAXCONCURRENTSTREAMS",
          "settings_value": 100
        },
        {
          "settings_id": "SETTINGSINITIALWINDOWSIZE",
          "settings_value": 65535
        }
      ]
    },
    "response": {}
  }

Example of HTTP2 logging, of a request and response:

::

  "http2": {
    "request": {
      "headers": [
        {
          "name": ":authority",
          "value": "localhost:3000"
        },
        {
          "name": ":method",
          "value": "GET"
        },
        {
          "name": ":path",
          "value": "/doc/manual/html/index.html"
        },
        {
          "name": ":scheme",
          "value": "http"
        },
        {
          "name": "accept",
          "value": "*/*"
        },
        {
          "name": "accept-encoding",
          "value": "gzip, deflate"
        },
        {
          "name": "user-agent",
          "value": "nghttp2/0.5.2-DEV"
        }
      ]
    },
    "response": {
      "headers": [
        {
          "name": ":status",
          "value": "200"
        },
        {
          "name": "server",
          "value": "nghttpd nghttp2/0.5.2-DEV"
        },
        {
          "name": "content-length",
          "value": "22617"
        },
        {
          "name": "cache-control",
          "value": "max-age=3600"
        },
        {
          "name": "date",
          "value": "Sat, 02 Aug 2014 10:50:25 GMT"
        },
        {
          "name": "last-modified",
          "value": "Sat, 02 Aug 2014 07:58:59 GMT"
        }
      ]
    }
  }

Event type: PGSQL
-----------------

PGSQL eve-logs reflect the bidirectional nature of the protocol transactions.
Each PGSQL event lists at most one "Request" message field and one or more
"Response" messages.

The PGSQL parser merges individual messages into one EVE output item if they
belong to the same transaction. In such cases, the source and destination
information (IP/port) reflect the direction of the initial request, but contain
messages from both sides.

Example of ``pgsql`` event for a SimpleQuery transaction complete with request
with a ``SELECT`` statement and its response::

  {
    "timestamp": "2021-11-24T16:56:24.403417+0000",
    "flow_id": 1960113262002448,
    "pcap_cnt": 780,
    "event_type": "pgsql",
    "src_ip": "172.18.0.1",
    "src_port": 54408,
    "dest_ip": "172.18.0.2",
    "dest_port": 5432,
    "proto": "TCP",
    "pgsql": {
      "tx_id": 4,
      "request": {
        "simple_query": "select * from rule limit 5000;"
      },
      "response": {
        "field_count": 7,
        "data_rows": 5000,
        "data_size": 3035751,
        "command_completed": "SELECT 5000"
      }
    }
  }

While on the wire PGSQL messages follow basically two types (startup messages
and regular messages), those may have different subfields and/or meanings, based
on the message type. Messages are logged based on their type and relevant fields.

We list a few possible message types and what they mean in Suricata. For more
details on message types and formats as well as what each message and field mean
for PGSQL, check `PostgreSQL's official documentation <https://www.postgresql.org
/docs/14/protocol-message-formats.html>`_.

Fields
~~~~~~

* "tx_id": internal transaction id.
* "request":  each PGSQL transaction may have up to one request message. The
  possible messages will be described in another section.
* "response": even when there are several "Response" messages, there is one
  ``response`` field that summarizes all responses for that transaction. The
  possible messages will be described in another section.

Request Messages
~~~~~~~~~~~~~~~~

Requests are sent by the frontend (client), which would be the source of a pgsql
flow. Some of the possible request messages are:

* "startup_message": message sent to start a new PostgreSQL connection
* "password": if password output for PGSQL is enabled in suricata.yaml,
  carries the password sent during Authentication phase
* "password_redacted": set to true in case there is a password message, but its
  logging is disabled
* "simple_query": issued SQL command during simple query subprotocol. PostgreSQL
  identifies specific sets of commands that change the set of expected messages
  to be exchanged as subprotocols.
* ``"message": "cancel_request"``: sent after a query, when the frontend
  attempts to cancel said query. This message is sent over a different port,
  thus bring shown as a different flow. It has no direct answer from the
  backend, but if successful will lead to an ``ErrorResponse`` in the
  transaction where the query was sent.
* "message": requests which do not have meaningful payloads are logged like this,
  where the field value is the message type
* "copy_data_in": object. Part of the CopyIn subprotocol, consolidated data
  resulting from a ``Copy From Stdin`` query
* "copy_done": string. Similar to ``command_completed`` but sent after the
  frontend finishes sending a batch of ``CopyData`` messages

There are several different authentication messages possible, based on selected
authentication method. (e.g. the SASL authentication will have a set of
authentication messages different from when ``md5`` authentication is chosen).

Response Messages
~~~~~~~~~~~~~~~~~

Responses are sent by the backend (server), which would be the destination of a
pgsql flow. Some of the possible request messages are:

* "authentication_sasl_final": final SCRAM ``server-final-message``, as explained
  at https://www.postgresql.org/docs/14/sasl-authentication.html#SASL-SCRAM-SHA-256
* "message": Backend responses which do not have meaningful payloads are logged
  like this, where the field value is the message type
* "error_response"
* "notice_response"
* "notification_response"
* "authentication_md5_password": a string with the ``md5`` salt value
* "parameter_status": logged as an array
* "backend_key_data"
* "data_rows": integer. When one or many ``DataRow`` messages are parsed, the
  total returned rows
* "data_size": in bytes. When one or many ``DataRow`` messages are parsed, the
  total size in bytes of the data returned
* "command_completed": string. Informs the command just completed by the backend
* "copy_in_response": object. Indicates the beginning of a CopyIn mode, shows
  how many columns will be copied from STDIN (``columns`` field)
* "copy_out_response": object. Indicates the beginning of a CopyTo mode, shows
  how many columns will be copied to STDOUT (``columns`` field)
* "copy_data_out": object. Consolidated data on the CopyData sent by the backend
  in a CopyOut transaction
* "copy_done": string. Similar to ``command_completed`` but sent after the
  backend finishes sending a batch of ``CopyData`` messages
* "field_count": integer. The number of fields declared by a ``RowDescription``
  message
* "row_description_malformed": bool. True when the ``field_count`` declared by a
  ``RowDescription`` message disagreed with the message body delimited by its
  length field. The declared ``field_count`` is still logged, as seen on the
  wire
* "ssl_accepted": bool. With this event, the initial PGSQL SSL Handshake
  negotiation is complete in terms of tracking and logging. The session will be
  upgraded to use TLS encryption

Examples
~~~~~~~~

The two ``pgsql`` events in this example represent a rejected ``SSL handshake``
and a following connection request where the authentication method indicated by
the backend was ``md5``::

  {
    "timestamp": "2021-11-24T16:56:19.435242+0000",
    "flow_id": 1960113262002448,
    "pcap_cnt": 21,
    "event_type": "pgsql",
    "src_ip": "172.18.0.1",
    "src_port": 54408,
    "dest_ip": "172.18.0.2",
    "dest_port": 5432,
    "proto": "TCP",
    "pgsql": {
      "tx_id": 1,
      "request": {
        "message": "SSL Request"
      },
      "response": {
        "accepted": false
      }
    }
  }
  {
    "timestamp": "2021-11-24T16:56:19.436228+0000",
    "flow_id": 1960113262002448,
    "pcap_cnt": 25,
    "event_type": "pgsql",
    "src_ip": "172.18.0.1",
    "src_port": 54408,
    "dest_ip": "172.18.0.2",
    "dest_port": 5432,
    "proto": "TCP",
    "pgsql": {
      "tx_id": 2,
      "request": {
        "protocol_version": "3.0",
        "startup_parameters": {
          "user": "rules",
          "database": "rules",
          "optional_parameters": [
            {
              "application_name": "psql"
            },
            {
              "client_encoding": "UTF8"
            }
          ]
        }
      },
      "response": {
        "authentication_md5_password": "Z\\xdc\\xfdf"
      }
    }
  }

``AuthenticationOk``: a response indicating that the connection was successfully
established.::

  {
    "pgsql": {
      "tx_id": 3,
      "response": {
        "message": "authentication_ok",
        "parameter_status": [
          {
            "application_name": "psql"
          },
          {
            "client_encoding": "UTF8"
          },
          {
            "date_style": "ISO, MDY"
          },
          {
            "integer_datetimes": "on"
          },
          {
            "interval_style": "postgres"
          },
          {
            "is_superuser": "on"
          },
          {
            "server_encoding": "UTF8"
          },
          {
            "server_version": "13.6 (Debian 13.6-1.pgdg110+1)"
          },
          {
            "session_authorization": "rules"
          },
          {
            "standard_conforming_strings": "on"
          },
          {
            "time_zone": "Etc/UTC"
          }
        ],
        "process_id": 28954,
        "secret_key": 889887985
      }
    }
  }

.. note::
   In Suricata, the ``AuthenticationOk`` message is also where the backend's
   ``process_id`` and ``secret_key`` are logged. These must be sent by the
   frontend when it issues a ``CancelRequest`` message (seen below).

A ``CancelRequest`` message::

   {
      "timestamp": "2023-12-07T15:46:56.971150+0000",
      "flow_id": 775771889500133,
      "event_type": "pgsql",
      "src_ip": "100.88.2.140",
      "src_port": 39706,
      "dest_ip": "100.96.199.113",
      "dest_port": 5432,
      "proto": "TCP",
      "pkt_src": "stream (flow timeout)",
      "pgsql": {
        "tx_id": 1,
        "request": {
          "message": "cancel_request",
          "process_id": 28954,
          "secret_key": 889887985
        }
      }
   }

.. note::
   As the ``CancelRequest`` message is sent over a new connection, the way to
   correlate it with the proper frontend/flow from which it originates is by
   querying on ``process_id`` and ``secret_key`` seen in the
   ``AuthenticationOk`` event.

References:
  * `PostgreSQL protocol - Canceling Requests in Progress`_
  * `PostgreSQL message format - BackendKeyData`_

.. _PostgreSQL protocol - Canceling Requests in Progress: https://www.postgresql
   .org/docs/current/protocol-flow.html#PROTOCOL-FLOW-CANCELING-REQUESTS
.. _PostgreSQL message format - BackendKeyData: https://www.postgresql.org/docs
   /current/protocol-message-formats.html#PROTOCOL-MESSAGE-FORMATS-BACKENDKEYDATA

Field Reference
~~~~~~~~~~~~~~~

.. include:: ../../_generated/pgsql.rst

Event type: IKE
---------------

The parser implementations for IKEv1 and IKEv2 have a slightly different feature
set. They can be distinguished using the "version_major" field (which equals
either 1 or 2).
The unique properties are contained within a separate "ikev1" and "ikev2" sub-object.

Fields
~~~~~~

* "init_spi", "resp_spi": The Security Parameter Index (SPI) of the initiator and responder.
* "version_major": Major version of the ISAKMP header.
* "version_minor": Minor version of the ISAKMP header.
* "payload": List of payload types in the current packet.
* "exchange_type": Type of the exchange, as numeric values.
* "exchange_type_verbose": Type of the exchange, in human-readable form. Needs ``extended: yes`` set in the ``ike`` EVE output option.
* "alg_enc", "alg_hash", "alg_auth", "alg_dh", "alg_esn": Properties of the chosen security association by the server.
* "ikev1.encrypted_payloads": Set to ``true`` if the payloads in the packet are encrypted.
* "ikev1.doi": Value of the domain of interpretation (DOI).
* "ikev1.server.key_exchange_payload", "ikev1.client.key_exchange_payload": Public key exchange payloads of the server and client.
* "ikev1.server.key_exchange_payload_length", "ikev1.client.key_exchange_payload_length": Length of the public key exchange payload.
* "ikev1.server.nonce_payload", "ikev1.client.nonce_payload": Nonce payload of the server and client.
* "ikev1.server.nonce_payload_length", "ikev1.client.nonce_payload_length": Length of the nonce payload.
* "ikev1.client.client_proposals": List of the security associations proposed to the server.
* "ikev1.vendor_ids": List of the vendor IDs observed in the communication.
* "server_proposals": List of server proposals with parameters, if there are more than one. This is a non-standard case; this field is only present if such a situation was observed in the inspected traffic.



Examples
~~~~~~~~

Example of IKE logging:

::

  "ike": {
    "version_major": 1,
    "version_minor": 0,
    "init_spi": "8511617bfea2f172",
    "resp_spi": "c0fc6bae013de0f5",
    "message_id": 0,
    "exchange_type": 2,
    "exchange_type_verbose": "Identity Protection",
    "sa_life_type": "LifeTypeSeconds",
    "sa_life_type_raw": 1,
    "sa_life_duration": "Unknown",
    "sa_life_duration_raw": 900,
    "alg_enc": "EncAesCbc",
    "alg_enc_raw": 7,
    "alg_hash": "HashSha2_256",
    "alg_hash_raw": 4,
    "alg_auth": "AuthPreSharedKey",
    "alg_auth_raw": 1,
    "alg_dh": "GroupModp2048Bit",
    "alg_dh_raw": 14,
    "sa_key_length": "Unknown",
    "sa_key_length_raw": 256,
    "alg_esn": "NoESN",
    "payload": [
      "VendorID",
      "Transform",
      "Proposal",
      "SecurityAssociation"
    ],
    "ikev1": {
      "doi": 1,
      "encrypted_payloads": false,
      "client": {
        "key_exchange_payload": "0bf7907681a656aabed38fb1ba8918b10d707a8e635a...",
        "key_exchange_payload_length": 256,
        "nonce_payload": "1427d158fc1ed6bbbc1bd81e6b74960809c87d18af5f0abef14d5274ac232904",
        "nonce_payload_length": 32,
        "proposals": [
          {
            "sa_life_type": "LifeTypeSeconds",
            "sa_life_type_raw": 1,
            "sa_life_duration": "Unknown",
            "sa_life_duration_raw": 900,
            "alg_enc": "EncAesCbc",
            "alg_enc_raw": 7,
            "alg_hash": "HashSha2_256",
            "alg_hash_raw": 4,
            "alg_auth": "AuthPreSharedKey",
            "alg_auth_raw": 1,
            "alg_dh": "GroupModp2048Bit",
            "alg_dh_raw": 14,
            "sa_key_length": "Unknown",
            "sa_key_length_raw": 256
          }
        ]
      },
      "server": {
        "key_exchange_payload": "1e43be52b088ec840ff81865074b6d459b5ca7813b46...",
        "key_exchange_payload_length": 256,
        "nonce_payload": "04d78293ead007bc1a0f0c6c821a3515286a935af12ca50e08905b15d6c8fcd4",
        "nonce_payload_length": 32
      },
      "vendor_ids": [
        "4048b7d56ebce88525e7de7f00d6c2d3",
        "4a131c81070358455c5728f20e95452f",
        "afcad71368a1f1c96b8696fc77570100",
        "7d9419a65310ca6f2c179d9215529d56",
        "cd60464335df21f87cfdb2fc68b6a448",
        "90cb80913ebb696e086381b5ec427b1f"
      ]
    },
  }

Event type: Modbus
------------------

Common fields
~~~~~~~~~~~~~

* "id": The unique transaction number given by Suricata

Request/Response fields
~~~~~~~~~~~~~~~~~~~~~~~

* "transaction_id": The transaction id found in the packet
* "protocol_id": The modbus version
* "unit_id": ID of the remote server to interact with
* "function_raw": Raw value of the function code byte
* "function_code": Associated name of the raw function value
* "access_type": Type of access requested by the function
* "category": The function code's category
* "error_flags": Errors found in the data while parsing

Exception fields
~~~~~~~~~~~~~~~~

* "raw": Raw value of the exception code byte
* "code": Associated name of the raw exception value

Diagnostic fields
~~~~~~~~~~~~~~~~~

* "raw": Raw value of the subfunction code bytes
* "code": Associated name of the raw subfunction value
* "data": Bytes following the subfunction code

MEI fields
~~~~~~~~~~

* "raw": Raw value of the mei function code bytes
* "code": Associated name of the raw mei function value
* "data": Bytes following the mei function code

Read Request fields
~~~~~~~~~~~~~~~~~~~

* "address": Starting address to read from
* "quantity": Amount to read

Read Response fields
~~~~~~~~~~~~~~~~~~~~

* "data": Data that was read

Multiple Write Request fields
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* "address": Starting address to write to
* "quantity": Amount to write
* "data": Data to write

Mask Write fields
~~~~~~~~~~~~~~~~~

* "address": Starting address of content modification
* "and_mask": And mask to modify content with
* "or_mask": Or mask to modify content with

Other Write fields
~~~~~~~~~~~~~~~~~~

* "address": Starting address to write to
* "data": Data to write

Generic Data fields
~~~~~~~~~~~~~~~~~~~

* "data": Data following the function code

Example
~~~~~~~

Example of Modbus logging of a request and response:

::

  "modbus": {
    "id": 1,
    "request": {
      "transaction_id": 0,
      "protocol_id": 0,
      "unit_id": 0,
      "function_raw": 1,
      "function_code": "RdCoils",
      "access_type": "READ | COILS",
      "category": "PUBLIC_ASSIGNED",
      "error_flags": "NONE",
    },
    "response": {
      "transaction_id": 0,
      "protocol_id": 0,
      "unit_id": 0,
      "function_raw": 1,
      "function_code": "RdCoils",
      "access_type": "READ | COILS",
      "category": "PUBLIC_ASSIGNED",
      "error_flags": "DATA_VALUE",
    },
  }

Event type: QUIC
-----------------

Fields
~~~~~~

* "version": Version of the QUIC packet if contained in the packet, 0 if not
* "cyu": List of found CYUs in the packet
* "cyu[].hash": CYU hash
* "cyu[].string": CYU string
* "ja3": The JA3 fingerprint consisting of both a JA3 hash and a JA3 string
* "ja3s": The JA3S fingerprint consisting of both a JA3 hash and a JA3 string
* "ja4": The JA4 client fingerprint for QUIC

Examples
~~~~~~~~

Example of QUIC logging with CYU, JA3 and JA4 hashes (note that the JA4 hash is only an example to illustrate the format and does not correlate with the others):

::


  "quic": {
    "version": 1362113590,
    "cyu": [
        {
            "hash": "7b3ceb1adc974ad360cfa634e8d0a730",
            "string": "46,PAD-SNI-STK-SNO-VER-CCS-NONC-AEAD-UAID-SCID-TCID-PDMD-SMHL-ICSL-NONP-PUBS-MIDS-SCLS-KEXS-XLCT-CSCT-COPT-CCRT-IRTT-CFCW-SFCW"
        }
    ],
    "ja3": {
        "hash": "324f8c50e267adba4b5dd06c964faf67",
        "string": "771,4865-4866-4867,51-43-13-27-17513-16-45-0-10-57,29-23-24,"
    },
    "ja4": "q13d0310h3_55b375c5d22e_cd85d2d88918"
  }

Output Reference
~~~~~~~~~~~~~~~~

.. include:: ../../_generated/quic.rst

Event type: DHCP
-----------------

The default DHCP logging level only logs enough information to map a
MAC address to an IP address. Enable extended mode to log all DHCP
message types in full detail.

When a DHCP message carries the Option Overload entry (option 52,
RFC 2132), the BOOTP ``sname`` and ``file`` header fields are used as
extra option storage. Suricata parses any options found in those
continuation areas alongside the standard options block, so values
carried in either area show up in the same EVE fields below.

Fields
~~~~~~

* "type": message type (e.g. request, reply)
* "id": DHCP transaction id
* "client_mac": client MAC address
* "assigned_ip": IP address given by DHCP server
* "client_ip": client IP address
* "dhcp_type": DHCP message type
* "client_id": DHCP client identifier
* "hostname": DHCP client host name
* "params": DHCP parameter request list
* "requested_ip": DHCP client requesting specific IP address
* "relay_ip": BOOTP relay agent IP address
* "next_server_ip": BOOTP next IP address to use for booting process
* "subnet_mask": subnet mask to use with client IP address
* "routers": IP address(es) to be used as default gateways on DHCP client
* "lease_time": Duration of IP address assignment to client
* "renewal_time": Time in seconds since client began IP address request or renewal process
* "rebinding_time": Time in seconds before the client begins to renew its IP address lease
* "dns_servers": IP address(es) of servers the client will use for DNS queries

Examples
~~~~~~~~

Example of DHCP log entry (default logging level):

::

  "dhcp": {
    "type":"reply",
    "id":755466399,
    "client_mac":"54:ee:75:51:e0:66",
    "assigned_ip":"100.78.202.125",
    "dhcp_type":"ack",
    "renewal_time":21600,
    "client_id":"54:ee:75:51:e0:66"
  }

Example of DHCP log entry (extended logging enabled):

::

  "dhcp": {
    "type":"reply",
    "id":2787908432,
    "client_mac":"54:ee:75:51:e0:66",
    "assigned_ip":"192.168.1.120",
    "client_ip":"0.0.0.0",
    "relay_ip":"192.168.1.1",
    "next_server_ip":"0.0.0.0",
    "dhcp_type":"offer",
    "subnet_mask":"255.255.255.0",
    "routers":["192.168.1.100"],
    "hostname":"test",
    "lease_time":86400,
    "renewal_time":21600,
    "rebinding_time":43200,
    "client_id":"54:ee:75:51:e0:66",
    "dns_servers":["192.168.1.50","192.168.1.49"]
  }

Event type: ARP
---------------

Fields
~~~~~~

* "hw_type": network link protocol type
* "proto_type": internetwork protocol for which the request is intended
* "opcode": operation that the sender is performing (e.g. request, response)
* "src_mac": source MAC address
* "src_ip": source IP address
* "dest_mac": destination MAC address
* "dest_ip": destination IP address

Examples
~~~~~~~~

Example of ARP logging: request and response

::

  "arp": {
    "hw_type": "ethernet",
    "proto_type": "ipv4",
    "opcode": "request",
    "src_mac": "00:1a:6b:6c:0c:cc",
    "src_ip": "10.10.10.2",
    "dest_mac": "00:00:00:00:00:00",
    "dest_ip": "10.10.10.1"
  }

::

  "arp": {
    "hw_type": "ethernet",
    "proto_type": "ipv4",
    "opcode": "reply",
    "src_mac": "00:1a:6b:6c:0c:cc",
    "src_ip": "10.10.10.2",
    "dest_mac": "00:1d:09:f0:92:ab",
    "dest_ip": "10.10.10.1"
  }

Event type: POP3
----------------

Fields
~~~~~~

- "request" (optional): a request sent by the pop3 client
   * "request.command" (string): a pop3 command, for example "USER" or
     "STAT", if unknown but valid `UnknownCommand` event will be set
   * "request.args" (array of strings): pop3 command arguments, if
     incorrect number for command `IncorrectArgumentCount` event will be set
- "response" (optional): a response sent by the pop3 server
   * "response.success" (boolean): whether the response is successful, ie. +OK
   * "response.status" (string): the response status, one of "OK" or "ERR"
   * "response.header" (string): the content of the first line of the response
   * "response.data" (array of strings): the response data, which may contain multiple lines

Example of POP3 logging:

::

  "pop3": {
      "request": {
          "command": "USER",
          "args": ["user@example.com"],
      },
      "response": {
          "success": true,
          "status": "OK",
          "header": "+OK password required for \"user@example.com\"",
          "data": []
      }
   }

Event type: Netflow
-------------------

Fields
~~~~~~

* "age": duration of the flow (measured from timestamp of last packet and first packet)
* "bytes": total number of bytes to client
* "end": date of the end of the flow
* "max_ttl": maximum observed Time-To-Live (TTL) value
* "min_ttl": minimum observed TTL value
* "pkts": total number of packets to client
* "start": date of start of the flow
* "tx_cnt": number of transactions seen in the flow (only present if flow has an application layer)

Example ::

 "netflow": {
    "pkts": 1,
    "bytes": 160,
    "start": "2013-02-26T17:02:42.907340-0500",
    "end": "2013-02-26T17:02:42.907340-0500",
    "age": 0,
    "min_ttl": 1,
    "max_ttl": 1
  }

Event type: IMAP
----------------

Fields
~~~~~~

* "requests": Array of IMAP request lines sent by the client. Each entry is
  formatted as "tag command arguments". ``LOGIN`` arguments and SASL initial
  responses on ``AUTHENTICATE`` commands are replaced with ``<redacted>``.
  Client responses to SASL continuation requests are not logged. A line that
  may be the data of a ``LOGIN`` or ``AUTHENTICATE`` literal, when the
  continuation request of the server was not seen, is logged as
  ``<redacted>``.
* "responses": Array of IMAP response lines from the server.
* "reply_truncated": Set to true when a response line of the transaction was
  longer than 8192 octets and was logged truncated. Not logged otherwise.

Example ::

  "imap": {
    "requests": [
      "8 UID fetch 1 (UID RFC822.SIZE BODY.PEEK[])"
    ],
    "responses": [
      "* 1 FETCH (UID 1 RFC822.SIZE 452 BODY[] {452})",
      "8 OK UID FETCH completed"
    ]
  }
