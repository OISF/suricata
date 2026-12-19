Suricata Socket Control
=======================

SYNOPSIS
--------

**suricatasc** [OPTIONS] [SOCKET]

DESCRIPTION
-----------

Suricata socket control tool

SOCKET
------

Optional path to Suricata unix socket

OPTIONS
-------

.. option:: -v, --verbose

   Enable verbose output

.. option:: -c, --command <COMMAND>

   Execute command and return JSON

.. option:: --list-commands

   List the commands known locally without connecting to Suricata

.. option:: -h, --help

   Print help

COMMANDS
---------

.. include:: ../partials/commands-sc.rst

PCAP MODE COMMANDS
-------------------

.. include:: ../partials/commands-pcap-sc.rst


BUGS
----

Please visit Suricata's support page for information about submitting
bugs or feature requests.

NOTES
-----

* Suricata Home Page

    https://suricata.io/

* Suricata Support Page

    https://suricata.io/support/
