DNP3 Keywords
=============

The DNP3 keywords can be used to match on fields in decoded DNP3
messages. The keywords are based on Snort's DNP3 keywords and aim to
be 100% compatible.

dnp3_func
---------

This keyword will match on the application function code found in DNP3
request and responses.  It can be specified as the integer value or
the symbolic name of the function code.

dnp3_func uses an :ref:`unsigned 8-bits integer <rules-integer-keywords>`.

Syntax
~~~~~~

::

  dnp3_func:<value>;

Where value is one of:

* An integer value between 0 and 255 inclusive.
* Function code name:

  * confirm
  * read
  * write
  * select
  * operate
  * direct_operate
  * direct_operate_nr
  * immed_freeze
  * immed_freeze_nr
  * freeze_clear
  * freeze_clear_nr
  * freeze_at_time
  * freeze_at_time_nr
  * cold_restart
  * warm_restart
  * initialize_data
  * initialize_appl
  * start_appl
  * stop_appl
  * save_config
  * enable_unsolicited
  * disable_unsolicited
  * assign_class
  * delay_measure
  * record_current_time
  * open_file
  * close_file
  * delete_file
  * get_file_info
  * authenticate_file
  * abort_file
  * activate_config
  * authenticate_req
  * authenticate_err
  * response
  * unsolicited_response
  * authenticate_resp

See ``suricata --list-keywords=json | jq .dnp3_func.enum_values``

dnp3_ind
--------

This keyword matches on the DNP3 internal indicator flags in the
response application header.

dnp3_ind uses an :ref:`unsigned 16-bits integer <rules-integer-keywords>` with bitmasks.

Syntax
~~~~~~

::

  dnp3_ind:[*+-=]<flag>{,<flag>...}


Where flag is the name of the internal indicator:

* all_stations
* class_1_events
* class_2_events
* class_3_events
* need_time
* local_control
* device_trouble
* device_restart
* no_func_code_support
* object_unknown
* parameter_error
* event_buffer_overflow
* already_executing
* config_corrupt
* reserved_2
* reserved_1

This keyword will match of any of the flags listed are set. To match
on multiple flags use prefix ``+``.

Examples
~~~~~~~~

::

  dnp3_ind:all_stations;

::

  dnp3_ind:class_1_events,class_2_events;

dnp3_obj
--------

This keyword matches on the DNP3 application data objects.

Syntax
~~~~~~

::


  dnp3_obj:<group>,<variation>

Where <group> and <variation> are integer values between 0 and 255 inclusive.

dnp3_data
---------

This keyword will cause the following content options to match on the
re-assembled application buffer. The reassembled application buffer is
a DNP3 fragment with CRCs removed (which occur every 16 bytes), and
will be the complete fragment, possibly reassembled from multiple DNP3
link layer frames.

Syntax
~~~~~~

::

  dnp3_data;

Example
~~~~~~~

::

  dnp3_data; content:"|c3 06|";

DNP3 link-layer events
----------------------

Besides the link-layer anomaly events ``dnp3.bad_link_crc``,
``dnp3.len_too_small`` and ``dnp3.bad_transport_crc``, two events describe
how the parser recovered from a link-layer error:

dnp3.bad_start_bytes
  Octets that are not a DNP3 start sequence (``0x05 0x64``) were skipped.
  Raised with ``app-layer.protocols.dnp3.resync-on-link-error`` set to
  ``yes``, the default; with ``no``, such octets end DNP3 inspection of the
  flow, as in earlier versions. With the option set, after a bad transport
  CRC (``dnp3.bad_transport_crc``) the parser searches for the next start
  sequence from the octet after the failed frame's start, instead of
  skipping the frame by its ``LENGTH``, so frames embedded in a corrupted
  frame are parsed, as a resynchronizing endpoint would; and in a session
  picked up mid-stream, protocol detection looks up to 256 octets in for a
  start sequence with a valid header CRC. The octets before the first start
  sequence of a session picked up mid-stream are skipped without this event,
  as after a TCP gap, with either setting.

dnp3.after_resync
  The first well-formed frame parsed after the parser recovered from a
  link-layer error on the same flow direction. A DNP3 endpoint that stops on link errors (for example
  ``dnp3-rs`` with ``LinkErrorMode::Close``) would have dropped the session
  before this frame; one that resynchronizes (``opendnp3``, ``dnp3-rs``
  ``Discard``) processes it. Which one the device does is a device setting
  that is not visible on the wire, so this event marks where processing
  starts to depend on it. It is raised once per link-layer error, on the
  first frame that follows it, not on every later frame of the session.

Example::

  alert dnp3 any any -> any any (msg:"DNP3 frame behind a link error"; \
        app-layer-event:dnp3.after_resync; sid:1; rev:1;)
