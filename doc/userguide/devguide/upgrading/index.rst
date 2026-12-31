Upgrading
=========

Upgrading 8.0 to 9.0
--------------------

Alert Logging
~~~~~~~~~~~~~

Alert logging is done by iterating the `PacketAlert` entries in `Packet::alerts`. In 9.0
it is important to check the `PacketAlert::action` field for the `ACTION_ALERT` flag. If
this flag is not set, no alert should be generated. This is to support the `pass`-rule
usecase better.

Suricata Instance
~~~~~~~~~~~~~~~~~

- The Suricata instance, ``SCInstance``, is no longer a global of the
  library. The application declares the instance and passes it to the
  functions that start, run and stop the engine, such as
  ``SuricataPreInit``, ``SCParseCommandLine``, ``SuricataInit``,
  ``SuricataMainLoop`` and ``SuricataShutdown``. The instance has to
  stay valid for as long as the engine runs. See ``examples/lib/simple``.
- ``SCRunmodeSet`` and ``SCRunmodeGet`` take the instance as their first
  argument.
- The run mode function registered with ``RunModeRegisterNewRunMode`` is
  passed the instance, and ``SCRunModeLibCreateThreadVars`` and the
  ``TmThreadCreate`` functions take it as their first argument.
- The init function of an output module, as registered with
  ``OutputRegisterModule`` and its variants, takes the instance as its
  first argument. The init function of a sub module is not changed.


Upgrading 7.0 to 8.0
--------------------

EVE File Types
~~~~~~~~~~~~~~

- The ``ThreadInit`` function will now be called when in *threaded*
  and *non-threaded* modes. This simplifies the initialization for EVE
  filetypes as they can use the same flow of execution for both
  modes. To upgrade, either remove the call to ``ThreadInit`` from
  ``Init``, or move per-thread setup code from ``Init`` to
  ``ThreadInit``.
- Many of the function arguments to the callbacks have been made
  ``const`` where it made sense.

Please see the latest example EVE filetype plugin for an up to date
example.

