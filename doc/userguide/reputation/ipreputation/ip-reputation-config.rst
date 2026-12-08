IP Reputation Config
====================

IP reputation has a few configuration directives, all disabled by default.


::


  # IP Reputation
  #reputation-categories-file: /etc/suricata/iprep/categories.txt
  #default-reputation-path: /etc/suricata/iprep
  #reputation-files:
  # - reputation.list

reputation-categories-file
~~~~~~~~~~~~~~~~~~~~~~~~~~

The categories file mapping numbered category values to short names.


::


  reputation-categories-file: /etc/suricata/iprep/categories.txt

default-reputation-path
~~~~~~~~~~~~~~~~~~~~~~~

Path where reputation files from the "reputation-files" directive are loaded from by default.


::


  default-reputation-path: /etc/suricata/iprep

reputation-files
~~~~~~~~~~~~~~~~

YAML list of file names to load. In case of a absolute path the file is loaded directly, otherwise the path from "default-reputation-path" is pre-pended to form the final path.


::


  reputation-files:
   - badhosts.list
   - knowngood.list
   - sharedhosting.list

Hosts
~~~~~

IP reputation information is stored in the host table, so the settings of the host table affect it.

Depending on the number of hosts reputation information is available for, the memcap and hash size may have to be increased.

Reloads
~~~~~~~

Sending Suricata a USR2 signal will reload the IP reputation data, along with the normal rules reload.
The ``reputation-categories-file``, ``reputation-files`` and ``default-reputation-path`` settings are
read again from the reloaded configuration, so changes to them take effect too.

During the reload the host table will be updated to contain the new data. The iprep information is versioned. When the reload is complete, Suricata will automatically clean up the old iprep information.

The categories file is reloaded too. Rules are matched against the category numbers they were loaded
with, so the rules of the new ruleset use the new categories. If the categories file can't be read
during a reload, the categories loaded before are kept.

Rules that only use ``iprep`` and other :ref:`IP-only <ip-only-rule-type>` keywords are inspected on
the first packet in each direction of a flow, and a reload doesn't inspect flows that are already
established again. Changes to the reputation data only apply to such rules for flows that start after
the reload: an established flow with a host that the reload added to a list keeps going.

Multi-tenancy
~~~~~~~~~~~~~

The IP reputation settings are global. They are taken from the main configuration, and are not used
when set in the configuration of a tenant.

File format
~~~~~~~~~~~

The format of the reputation files is described in the :doc:`ip-reputation-format` page.
