.. _landlock:

Using Landlock LSM
==================

Landlock is a Linux Security Module that has been introduced in Linux 5.13.
It allows an application to sandbox itself by selecting access right to
directories using a deny by default approach.

Given its nature, Suricata knows where it is going to read files and where
it is going to write them. So it is possible to implement an efficient
Landlock sandboxing policy.

Landlock is not active by default and needs to be activated in the
YAML configuration. Configuration should come with sane default (defined
at build time) and the command line options are used to dynamically add
some permissions.

Please note that Landlock is in blocking mode by default so careful testing
is needed in production.

To enable Landlock, edit the YAML and set ``enabled`` to ``yes``:

::

  landlock:
    enabled: yes
    directories:
      write:
        - /var/log/suricata/
        - /var/run/
      read:
        - /usr/
        - /etc/
        - /etc/suricata/

Following your running configuration you may have to add some directories.
There are two lists you can use, ``write`` to add directories where write is needed
and ``read`` for directories where read access is needed.

Outputs grant themselves what they need when they are configured outside of
the log directory, for example an EVE, ``fast`` or ``stats`` output with an
absolute ``filename``, a ``pcap-log`` or ``file-store`` output with a ``dir``
outside of the log directory, or a ``tls-store`` output with a
``certs-log-dir`` outside of the log directory. An output file is created
again when it is rotated, and a ``threaded`` output or a ``filename`` with a
``%`` pattern creates its files after the sandbox is in place, so write
access is given on the directory holding them.

This is not done in a directory shared with other services (see the list in
the Unix socket section), unless it is in the ``write`` list. A warning is
then logged: a single file gets write access on the file only and rotating
it by renaming will fail, and a ``threaded`` or ``%`` output, or a
``pcap-log``, ``file-store`` or ``tls-store`` output with its directory
there, will fail to create its files. Use a dedicated directory, or add
the directory to the ``write`` list. A file that is not a regular one, such
as ``/dev/null``, only gets write access on the file.

Plugins can declare what they need too. What a plugin declares is logged at
``info`` level with the name of the plugin, for example::

  Info: landlock: Plugin 'my-plugin': Added write permission to '/var/lib/my-plugin'

On Linux 6.10+ (Landlock ABI 5), ``ioctl`` commands on devices are also
restricted. They are allowed on devices in the ``write`` directories. Capture
methods opening a device after the sandbox is in place, such as DPDK with VFIO
or netmap, need the directory holding the device (for example ``/dev/vfio/``)
in both the ``read`` and ``write`` lists, as the device is opened for reading
and writing.

On Linux 6.7+ (Landlock ABI 4), TCP ``bind`` and ``connect`` are also
restricted. The port of the Redis EVE output (``filetype: redis``) is allowed
automatically. Other ports, for example used by a plugin that doesn't declare
them, have to be allowed in the ``network`` section:

::

  landlock:
    enabled: yes
    network:
      connect:
        tcp:
          - 5044
      bind:
        tcp:
          - 8080

Values are TCP port numbers between 1 and 65535. Other protocols such as UDP
are not restricted. The section is ignored on kernels without Landlock
network support.

On Linux 7.1+ (Landlock ABI 9), connecting to a pathname Unix socket that was
created outside of Suricata is also restricted. EVE ``unix_stream`` and
``unix_dgram`` outputs and Redis over a Unix socket are allowed automatically
to connect to the sockets of the directory holding their socket. The
permission is given on the directory because a socket recreated by its
server, for example on restart, is a new file that a permission on the old
socket doesn't cover: the output could not reconnect and its events would be
lost.

This is not done when the socket is in a directory shared with other services
(``/run/``, ``/var/run/``, ``/tmp/``, ``/var/tmp/``, ``/dev/``, ``/dev/shm/``,
``/var/``, ``/var/lib/``, ``/var/log/``, ``/home/``, ``/`` or any directory
writable by everybody), as it would allow to connect to their sockets too.
The permission is then given on the socket only, a warning is logged at
startup, and the output can't reconnect if the socket is recreated. Prefer a
directory dedicated to the socket, such as ``/run/redis/``.

Other sockets, for example used by a plugin, or a shared directory you accept
to open, have to be listed in ``unix-sockets``:

::

  landlock:
    enabled: yes
    unix-sockets:
      - /run/my-plugin/

The socket or directory must exist when Suricata starts.

Syslog outputs (the ``syslog`` logging output, ``alert-syslog`` and EVE with
``filetype: syslog``) connect to the syslog socket during startup, before the
sandbox is in place, so they need no entry. But if the syslog daemon recreates
its socket while Suricata is running, for example when rsyslog or syslog-ng is
restarted, the C library can't reconnect to it and the following messages are
lost. In unix socket runmode (``--unix-socket``), the outputs are also set up
again for each pcap file, after the sandbox is in place, so ``alert-syslog``
and EVE syslog outputs reconnect to the socket for each pcap file. To avoid
losing messages in these cases, list the directory holding the socket:
``/dev/`` for a socket created as ``/dev/log``, or ``/run/systemd/journal/``
when ``/dev/log`` is a symbolic link to the systemd journal socket.

The ``state`` file of a dataset defined in the YAML configuration can be
located outside of the write directories. In unix socket runmode
(``--unix-socket``), datasets are set up after the sandbox is in place, so such
a ``state`` file can't be written: put it in a write directory.

With the DPDK capture method, DPDK sets up its runtime directory after the
sandbox is in place and Suricata creates it and grants access to it. The
location is the one used by DPDK: ``$RUNTIME_DIRECTORY/dpdk/<file-prefix>``
when the variable is set, for example by the systemd ``RuntimeDirectory=``
option (DPDK 22.03 and later), ``/var/run/dpdk/<file-prefix>`` when running as
root, and ``$XDG_RUNTIME_DIR/dpdk/<file-prefix>`` or
``/tmp/dpdk/<file-prefix>`` otherwise. Nothing is granted when the shared
configuration files and the telemetry socket are both disabled, with the
``in-memory`` or ``no-shconf`` EAL parameter and the ``no-telemetry`` one.

Landlock is not active in some distributions and you may need to activate it
at boot by adding ``lsm=landock`` to the Linux command line. For example,
on a Debian distribution with at least a linux 5.13, you can edit ``/etc/default/grub``
and update the ``GRUB_CMDLINE_LINUX_DEFAULT`` option:

::

  GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=landlock"

Then run ``sudo update-grub`` and reboot.

You can check at boot if it is running by doing:

::

  sudo dmesg | grep landlock || journalctl -kg landlock

If you are interested in reading more about Landlock, you can use https://docs.kernel.org/userspace-api/landlock.html
as entry point.
