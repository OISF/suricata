.. _telnet firewall states:

Telnet states
=============

Telnet exposes one per-direction state machine per transaction type:
``login`` for the login exchange and ``command`` for the post-auth
command transactions. A state names the phase that is active; moving to
the next state means the previous one completed, on the last byte of its
unit, in the same packet.

Each direction advances only on its own data: the to_server states move
on client lines, the to_client states on server lines. Which client
line is a login, a password or a command is decided from the server
side (the prompts, the result, the ECHO negotiation), but that decision
is applied when the client's line completes. The one exception is the
transaction-level completion: when the transaction is over both
directions move to ``complete``, as SMTP and POP3 do.

Login exchange, ``to_server`` (``request_``):

- ``login``: the client's login line is being parsed
- ``password``: the login line completed, the password line is expected
- ``complete``: the password line completed

Login exchange, ``to_client`` (``response_``):

- ``login_prompt``: the login prompt is being parsed
- ``password_prompt``: the login prompt completed, the password prompt
  is expected; it stays the active phase while the password prompt is
  being parsed and until the result line arrives
- ``result``: entered when the result line arrives (a recognised success
  line or a failure line), so a policy at this hook sees the outcome;
  the post-login banner stays under it. A login whose result line is
  never recognised stays in ``password_prompt`` until its tx completes,
  and the completion walks ``result`` with no outcome to read
- ``complete``: the transaction completed (the first client line after a
  success, a failure line, a re-login prompt, or the end of the flow)

Command transaction, ``to_server``:

- ``command``: the command line is being parsed. The parser creates the
  transaction only on a complete line, so this phase is left at once
- ``complete``: the command line completed

Command transaction, ``to_client``:

- ``response``: the command's response span is active
- ``complete``: the transaction completed, i.e. the next client line
  closed the span

Because telnet output has no framing, a command's ``complete`` is
entered when the next client line closes the span, not by a server byte:
output printed for a command after the user typed ahead lands on the
following command. A login with no username prompt (a password-only
device) starts the to_server side in ``password`` and the to_client side
in ``password_prompt``; the skipped ``login`` and ``login_prompt`` phases
are walked as usual, with no name present.

A phase becomes current on the byte that ends the unit before it, and
is left on the last byte of its own unit, so the phases a policy sees do
not depend on how the stream is cut into segments: a
login sent one byte per segment walks the same states in the same order
as one sent in whole lines. The number of times a hook is evaluated does
depend on it. A transaction is inspected on each packet that updates it,
and an inspection walks the hooks up to the current progress, so a phase
that spans several packets is evaluated on each of them and once more on
the packet where the transaction moves on. A policy has to be
idempotent per phase: an accept or a drop reached at a hook has the same
effect the first time and the next, but a rule that alerts can leave
more than one record for one phase.

Rules name the sub state and the state, and the direction comes from the
``request_`` / ``response_`` part of the state name::

  accept:hook telnet:login:request_password any any <> any 23 (sid:1;)
  drop:flow telnet:login:response_result any any <> any any (sid:2;)
  accept:hook telnet:command:response_complete any any <> any any (sid:3;)

The ``<`` form (for example ``telnet:login:<request_password``) is the
firewall "this hook and the hooks before it" form, not a direction
prefix.

Policies use the hyphenated form of the same names, optionally per
state::

  firewall:
    policies:
      app:
        telnet:
          command:
            response-complete: ["drop:flow"]
          login:
            response-result: ["accept:tx"]

Packets that update no telnet transaction are accepted by the app
stage's implicit accept: in character mode the keystrokes of a command
are such packets, since the command transaction only exists once the
line is complete, and so is everything past ``max-tx``. A policy that
must not let them through has to cover them at the packet layer.

The login outcome is also a rule keyword: ``telnet.auth_result`` reads
``success`` or ``failure`` at the ``response_result`` hook of the login
exchange, so a policy can accept a successful login and drop a failed one
at one hook. A rule with the keyword at another hook is refused when it
loads. The value is absent until a result line has been recognised, so
``content:!"success"`` does not match on the walk that an undecided
login makes when its tx completes.

A login whose result line the parser does not recognise (a shell prompt
outside the success patterns) never opens a command transaction: its
session lines stay in the login exchange, no ``telnet:command:*`` hook
fires, and a policy at the command states sees nothing.
