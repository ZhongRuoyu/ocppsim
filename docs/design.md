# Design

`ocppsim` is organized around a stateful simulator event loop.
The event loop bridges three streams of work:

- commands submitted by applications or the terminal,
- outbound OCPP CALL messages queued by simulator workflows,
- inbound WebSocket frames from the CSMS.

## Runtime Model

Each public `Simulator` owns one engine task on the caller's Tokio runtime.
A cloneable handle submits typed operations and reads state for that instance.
The terminal translates interactive commands into the same engine workflows.
It owns CLI parsing, the panic hook, rendering, and diagnostic presentation.

Each submitted operation has a receipt independent of its event observers.
A local operation completes once its changes are visible in a snapshot.
A transmitted command waits for its directly requested OCPP response.
A successful start receipt returns a `TransactionStart` with the transaction
and the message ID of its acknowledged request for an online start.
The transaction retains the identifiers assigned under its starting protocol
across profile changes.
Local transaction numbers start at one per instance.
Guarded stops check this number when the engine processes the command, so a
stale controller cannot stop the next transaction on the same connector.
Each OCPP 2.x transaction gets a fresh UUID, including after a station restart.
A dropped wait can be resumed with the same receipt.
After a partial write, response timeout, or disconnect, the receipt reports
the available evidence about delivery.
The `DataTransfer` receipt returns vendor reply data with an accepted
response or a CSMS rejection. Shared operation events omit that data.
Periodic heartbeats and follow-up notifications remain observable separately.

The initial snapshot contains all configured connectors.
The initial subscription observes changes from the start of the engine task.
Subsequent subscriptions see new events from the point of subscription.
A slow observer receives an explicit count of missed events when its buffer
overflows.
A subscriber can rebuild its view with `snapshot_with_sequence()` and apply
events whose sequence exceeds the one returned with the snapshot.
Each event includes its instance, sequence number, wall time and elapsed time.
Protocol events include selected redacted fields independently of trace logs.

The simulator stores protocol-neutral operating state, pending CALL context,
and an outbound queue.
Feature-specific state, such as reservations, charging profiles, certificates,
and security events, lives beside the connector and transaction state so the
same event loop can coordinate cross-cutting workflows.

When connected, the loop sends the next queued CALL only when there is no
pending request.
`outbound-queue-limit` caps ordinary queued calls unless the value is `0`.
A registration awaiting a retry has one additional slot for the boot request
so it can unblock the queue.
The pending context records what response is expected and how to update local
state when a CALLRESULT or CALLERROR arrives.
Request timeouts clear stale pending state so later queued messages can move.
Boot timeouts, CALLERRORs, and unusable responses enter `Failed` and retry
after a short backoff.
An explicit CSMS refusal enters `Rejected` and follows the interval in the
response.
All WebSocket writes, including pong and close frames, use the same configured
request deadline.
A CALL stays queued while the WebSocket waits for readiness.
If that wait fails or the WebSocket refuses the frame before buffering it,
disconnect recovery treats the request as unsent.
Once submission may have exposed bytes to the peer, an interrupted write
leaves delivery uncertain.
The response deadline starts after the frame has flushed.
Application shutdown allows one second for graceful closure, then cancels and
joins the simulator task; dropping its heartbeat task cancels the ticker.
Start and stop transaction requests keep enough pending context to roll back or
finish local transaction state when the CSMS rejects, times out, or accepts the
request.

Connection setup services commands under one deadline covering TLS file
preparation on Tokio's blocking pool and the WebSocket handshake.
A security profile or password change restarts the handshake with the
updated credentials under that deadline.
Repeated `connect` commands report the existing attempt; `disconnect` and
shutdown cancel it by dropping the handshake future.
The same behavior applies to security reconnects and fallback attempts.
Canceling a security reconnect does not start its fallback connection.
Restarting the handshake with a changed profile or password also discards
the original fallback, which could otherwise undo the later change or
send a new password over an unencrypted connection.
Local configuration writes carry a `PasswordPolicy` through the queue.
The Rust API defaults to `RequireTls` for both password aliases.
Profile changes and fallback update the terminal target and its TLS
requirement together.
At submission the terminal requires TLS if either the last displayed
profile or the latest engine snapshot requires it.
The engine checks the live profile at dispatch, before a changed password
can update either alias, clear registration, or start a reconnect.
An equivalent password still updates the configuration origin.

An OCPP 1.6 security upgrade can change the configured URL before the
WebSocket handshake succeeds.
The engine remembers the last negotiated URL so active transactions can
still return to that endpoint after a failed or canceled attempt.
The station ID and protocol must match for either URL.
The next successful handshake replaces the remembered URL.

The WebSocket handshake requires the CSMS to negotiate the configured OCPP-J
subprotocol token.
A missing or mismatched `Sec-WebSocket-Protocol` response fails the connection
instead of silently continuing with an ambiguous protocol version.
See [`ocpp-support.md`](ocpp-support.md) for the exact support behavior behind
these runtime paths.

## Protocol Dispatch

Inbound CALL frames are parsed into OCPP-J frame types, then dispatched by the
configured protocol version.
The WebSocket reader caps inbound messages at 1 MiB, and the OCPP-J frame parser
enforces the specification's 36-character `messageId` limit before dispatch.
Duplicate tracking retains at most 100,000 distinct inbound ids per connection.
Reaching this bound drops the connection before accepting another distinct id,
which bounds memory without forgetting ids during an active connection.
OCPP 1.6 and OCPP 2.x have separate dispatch modules because action names,
payload shapes, and response statuses differ.
Typed request extractors stay side-effect free until required fields have been
validated, which lets handlers reject malformed supported requests without
partial state changes.
Duplicate-message handling, strict validation, and action support are support
semantics documented in [`ocpp-support.md`](ocpp-support.md).

## State And Workflows

The simulator keeps protocol-neutral state where possible.
Outbound workflow methods usually build OCPP payloads at enqueue time.
A meter trigger reserves a queue slot for the connector and samples its
readings and applicable transaction ID just before transmission.
An OCPP 2.x transaction trigger takes its sequence number at sampling.
Transmission priority preserves the numbers assigned to captured events.
Queuing the end of the transaction fixes the last valid sample for all
outstanding triggers on that session.
A failed stop that reopens the transaction discards that sample.
OCPP 1.6 uses `StartTransaction` and `StopTransaction`; OCPP 2.0.1 and OCPP
2.1 use `TransactionEvent`.
Transaction workflows keep enough pending context to roll back, finish, or
advance local state after the corresponding CSMS response, error, or timeout.

An OCPP 1.6 stop queued before `StartTransaction.conf` retains the meter reading
and timestamp from the local stop.
Its transaction ID is resolved from the start response before transmission.
A local sample taken during the start also retains its original reading and
timestamp, and receives the CSMS transaction ID when the start is acknowledged.
If the start rolls back, dependent stops and local samples are discarded.
Accepted meter triggers can still report the connector's current readings.
Disconnecting rolls back queued OCPP 1.6 starts.
An online stop requires an assigned CSMS transaction ID or an outstanding
`StartTransaction` request.
Transactions created only while offline are not synchronized to the CSMS.

When a disconnect discards a queued stop, the continuing transaction
recovers its previous connector status unless a later change superseded it.
A lost connection, interrupted write, response timeout, or malformed reply
can leave the outcome of a stop uncertain.
A matching invalid reply still yields `Delivery::Responded` and a protocol
error on the receipt.
The connector stays in `Finishing` unless a suspension, service condition,
or explicit override takes precedence.
An unsuccessful retry cannot undo an earlier stop with an unknown outcome.
Acknowledging the stop clears the transaction and preserves a fault or
unavailability reported while the stop was pending.

While an OCPP 2.x end is pending, the station holds physical changes with
their timestamps and readings against the status budget.
If the end is withdrawn or explicitly rejected, the station assigns
sequence numbers to those changes in occurrence order.
A successful or uncertain end discards them.
After an uncertain stop only another end is allowed.
New OCPP 1.6 meter reports omit the transaction ID during that uncertainty.
The station rejects a `TransactionEvent` trigger if any targeted update would
depend on a start that can still roll back.
Disconnecting rolls back an unwritten OCPP 2.x start unless an accepted
remote start or stop requires it.
An accepted remote start can adopt a queued local start by replacing
its credential.
Disconnecting interrupts the local receipt but preserves the event and
its dependent samples until registration permits replay.
An unsubmitted local end can be withdrawn without consuming a number.
Accepted remote stops and mandatory OCPP 2.x deauthorization ends remain due.
An offline stop of an online OCPP 2.x transaction freezes its unwritten
events for replay, independent of the connector's next session.

OCPP 2.x tracks `ChangeAvailability` separately for the station, each EVSE,
and its connector.
Each connector applies a station request as its own
transaction permits. New EVSEs inherit the latest station request.
Restoring one scope leaves any other restrictions in effect.
An OCPP 1.6 request addresses the physical connector as a whole.
Repeating an outage across a protocol switch preserves its original scope.
Connector zero also addresses the independent OCPP 1.6 main controller.

The connector derives its reported status from its phase, local condition,
administrative restrictions, reservation and transaction state.
An operator can change the phase under a fault or repair a local outage
without releasing the cable.
Service loss ends a reservation.
Restoring service reveals the current phase without reviving the reservation.

Configuration is stored as a map of OCPP 1.6-style keys.
OCPP 1.6 exposes that map through `GetConfiguration` and
`ChangeConfiguration`.
OCPP 2.0.1 and OCPP 2.1 expose shared keys through `GetVariables` and
`SetVariables` on `ChargingStation` or `SecurityCtrlr`.
OCPP 2.0.1 also exposes `OfflineThreshold` on `OCPPCommCtrlr`.
Each entry tracks the origin of its current value: a built-in default, a value
from local simulator settings or a `config set` command, a TOML OCPP config, or
a value supplied by the CSMS.
Vendor-derived organization defaults are tracked separately from explicit writes
so profile changes can refresh defaults while preserving overrides.
Accepted writes update the origin even if the value is unchanged.
Rejected writes preserve it, and security-profile rollback restores the previous
origin along with the value.
Snapshots expose these origins to local callers.
TOML values are validated before startup or a connection-profile change.
Explicit profile values replace runtime overrides.
Omitted values from the previous profile fall back to defaults.
The same protocol rules govern which keys the simulator validates for
retention and which keys it installs in the new configuration.
This lets it discard version-specific keys while rejecting incompatible
overrides of shared keys before changing any state.
The mapping table and unsupported variable scope live in
[`ocpp-support.md`](ocpp-support.md).

Accepted `BootNotification` responses update the local `HeartbeatInterval`
configuration value and start or restart periodic heartbeats with the interval
returned by the CSMS.
The `heartbeat start` command updates that same entry with origin `local` before
starting the timer.
Manual pauses retain the configured interval.
Heartbeat commands, startup settings, configuration writes, and boot responses
share the same positive interval bounds; startup settings additionally accept 0
to disable the timer.

Defaults are stored by installation target.
A station default remains available when the connector count changes.
A transaction's `TxProfile` overrides that default and expires with the
transaction.
The station stores its maximum separately and divides it among all configured
connectors.
Connector state and composite schedules use the same capped limit.
`SetChargingProfile` replaces an existing profile with the same ID before
the engine reports any connector transitions.
A remote start can replace only its own transaction's override.
Pending OCPP 1.6 authorizations hold validated profiles with the same scope
and identity used for installation, replacement and clearing.
The engine publishes an online start after applying its remote profile.
Support limits for starts, boot gating, reservations, smart charging, and
composite schedules are documented in [`ocpp-support.md`](ocpp-support.md).

Each local connector is modeled as one OCPP 2.x EVSE with `connectorId = 1`.
This keeps 1.6 connector addressing and 2.x EVSE addressing aligned for the
current simulator scope.
Supporting multiple physical connectors per EVSE would require a richer EVSE
model and separate connector state beneath each EVSE.

Security extension behavior is modeled at the simulator boundary.
Secure connections use a rustls connector with WebPKI roots and any
configured PEM files.
Configured CA and client certificate/key paths are treated as the OCPP-level
certificate prerequisites for security-profile upgrades, because those files
are the real transport trust and identity material used by rustls.
Certificate-management actions maintain deterministic synthetic certificate
hashes in memory so install, list, and delete flows are stable across tests
without adding full certificate parsing to simulator state.
Signed firmware and log actions enqueue the expected status-notification
sequence without adding file transfer or cryptographic verification to the core
runtime.
Trace-frame logging runs through parsed-frame redaction before emitting logs,
so known password, ID token, and URL-contained credential values are not
printed in frame traces.
Detailed security support, retention, and firmware limitations are documented in
[`ocpp-support.md`](ocpp-support.md).

## Command Catalog

Canonical names, aliases, and completion order are declared together in
`src/terminal/commands/catalog.rs`.
Parsing and argument completion dispatch on the resulting command enum.

## Terminal UI

The terminal UI renders inline to preserve normal terminal scrollback.
Rendering, completion, and command history are separated into focused
submodules under `src/terminal/app/`.

The renderer retains prepared views to skip unchanged frames.
Completion menus use temporary overlays and a bounded log cache to restore
covered content without reserving terminal space.

## Connector State Notes

The simulator uses one protocol-neutral connector state and maps it to the
active protocol's OCPP status values when payloads are built.
Local transitional states remain available to drive simulator behavior
before being mapped to wire values.

| Local state     | OCPP 1.6 status | OCPP 2.x status | Notes                                     |
| --------------- | --------------- | --------------- | ----------------------------------------- |
| `Available`     | `Available`     | `Available`     | Ready to start.                           |
| `Preparing`     | `Preparing`     | `Occupied`      | Startable pre-transaction state.          |
| `Charging`      | `Charging`      | `Occupied`      | Active OCPP 1.6 transaction state.        |
| `Occupied`      | `Charging`      | `Occupied`      | Active OCPP 2.x transaction state.        |
| `SuspendedEVSE` | `SuspendedEVSE` | `Occupied`      | Applied by zero smart-charging limit.     |
| `SuspendedEV`   | `SuspendedEV`   | `Occupied`      | User-settable simulation state.           |
| `Finishing`     | `Finishing`     | `Occupied`      | Stop sent, cable still logically present. |
| `Reserved`      | `Reserved`      | `Reserved`      | Blocks new starts.                        |
| `Unavailable`   | `Unavailable`   | `Unavailable`   | Blocks new starts.                        |
| `Faulted`       | `Faulted`       | `Faulted`       | Blocks new starts.                        |

## Schema Validation

Checked-in JSON schemas under [`schemas/`](../schemas/) are the source of truth
for payload validation tests.
Runtime strict-validation behavior is documented in
[`ocpp-support.md`](ocpp-support.md).

Version-specific builders and tests are kept even when the current payloads are
identical.
That keeps protocol drift local when OCPP 2.1 diverges from OCPP 2.0.1.
