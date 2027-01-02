# Usage

`ocppsim` can run without a remote target, directly from CLI flags, or from a
named TOML profile.

## Local Mode

Run `ocppsim` without a startup connection target when you want to exercise
local simulator state before connecting to a CSMS endpoint.

```sh
ocppsim
```

Inside the terminal UI, connect later with a profile or direct WebSocket
arguments:

```text
connect some-profile
connect ws://csms.example.com/ocpp CP-001
```

Connection attempts keep processing commands while DNS, TCP, TLS, or the
WebSocket handshake is pending.
A second `connect` reports that an attempt is already in progress.
Use `disconnect` to cancel the attempt before selecting another target.
`exit` and `quit` cancel it and exit the simulator.

## Direct Mode

`ocppsim` can start with a CSMS endpoint directly from CLI flags.

```sh
ocppsim --ws-url ws://csms.example.com/ocpp --cp-id CP-001
```

These flags configure the connection target.
After the terminal UI opens, type `connect` to open the WebSocket connection.

By default, direct mode appends the charge point ID to the WebSocket URL path.
In this mode, IDs cannot be a single or double dot or contain tabs, carriage
returns, or line feeds because URL construction would change the identity.
Use `--no-append-cp-id` when the CSMS endpoint already includes the final path.
Charge point ids must be non-empty.
For OCPP 2.0.1 and 2.1, ids are limited to 48 characters and cannot contain
`:`.
The `:` character is also rejected for Security Profile 1 and 2 because HTTP
Basic authentication uses it to separate the username from the password.
When Security Profile 1 or 2 is active, the final URL path identity must match
the charge point ID used as the Basic Auth username.

Some other useful flags include:

- `--protocol 1.6`, `--protocol 2.0.1`, or `--protocol 2.1`
- `--connectors <count>`
- `--log-path <path>`
- `--trace-frames`
- `--strict`
- `--request-timeout-seconds <seconds>`
- `--heartbeat-seconds <seconds>`
- `--outbound-queue-limit <count>`
- `--security-event-limit <count>`
- `--security-profile <1|2|3>`
- `--basic-auth-password <password>`
- `--ca-cert <path>`
- `--client-cert <path>` and `--client-key <path>`

`--request-timeout-seconds` limits each connection attempt, WebSocket write,
and OCPP response wait independently.
It defaults to 30 seconds; values below five seconds are raised to five.
Commands received during connection setup do not reset its deadline.
A stalled write disconnects when its deadline expires or you enter
`disconnect`.
After exit is confirmed, the simulator allows one second for graceful shutdown,
then cancels any remaining connection work.

Run `ocppsim --help` for a full list of CLI options.

## Profile Mode

`ocppsim` can also load configuration from a TOML file, so you can maintain
multiple profiles for different CSMS endpoints and test scenarios, and run
`ocppsim` more conveniently like:

```sh
ocppsim some-profile
```

The profile configures the startup target and simulator settings.
Type `connect` inside the terminal UI to connect to that target.

## Configuration

`ocppsim` can be configured through a TOML file with global defaults and named
charge point profiles.
Global defaults apply in local, direct, and profile modes.
The default file is `~/.config/ocppsim/ocppsim.toml`; use `--config-path` to
select a different file.
Without a profile, a missing default file uses built-in defaults.
An explicit `--config-path` or a selected profile requires the file to exist.
Invalid configuration files report an error in every mode.
Profile values override global defaults, and CLI flags override both.

OCPP configuration items can be set in a global `[configs]` table or a
`[charge-points.<name>.configs]` table.
Values may be TOML booleans, integers, or quoted strings and use the same
value-format validation as the interactive `config set` command.
Use a quoted comma-separated string for protocol lists, such as `"HTTP,HTTPS"`.
Unknown items, unsupported items, and invalid values reject the load.

For items that also have a native setting, precedence is highest to lowest:

1. Command-line option.
2. Charge-point native setting.
3. Charge-point OCPP config.
4. Global native setting.
5. Global OCPP config.
6. Built-in default.

| OCPP config                             | Native setting / command-line option            |
| --------------------------------------- | ----------------------------------------------- |
| `HeartbeatInterval`                     | `heartbeat-seconds` / `--heartbeat-seconds`     |
| `NumberOfConnectors`                    | `connectors` / `--connectors`                   |
| `SecurityProfile`                       | `security-profile` / `--security-profile`       |
| `AuthorizationKey`, `BasicAuthPassword` | `basic-auth-password` / `--basic-auth-password` |

Startup `NumberOfConnectors` and `SecurityProfile` values configure the native
simulator state even when their OCPP readback is read-only.
Other read-only configuration items cannot be overridden in `[configs]`.
`heartbeat-seconds = 0` retains its meaning of disabling startup heartbeats;
`HeartbeatInterval` itself must be positive.
`vendor` supplies an organization-name fallback and is not an alias for
`CpoName`.

Conflicting OCPP and native values in the same scope produce a warning when
loaded, including at startup and through `connect <profile>`.
The native setting wins within that scope, even if a higher scope or CLI option
ultimately wins overall.
Matching values and cross-scope overrides do not produce conflict warnings.
Warnings name the settings without exposing their values.

Configuration aliases share precedence: for example, a profile's
`OrganizationName` overrides a global `CpoName`.
Conflicting aliases within one `[configs]` table are rejected.
An explicitly loaded value replaces an existing local edit or CSMS value.
Native connection settings continue to be reapplied on profile load.
For other OCPP items, values owned by the previous profile return to defaults
when omitted by the new profile.
Local and CSMS overrides survive only for keys the new protocol supports.
For example, switching away from OCPP 2.0.1 discards `OfflineThreshold`.
Returning to 2.0.1 restores the 300-second default unless the new profile
supplies a value.
If a retained override is invalid for the destination protocol, the simulator
rejects the switch before applying any settings.
Set a compatible value locally or supply one in the destination profile.
On a successful switch, the simulator publishes the new protocol, connectors,
configuration, and heartbeat timer together.

Below is a sample config file with all available options.

```toml
# Optional global defaults that can be overridden by charge point configs.
# CLI options take precedence over config file items.
protocol = "2.1"
vendor = "ocppsim"
model = "ocppsim"
firmware = "0.1.0"
log-path = "./ocppsim.log"
trace-frames = false
strict = false
request-timeout-seconds = 30
heartbeat-seconds = 0
outbound-queue-limit = 1000
security-event-limit = 1000
security-profile = 2
basic-auth-password = "0123456789abcdef0123456789abcdef"
ca-cert = "./csms-root.pem"
client-cert = "./charge-point.pem"
client-key = "./charge-point-key.pem"

[configs]
AuthorizeRemoteTxRequests = true
CpoName = "ocppsim"

[charge-points.example]
ws-url = "wss://csms.example.com/ocpp"
id = "CP-001"
append-cp-id = true
connectors = 1

[charge-points.example.configs]
AuthorizeRemoteTxRequests = false
CpoName = "example-cpo"
HeartbeatInterval = 20

[charge-points.yard]
ws-url = "wss://csms.example.com/ocpp"
id = "CP-002"
append-cp-id = true
protocol = "1.6"
connectors = 2

[charge-points.lab]
ws-url = "wss://localhost:9000/ocpp/CP-003"
id = "CP-003"
append-cp-id = false
protocol = "2.0.1"
connectors = 1
log-path = "./lab-ocppsim.log"
trace-frames = true
strict = true
outbound-queue-limit = 0
security-event-limit = 5000
```

CLI flags override profile values where both are provided.

## Logs

File logs are appended when `--log-path`, global `log-path`, or the startup
profile's `log-path` is set.
`ocppsim` does not rotate or truncate log files.
Use a unique path per long-running profile, or rotate the file with external
tooling such as `logrotate`, `newsyslog`, or a shell wrapper that moves the
old file before startup.

## Interactive Commands

After startup, type commands into the terminal UI.
Logs are printed into normal terminal scrollback, so they can be selected with
the mouse and remain available after `ocppsim` exits.

- `status`: show current simulator state.
- `config list`: show all supported configuration items, their values, access
  modes, and origins (`default`, `local`, `profile`, or `csms`).
  `profile` identifies a value loaded from either TOML `[configs]` table.
- `config get <key>`: show one configuration item.
- `config set <key> <value>`: validate and set a writable item locally.
  A successful write sets its origin to `local`, including when the value is
  unchanged.
  Keys are case insensitive, and Tab completes subcommands and supported keys.
  For writable items, Tab also completes booleans, security profile numbers,
  and file-transfer protocols, including after a comma in a protocol list.
  Value prefixes are case insensitive; protocols already in the list are
  skipped.
  Protocol-list completion adds a closing quote (when quoted) and trailing
  space only after all available protocols have been selected.
  Supply a single value; strings may be JSON-quoted.
  Strings containing spaces or quotation marks require JSON quotes, for example
  `config set CpoName "Example Operator"`.
  JSON quotes decode escape sequences such as `\"`, `\\`, `\n`, and `\u0041`.
  `config set CpoName Example` and `config set CpoName "Example"` both store
  `Example`.
  To store `"Example"` including its quotes, use `"\"Example\""`.
  Booleans and numbers must be unquoted, for example
  `config set AuthorizeRemoteTxRequests false` or
  `config set HeartbeatInterval 20`.
  Quotes must close on the same line.
  Escapes are decoded before normal configuration validation, so a decoded
  control character such as a newline is still rejected by that validation.
  Password values are masked in output and command history.
  All three commands work online or offline.
  Edits do not send configuration-change notifications; the CSMS reads values
  through `GetConfiguration` in OCPP 1.6 or `GetVariables` in OCPP 2.x.
  Existing effects still apply: heartbeat changes restart an active timer, and
  security password/profile changes reconnect an active connection.
  In OCPP 2.0.1, `config set OfflineThreshold 30` makes the station report
  every connector on reconnect after more than 30 seconds offline.
- `connect`: open the configured WebSocket target.
  A new `BootNotification` is sent when registration is not accepted yet or the
  boot payload changed since the previous connection.
- `connect <profile>`: load a profile and connect to its WebSocket target.
- `connect <ws-url> <cp-id>`: connect to a direct WebSocket target.
  A new profile cannot remove a connector with an active transaction or move
  a transaction started online to a different station, CSMS, or protocol.
  These restrictions also protect pending events after an offline stop.
- `disconnect`: close the active WebSocket connection or cancel its handshake.
  A stalled write is interrupted and its connection is dropped.
- `boot`: send `BootNotification` if the registration retry interval has
  expired.
- `authorize <idToken>`: send `Authorize`.
- `data-transfer <vendorId> [messageId] [data...]`: send `DataTransfer`.
- `start <connector> <idToken>`: start a local transaction.
- `stop <connector> [reason]`: stop a local transaction.
- `connector-status <connector> <status>`: set local connector status.
  In OCPP 1.6, connector `0` sets the main controller independently to
  `Available`, `Unavailable`, or `Faulted`.
  Transactions and meter readings still require a physical connector.
- `meter`: show the local meter counters in Wh for all connectors.
- `meter <connector>`: show the local meter counter in Wh for one connector.
- `meter <connector> <wh>`: set the local meter counter.
  Use `+=<wh>` or `-=<wh>` to increase or decrease the current reading.
  For example, `meter 1 +=100` adds 100 Wh and `meter 1 -=50` subtracts 50 Wh.
  A plain sign is part of an absolute value: `meter 1 -50` sets -50 Wh.
- `send-meter <connector> [<wh>]`: send the stored energy reading.
  If a value is given, first set or adjust the reading as with `meter`.
- `soc`: show local EV state of charge for all connectors.
- `soc <connector>`: show local EV state of charge for one connector.
  Unknown readings are shown as `unset`.
- `soc <connector> <percent>`: set local EV state of charge from 0 to 100.
  Decimal percentages are accepted, so `75.5` means 75.5%.
  Use `+=<percent>` or `-=<percent>` to adjust it by percentage points.
  For example, `soc 1 +=5` increases 75% to 80%.
  `soc 1 +5` sets 5%; a negative absolute SoC is rejected.
  A value set while idle becomes the initial SoC of the next transaction.
- `send-soc <connector> [<percent>]`: send the stored SoC reading.
  If a value is given, first set or adjust the reading as with `soc`.
  SoC is initially unset; set it before adjusting or sending it.
  Adjustments must leave SoC between 0 and 100.
  Finalizing a transaction clears SoC; failed stops and reconnects preserve it.
- `measurand`: show all set readings supported by the active protocol.
- `measurand <connector>`: show set readings for one connector.
- `measurand <connector> <measurand>`: show a named reading, or `unset`.
- `measurand <connector> <measurand> <value>`: set the named reading.
  Names are case insensitive and Tab completes connectors and measurands
  supported by the active OCPP version.
  Values use the [canonical units](ocpp-support.md#meter-readings).
  Plain signed numbers set absolute readings.
  Use `+=<value>` or `-=<value>` to adjust an existing reading in that unit.
  For example, `measurand 1 Power.Active.Import 7200` sets 7200 W, and
  `measurand 1 Power.Active.Import -=200` changes it to 7000 W.
  `measurand 1 soc 75.5` sets the same reading as `soc 1 75.5`.
  Unset or expired readings cannot be adjusted.
  `Display.ChargingComplete` and `Display.InletHot` accept absolute values only.
- `send-measurand <connector> <measurand> [<value>]`: send the named reading.
  An optional value sets or adjusts the reading first using the same syntax
  and validation as `measurand`.
  For example, `send-measurand 1 Power.Active.Import +=100` adds 100 W and
  sends the updated reading.
  Omitting the value requires an existing, unexpired reading.
  Invalid updates cancel the send.
- `heartbeat`: send one heartbeat.
- `heartbeat start <seconds>`: set `HeartbeatInterval` with origin `local`,
  then start or restart periodic heartbeats.
  Accepts integers from 1 to 2147483647, as does `config set HeartbeatInterval`.
- `heartbeat stop`: pause periodic heartbeats while retaining the configured
  interval and its origin.
- `standards`: show the active protocol summary.
- `help`: show command help.
- `exit`: exit the simulator. If active transactions, pending OCPP messages,
  or other active CSMS state exists, the input line asks for `[y/N]`
  confirmation.
  This includes unsent OCPP 2.x reservation releases and transaction events
  while disconnected, even after a local stop.
  The `status` command shows transaction calls awaiting replay as `retained`
  when any remain.
  Press `y` or `Y` to exit. Any other non-control key cancels.
  Ctrl-C and Ctrl-D leave the confirmation active.

Adjustment operators and their operands form one token, such as `-=2.5`.
All three send commands accept the same absolute and adjustment forms.
An invalid adjustment leaves the reading unchanged and cancels the send.
The `meter`, `soc`, and `measurand` query forms work online or offline and
do not change readings or send OCPP messages.

Commands that send OCPP messages require an active connection.
Local state commands can still update simulator state while disconnected.
The optional values in `send-meter`, `send-soc`, and `send-measurand`
are stored locally even when sending is unavailable.
Each command sends only its named measurand.
During an active OCPP 2.x transaction started online, these sends use
`TransactionEvent`.
Other readings use `MeterValues`.
Stopping such a transaction offline completes locally and preserves the
queued events and end for the next connection.
An OCPP 2.x transaction started offline can still be stopped locally after
connecting, including when the new profile uses OCPP 1.6.
The registered station reports any change in the connector's OCPP status
separately from the local stop.
For example, OCPP 1.6 reports a transition from `Charging` to `Finishing`.
OCPP 2.x represents both phases as `Occupied`.

Tab and Shift-Tab complete at the cursor and cycle through matching candidates.
When multiple candidates match, a list highlights the current selection.
Press Escape to dismiss the list or Enter to submit the command.

## Shell Completions

`ocppsim` can generate shell completion setup scripts:

```sh
# Bash
source <(ocppsim completions bash)
# Zsh
source <(ocppsim completions zsh)
# Fish
ocppsim completions fish | source
# PowerShell
ocppsim completions powershell | Out-String | Invoke-Expression
```

The generated completion script supports completing profile names from
`~/.config/ocppsim/ocppsim.toml` while you type.

## Interoperability Notes

The simulator requests exactly one OCPP-J WebSocket subprotocol:
`ocpp1.6`, `ocpp2.0.1`, or `ocpp2.1`.
The connection fails if the CSMS does not negotiate the requested token.

### Security Profiles

Security profile settings validate the transport before connecting.
Profile 1 requires `ws://` plus HTTP Basic authentication.
Profile 2 requires `wss://` plus HTTP Basic authentication.
Profile 3 requires `wss://` plus `--client-cert` and `--client-key`.
If the server skips client authentication or offers no compatible signing
scheme, profile 3 closes the connection before the WebSocket request.

Basic Auth password validation follows the selected OCPP version.
OCPP 1.6 `AuthorizationKey` values must contain an even number of ASCII
hexadecimal characters, from 32 to 40, representing a 16- to 20-byte key.
The simulator decodes that key before encoding the HTTP Basic credentials.
OCPP 2.0.1 `BasicAuthPassword` values must be 16 to 40 OCPP
`passwordString` characters.
OCPP 2.1 `BasicAuthPassword` values must be 16 to 64 UTF-8 `passwordString`
characters.
For OCPP 2.1 this is a compatibility variable exposed through
`SecurityCtrlr`.
The simulator does not implement the full 2.1 `NetworkConfiguration`
component or network-profile model.
OCPP 2.x passwords are used as UTF-8 text without hexadecimal decoding.

Profile 1 sends Basic Auth over an unencrypted WebSocket; the password is only
Base64 encoded on the wire.
Use profile 1 only on trusted lab networks, tunnels, or VPNs.
Prefer storing them in a protected profile file over passing them on the
command line, because shell history and process listings can expose CLI
arguments.

For `wss://` targets, the simulator builds a rustls connector using the WebPKI
root store, the optional `--ca-cert`, and the optional client certificate and
key.
For OCPP-level security-profile upgrades, a configured CA path counts as the
Central System root prerequisite and configured client certificate/key paths
count as the profile 3 Charge Point certificate material.
Security-profile passwords are not included in frame logs or configuration
readback.

Changing the password or upgrading the OCPP 1.6 `SecurityProfile` while
connected starts a reconnect with the new settings.
An upgrade from `ws://` to profile 2 or 3 uses `wss://` with the same host,
path, query and explicit port, including an explicit port 80.
If the URL omits the port, the TLS connection uses port 443.
If the automatic upgrade fails, the simulator restores the previous URL
and profile and attempts one fallback reconnect.
Applying a password or profile change during the upgrade restarts the
handshake and cancels that fallback.
If the new attempt fails, the simulator stays disconnected with the new
settings.
Reapplying the same password preserves the fallback.

Canceling the upgrade with `disconnect` leaves the new settings configured.
The same applies if you change the profile offline and a later `connect`
fails.
Use `connect` to retry TLS or load the original connection profile to
return to the previous endpoint.
An online transaction can return to its previous endpoint until the
upgraded WebSocket handshake succeeds.

### Password Changes

When you submit `config set`, the terminal requires TLS for a password
change if either the displayed profile or the current profile is 2 or 3.
If the station returns to profile 1 before processing the change, the
write fails and the original password stays in use.
This also protects a write submitted before the terminal shows the fallback.
Check the active profile before retrying.

In Rust, request a password change with an explicit policy.

```rust
use ocppsim::PasswordPolicy;

let mut change =
  handle.set_basic_auth_password(password, PasswordPolicy::RequireTls)?;
change.wait().await?;
```

`RequireTls` checks for security profile 2 or 3 when the engine processes
the write, even when disconnected.
It checks the configured profile, so a `wss://` URL alone is insufficient.
Both `AuthorizationKey` and `BasicAuthPassword` in `set_configuration`
use this policy.
If the check fails, the receipt reports `ErrorKind::Unavailable` and the
password stays unchanged.
Reapplying an equivalent password only updates its origin, even under
profile 1.
To allow a change under profile 1 or without a configured profile, use
`set_basic_auth_password` with `PasswordPolicy::AllowPlaintext`.
This permission applies to one write and leaves the selected profile intact.
Startup settings and CSMS password updates keep their existing rules.

### Heartbeats and Profile Defaults

An accepted `BootNotification` response starts or restarts periodic
heartbeats using the CSMS-provided `interval` value.
Invalid heartbeat intervals leave the configured value and running timer intact.
Use `heartbeat stop` after boot when you want to suppress periodic heartbeats
for a manual test.
Reloading connection settings reapplies their heartbeat interval to a running
timer, even when those settings match the original startup settings.
A manually paused timer stays paused when the startup setting is unchanged.
Vendor-derived `CpoName` and `OrganizationName` defaults follow profile changes
until either alias is explicitly set locally or by the CSMS.

## Resource Limits

`--outbound-queue-limit` and profile `outbound-queue-limit` cap the number of
ordinary outbound OCPP CALL messages waiting behind the active pending request.
The default is `1000`.
When the limit is reached, later ordinary messages are dropped with a warning
until the CSMS responds and queue space becomes available.
An OCPP 1.6 remote start retains its queue slot while waiting for
`Authorize` so an accepted response can queue `StartTransaction`.
Automatic status reports and terminal `connector-status` changes use the
next available slots.
When registered, the Rust API rejects a submitted status change before
updating local state if its report cannot be queued.
During registration, admitted changes complete locally.
On the same connection, the simulator retains reportable changes in
occurrence order while registration or queue capacity blocks them.
Unsent OCPP 2.x reservation releases also survive reconnects to the same
station and CSMS using the same protocol.
A later change can supersede a deferred boot or reconnect refresh.
The simulator samples triggered `StatusNotification` reports just before
transmission, after earlier changes for the same target.
If one request covers multiple targets, each ready target can report
while the others wait.
Once a trigger has waited for earlier changes, the simulator can briefly
reject an `Operative` request that would reopen that target.
If a station-wide request covers an active transaction, the idle target
can instead wait to reopen until its live report is sent.
If newer reports keep delaying a sample, the simulator temporarily
declines new local changes, starts and OCPP 1.6 charging profiles that
would add work for that target.
Canceling a reservation still succeeds.
If the target has already yielded to earlier reports, it waits to
reopen for bookings until it sends one live sample.
Other connectors can continue to accept work.
The simulator still accepts matching remote stops.
In OCPP 1.6, it can delay the provisional `Finishing` status until it sends
`StopTransaction` so the trigger can report the settled status first.
During `Pending` registration, explicit triggers can still pass while
ordinary reports wait for acceptance.
After registration, the simulator declines optional repeat boots until
it sends all previously requested live status reports.
One extra slot allows a boot retry to unblock calls waiting for registration.

Deferred reports do not occupy outbound queue slots.
The simulator tracks queued, deferred and provisional status reports,
including waiting triggers and automatic OCPP 2.x charging state updates,
against a separate threshold.
The status budget is the larger of the queue limit and 1,000.
The suspension threshold adds one baseline report per status target.
An update may cross the threshold, for example by affecting every connector.
Above it, new local status and transaction changes fail before mutation.
The simulator temporarily reports free connectors as `Unavailable`.
OCPP 2.x also applies this restriction to occupied connectors without
a transaction or reservation.
OCPP 1.6 preserves occupied phases such as `Preparing` and `Finishing`.
Faults and physical state are preserved in all versions.
It continues to answer incoming calls, including cancellations and remote
stops, while earlier reports drain.
Each active transaction has room for a remote stop, its retained start
if needed, and up to two earlier status reports.
Each connector has separate capacity for a provisional remote stop
status and one unwritten failed stop report.
Older reports still count toward the status budget and keep their order.
Reserving two slots for earlier reports lets the ordinary backlog drain
even while many transactions retry together.
If a live sample is waiting for the outcome of a failed stop, the simulator
sends the earlier reports in order so the sample can precede the next retry.
Repeated requests for the same pending stop reuse it.
An accepted remote stop or OCPP 2.x deauthorization end that has not yet
been written survives a disconnect.
Earlier samples for that transaction retain their order before the stop.
An admitted status report also keeps its place before a later stop if
the same occurrence is still due after reconnection.
Reducing the queue limit preserves these commitments, so the queue can
temporarily exceed the new limit until they drain.
An offline stop cannot cancel it.
If the write may already have reached the CSMS, the simulator waits
for an explicit retry.

OCPP 2.x counts active reservations and unsent releases against the larger
of 1,000 and the number of EVSEs, including across reconnects.
During suspension, the simulator waits for ordinary status work to fall
to half the status budget or less and for all unsent releases to be written.
Existing reservations can remain active.
Before restoring service, it also sends accepted status triggers for
connectors whose status will change on restoration.
Set the queue limit to `0` to disable these limits for deliberate stress tests.

`--security-event-limit` and profile `security-event-limit` cap retained
security events used for `SecurityEventNotification` replay.
The default is `1000`.
When trimming is required, sent events are discarded before unsent events.
Set the value to `0` to retain events without a simulator-imposed cap.

## Tracing And Strict Validation

Use `--trace-frames` when debugging interoperability.
It logs complete JSON CALL, CALLRESULT, and CALLERROR frames in addition to the
normal summary lines.

Known sensitive fields are redacted before frames are logged in either
direction, including OCPP 1.6 `AuthorizationKey` changes, OCPP 2.x
`BasicAuthPassword` variable writes, OCPP `idTag` or `idToken` values, and
URL-contained credentials.

Use `--strict` or profile `strict = true` when you want inbound CSMS requests
and responses validated against the checked-in JSON schemas before simulator
dispatch or response side effects.
Strict mode returns `FormationViolation` on OCPP 1.6 and `FormatViolation` on
OCPP 2.x for schema-invalid inbound CALL payloads.
Schema-invalid CALLRESULT payloads are not applied, and OCPP 2.1 also receives
`CALLRESULTERROR`.

Without strict mode, the simulator still validates responses to boots,
transaction stops and requests with a Rust operation receipt.
Other exchanges may ignore optional fields outside the implemented behavior.

Certificate management, signing, signed firmware, log retrieval, and security
event workflows are simulator-level implementations.
They validate protocol structure, maintain an in-memory synthetic certificate
store, emit expected status notifications, and record obvious security events.

Recorded security events are queued for `SecurityEventNotification` delivery
until acknowledged, including events recorded while offline or immediately
before a security reconnect.
They do not perform full PKI validation, OCSP/CRL checks, real CSR generation,
firmware binary verification, or file transfer.

Use the string `invalid` in simulated certificates or signatures when you want
to drive the invalid-certificate or invalid-signature paths.
For OCPP 1.6 Security Whitepaper firmware flows, use
`SignedUpdateFirmware`.
The original OCPP 1.6 `UpdateFirmware` request returns CALLERROR
`NotSupported`.

## Troubleshooting

If the connection opens and closes immediately, confirm that the CSMS accepts
the selected OCPP-J subprotocol token: `ocpp1.6`, `ocpp2.0.1`, or `ocpp2.1`.
The simulator closes the connection when the server does not negotiate the
requested token.

If the connection is refused, verify the host, port, path, container network,
and whether `append-cp-id` should be enabled for the target CSMS.
For Docker on macOS, `host.docker.internal` reaches services running on the
host.

If a `wss://` endpoint fails during the TLS handshake, test the same endpoint
with a WebSocket client that can show certificate diagnostics.
The simulator uses the bundled WebPKI root store by default.
Use `--ca-cert` when the CSMS uses a private CA, and use `--client-cert` plus
`--client-key` for profile 3 client-certificate authentication.
There is no flag to bypass certificate validation.

If requests time out, increase `--request-timeout-seconds` for slow CSMS test
systems and enable `--trace-frames` to confirm whether a CALLRESULT or
CALLERROR was received.

If a command appears to do nothing, check the connection state first.
Commands that send OCPP messages require an active WebSocket connection;
offline local commands only update simulator state.

If the CSMS rejects remote requests with `FormationViolation` on OCPP 1.6 or
`FormatViolation` on OCPP 2.x, inspect the raw frame with `--trace-frames`.
Supported inbound actions validate schema-required fields before mutating
state, including connector or EVSE ids, reservation ids, trigger-message
names, local-list versions, firmware locations, and smart-charging schedules.
When `--strict` is enabled, optional schema fields are validated as well.

If smart-charging composite schedules return `Rejected`, no effective charging
profile is stored for that connector.
Set a charging profile first.
A stored zero-watt limit is distinct from no profile and intentionally
suspends the connector.

If the terminal output grows noisy during stress tests, lower the message rate
or increase the CSMS response speed.
The simulator drops new ordinary outbound messages once the queue reaches
`outbound-queue-limit`.
Set `outbound-queue-limit = 0` for scripted tests that intentionally need an
unbounded queue.
