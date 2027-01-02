# OCPP Support

This page describes the current implementation scope.
It is intentionally conservative: actions are listed as supported only when the
simulator builds or handles protocol-shaped payloads and has focused tests.

## OCPP 1.6

OCPP 1.6 base JSON-schema actions are the complete support target.
Supported behavior includes:

- boot, heartbeat, authorize, status, meter, and data transfer messages,
- local and remote transaction start and stop, including OCPP 1.6
  remote-start pre-authorization when `AuthorizeRemoteTxRequests` is true,
- configuration get and change,
- clear cache,
- availability changes,
- local authorization list version and updates,
- partial reservation support and cancellation,
- idle connector unlock,
- simplified smart-charging profile set, filtered clear, and composite
  schedule,
- trigger message for implemented message types,
- simulated diagnostics success flows for configured URI schemes,
- OCPP 1.6 Security Whitepaper certificate installation, deletion, listing,
  certificate signing, signed firmware status, log status, security event, and
  extended trigger-message flows.

Security support is intentionally simulator-level.
The transport layer supports security profiles 1 and 2 with HTTP Basic
authentication and profile 3 with configured client certificate/key paths.
OCPP 1.6 `AuthorizationKey` values must contain an even number of ASCII
hexadecimal characters, from 32 to 40, representing a 16- to 20-byte key.
HTTP Basic authentication uses the decoded key bytes.
OCPP 2.0.1 `BasicAuthPassword` values must be 16 to 40 OCPP
`passwordString` characters, and OCPP 2.1 `BasicAuthPassword` values must be
16 to 64 UTF-8 `passwordString` characters.
OCPP 2.x passwords are used as UTF-8 text without hexadecimal decoding.
For OCPP 2.1 this is compatibility support through `SecurityCtrlr`.
The simulator does not implement the full 2.1 `NetworkConfiguration`
component, `ActiveNetworkProfile`, or `SetNetworkProfile` behavior.
Security password values are write-only on readback and trigger reconnect when
changed on an active connection.
Certificate-management and signed-firmware actions keep an in-memory synthetic
certificate store and obvious invalid-value detection, but they do not perform
full PKI validation, OCSP/CRL checks, real CSR generation, firmware binary
verification, or file transfer.
Known password, ID token, and URL-contained credential values are redacted from
trace-frame logs in both directions.
Transfer logs and traces omit URL queries and fragments, including credentials
for presigned uploads and downloads.
In free-text diagnostics, a quote within a URL can make the end of a
credential ambiguous. The simulator omits the rest of that text field.
Frame traces redact fields before serializing them as JSON.
The original OCPP 1.6 `UpdateFirmware` request is rejected with CALLERROR
`NotSupported`; whitepaper firmware tests should use `SignedUpdateFirmware`.

## OCPP 1.6 Security Whitepaper Coverage

The simulator implements the OCPP message surface and state transitions needed
for CSMS interoperability testing, while keeping cryptographic material
synthetic.

- A01 password update: implemented.
  `AuthorizationKey` is write-only, validated, stored in memory, records a
  security event, and reconnects when changed while connected.
- A02/A03 certificate update: simulated.
  `ExtendedTriggerMessage(SignChargePointCertificate)` can enqueue
  `SignCertificate`, `CertificateSigned` installs a synthetic Charge Point
  certificate, and OCPP 2.1 request IDs are correlated when provided.
  Only an accepted signing request for the same station and CSMS can supply
  a matching ID.
  A successful installation consumes it, while an invalid chain can be retried.
  A renewal replaces the current chain only after it passes the simulated
  checks.
  OCPP 1.6 and 2.x share one station certificate.
  In OCPP 2.x, a chain without a type or a correlated signing purpose serves
  both the station and V2G connections.
  Its listed V2G hash is protected from deletion while the station uses it.
  The simulator keeps one chain per V2G signing purpose, without modeling
  separate issuers or EVSEs.
  Real key generation, CSR creation, and certificate-chain validation are not
  implemented.
- A05 security profile upgrade: implemented at simulator level.
  OCPP 1.6 rejects equal or lower values, checks password, Central System root,
  and configured mTLS prerequisites for higher profiles.
  An upgrade to profile 2 or 3 changes a `ws://` URL to `wss://` and keeps
  the host, explicit port, path and query.
  An omitted port defaults to 443 for TLS.
  If the automatic reconnect fails with the original upgrade settings,
  the simulator restores the previous URL and profile and tries once.
  Applying a password or profile change during the handshake cancels that
  fallback and retries with the new settings.
  If the station returns to profile 1 first, it rejects local password
  changes that require TLS.
  This includes terminal changes queued under profile 2 or 3 and Rust
  API changes using `PasswordPolicy::RequireTls`.
  Canceling the reconnect leaves the simulator disconnected.
- M03/M04 certificate inventory and deletion are simulated.
  `GetInstalledCertificateIds` filters by the active protocol's inventory
  types, including its spelling of the Central System root.
  OCPP 2.x reports each signed V2G chain as one `V2GCertificateChain` hash.
  Station client certificates and roles unavailable in the active protocol
  stay in the store but are omitted from the response.
  `DeleteCertificate` returns `Failed` for the station certificate and the
  simulated CSMS root in use, and `NotFound` for an unknown hash.
  Issuer hashes and serial numbers accept uppercase or lowercase hex digits.
  A successful profile 2 or 3 connection without a configured CA file selects
  the newest installed CSMS root for this simulation.
  Actual TLS verification still uses the bundled roots and configured CA file.
- M05 CA certificate installation is partially implemented.
  `InstallCertificate` accepts only the current protocol's root types and
  enforces a 5500-byte limit.
  Only roots count toward `CertificateStoreMaxLength`, including roots hidden
  by a protocol change.
  Reinstalling the same text for the same role preserves its hash and takes
  no additional space, even across the two spellings of the CSMS root.
  `AdditionalRootCertificateCheck` is fixed at `false` in both the Rust API
  and the terminal.
  Installing a new CSMS root leaves earlier roots in the store until deletion.
  The fallback-root rotation path is available only to internal tests.
- N01 log upload: simulated.
  `GetLog` validates supported URI schemes, returns a synthetic filename, and
  enqueues log status notifications.
  No file is uploaded.
- L01 signed firmware: simulated.
  `SignedUpdateFirmware` validates supported URI schemes, emits status
  notifications, records simulated invalid certificate/signature events, and
  original `UpdateFirmware` returns CALLERROR `NotSupported`.
  No firmware is downloaded or cryptographically verified.

Security events are recorded in local simulator state and queued for OCPP
`SecurityEventNotification` delivery until the CSMS acknowledges them with a
CALLRESULT.
Events recorded while disconnected, or queued immediately before a security
reconnect, are replayed after the next successful connection.
For security profiles 2 and 3, recognized TLS handshake failures are recorded
without peer-supplied error text.
Both CSMS and station certificate failures use the event name for the
protocol in use at delivery.
Replay preserves the original event type and timestamp in the local log.
Events blocked by queue capacity resume when a slot opens, even if a remote
authorization releases its slot without starting a transaction.
A failed notification waits for another kind of outgoing request or a
reconnect before retrying, so failed notifications cannot retry each other.
Events may also appear in a later simulated security-log export.
Retention is capped by `security-event-limit`; sent events are discarded before
unsent events when the cap is reached.

Synthetic certificate hashes are stable simulator identifiers for tests.
They are not cryptographic certificate fingerprints.

Incoming response status tokens are recognized from the checked-in 1.6,
2.0.1, and 2.1 schemas.

### Trigger Message Scope

OCPP 1.6 standard `TriggerMessage` accepts only the standard schema values:
`BootNotification`, `DiagnosticsStatusNotification`,
`FirmwareStatusNotification`, `Heartbeat`, `MeterValues`, and
`StatusNotification`.
OCPP 1.6 security `ExtendedTriggerMessage` accepts the whitepaper values:
`BootNotification`, `FirmwareStatusNotification`, `Heartbeat`,
`LogStatusNotification`, `MeterValues`, `SignChargePointCertificate`, and
`StatusNotification`.

Both OCPP 1.6 triggers follow section 5.17 for `StatusNotification`.
Omitting `connectorId` requests the main controller and every physical
connector.
The controller normally reports first.
A target waiting for earlier status changes can report after other targets.
An explicit zero requests only the controller, despite the positive ID
constraint in section 6.51.
The simulator accepts the batch only if all reports fit in the queue.
Meter reports cover physical connectors only.
Both OCPP 1.6 trigger actions sample `MeterValues` just before sending.
Each report waits for an outstanding start if it can supply the reading's
transaction ID.
If the start rolls back, the station still reports the connector's latest
readings without the canceled transaction's ID or expired readings.

The controller has its own `Available`, `Unavailable`, or `Faulted` status.
Setting connector zero locally changes the controller independently.
The Rust API exposes it in `Snapshot::controller_status` and emits
`ControllerStatusChanged` when the value or its visibility changes.
An OCPP 1.6 `ChangeAvailability` for zero addresses the controller and all
connectors.
Each connector reports its scheduled availability change when its transaction
ends, and the controller reports after the last transaction ends.
A local stop completes independently of these automatic reports, including
when they must wait for queue space.
When an OCPP 1.6 station resumes an accepted registration, it checks the
controller and each connector.
It reports the current status if it differs from the last acknowledged
status or has never been acknowledged.
These reports retain their original timestamps and follow the order of
the latest changes, even when the queue fills during replay.

When an OCPP 2.0.1 station resumes an accepted registration, it reports every
connector if the outage lasted longer than `OfflineThreshold` seconds.
For shorter outages and at the threshold, it reports the latest status of
each connector whose status changed offline or remains unacknowledged.
A change counts even if the connector returns to its previous status.
Local transitions that map to the same OCPP status do not count.
OCPP 2.1 does not implement offline status replay via `NotifyEvent`.
It does finish interrupted corrections on reconnect to the same CSMS.
If a `StatusNotification` may have exposed an outdated status, including
a provisional occupancy that rolled back, the simulator checks the
affected connector's status on reconnect.
It reports that status unless the CSMS has already confirmed it.
An intermediate match while offline does not settle the correction.

OCPP 2.0.1 `TriggerMessage` accepts `BootNotification`,
`FirmwareStatusNotification`, `Heartbeat`, `LogStatusNotification`,
`MeterValues`, `SignChargingStationCertificate`, `SignV2GCertificate`,
`StatusNotification`, and `TransactionEvent`.
`SignCombinedCertificate` and `PublishFirmwareStatusNotification` are
schema-valid but return `NotImplemented`.

OCPP 2.1 adds `SignV2G20Certificate` to the accepted trigger list and parses
`CustomTrigger`, which currently returns `NotImplemented`.

All supported versions reject a trigger if the outbound queue cannot hold
all requested reports.
No partial set of connector reports is queued.
Waiting status triggers still count toward admission of new status triggers.
During recovery, unsent 2.x cancellations keep their original order ahead
of newly sampled current connector states.

For OCPP 2.x, the simulator rejects the entire `TransactionEvent` trigger
if any requested update depends on a `Started` event still queued or
awaiting a reply.
The CSMS can retry after the start succeeds.
A request for another EVSE is unaffected.

Triggered OCPP 2.x `MeterValues` messages sample each EVSE just before
transmission.
Triggered `TransactionEvent` updates sample readings and
`transactionInfo.chargingState` together at transmission or when the
station queues the transaction's `Ended` event, whichever comes first.
An active transaction in the normal `Occupied` state reports `Charging`.
With an EV connected, faults and unavailability report `SuspendedEVSE`.
After unplugging, the charging state is `Idle` even if the connector
reports `Faulted` or `Unavailable`.

## OCPP 2.x Support Matrix

OCPP 2.0.1 and OCPP 2.1 support the same common subset today.
For 2.x actions with larger schemas, support is field-level and conservative:
the simulator consumes the identifiers, status fields, variables, local-list
version, firmware location, and simplified smart-charging schedule data needed
for its implemented behavior, while ignoring optional fields that do not
affect that behavior unless strict mode is enabled.

| Action                       | OCPP 2.0.1 | OCPP 2.1   |
| ---------------------------- | ---------- | ---------- |
| `Authorize`                  | Supported  | Supported  |
| `BootNotification`           | Supported  | Supported  |
| `CancelReservation`          | Supported  | Supported  |
| `CertificateSigned`          | Supported  | Supported  |
| `ChangeAvailability`         | Supported  | Supported  |
| `ClearCache`                 | Supported  | Supported  |
| `ClearChargingProfile`       | Supported  | Supported  |
| `DataTransfer`               | Supported  | Supported  |
| `DeleteCertificate`          | Supported  | Supported  |
| `FirmwareStatusNotification` | Supported  | Supported  |
| `GetCompositeSchedule`       | Supported  | Supported  |
| `GetInstalledCertificateIds` | Supported  | Supported  |
| `GetLocalListVersion`        | Supported  | Supported  |
| `GetLog`                     | Supported  | Supported  |
| `GetVariables`               | Supported  | Supported  |
| `Heartbeat`                  | Supported  | Supported  |
| `InstallCertificate`         | Supported  | Supported  |
| `LogStatusNotification`      | Supported  | Supported  |
| `MeterValues`                | Supported  | Supported  |
| `RequestStartTransaction`    | Supported  | Supported  |
| `RequestStopTransaction`     | Supported  | Supported  |
| `ReserveNow`                 | Partial    | Partial    |
| `Reset`                      | Supported  | Supported  |
| `SecurityEventNotification`  | Supported  | Supported  |
| `SendLocalList`              | Supported  | Supported  |
| `SetChargingProfile`         | Supported  | Supported  |
| `SetVariables`               | Supported  | Supported  |
| `SignCertificate`            | Supported  | Supported  |
| `StatusNotification`         | Supported  | Supported  |
| `TransactionEvent`           | Supported  | Supported  |
| `TriggerMessage`             | Supported* | Supported* |
| `UnlockConnector`            | Supported  | Supported  |
| `UpdateFirmware`             | Supported  | Supported  |

All other schema actions are explicitly unsupported until implemented.
The `TriggerMessage` action is field-level support; see the trigger scope above
for version-specific values.
`ReserveNow` supports reserving and canceling a connector, with the ownership
and expiry limitations described below.

## Unsupported OCPP 2.0.1 Actions

- `ClearDisplayMessage`
- `ClearVariableMonitoring`
- `ClearedChargingLimit`
- `CostUpdated`
- `CustomerInformation`
- `Get15118EVCertificate`
- `GetBaseReport`
- `GetCertificateStatus`
- `GetChargingProfiles`
- `GetDisplayMessages`
- `GetMonitoringReport`
- `GetReport`
- `GetTransactionStatus`
- `NotifyChargingLimit`
- `NotifyCustomerInformation`
- `NotifyDisplayMessages`
- `NotifyEVChargingNeeds`
- `NotifyEVChargingSchedule`
- `NotifyEvent`
- `NotifyMonitoringReport`
- `NotifyReport`
- `PublishFirmware`
- `PublishFirmwareStatusNotification`
- `ReportChargingProfiles`
- `ReservationStatusUpdate`
- `SetDisplayMessage`
- `SetMonitoringBase`
- `SetMonitoringLevel`
- `SetNetworkProfile`
- `SetVariableMonitoring`
- `UnpublishFirmware`

## Unsupported OCPP 2.1 Actions

- `AFRRSignal`
- `AdjustPeriodicEventStream`
- `BatterySwap`
- `ChangeTransactionTariff`
- `ClearDERControl`
- `ClearDisplayMessage`
- `ClearTariffs`
- `ClearVariableMonitoring`
- `ClearedChargingLimit`
- `ClosePeriodicEventStream`
- `CostUpdated`
- `CustomerInformation`
- `Get15118EVCertificate`
- `GetBaseReport`
- `GetCertificateChainStatus`
- `GetCertificateStatus`
- `GetChargingProfiles`
- `GetDERControl`
- `GetDisplayMessages`
- `GetMonitoringReport`
- `GetPeriodicEventStream`
- `GetReport`
- `GetTariffs`
- `GetTransactionStatus`
- `NotifyAllowedEnergyTransfer`
- `NotifyChargingLimit`
- `NotifyCustomerInformation`
- `NotifyDERAlarm`
- `NotifyDERStartStop`
- `NotifyDisplayMessages`
- `NotifyEVChargingNeeds`
- `NotifyEVChargingSchedule`
- `NotifyEvent`
- `NotifyMonitoringReport`
- `NotifyPeriodicEventStream`
- `NotifyPriorityCharging`
- `NotifyReport`
- `NotifySettlement`
- `NotifyWebPaymentStarted`
- `OpenPeriodicEventStream`
- `PublishFirmware`
- `PublishFirmwareStatusNotification`
- `PullDynamicScheduleUpdate`
- `ReportChargingProfiles`
- `ReportDERControl`
- `RequestBatterySwap`
- `ReservationStatusUpdate`
- `SetDERControl`
- `SetDefaultTariff`
- `SetDisplayMessage`
- `SetMonitoringBase`
- `SetMonitoringLevel`
- `SetNetworkProfile`
- `SetVariableMonitoring`
- `UnpublishFirmware`
- `UpdateDynamicSchedule`
- `UsePriorityCharging`
- `VatNumberValidation`

## Configuration Mapping

All versions use one configuration map.
For OCPP 2.0.1 and OCPP 2.1, `GetVariables` and `SetVariables` expose shared
keys on `ChargingStation` or `SecurityCtrlr` (also accepted as `SecurityCtrl`).
Only OCPP 2.0.1 supports `OfflineThreshold`, exclusively on `OCPPCommCtrlr`.
OCPP 2.1 `NetworkConfiguration` variables are not implemented; Basic Auth
password changes use the backwards-compatible `SecurityCtrlr` mapping.

Supported variable attribute types are `Actual` and `Target`.
`MinSet` and `MaxSet` return `NotSupportedAttributeType`.
These components and variables exist only at station scope.
Their names are case-insensitive and punctuation is significant.
Unknown components, EVSE selectors and named component instances return
`UnknownComponent`.
Unknown variables and named variable instances return `UnknownVariable`.
An empty instance selects the unnamed default.
Valid entries in a batch still apply alongside unsupported entries.
Malformed descriptors prevent the entire batch from being applied.
Even in permissive mode, names and instances must fit the 50-character
response fields, and an explicit attribute type must be a known enum value.
Descriptor extensions belong in `customData` with a valid `vendorId`.
Read-only variables reject writes.

The local `config list`, `config get`, and `config set` commands use the same
configuration map and write validation.
Boolean values accept `true` or `false`, ignoring case.
Intervals and retry counts accept integers from 0 to 2147483647, except
`HeartbeatInterval`, which must be positive.
Organization names must be nonempty, and file-transfer protocol lists accept
`HTTP`, `HTTPS`, `FTP`, and `FTPS`.
Security passwords and profile changes retain their protocol-specific checks.
Values must fit the active protocol's configuration-value length limit and
cannot contain control characters.
Invalid writes leave values and origins unchanged.
Local writes record origin `local` and do not emit configuration-change events.
Variable monitoring remains unsupported.

| Key                              | Writable | Notes                                              |
| -------------------------------- | -------- | -------------------------------------------------- |
| `AdditionalRootCertificateCheck` | No       | Read-only capability fixed at `false`.             |
| `AllowOfflineTxForUnknownId`     | Yes      | Stored as configuration only.                      |
| `AllowSecurityProfileDowngrade`  | Yes      | OCPP 1.6 still rejects profile downgrades.         |
| `AuthorizeRemoteTxRequests`      | Yes      | Controls OCPP 1.6 remote-start authorization.      |
| `AuthorizationKey`               | Yes      | Write-only 1.6 Basic Auth password.                |
| `BasicAuthPassword`              | Yes      | Write-only 2.x Basic Auth password.                |
| `CertificateSignedMaxChainSize`  | No       | Read-only compatibility alias.                     |
| `CertificateStoreMaxLength`      | No       | Maximum number of installed root CA certificates.  |
| `CertSigningRepeatTimes`         | Yes      | Stored as configuration only.                      |
| `CertSigningWaitMinimum`         | Yes      | Stored as configuration only.                      |
| `CpoName`                        | Yes      | Stored security organization name.                 |
| `HeartbeatInterval`              | Yes      | Boot/config changes can restart heartbeats.        |
| `MaxCertificateChainSize`        | No       | Read-only certificate chain size limit, max 10000. |
| `MeterValueSampleInterval`       | Yes      | Stored as configuration only.                      |
| `NumberOfConnectors`             | No       | Derived from startup configuration.                |
| `OfflineThreshold`               | Yes      | OCPP 2.0.1 only. Defaults to 300 seconds.          |
| `OrganizationName`               | Yes      | Alias for stored security organization name.       |
| `SecurityProfile`                | 1.6 only | 2.x reports active profile as read-only.           |
| `SupportedFeatureProfiles`       | No       | Advertises implemented feature families.           |
| `SupportedFileTransferProtocols` | Yes      | Controls file-transfer URI schemes.                |
| `WebSocketPingInterval`          | Yes      | Stored as configuration only.                      |

`SupportedFileTransferProtocols` is enforced for OCPP 1.6 diagnostics,
OCPP 1.6 `GetLog`, OCPP 1.6 `SignedUpdateFirmware`, OCPP 2.x `GetLog`, and
OCPP 2.x `UpdateFirmware`.
The original OCPP 1.6 `UpdateFirmware` request is rejected for whitepaper
conformance before any URI scheme is considered.

## Meter Readings

The `measurand` command reads and sets any measurand defined by the active
OCPP 1.6, 2.0.1, or 2.1 schema.
Names are case insensitive in commands and completion; outbound messages
always use canonical OCPP names.
Unknown or unsupported names are rejected.
Lists include only set readings supported by the active protocol.
Named queries show `unset` when no reading has been supplied.

The command uses the following canonical units.
OCPP permits scaled alternatives for some quantities, but the command has no
unit argument, so input always uses the units below.

| Quantity                                                | Input unit                   |
| ------------------------------------------------------- | ---------------------------- |
| Active energy, energy requests, battery capacity        | Wh                           |
| Reactive energy                                         | varh                         |
| Apparent energy                                         | VAh                          |
| Active power, offered power, power limits and setpoints | W                            |
| Reactive power                                          | var                          |
| Current and current limits                              | A                            |
| Voltage and voltage limits                              | V                            |
| Frequency                                               | Hz                           |
| Temperature                                             | Celsius                      |
| Fan speed                                               | RPM                          |
| SoC and display SoC values                              | Percent, from 0 to 100       |
| Display remaining times                                 | s                            |
| Power factor                                            | Unitless ratio, from -1 to 1 |
| Display charging-complete and inlet-hot flags           | Unitless 0 or 1              |

Values must be finite numbers.
`Energy.Active.Import.Register` retains its signed integer Wh representation
for compatibility with `meter` and OCPP 1.6 transaction boundaries.
Other numeric readings accept decimals.
Plain signed numbers set absolute values, allowing negative temperatures,
net values, energy requests, and setpoints.
The prefixes `+=` and `-=` adjust an existing reading in its canonical unit.
The operator and operand form one token, such as `+=100` or `-=2.5`.
This applies to `measurand`, `meter`, `soc`, and their send shorthands.

Adjustments require a set, unexpired reading and validate the result using
the same rules as absolute assignments.
Invalid results and overflow leave the reading unchanged.
`Display.ChargingComplete` and `Display.InletHot` are absolute-only flags,
so all arithmetic on them is rejected, including zero adjustments.
Integer arithmetic is exact across signed and unsigned 64-bit values.
The library also supports integer deltas within the signed 128-bit range.
Integer literals and results outside the supported range are rejected
instead of being rounded to floating point.
Use integer operands for large integer readings.
Mixed arithmetic requires both operands to be exactly representable as
finite `f64` values.
A nonzero adjustment too small to change the stored value is rejected.

OCPP 1.6 encodes values as strings and OCPP 2.x uses JSON numbers.
The terminal and Rust API use the same numeric ranges for stored readings.
`MeterReading::new` accepts primitive numbers and returns a validated reading.
`MeterReading::value` returns a `MeterValue` containing an `i64`, `u64`, or
finite `f64`.
Snapshots, outgoing samples, and adjustments use this stored value.
A floating-point zero is always stored and reported as positive zero.
Changing only its sign does not emit a connector change event.
Fractional inputs and sums can round, including at a measurement bound.
For example, `99.00000000000000001` is stored as `99.0` and adding one
percentage point gives `100.0`.

OCPP 1.6 omits the unit field for frequency, RPM, and power factor because
its unit enumeration cannot represent Hz, RPM, or a unitless ratio.
OCPP 2.x also omits the unit for unitless readings.
EV parameters use location `EV`, station temperature and fan speed use
`Body`, and frequency uses `Inlet`.
Other readings use the default outlet location without a phase qualifier.

Readings are shared between the generic command and the `meter`/`soc`
aliases, independently for each connector.
The Wh register starts at zero; other readings are unset until supplied.
The `measurand` setter updates local state only.
`send-measurand <connector> <measurand> [<value>]` sends one named reading,
optionally setting or adjusting it first.
It shares validation, case-insensitive names, and protocol-aware completion
with `measurand`.
Invalid updates cancel sending without changing stored readings.
Valid updates remain local when disconnected or awaiting boot acceptance.
The send uses `TransactionEvent` during an OCPP 2.x transaction started
online and standalone `MeterValues` otherwise.
Triggered `MeterValues` and OCPP 2.x transaction-boundary or triggered
`TransactionEvent` messages include the set readings for the active protocol.
Each sample in a triggered report carries the reading context `Trigger`.
`send-meter` and `send-soc` send only their respective measurands.

The simulator assigns reading lifetimes by meaning:

- Connector lifetime: cumulative active, reactive, and apparent energy
  registers, including net and local-generation registers; frequency;
  station temperature; and fan speed.
  These persist until changed or the connector is removed.
- Transaction lifetime: current, power, power factor, voltage, offered values
  and limits, energy intervals, cable-loss energy, SoC, display parameters,
  and EV energy requests.
  Values set while idle prepare the next transaction.
  They expire after an acknowledged stop, a finalized offline stop, or
  cancellation of a created transaction.
- OCPP 2.1 cable-loss energy resets to zero at transaction start when it has
  been configured.
  Unset readings remain unset.
  The local-generation energy register remains cumulative; OCPP permits
  retaining it across transactions.

Queued terminal messages retain their original snapshots.
Suspension, disconnection, and failed stops preserve the continuing
transaction's readings.
Rejected starts that never create a transaction preserve prepared values.
Cleanup checks the local transaction ID, so old responses cannot clear
new readings.
These are manually controlled samples: interval and instantaneous values are
not recalculated automatically within a transaction.

## Behavioral Semantics

The simulator validates required fields on the decoded JSON values before
applying a supported request.
[Numeric conversion](#numeric-inputs-and-vendor-data) can change which
connector or reservation a number identifies.
A supported CALL whose decoded payload fails validation receives a CALLERROR
with `FormationViolation` on OCPP 1.6 or `FormatViolation` on OCPP 2.x.

When the JSON decoder cannot represent a number such as `1e400` or reaches
its nesting limit, the simulator can still validate the message envelope.
For a known message type, recovery requires the correct number and types
of fields, including an object for the payload or error details.
The simulator checks the complete JSON syntax and rejects unpaired Unicode
surrogates, including in nested keys and values.

Malformed frames receive `ProtocolError` with the fallback ID `-1`.
A malformed request does not reserve its message ID.
A malformed `CALLRESULT` or `CALLERROR` in otherwise valid JSON can still
identify a pending request that requires response validation.
In that case the simulator fails the request and treats the outcome of
a transaction stop as uncertain.

The following rules apply to recovered envelopes.

- OCPP 1.6 ignores unknown message types.
  OCPP 2.x replies with `MessageTypeNotSupported` and uses `-1` if the
  message ID is unreadable.
- A CALL still passes through registration and duplicate checks.
  For an object payload, an unknown action receives `NotImplemented` and
  a recognized but unsupported action receives `NotSupported`.
  In strict mode, validation against an available request schema takes
  precedence and requires a decodable payload.
- For `CALLERROR` and OCPP 2.1 `CALLRESULTERROR`, the simulator validates
  the code and description and checks that the error details are an object.
  The simulator skips the contents of that object during recovery.
  An oversized number or nesting beyond the normal decoder's limit inside
  the object therefore leaves a valid `CALLERROR` definitive, including
  when the peer rejects a transaction stop.
  A `CALLRESULTERROR` never settles a pending CALL with the same ID.
- OCPP 2.1 `SEND` remains one-way and subject to duplicate checks.

Supported actions and CALLRESULT processing require a fully decodable
payload, even if the out-of-range number occurs in an unused vendor field.
The host's JSON features can therefore affect which payloads are accepted.
An undecodable CALLRESULT fails its matching pending call immediately.
The receipt reports `Protocol` and `Responded`.
In strict OCPP 2.1 mode, a matching invalid CALLRESULT also receives a
`CALLRESULTERROR`.
For a valid CALLRESULT envelope with an undecodable object payload, the
simulator publishes the incoming protocol observation before rejection.
The observation omits the payload and retains the message ID and any
matching action and operation ID.

Inbound CSMS `CALL` and OCPP 2.1 `SEND` message ids are tracked for the active
WebSocket connection.
Duplicate `CALL` ids receive `OccurrenceConstraintViolation` before dispatch,
and duplicate `SEND` ids are logged and dropped without mutating state.
Each connection retains at most 100,000 distinct inbound message ids.
The next distinct id drops the connection before dispatch; reconnect to start a
new connection with empty tracking state.
Earlier ids are retained until then so duplicate detection remains reliable.

For OCPP 1.6 and OCPP 2.x, station-initiated OCPP messages are held until
`BootNotification` is accepted.
Reports explicitly requested through `TriggerMessage` or
`ExtendedTriggerMessage` can be sent during `Pending` registration.
Those reports may pass queued station-initiated messages, which remain held.
For OCPP 1.6, `Pending` and `Rejected` registration states block
station-initiated requests until a later accepted boot response.
Reconnects send `BootNotification` only when registration is not accepted yet or
the current boot payload differs from the last queued boot payload, and only
after any non-accepted boot retry interval has expired.
All supported versions honor the CSMS interval for `Pending` and `Rejected`
responses, with a short fallback delay when the interval is zero.
Boot responses undergo schema validation even in permissive mode.
An exchange that times out, receives a CALLERROR, or fails response validation
enters `Failed` and retries after a short delay.
Changing the connection URL, charge point identity, protocol, or security
transport settings clears cached registration state so the next connection
sends `BootNotification` even when the boot payload is otherwise unchanged.
Manual `boot` commands respect the retry interval and require any outstanding
boot to finish first.
After registration, the simulator declines optional repeat boots while
an accepted status trigger still has reports to send.
During `Pending` registration, boot triggers bypass the retry interval.
They receive `Rejected` if a boot is already outstanding or cannot be queued.
OCPP 2.x also rejects boot triggers while registration is accepted.
OCPP 1.6 declines repeat boot triggers while a remote start awaits
authorization, a transaction or reservation is active, or status
backpressure restricts service.
Idle connectors report `Unavailable` until initial registration succeeds.
An explicit repeat boot preserves service for the last accepted station
identity unless status or reservation capacity is exhausted.
Existing reservations can still be canceled.
When the status backlog fills, the station temporarily takes free connectors
out of service, preserving faults.
OCPP 2.x includes occupied connectors without a transaction or reservation.
OCPP 1.6 preserves occupied phases and can decline a change that would
interrupt one.
When a transaction requires scheduling a station-wide change in OCPP 1.6,
an occupied sibling under pressure can wait for the vehicle to leave
before going out of service.
Scheduled recovery on that sibling takes effect when pressure subsides
and its condition and phase permit the transition.
A scheduled outage prevents a new session on that connector.
Under pressure, the station can decline new starts, requests to restore
availability and charging profile installations.
An OCPP 2.x remote start can still reuse a queued start under pressure
when the replacement adds no reports.
Matching availability requests still succeed.
The station continues to handle incoming calls while earlier reports drain.
An OCPP 2.x boot requested by the CSMS carries the reason `Triggered`.
The reason does not affect the station identity check on reconnect.
A full queue still admits one boot retry when registration blocks traffic.
For OCPP 1.6, inbound CSMS calls are ignored without an OCPP response while
boot registration is `Rejected` or `Failed`.
`RemoteStartTransaction` and `RemoteStopTransaction` receive a `Rejected`
response while registration is `Pending` or awaiting a boot response.
For OCPP 2.x, all inbound CSMS calls receive a `SecurityError` CALLERROR while
boot registration is `Rejected`.
This includes boot triggers and leaves the retry deadline unchanged.
The station retains these message ids so a repeated call on the same
connection is still a duplicate after registration succeeds.
In other registration states before acceptance, `RequestStartTransaction` and
`RequestStopTransaction` receive a `Rejected` response.

After registration, a matching remote stop can use a slot reserved for
the transaction even when the ordinary outbound queue is full.
Repeated requests reuse the pending stop.
An accepted stop that has not reached the transport survives reconnects,
even if it reused a queued local stop.
The simulator sends the original sample once registration permits it.
It preserves earlier transaction samples, including OCPP 1.6
`MeterValues` associated with that transaction.
In OCPP 2.x, the `Started` event and earlier `Updated` events retain
their original sequence numbers and precede the end.
A triggered update takes its sequence number when sampled.
An end reserves space before its own number for outstanding triggers,
which use the last sample captured at the stop.
For ongoing OCPP 2.x transactions started online, the simulator retains
unwritten updates and captures each charging state change during an outage.
Captured updates keep their original timestamp, readings and sequence
number, even when a trigger or remote start is transmitted first.
The CSMS can reconstruct generation order by sorting on `seqNo`.

Stopping such a session offline releases the connector locally.
Its queued events, including the end, remain bound to the original EVSE,
station, CSMS and protocol until submitted.
Their responses cannot affect another session on the connector.
A session created exclusively offline remains local.
The simulator sets `offline` to `true` both for events generated while
disconnected and for transaction events still queued at disconnect
(E11.FR.01, E11.FR.02 and E11.FR.07).
An interrupted local meter operation can therefore report `NotSent`
even though the transaction sample is delivered on the next connection.
Once transmission may have begun, replay does not automatically retry
the request. The simulator cannot reopen a locally completed transaction.

Stop confirmations undergo validation even in permissive mode.
A malformed reply can arrive after the CSMS has already ended a transaction.
For a stop awaiting online confirmation, the simulator retains the
transaction for a stop retry, blocks further
OCPP 2.x updates and omits its ID from new OCPP 1.6 meter reports.
A valid CALLERROR restores the previous phase only when no earlier stop
has an uncertain outcome.

Transaction starts are accepted only on known, startable connectors.
Unavailable, faulted, reserved, occupied, and finishing connectors reject
starts. In OCPP 1.6, an unavailable or faulted controller also blocks local
and remote starts, including a start whose authorization reply arrives later.
Already-active connectors reject local starts and OCPP 1.6 remote starts.
For OCPP 2.x `RequestStartTransaction`, an active requested EVSE is accepted
with the existing `transactionId` only while a transaction started online
is awaiting authorization.
The station rejects the request if the EVSE is faulted or unavailable,
or if the transaction is already authorized.
If the local `Started` event is still queued, it carries the remote token,
`remoteStartId`, and `RemoteStart` trigger without consuming another queue slot.
If the start has already been sent, the station queues an `Updated` event
with those details ahead of other updates for that transaction.
Only the event reporting the remote start carries its `remoteStartId`.
The transaction snapshot retains the latest accepted ID, even when a new
remote start overtakes samples queued under an earlier credential.
After accepting a remote start, the station retains its unwritten
`Started` or `Updated` event across reconnects.
This applies both to a new transaction and to an existing transaction
that receives a replacement credential.
If the request reused a queued local start, the local receipt reports
`NotSent` on disconnect even though the event remains due.
Once a write begins, the station cannot safely assume the event was lost.
The station rejects a second remote start while the first is still queued.
The station rejects a transaction trigger if the start is still queued,
held for replay or awaiting a reply.
While registration is pending, an accepted trigger waits behind any
queued remote start update for that session.
When a remote start omits a connector or EVSE, the first startable connector is
chosen.

For OCPP 1.6, `AuthorizeRemoteTxRequests` defaults to `true`.
In that mode, an accepted `RemoteStartTransaction` queues `Authorize` first.
Queued and in-flight authorizations hold their selected connectors against
competing starts and reservations until the exchange finishes or disconnects.
The simulator only sends `StartTransaction` after the authorization response is
`Accepted`.
Other authorization statuses, including `ConcurrentTx`, are logged and stop the
remote-start attempt.
When `AuthorizeRemoteTxRequests` is set to `false`, the simulator starts the
transaction immediately and then applies the eventual `StartTransaction.conf`
status from the CSMS.
A non-accepted authorization status retains the CSMS transaction ID and ends
that transaction with `StopTransaction` reason `DeAuthorized`.
If stops are already queued, each retains its timestamp and meter reading
and receives the `DeAuthorized` reason.
The simulator queues no additional stop in that case.
The local transaction is cleared after the stop is acknowledged.
If the outbound queue is full or the stop fails, the transaction remains
suspended with its CSMS ID, and a later local stop retries `DeAuthorized`.
Status reports captured and queued before the denial retain their original
timestamps and states, including a `Charging` report requested by the operator.
Subsequent automatic reports reflect the denial and the outcome of the stop.
For a CSMS-triggered `StatusNotification`, the simulator samples the status
and timestamp just before transmission.

For OCPP 2.x, the CSMS must return `idTokenInfo.status` for each
`TransactionEvent` that includes an `idToken` (E01.FR.12).
The simulator reports a missing status as a validation failure even when
strict mode is disabled.

If the transaction ended offline, the simulator replays the remaining
events with their original samples and stop reason even if the CSMS
omits the status or denies authorization.

If the transaction is still ongoing and the response to `Started` lacks
the status, the simulator rolls back the transaction and cancels unsent
requests that depend on it.
An `Accepted` response authorizes only the credential supplied by that event.
Replies to earlier credentials or events without an `idToken` cannot authorize
a replacement token.

A non-accepted `TransactionEventResponse.idTokenInfo.status` for a `Started`
or `Updated` event deauthorizes an ongoing transaction and causes the
simulator to queue an `Ended` event (E05.FR.10).
If the start changed the connector status to `Occupied`, the simulator
reports that transition even if the vehicle disconnected before the denial.
A queued end is reused with its original sequence number, timestamp, and meter
reading, and its reason is changed to `DeAuthorized`.
Ends report `EVConnected` when the vehicle remains connected and `Idle`
when it is absent.
An explicit `EVDisconnected` stop releases the connector and reports
`EVCommunicationLost`.
A connection timeout also implies an absent vehicle.
An earlier pending trigger retains its sample from before the release.
A deauthorization end has reserved capacity and survives a disconnect
before submission, including when it reuses a queued local stop.
If the submitted end fails, times out, or receives an invalid response,
the transaction remains suspended.
A later local or remote stop retains the `DeAuthorized` reason and
`Deauthorized` trigger.
Charging profile changes and later authorization responses cannot restore
charging, and remote starts cannot reuse the transaction before it ends.

During a transaction, the station accepts a matching availability request
and schedules a change in either direction.
In OCPP 2.x, the station is operative while any EVSE can charge.
The station decides a station-wide request before updating idle EVSEs.
An EVSE or connector request uses that target's own state.
An overlapping outage can therefore keep the connector unavailable after
its own restriction ends.
Only changed connector statuses require availability reports.
An OCPP 2.x connector scheduled to go out of service reports `Unavailable`
directly when unplugged, even before the CSMS acknowledges the end.
An unsuccessful stop leaves that outage in effect.

Local faults and unavailability take precedence over administrative changes.
The operator and CSMS must each lift their own restrictions.
Restoring service preserves occupancy until the cable is removed.
A denial prevents energy delivery while retaining the physical phase.
The connector rejects local `Charging` and `Occupied` overrides until the
deauthorized transaction ends.

Reservations are keyed by reservation ID and duplicate IDs are rejected.
In OCPP 1.6, a faulted or unavailable main controller returns `Faulted` or
`Unavailable` for new reservations, including automatic connector selection.
A fault or unavailability ends existing reservations on the affected connector,
or on all connectors for a controller outage.
A plug-in alone leaves the connector `Reserved`.
Canceling a reservation reveals the underlying phase, including occupancy.
In OCPP 2.x, the simulator assigns each accepted reservation to one EVSE,
including when the station chooses it.
On cancellation, it sends `Available` for that EVSE (H02.FR.04).
If the EV remains plugged in, it then reports `Occupied` or a newer status
without changing the physical phase.
An unsent release retains its place and timestamp across reconnects to the
same station and CSMS using the same protocol.
If the release may have reached the CSMS but its reply is lost, the
simulator recovers the current connector status.

Reservation support is partial in every version: token ownership and expiry
fields are checked for presence but are not retained or enforced.
Reservations do not expire automatically, and even the reservation owner cannot
start a transaction while the connector remains reserved.
Cancel the reservation before starting a transaction.
The local authorization list version is stored, but local authorization list
contents are not used to make authorization decisions.

Before switching from OCPP 1.6 to 2.x, the simulator checks that retained
reservation IDs, the local list version, charging profile IDs and stack
levels fit in signed 32-bit integers.
This includes hidden default profiles.
Strict OCPP 2.1 also requires nonnegative reservation IDs so that
`CancelReservation` can still address every retained reservation.
This applies even when only the strictness setting changes.
Both checks exclude state discarded when reducing the connector count.
An incompatible value prevents the switch before any settings change.
Cancel the reservation, replace the list version or clear the profile
under the original settings before retrying.

OCPP 1.6 `UnlockConnector` supports idle connectors only.
It returns `UnlockFailed` when a transaction is active and does not implement
the transaction-stop sequence required by the complete unlock workflow.
Stop the transaction and wait for its acknowledgement before requesting unlock.

Smart charging stores one station maximum, one default per installation target,
and one temporary `TxProfile` per active transaction.
A default installed at target zero applies to existing and future connectors.
The higher stack level wins between station and connector defaults.
OCPP 1.6 gives the connector priority on a tie.
OCPP 2.x rejects distinct defaults at the same level across overlapping
station and EVSE scopes.
A transaction profile overrides the connector default until it is cleared,
the start is canceled, or the transaction ends.
The first connector event for a remote start includes the effect of the
transaction profile, even when it reverses the default charging phase.
`SetChargingProfile` replaces a known profile ID across all scopes, including
defaults hidden by an active transaction.
In OCPP 1.6, it also supersedes an older profile with the same ID on a
remote start awaiting authorization.
A remote start can reuse its own transaction's profile ID.
The simulator rejects IDs held by a station maximum, a default, another
transaction or a pending authorization before accepting a remote start.
Canceling a start therefore cannot remove another connector's limit.
Clearing by ID or matching criteria also removes pending profiles from
queued and in-flight authorizations without canceling the starts.
The start can still complete under the new charging limits.
Changes to a default with a different ID take effect when the override ends.
Failed or uncertain stops retain the transaction and its profile.

Install `ChargePointMaxProfile` (1.6) or `ChargingStationMaxProfile` (2.x)
at target zero.
The simulator splits this nonnegative maximum equally among all configured
connectors and rounds each share down to a tenth of a watt or ampere.
Rounding uses the stored floating-point limit.
Inputs closer together than the available precision can produce the same
limit, including at a cutoff.
Unused shares remain reserved for their connectors.
The smaller of the connector's share and its own profile limit determines
its composite schedule and charging state.
OCPP 1.6 and 2.0.1 round each effective limit down to a tenth before
applying it and summing the grid schedule.
Switching back to OCPP 2.1 restores the stored profile's precision.
Changing the connector count recalculates the shares.
A station maximum and its connector profiles must use the same unit,
including hidden defaults and accepted remote starts awaiting authorization.
An incompatible installation is rejected before any profile or transaction
changes.

`SetChargingProfile` requires an active transaction on a positive connector
or EVSE for `TxProfile`.
The transaction ID must match in OCPP 2.x and, when supplied, in OCPP 1.6.
OCPP 2.x compares transaction IDs without regard to ASCII case.
Profiles supplied with `RemoteStartTransaction` and `RequestStartTransaction`
must omit the transaction ID and use the `TxProfile` purpose.
In non-strict mode, an omitted purpose is `TxProfile` for a remote start and
`TxDefaultProfile` for `SetChargingProfile`. An omitted stack level is zero.
These effective values also apply when replacing or clearing a profile.
The CSMS can install a maximum, a default, or a transaction profile.
The simulator rejects `PriorityCharging`, `LocalGeneration`, and CSMS-supplied
`ChargingStationExternalConstraints`.

The simulator validates every period before replacing a profile, starting
a transaction or assigning a remote start to an existing session.
Only the first limit drives the simulation.
Period offsets must start at zero and increase strictly.
The simulator accepts one schedule because it does not negotiate ISO 15118
schedule alternatives.
In OCPP 2.x, absolute and recurring schedules require `startSchedule`,
relative schedules must omit it, and station maxima cannot be relative.
An explicit `phaseToUse` requires a single phase.

In OCPP 2.1, setpoints are checked against the supplied charging and
discharging limits using finite `f64` values.
The simulator rejects dynamic profiles and their update fields, local-time
schedules, positive randomized delays, `limitAtSoC`, and EVSE sleep.
It supports only the default `ChargingOnly` operation mode and a single
charging limit per period, without separate L2 or L3 limits or setpoints.
Explicit `false` flags and a zero randomized delay leave these options off.

A connector with neither a profile nor a station maximum returns
`Rejected` for composite schedule requests.
A composite schedule at target zero sums the effective allocations of all
configured connectors, including defaults on idle connectors.
The simulator sums allocations that fit whole tenths exactly and adds
any finer OCPP 2.1 limits at their stored precision.
The grid query returns `Rejected` if any connector lacks a schedule or
the units differ.
Composite schedules retain the effective profile's `A` or `W` unit.
Requests for a different unit return `Rejected`; voltage and phase assumptions
for conversion are not modeled.
Minimal non-strict profiles that omit the unit retain the simulator's `W`
default.
Non-strict mode accepts numeric strings for the effective limit.
Each period's `limit` must be finite and have a magnitude of at most
1,000,000,000 W or A, including in profiles supplied with remote starts.
This simulator limit keeps whole tenths exact even when summed over
65,535 connectors.
A finite value outside this range causes the simulator to reject the
profile before changing any charging limits.
OCPP 2.1 rejects negative charging limits.
In 1.6 and 2.0.1, a negative connector limit suspends charging and contributes
zero to the grid total because the simulator does not model discharge.
After a switch to 2.1, a retained negative legacy limit contributes zero to
connector and grid schedules.
OCPP 1.6 `GetCompositeSchedule` rejects invalid `chargingRateUnit` values with
CALLERROR `PropertyConstraintViolation`.
A stored limit of `0` is different from no profile: it is accepted and drives
the connector into a suspended state while the transaction remains active.
Only persistent limits carry over to a later transaction.
Installing or clearing a governing profile reapplies the effective limit,
even when the previous and current profiles specify the same value.
The simulator sends a `StatusNotification` for a profile change only when
the connector status changes on the wire.
In OCPP 2.x, the station includes `transactionInfo.chargingState` in
`TransactionEvent(Started)` and reports subsequent changes in
`TransactionEvent(Updated)` with trigger reason `ChargingStateChanged`.
For example, a zero limit changes `Charging` to `SuspendedEVSE` while the
connector remains `Occupied`.
Unplugging and reconnecting during an active transaction use the more
specific triggers `EVCommunicationLost` and `CablePluggedIn` (E02.FR.17).
A new fault reports `AbnormalCondition` even if charging was already
suspended.
Repair reports a charging change only if it changes the charging state.
Changing a limit during a stop updates the phase to restore on failure.
It leaves the visible stop, vehicle suspension, or service condition intact.
`ClearChargingProfile` checks connector or EVSE, profile ID, purpose, and
stack level filters against the stored profiles.
A zero connector or EVSE ID matches only profiles set for the whole station.
A positive ID matches only profiles installed for that connector, including
remote-start profiles.
Omit the connector or EVSE ID to match both scopes.
An explicit profile ID (`id` in 1.6 or `chargingProfileId` in 2.x) takes
precedence over every filter.
An unknown ID returns `Unknown` without clearing other profiles.
The simulator does not model multiple stack levels at one target,
recurrency, validity windows, phase constraints, sales tariff data, or
time-based schedule precedence.

For OCPP 2.0.1 and OCPP 2.1, each local connector is represented as one EVSE
with `connectorId = 1`.
Multiple physical connectors under one EVSE are not modeled.
For availability changes and connector-specific triggers, omitting the EVSE
selects all connectors.
A supplied EVSE must have a positive ID and can only target connector 1.
Station-level triggers ignore the EVSE selection.
Omit the EVSE ID to let the station choose a connector for a reservation.
OCPP 2.x `UnlockConnector` requests for other `connectorId` values return
`UnknownConnector`.

`Reset`, diagnostics, firmware, and log retrieval requests are simulated
success flows.
They do not reboot the process, upload files, or download firmware.
Generated diagnostics and log filenames preserve their prefix and extension
and shorten the station ID as needed to fit the 255-character limit.
If the outbound queue cannot hold the complete progress sequence, the
simulator rejects log and firmware requests and returns no filename for
OCPP 1.6 diagnostics.
Uploads need two slots.
A successful firmware update needs four slots, or five with signature
verification.
An invalid signature needs one status report.
Security events are retained separately for delivery when space opens.

## Strict Inbound Validation

Strict mode can be enabled with `--strict`, global `strict = true`, or
per-charge-point `strict = true`.
Strict mode validates the decoded JSON representation against the
checked-in schema before dispatch.
It cannot recover digits or notation lost during
[numeric conversion](#numeric-inputs-and-vendor-data).
Schema-invalid requests return `FormationViolation` on OCPP 1.6 or
`FormatViolation` on OCPP 2.x without mutating simulator state.
Matching inbound CALLRESULT payloads are validated against the checked-in
response schema before response side effects are applied.
Schema-invalid responses are not applied; OCPP 2.1 also sends
`CALLRESULTERROR` with `FormatViolation`.

Without strict mode, supported inbound actions still validate the fields needed
by implemented behavior, but optional fields outside that behavior may be
ignored.

## Numeric Inputs and Vendor Data

The simulator preserves the value of integer literals within range.
It accepts signed 64-bit integers in OCPP 1.6 and signed 32-bit integers in
OCPP 2.x, subject to narrower field limits.
For example, a connector number must fit in an unsigned 16-bit integer,
and a boot interval must be nonnegative.

Where schema validation applies, OCPP 1.6 core schemas use Draft 4 and
require integer notation for integer fields.
Send zero as `0`.
Although `-0` is valid integer notation, the default JSON decoder represents
it as a float, so strict OCPP 1.6 core validation rejects it.
With `serde_json/arbitrary_precision` the decoder represents it as integer
zero and validation accepts it.
Both configurations reject `-0.0` and `0e0` in these fields.
The OCPP 1.6 security extensions and OCPP 2.x use Draft 6 and allow integral
values such as `1.0` and `1e0`.
When reading decimal or exponent notation as an integer, the simulator
requires a whole `f64` value of magnitude at most 9007199254740991.
For example, an OCPP 1.6 transaction ID of `9007199254740993` is exact,
but `9007199254740993.0` is rejected.

Floating-point conversion can round a fraction to an integer or underflow
to zero, even in control fields.
For example, a strict OCPP 2.x request can select EVSE 1 with
`1.00000000000000001` or cancel reservation 7 with `7.0000000000000001`.
Even in strict OCPP 2.x, `1e-400` in the `chargingProfileCriteria.evseId`
field of `ClearChargingProfile` can underflow to zero.
This selects station-wide profiles and can remove a limit that was
suspending multiple connectors.
In permissive OCPP 1.6, `1e-400` can select connector zero and change
availability for the entire station.
These limits apply even if the host retains the original decimal digits.
Send integer fields in integer notation to avoid this ambiguity.

Vendor data uses `serde_json::Value` and the host's JSON features.
The simulator does not enable `arbitrary_precision` or `raw_value`.
If the host enables either feature, avoid vendor object keys reserved by
that feature (`$serde_json::private::Number` or
`$serde_json::private::RawValue`).
The JSON library can interpret such objects as special values.
The 80-byte limit for numbers in protocol observations applies after JSON
parsing, including when a host retains long numbers.
It also applies to OCPP 1.6 string samples.
Exceeding it omits the observation payload without changing wire processing.

## Schema Source

The canonical schema paths used by tests are under `schemas/`:

- `schemas/1.6`
- `schemas/2.0.1`
- `schemas/2.1`
