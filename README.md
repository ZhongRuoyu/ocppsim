# ocppsim

`ocppsim` is an OCPP-J charge point simulator written in Rust.
Use the [terminal simulator](#terminal-simulator) to drive a charge point
interactively, or embed the [Rust library](#rust-library) in an application
to control several independent charge points.
Each instance manages its own WebSocket connection, connectors, transactions,
meter readings, and OCPP configuration.

## Terminal simulator

### Installation

- Cargo

  ```sh
  cargo install ocppsim
  ```

- Homebrew

  ```sh
  brew install zhongruoyu/tap/ocppsim
  ```

- Prebuilt binaries

  Download prebuilt binaries for Linux, macOS, and Windows from `ocppsim`'s
  [latest release](https://github.com/ZhongRuoyu/ocppsim/releases/latest) on
  GitHub.

- Docker

  Docker images for `ocppsim` are also available on Docker Hub as
  [`zhongruoyu/ocppsim`](https://hub.docker.com/r/zhongruoyu/ocppsim),
  and on GitHub Container Registry as
  [`ghcr.io/zhongruoyu/ocppsim`](https://ghcr.io/zhongruoyu/ocppsim).
  Use the `latest` tag or a specific version tag like `v0.1.0` to track stable
  releases, and `main` to track the latest commit on the main branch.

### Quick start

Run `ocppsim` without a CSMS connection target for local simulation:

```sh
ocppsim
```

You can connect later from inside the terminal UI:

```text
connect some-profile
connect ws://csms.example.com/ocpp CP-001
```

Or configure a CSMS endpoint when starting `ocppsim`:

```sh
ocppsim --ws-url ws://csms.example.com/ocpp --cp-id CP-001
```

OCPP 2.x charge point ids must be at most 48 characters and cannot contain
`:`.

Or use a named profile from a [TOML config file](docs/usage.md#configuration)
in `~/.config/ocppsim/ocppsim.toml` or a custom path:

```sh
ocppsim some-profile
ocppsim some-profile --config-path ./ocppsim.toml
```

In a Docker container, you can run `ocppsim` with a mounted config file like:

```sh
docker run --rm -it \
  -v "$PWD/ocppsim.toml:/config/ocppsim.toml:ro" \
  zhongruoyu/ocppsim some-profile --config-path /config/ocppsim.toml
```

After starting with command-line targets or a profile, open the configured
connection from inside the terminal UI:

```text
connect
```

Run `ocppsim --help` for more CLI options.
Inside the terminal UI, type `help` to see available simulator commands.
See the [terminal usage guide](docs/usage.md) for the full command reference.

### Shell completions

[Shell completions](docs/usage.md#shell-completions) can be enabled by adding
the relevant command to your shell profile:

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

## Rust library

The default `terminal` feature includes the interactive UI.
For a headless application with the standard TLS backend, add `ocppsim`
and the Tokio features used by `#[tokio::main]` in the example below.

```sh
cargo add ocppsim --no-default-features --features tls-aws-lc-rs
cargo add tokio --features macros,rt-multi-thread
```

Start a simulator inside a Tokio runtime and use its handle to drive it:

```rust
use ocppsim::{MeterReading, MeterUpdate, Simulator, SimulatorSettings};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
  let settings = SimulatorSettings::builder().connectors(2).build()?;
  let (simulator, _events) = Simulator::start(settings)?;
  let handle = simulator.handle();
  let reading = MeterReading::energy(500);
  handle.update_meter(2, MeterUpdate::Set(reading))?.wait().await?;
  let state = handle.observations().snapshot();
  assert_eq!(state.connectors[&2].readings[0].value().as_i64(), Some(500));
  simulator.shutdown().await?;
  Ok(())
}
```

The [charge point example](examples/charge-point.rs) also connects to a CSMS,
waits for boot registration, and transmits a meter reading.
Run it locally with `cargo run --example charge-point`, or pass a CSMS URL
after `--` to exercise the connection.
Run `cargo doc --no-deps --open` for the API reference for this checkout,
including command outcomes, meter units, and event subscriptions.

For runtime password changes, use
`handle.set_basic_auth_password(password, PasswordPolicy::RequireTls)`
and await the operation.
Both password aliases in `set_configuration` use this policy.
Changing the password under profile 1 requires an explicit
[`PasswordPolicy::AllowPlaintext`](docs/usage.md#password-changes) because
that profile sends credentials over an unencrypted WebSocket.

For `wss://` connections, the simulator uses the host application's installed
rustls 0.23 provider when available.
Otherwise, the default `tls-aws-lc-rs` feature supplies AWS-LC for the
simulator's connections without changing the process default.

Use `cargo add ocppsim --no-default-features` for a headless build without
the AWS-LC fallback.
Local simulation and `ws://` connections work without a provider.
For `wss://`, the host must install a provider with
`rustls::crypto::CryptoProvider::install_default` before connecting.

## Documentation

Documentation on design, protocol support, usage, and more is available in the
[`docs`](docs/README.md) directory.

## Protocol Scope

OCPP 1.6 base JSON schemas are the primary complete target.
The OCPP 1.6 Security Whitepaper extension is implemented at simulator level,
including security profiles, certificate-management flows, security event
notifications, signed firmware status, and log status notifications.
Security events are replayed after reconnect until acknowledged by the CSMS,
and original OCPP 1.6 `UpdateFirmware` is rejected in favor of
`SignedUpdateFirmware` for whitepaper conformance.
Certificate and firmware security flows use synthetic in-memory material for
interoperability testing; they do not perform full PKI validation, OCSP/CRL,
real CSR generation, file transfer, or firmware binary verification.

OCPP 2.0.1 and OCPP 2.1 support the feature subset that maps to already
implemented OCPP 1.6 behavior, overlapping certificate/security flows, plus
`GetVariables` and `SetVariables` for the configuration-equivalent device
model surface.
Other 2.x actions are explicitly treated as unsupported until they are
implemented and tested.

Schema validation tests use files under [`schemas`](schemas/README.md) as the
source of truth.

## License

This project is licensed under the MIT License.
See [LICENSE](./LICENSE) for details.
