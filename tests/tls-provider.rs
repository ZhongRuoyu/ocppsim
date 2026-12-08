//! Run in a separate process because rustls installs a host provider once.

use std::time::Duration;

use ocppsim::{ErrorKind, Simulator, SimulatorSettings};
use rustls::crypto::CryptoProvider;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::timeout;

#[tokio::test]
async fn simulator_leaves_tls_provider_selection_to_the_host() {
  let deadline = Duration::from_secs(3);
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let target = format!("wss://{}", listener.local_addr().unwrap());
  let settings = SimulatorSettings::builder()
    .connection(target, "CP")
    .build()
    .unwrap();
  let (simulator, _) = Simulator::start(settings).unwrap();
  let handle = simulator.handle();
  assert!(CryptoProvider::get_default().is_none());
  let mut attempt = handle.connect().unwrap();
  if cfg!(any(feature = "tls-aws-lc-rs", feature = "tls-ring")) {
    let (mut socket, _) =
      timeout(deadline, listener.accept()).await.unwrap().unwrap();
    // The ClientHello starts with the TLS handshake record type.
    assert_eq!(
      timeout(deadline, socket.read_u8()).await.unwrap().unwrap(),
      22
    );
    timeout(deadline, handle.disconnect().unwrap().wait())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      attempt.wait().await.unwrap_err().kind(),
      ErrorKind::Interrupted
    );
  } else {
    let error = timeout(deadline, attempt.wait())
      .await
      .unwrap()
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(error.message().contains("rustls provider"));
  }
  assert!(CryptoProvider::get_default().is_none());

  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  {
    // A host policy with no cipher suites must also apply to ocppsim.
    #[cfg(feature = "tls-ring")]
    let mut host = rustls::crypto::ring::default_provider();
    #[cfg(not(feature = "tls-ring"))]
    let mut host = rustls::crypto::aws_lc_rs::default_provider();
    host.cipher_suites.clear();
    host.install_default().unwrap();
    let error = timeout(deadline, handle.connect().unwrap().wait())
      .await
      .unwrap()
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(error.message().contains("cipher suites"), "{error}");
  }
  simulator.shutdown().await.unwrap();
}
