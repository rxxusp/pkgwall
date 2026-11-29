use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use pkgwall_core::{PkgwallConfig, PkgwallError, Result, TlsConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::fs::File;
use std::future::Future;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::{build_router, ServerState};

/// Builds a `rustls::ServerConfig` with optional mutual TLS (mTLS) client verification.
pub fn build_tls_server_config(tls: &TlsConfig) -> Result<Arc<ServerConfig>> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cert_file = File::open(&tls.cert_path).map_err(|e| {
        PkgwallError::Config(format!(
            "failed to open TLS certificate {}: {e}",
            tls.cert_path.display()
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            PkgwallError::Config(format!(
                "failed to parse TLS certificate {}: {e}",
                tls.cert_path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(PkgwallError::Config(format!(
            "no certificates found in {}",
            tls.cert_path.display()
        )));
    }

    let key_file = File::open(&tls.key_path).map_err(|e| {
        PkgwallError::Config(format!(
            "failed to open TLS private key {}: {e}",
            tls.key_path.display()
        ))
    })?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .map_err(|e| {
            PkgwallError::Config(format!(
                "failed to parse TLS private key {}: {e}",
                tls.key_path.display()
            ))
        })?
        .ok_or_else(|| {
            PkgwallError::Config(format!(
                "no private key found in {}",
                tls.key_path.display()
            ))
        })?;

    let mut server_config = if let Some(ref client_ca_path) = tls.client_ca_path {
        let ca_file = File::open(client_ca_path).map_err(|e| {
            PkgwallError::Config(format!(
                "failed to open client CA bundle {}: {e}",
                client_ca_path.display()
            ))
        })?;
        let ca_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(ca_file))
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| {
                    PkgwallError::Config(format!(
                        "failed to parse client CA bundle {}: {e}",
                        client_ca_path.display()
                    ))
                })?;
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| PkgwallError::Config(format!("invalid client CA certificate: {e}")))?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| {
                PkgwallError::Config(format!("failed to build mTLS client verifier: {e}"))
            })?;
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| PkgwallError::Config(format!("invalid TLS cert/key pair: {e}")))?
    } else {
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| PkgwallError::Config(format!("invalid TLS cert/key pair: {e}")))?
    };

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_config))
}

/// Binds to `config.server.bind` and serves HTTP or HTTPS/mTLS with graceful shutdown.
pub async fn serve(
    config: Arc<PkgwallConfig>,
    state: ServerState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let listener = TcpListener::bind(&config.server.bind).await.map_err(|e| {
        PkgwallError::Internal(format!("failed to bind {}: {e}", config.server.bind))
    })?;
    serve_on_listener(listener, config, state, shutdown).await
}

/// Serves HTTP or HTTPS/mTLS on an already-bound `TcpListener` (ideal for ephemeral-port tests).
pub async fn serve_on_listener(
    listener: TcpListener,
    config: Arc<PkgwallConfig>,
    state: ServerState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let local_addr = listener
        .local_addr()
        .map_err(|e| PkgwallError::Internal(format!("failed to read local_addr: {e}")))?;
    let router = build_router(state);

    match config.server.tls {
        None => {
            info!(bind = %local_addr, airgapped = config.server.airgapped, "pkgwall HTTP server listening");
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| PkgwallError::Internal(format!("HTTP server error: {e}")))?;
        }
        Some(ref tls_cfg) => {
            let tls_server_config = build_tls_server_config(tls_cfg)?;
            let acceptor = TlsAcceptor::from(tls_server_config);
            info!(
                bind = %local_addr,
                mtls = tls_cfg.client_ca_path.is_some(),
                airgapped = config.server.airgapped,
                "pkgwall HTTPS server listening"
            );
            serve_tls_loop(listener, acceptor, router, shutdown).await;
        }
    }
    Ok(())
}

async fn serve_tls_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                let _ = shutdown_tx.send(true);
                break;
            }
            accept_res = listener.accept() => {
                let (tcp_stream, peer_addr) = match accept_res {
                    Ok(conn) => conn,
                    Err(e) => {
                        error!(error = %e, "failed to accept TCP connection");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let router = router.clone();
                let mut conn_shutdown = shutdown_rx.clone();

                tokio::spawn(async move {
                    let tls_stream = match acceptor.accept(tcp_stream).await {
                        Ok(s) => s,
                        Err(e) => {
                            warn!(peer = %peer_addr, error = %e, "TLS handshake failed");
                            return;
                        }
                    };
                    let io = TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                        let mut router = router.clone();
                        req.extensions_mut().insert(ConnectInfo(peer_addr));
                        async move {
                            let req = req.map(axum::body::Body::new);
                            tower::ServiceExt::oneshot(&mut router, req).await
                        }
                    });
                    let builder = AutoConnBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection_with_upgrades(io, service);
                    tokio::pin!(conn);

                    tokio::select! {
                        res = conn.as_mut() => {
                            if let Err(e) = res {
                                warn!(peer = %peer_addr, error = %e, "HTTPS connection error");
                            }
                        }
                        _ = conn_shutdown.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
    }
}
