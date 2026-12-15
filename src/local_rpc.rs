use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bincode::Options;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

use crate::chain_state::HybridTx;

const MAGIC: &[u8; 8] = b"DNKRPC01";
const MAX_TX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RESPONSE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TRANSACTIONS: usize = crate::chain_engine::MAX_MEMPOOL_TXS;
const MAX_CONNECTIONS: usize = 4;
#[cfg(not(test))]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(test)]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn certificate(path: &Path) -> io::Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(std::fs::read(path)?))
}

fn private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        std::fs::read(path)?,
    )))
}

fn roots(path: &Path) -> io::Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate(path)?).map_err(io_error)?;
    Ok(roots)
}

#[allow(deprecated)]
pub(crate) fn server_config(
    certificate_path: &Path,
    key_path: &Path,
    client_ca: &Path,
) -> io::Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(client_ca)?), provider.clone())
            .build()
            .map_err(io_error)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io_error)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![certificate(certificate_path)?], private_key(key_path)?)
        .map_err(io_error)?;
    Ok(Arc::new(config))
}

#[allow(deprecated)]
pub(crate) fn client_config(
    certificate_path: &Path,
    key_path: &Path,
    server_ca: &Path,
) -> io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io_error)?
        .with_root_certificates(roots(server_ca)?)
        .with_client_auth_cert(vec![certificate(certificate_path)?], private_key(key_path)?)
        .map_err(io_error)?;
    Ok(Arc::new(config))
}

fn loopback(address: SocketAddr) -> io::Result<SocketAddr> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "local RPC requires a loopback address",
        ));
    }
    Ok(address)
}

fn retry<T>(deadline: Instant, mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "local RPC deadline exceeded",
            ));
        }
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn read_exact_deadline(
    stream: &mut impl Read,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = retry(deadline, || stream.read(bytes))?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "local RPC connection closed",
            ));
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

fn write_all_deadline(
    stream: &mut impl Write,
    mut bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = retry(deadline, || stream.write(bytes))?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "local RPC connection closed",
            ));
        }
        bytes = &bytes[count..];
    }
    retry(deadline, || stream.flush())
}

fn encoding() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_TX_BYTES)
}

type Snapshot = Arc<RwLock<Arc<Vec<HybridTx>>>>;

pub(crate) struct LocalRpcServer {
    snapshot: Snapshot,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    #[cfg(test)]
    address: SocketAddr,
}

impl LocalRpcServer {
    pub(crate) fn start(
        address: SocketAddr,
        config: Arc<ServerConfig>,
        initial: Vec<HybridTx>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(loopback(address)?)?;
        #[cfg(test)]
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let snapshot: Snapshot = Arc::new(RwLock::new(Arc::new(initial)));
        let stop = Arc::new(AtomicBool::new(false));
        let server_snapshot = Arc::clone(&snapshot);
        let server_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("dnk-local-rpc".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !server_stop.load(Ordering::Acquire) {
                    let mut index = 0;
                    while index < workers.len() {
                        if workers[index].is_finished() {
                            if workers.swap_remove(index).join().is_err() {
                                eprintln!("Local RPC request worker panicked");
                            }
                        } else {
                            index += 1;
                        }
                    }
                    match listener.accept() {
                        Ok((socket, _)) => {
                            if workers.len() == MAX_CONNECTIONS {
                                eprintln!("Local RPC connection limit reached");
                                continue;
                            }
                            let config = Arc::clone(&config);
                            let snapshot = Arc::clone(&server_snapshot);
                            match thread::Builder::new()
                                .name("dnk-local-rpc-request".into())
                                .spawn(move || {
                                    if let Err(error) = serve(socket, config, &snapshot) {
                                        eprintln!("Local RPC request failed: {error}");
                                    }
                                }) {
                                Ok(worker) => workers.push(worker),
                                Err(error) => {
                                    eprintln!("Local RPC worker failed to start: {error}")
                                }
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => {
                            eprintln!("Local RPC listener failed: {error}");
                            break;
                        }
                    }
                }
                for worker in workers {
                    if worker.join().is_err() {
                        eprintln!("Local RPC request worker panicked");
                    }
                }
            })?;
        Ok(Self {
            snapshot,
            stop,
            thread: Some(thread),
            #[cfg(test)]
            address,
        })
    }

    pub(crate) fn publish(&self, txs: Vec<HybridTx>) -> io::Result<()> {
        *self
            .snapshot
            .write()
            .map_err(|_| io_error("local RPC snapshot lock poisoned"))? = Arc::new(txs);
        Ok(())
    }

    pub(crate) fn check_worker(&self) -> io::Result<()> {
        if !matches!(self.thread.as_ref(), Some(thread) if !thread.is_finished()) {
            return Err(io_error("local RPC listener stopped"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for LocalRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                eprintln!("Local RPC worker panicked");
            }
        }
    }
}

fn serve(socket: TcpStream, config: Arc<ServerConfig>, snapshot: &Snapshot) -> io::Result<()> {
    socket.set_nonblocking(true)?;
    let connection = ServerConnection::new(config).map_err(io_error)?;
    let mut stream = StreamOwned::new(connection, socket);
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut request = [0; 8];
    read_exact_deadline(&mut stream, &mut request, deadline)?;
    if &request != MAGIC {
        return Err(io_error("invalid local RPC request"));
    }
    let txs = Arc::clone(
        &*snapshot
            .read()
            .map_err(|_| io_error("local RPC snapshot lock poisoned"))?,
    );
    write_all_deadline(&mut stream, MAGIC, deadline)?;
    write_all_deadline(&mut stream, &(txs.len() as u32).to_le_bytes(), deadline)?;
    let mut total = 0u64;
    for tx in txs.iter() {
        let payload = encoding().serialize(tx).map_err(io_error)?;
        total = total
            .checked_add(payload.len() as u64)
            .ok_or_else(|| io_error("local RPC response overflow"))?;
        if total > MAX_RESPONSE_BYTES {
            return Err(io_error("local RPC response exceeds size limit"));
        }
        write_all_deadline(&mut stream, &(payload.len() as u64).to_le_bytes(), deadline)?;
        write_all_deadline(&mut stream, &payload, deadline)?;
    }
    Ok(())
}

pub(crate) fn fetch(address: SocketAddr, config: Arc<ClientConfig>) -> io::Result<Vec<HybridTx>> {
    let socket = TcpStream::connect_timeout(&loopback(address)?, Duration::from_secs(5))?;
    socket.set_nonblocking(true)?;
    let name = ServerName::try_from("localhost").map_err(io_error)?;
    let connection = ClientConnection::new(config, name).map_err(io_error)?;
    let mut stream = StreamOwned::new(connection, socket);
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    write_all_deadline(&mut stream, MAGIC, deadline)?;
    let mut magic = [0; 8];
    read_exact_deadline(&mut stream, &mut magic, deadline)?;
    if &magic != MAGIC {
        return Err(io_error("invalid local RPC response"));
    }
    let mut count = [0; 4];
    read_exact_deadline(&mut stream, &mut count, deadline)?;
    let count = u32::from_le_bytes(count) as usize;
    if count > MAX_TRANSACTIONS {
        return Err(io_error("local RPC transaction count exceeds limit"));
    }
    let mut transactions = Vec::with_capacity(count);
    let mut total = 0u64;
    for _ in 0..count {
        let mut length = [0; 8];
        read_exact_deadline(&mut stream, &mut length, deadline)?;
        let length = u64::from_le_bytes(length);
        total = total
            .checked_add(length)
            .ok_or_else(|| io_error("local RPC response overflow"))?;
        if length > MAX_TX_BYTES || total > MAX_RESPONSE_BYTES {
            return Err(io_error("local RPC response exceeds size limit"));
        }
        let mut payload = vec![0; length as usize];
        read_exact_deadline(&mut stream, &mut payload, deadline)?;
        transactions.push(encoding().deserialize(&payload).map_err(io_error)?);
    }
    Ok(transactions)
}
