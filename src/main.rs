mod auth;
mod banner;
mod config;
mod handlers;
#[cfg(feature = "tls")]
mod local_ca;
mod phone_ca;
mod qr;
mod server;
#[cfg(feature = "tls")]
mod trust_store;
mod util;

use std::sync::Arc;

use config::{bind_addr_string, build_cli, build_config};
use server::run_server;

fn main() {
    let matches = build_cli().get_matches();
    let config = match build_config(matches) {
        Ok(config) => config,
        Err(message) => fail(&message),
    };

    if config.untrust {
        match untrust() {
            Ok(message) => {
                println!("{message}");
                return;
            }
            Err(message) => fail(&message),
        }
    }

    #[cfg(feature = "tls")]
    let (config, local_tls) = {
        let mut config = config;
        let local_tls = match local_ca::prepare(&config) {
            Ok(local_tls) => local_tls,
            Err(message) => fail(&message),
        };
        config.local_ca = local_tls.as_ref().map(|local_tls| local_tls.status.clone());
        (config, local_tls)
    };
    #[cfg(feature = "tls")]
    let acceptor = match server::prepare_tls(&config, local_tls) {
        Ok(acceptor) => acceptor,
        Err(message) => fail(&message),
    };
    #[cfg(not(feature = "tls"))]
    if config.trust || config.cert.is_some() {
        fail(NO_TLS);
    }

    let config = Arc::new(config);
    if !config.silent {
        banner::print(&config);
        #[cfg(feature = "tls")]
        if let Some(status) = &config.local_ca
            && status.trust == config::TrustState::Added
        {
            for note in trust_store::notes(&status.ca_path) {
                println!("  {note}");
            }
            println!();
        }
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.threads)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => fail(&format!("failed to build tokio runtime: {err}")),
    };

    let config_for_server = config.clone();
    runtime.block_on(async move {
        let result = run_server(
            config_for_server,
            #[cfg(feature = "tls")]
            acceptor,
        )
        .await;
        if let Err(err) = result {
            fail(&format!(
                "Can not bind on {}, {}",
                bind_addr_string(config.ip, config.port),
                err
            ));
        }
    });
}

#[cfg(not(feature = "tls"))]
const NO_TLS: &str =
    "TLS support is not enabled during compilation of ihost (build with --features tls)";

fn untrust() -> Result<String, String> {
    #[cfg(feature = "tls")]
    return local_ca::untrust();
    #[cfg(not(feature = "tls"))]
    Err(NO_TLS.to_owned())
}

fn fail(message: &str) -> ! {
    eprintln!("ERROR: {message}");
    std::process::exit(1);
}
