//! `custodian`: the custodian, and the commands that ask it.
//!
//!   custodian serve --config custodian.toml                    hold the slots' keys and sign for their signers
//!   custodian anchors < authorities.pem                        pin the authorities, once
//!   custodian request --slot S --common-name CN [...]          a new key in slot S; its request to stdout
//!   custodian install --slot S < chain.pem                     the certificate signed for it
//!   custodian certificate --slot S                             the chain slot S holds, to stdout
//!
//! `serve` locks its memory first and will not run without it; it binds its socket, gives up what it could use against
//! its own keys (dumping, new privileges, every capability), and confines itself (Landlock, seccomp) before it answers
//! anyone. The other commands are clients, answered as the kernel names the user running them.

use std::io::Read as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use clap::{Parser, Subcommand};
use custodian::client::Client;
use custodian::config::Config;
use custodian::custody::{Custody, Reply, Request};

#[derive(Parser)]
#[command(
    name = "custodian",
    version,
    about = "A key custodian: keys in locked memory, signing for the callers the kernel names"
)]
struct Cli {
    /// The custodian's socket, for the commands that ask it.
    #[arg(long, global = true, default_value = "/run/custodian/custodian.sock")]
    socket: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Hold the configured slots' keys, and sign for their signers.
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    /// Pin the authorities, from standard input (PEM), once.
    Anchors,
    /// Make a new key in a slot; its certificate request goes to standard output.
    Request {
        #[arg(long)]
        slot: String,
        #[arg(long)]
        common_name: String,
        #[arg(long)]
        organization: Option<String>,
        #[arg(long = "dns-name")]
        dns_names: Vec<String>,
        #[arg(long = "address")]
        addresses: Vec<String>,
    },
    /// Install the certificate signed for a slot's key, from standard input (PEM, the leaf first).
    Install {
        #[arg(long)]
        slot: String,
    },
    /// The certificate chain a slot holds, to standard output.
    Certificate {
        #[arg(long)]
        slot: String,
    },
}

fn stdin() -> Result<String, String> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok(text)
}

fn serve(config: &PathBuf) -> Result<(), String> {
    custodian::harden::memory_limit().map_err(|e| format!("cannot lock memory: {e}"))?;
    custodian::harden::lock_memory()
        .map_err(|e| format!("cannot lock memory, and will not hold keys in memory that may be swapped: {e}"))?;
    let text = std::fs::read_to_string(config).map_err(|e| format!("{}: {e}", config.display()))?;
    let config = Config::parse(&text).map_err(|e| format!("{}: {e}", config.display()))?;
    let listener = custodian::server::bind(&config.socket, config.socket_group)
        .map_err(|e| format!("{}: {e}", config.socket.display()))?;
    custodian::harden::seal().map_err(|e| format!("cannot seal the process: {e}"))?;
    custodian::harden::confine().map_err(|e| format!("cannot confine the process: {e}"))?;
    eprintln!(
        "custodian: serving {} slot(s) at {}, memory locked, sealed and confined",
        config.slots.len(),
        config.socket.display()
    );
    custodian::server::serve(listener, Arc::new(RwLock::new(Custody::new(config)))).map_err(|e| e.to_string())
}

fn ask(client: &Client, request: Request) -> Result<Reply, String> {
    match client.ask(&request)? {
        Reply::Refused(reason, detail) => Err(format!("refused ({reason:?}): {detail}")),
        reply => Ok(reply),
    }
}

fn run(cli: Cli) -> Result<String, String> {
    let client = Client::new(&cli.socket);
    match cli.command {
        Command::Serve { config } => serve(&config).map(|()| String::new()),
        Command::Anchors => ask(&client, Request::Anchors(stdin()?)).map(|_| String::new()),
        Command::Request {
            slot,
            common_name,
            organization,
            dns_names,
            addresses,
        } => {
            let request = Request::MakeRequest {
                slot,
                common_name,
                organizations: organization.into_iter().collect(),
                dns_names,
                addresses,
            };
            match ask(&client, request)? {
                Reply::Request(pem) => Ok(pem),
                other => Err(format!("an answer not expected: {other:?}")),
            }
        }
        Command::Install { slot } => ask(&client, Request::Install { slot, chain: stdin()? }).map(|_| String::new()),
        Command::Certificate { slot } => match ask(&client, Request::Certificate(slot))? {
            Reply::Certificate(pem) => Ok(pem),
            other => Err(format!("an answer not expected: {other:?}")),
        },
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("custodian: {why}");
            ExitCode::FAILURE
        }
    }
}
