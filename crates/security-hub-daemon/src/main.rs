use security_hub_daemon::{auth, run, DaemonContext, ServerConfig, VERSION};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "\
linux-security-hubd - privileged helper for Linux Security Hub

Usage:
  linux-security-hubd                     Run the control service (root only)
  linux-security-hubd --enroll-user NAME  Enroll a local account (root only)
  linux-security-hubd --revoke-user NAME  Revoke a user or UID (root only)
  linux-security-hubd --list-users        List enrolled users (root only)
  linux-security-hubd --version
  linux-security-hubd --help
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => run_service(),
        [flag] if flag == "--version" => {
            println!("linux-security-hubd {VERSION}");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--help" || flag == "-h" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        [flag, name] if flag == "--enroll-user" => {
            let store = auth::PolicyStore::system();
            match auth::enroll(&store, name) {
                Ok(user) => {
                    println!(
                        "enrolled {} (uid {}) for Linux Security Hub",
                        user.username, user.uid
                    );
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        [flag, name] if flag == "--revoke-user" => {
            let store = auth::PolicyStore::system();
            match auth::revoke(&store, name) {
                Ok(true) => {
                    println!("revoked {name}");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    eprintln!("no enrolled user matched {name:?}");
                    ExitCode::FAILURE
                }
                Err(error) => fail(error),
            }
        }
        [flag] if flag == "--list-users" => {
            let store = auth::PolicyStore::system();
            match auth::list_users(&store) {
                Ok(users) => {
                    for user in users {
                        println!("{} uid={}", user.username, user.uid);
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => fail(error),
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn run_service() -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!(
            "linux-security-hubd: refusing to start without root privileges; run it through the packaged system service"
        );
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("linux-security-hubd: could not start async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let context = Arc::new(DaemonContext::system());
        run(ServerConfig::system(context)).await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(error),
    }
}

fn fail(error: security_hub_protocol::ProtocolError) -> ExitCode {
    eprintln!("linux-security-hubd: {error:?}");
    ExitCode::FAILURE
}
