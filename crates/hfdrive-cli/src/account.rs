use crate::{CliError, client};
use hfdrive_protocol::{
    AuthenticationState, Body, CancelLoginRequest, ClientRole, Envelope, Event, HelloRequest,
    LoginPhase, Request, ResponseResult, StartLoginResult, SubscribeStatusRequest, read_envelope,
};
use hfdrive_windows::ipc::IpcClient;
use std::{
    io::{BufRead, IsTerminal, Write},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct RepairCredentialInput {
    pub key_id: String,
    pub secret_key: String,
}

/// Reads a replacement pair without putting either value in the process
/// command line. Redirected stdin supplies the key ID and secret on separate
/// lines; an interactive Windows console disables echo while reading the secret.
pub fn read_repair_credentials() -> Result<RepairCredentialInput, CliError> {
    let stdin = std::io::stdin();
    let interactive = stdin.is_terminal();
    let mut input = stdin.lock();
    let mut output = std::io::stderr().lock();
    if interactive {
        read_interactive_repair_credentials(&mut input, &mut output)
    } else {
        read_redirected_repair_credentials(&mut input, &mut output)
    }
}

fn read_redirected_repair_credentials<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
) -> Result<RepairCredentialInput, CliError> {
    writeln!(
        output,
        "Reading replacement storage access key ID and secret from standard input."
    )?;
    Ok(RepairCredentialInput {
        key_id: read_required_line(input, "access key ID")?,
        secret_key: read_required_line(input, "secret access key")?,
    })
}

fn read_interactive_repair_credentials<R: BufRead, W: Write>(
    input: &mut R,
    output: &mut W,
) -> Result<RepairCredentialInput, CliError> {
    write!(output, "New storage access key ID: ")?;
    output.flush()?;
    let key_id = read_required_line(input, "access key ID")?;
    write!(output, "New secret access key: ")?;
    output.flush()?;
    let secret_key = read_secret_line(input)?;
    writeln!(output)?;
    Ok(RepairCredentialInput { key_id, secret_key })
}

fn read_required_line<R: BufRead>(input: &mut R, name: &str) -> Result<String, CliError> {
    let mut value = String::new();
    if input.read_line(&mut value)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("replacement {name} was not provided on standard input"),
        )
        .into());
    }
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("replacement {name} must not be empty"),
        )
        .into());
    }
    Ok(value)
}

#[cfg(windows)]
fn read_secret_line<R: BufRead>(input: &mut R) -> Result<String, CliError> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    type Handle = *mut c_void;
    #[allow(non_snake_case)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: Handle, mode: u32) -> i32;
    }
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    struct EchoGuard {
        handle: Handle,
        mode: u32,
        active: bool,
    }
    impl EchoGuard {
        fn restore(mut self) -> std::io::Result<()> {
            let restored = unsafe { SetConsoleMode(self.handle, self.mode) } != 0;
            self.active = !restored;
            if restored {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe { SetConsoleMode(self.handle, self.mode) };
            }
        }
    }

    let handle = std::io::stdin().as_raw_handle().cast::<c_void>();
    let mut mode = 0_u32;
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if mode & ENABLE_ECHO_INPUT == 0 {
        return read_required_line(input, "secret access key");
    }
    if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let guard = EchoGuard {
        handle,
        mode,
        active: true,
    };
    let result = read_required_line(input, "secret access key");
    let restored = guard.restore();
    match (result, restored) {
        (Ok(secret), Ok(())) => Ok(secret),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
    }
}

#[cfg(not(windows))]
fn read_secret_line<R: BufRead>(_input: &mut R) -> Result<String, CliError> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "interactive no-echo credential input is supported on Windows; redirect the two input lines instead",
    )
    .into())
}

pub async fn wait_for_login<S>(
    stream: &mut S,
    login: StartLoginResult,
    cancel: &CancellationToken,
) -> Result<(), CliError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    {
        let mut output = std::io::stdout().lock();
        if let (Some(uri), Some(code)) = (&login.verification_uri, &login.user_code) {
            writeln!(
                output,
                "Open {uri} and enter {code}. Expires {}.",
                login.expires_at
            )?;
        } else {
            writeln!(
                output,
                "Complete sign-in in your system browser. Expires {}.",
                login.expires_at
            )?;
        }
    }
    let deadline = tokio::time::sleep(Duration::from_secs(330));
    tokio::pin!(deadline);
    let result = tokio::select! {
        _ = cancel.cancelled() => Err(client::ClientError::Cancelled.into()),
        _ = &mut deadline => Err(CliError::Timeout),
        result = observe_login(stream, login.session_id, cancel) => result,
    };
    if cancel.is_cancelled() || matches!(result, Err(CliError::Timeout)) {
        // A cancelled frame may be partial. Never reuse that byte stream to send cancellation.
        if cancel_login_separately(login.session_id).await.is_err() {
            eprintln!(
                "Login cancellation was not acknowledged; check account state before assuming authorization stopped."
            );
        }
    }
    result
}

async fn observe_login<S>(
    stream: &mut S,
    session_id: Uuid,
    cancel: &CancellationToken,
) -> Result<(), CliError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let snapshot = subscribe(stream, cancel).await?;
    let mut sequence = snapshot.sequence;
    if completed(&snapshot.account, session_id)? {
        return Ok(());
    }
    loop {
        let envelope: Envelope = read_envelope(stream)
            .await
            .map_err(client::ClientError::Codec)?
            .ok_or(client::ClientError::Closed)?;
        let Body::Event(Event::StatusChanged(status)) = envelope.body else {
            continue;
        };
        if status.sequence <= sequence {
            continue;
        }
        if !status.snapshot && sequence.checked_add(1) != Some(status.sequence) {
            let snapshot = subscribe(stream, cancel).await?;
            sequence = snapshot.sequence;
            if completed(&snapshot.account, session_id)? {
                return Ok(());
            }
        } else {
            sequence = status.sequence;
            if completed(&status.account, session_id)? {
                return Ok(());
            }
        }
    }
}

async fn subscribe<S>(
    stream: &mut S,
    cancel: &CancellationToken,
) -> Result<hfdrive_protocol::StatusSnapshot, CliError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match client::call(
        stream,
        Request::SubscribeStatus(SubscribeStatusRequest {
            last_sequence: None,
        }),
        cancel,
    )
    .await?
    {
        ResponseResult::SubscribeStatus(result) if result.subscribed => Ok(result.snapshot),
        _ => Err(CliError::Response),
    }
}

fn completed(
    account: &hfdrive_protocol::AccountStatus,
    session_id: Uuid,
) -> Result<bool, CliError> {
    let Some(login) = &account.login else {
        return Err(CliError::LoginSuperseded);
    };
    if login.session_id != session_id {
        return Err(CliError::LoginSuperseded);
    }
    match login.phase {
        LoginPhase::Pending => Ok(false),
        LoginPhase::Completed => {
            if account.state != AuthenticationState::SignedIn {
                return Err(CliError::Response);
            }
            let profile = account.profile.as_ref().ok_or(CliError::Response)?;
            writeln!(
                std::io::stdout().lock(),
                "Signed in as {} (account {}).",
                profile.namespace,
                profile.account_key
            )?;
            Ok(true)
        }
        phase => {
            if let Some(error) = &account.last_error {
                return Err(client::ClientError::Remote(error.clone()).into());
            }
            Err(CliError::LoginEnded(phase))
        }
    }
}

async fn cancel_login_separately(session_id: Uuid) -> Result<(), CliError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let cancel = CancellationToken::new();
        let mut stream = IpcClient::connect(&crate::policy()?).await?;
        let hello = client::call(
            &mut stream,
            Request::Hello(HelloRequest {
                protocol_major: 1,
                protocol_minor: 0,
                role: ClientRole::Cli,
                build_version: env!("CARGO_PKG_VERSION").to_owned(),
            }),
            &cancel,
        )
        .await?;
        if !matches!(hello, ResponseResult::Hello(_)) {
            return Err(CliError::Response);
        }
        match client::call(
            &mut stream,
            Request::CancelLogin(CancelLoginRequest {
                operation_id: Uuid::new_v4(),
                session_id,
            }),
            &cancel,
        )
        .await?
        {
            ResponseResult::CancelLogin(_) => Ok(()),
            _ => Err(CliError::Response),
        }
    })
    .await
    .map_err(|_| CliError::Timeout)?
}

#[cfg(test)]
mod repair_input_tests {
    use super::*;
    use crate::args::{Cli, Command};
    use clap::Parser;

    #[test]
    fn redirected_repair_pair_is_absent_from_arguments_and_output() {
        const SECRET: &str = "corrected-secret";
        let connection = Uuid::new_v4().to_string();
        let arguments = [
            "hfdrive",
            "repair-storage",
            "--connection",
            connection.as_str(),
        ];
        let cli = Cli::try_parse_from(arguments).unwrap();
        assert!(matches!(cli.command, Command::RepairStorage { .. }));

        let mut input = std::io::Cursor::new(format!("AKIAREPLACEMENT\r\n{SECRET}\r\n"));
        let mut output = Vec::new();
        let pair = read_redirected_repair_credentials(&mut input, &mut output).unwrap();

        assert_eq!(pair.key_id, "AKIAREPLACEMENT");
        assert_eq!(pair.secret_key, SECRET);
        assert!(!arguments.join(" ").contains(SECRET));
        assert!(!String::from_utf8(output).unwrap().contains(SECRET));
    }

    #[test]
    fn redirected_repair_requires_both_lines() {
        let mut input = std::io::Cursor::new("AKIAREPLACEMENT\n");
        let mut output = Vec::new();
        let error = match read_redirected_repair_credentials(&mut input, &mut output) {
            Err(error) => error,
            Ok(_) => panic!("a missing secret line must fail"),
        };
        assert!(!error.to_string().contains("AKIAREPLACEMENT"));
    }
}
