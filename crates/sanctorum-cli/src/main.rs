#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::process::ExitCode;

/// Minimal Phase 0 command dispatcher for the walking skeleton.
/// Full CLI (`clap`) and TUI (`ratatui`) land in Phases 3 and 4 under TDD.
fn run<I, S, W, E>(args: I, out: &mut W, err: &mut E) -> ExitCode
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: Write,
    E: Write,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    match iter.next().as_ref().map(AsRef::as_ref) {
        Some("--version" | "-V") => {
            let line = format!(
                "sanctorum {} (vault format v{})\n",
                env!("CARGO_PKG_VERSION"),
                sanctorum_vault::vault_format_version()
            );
            if out.write_all(line.as_bytes()).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some("--help" | "-h") | None => {
            let usage = "Usage: sanctorum [--version | --help]\n";
            if out.write_all(usage.as_bytes()).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some(other) => {
            let msg = format!("error: unknown argument '{other}'\n");
            let _ = err.write_all(msg.as_bytes());
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run(std::env::args(), &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_version_and_vault_format_on_version_flag() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["sanctorum", "--version"], &mut out, &mut err);

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(err.is_empty());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "sanctorum 0.1.0 (vault format v1)\n");
    }

    #[test]
    fn prints_usage_when_invoked_without_arguments() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["sanctorum"], &mut out, &mut err);

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Usage: sanctorum [--version | --help]\n"
        );
    }

    #[test]
    fn rejects_unknown_argument_with_exit_code_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["sanctorum", "--bogus"], &mut out, &mut err);

        assert_eq!(code, ExitCode::from(2));
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "error: unknown argument '--bogus'\n"
        );
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn returns_failure_when_stdout_write_fails() {
        let mut out = FailingWriter;
        let mut err = Vec::new();
        assert_eq!(
            run(["sanctorum", "--version"], &mut out, &mut err),
            ExitCode::FAILURE
        );
        assert_eq!(
            run(["sanctorum", "--help"], &mut out, &mut err),
            ExitCode::FAILURE
        );
    }
}
