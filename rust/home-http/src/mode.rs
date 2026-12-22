use std::ffi::OsStr;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Local,
    Connect,
    Space,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Connect => "connect",
            Self::Space => "space",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ModeError {
    Missing,
    Unknown(String),
    InvalidUtf8,
}

impl fmt::Display for ModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "no mode selected; pass `local`, `connect` or `space` as the first argument or set HOME_HTTP_MODE"
            ),
            Self::Unknown(mode) => write!(
                f,
                "unknown mode '{mode}'; expected one of: local, connect, space"
            ),
            Self::InvalidUtf8 => write!(f, "mode contains invalid UTF-8"),
        }
    }
}

impl std::error::Error for ModeError {}

fn parse(value: &OsStr) -> Result<Mode, ModeError> {
    let text = value.to_str().ok_or(ModeError::InvalidUtf8)?;
    match text {
        "local" => Ok(Mode::Local),
        "connect" => Ok(Mode::Connect),
        "space" => Ok(Mode::Space),
        _ => Err(ModeError::Unknown(text.to_string())),
    }
}

/// Resolves the runtime mode from the first CLI argument, falling back to `HOME_HTTP_MODE`.
///
/// An invalid first argument is an error and never falls back to the environment variable.
pub fn resolve(cli_arg: Option<&OsStr>, env_value: Option<&OsStr>) -> Result<Mode, ModeError> {
    if let Some(value) = cli_arg {
        return parse(value);
    }
    if let Some(value) = env_value {
        return parse(value);
    }
    Err(ModeError::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn cli_mode_takes_precedence_over_environment() {
        assert_eq!(
            resolve(Some(OsStr::new("connect")), Some(OsStr::new("space"))),
            Ok(Mode::Connect)
        );
    }

    #[test]
    fn environment_mode_is_used_when_cli_arg_is_absent() {
        assert_eq!(resolve(None, Some(OsStr::new("space"))), Ok(Mode::Space));
    }

    #[test]
    fn unknown_cli_mode_does_not_fall_back_to_environment() {
        assert_eq!(
            resolve(Some(OsStr::new("nope")), Some(OsStr::new("local"))),
            Err(ModeError::Unknown("nope".to_string()))
        );
    }

    #[test]
    fn missing_mode_is_a_clear_error() {
        assert_eq!(resolve(None, None), Err(ModeError::Missing));
    }

    #[test]
    fn invalid_utf8_mode_is_a_clear_error() {
        assert_eq!(
            resolve(Some(&OsString::from_vec(vec![0xff])), None),
            Err(ModeError::InvalidUtf8)
        );
    }
}
