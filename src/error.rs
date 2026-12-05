//! Top-level error type for commands, replacing `anyhow`. Modules with
//! failures the caller tells apart keep their own enums (`ClientError`,
//! `AuthError`, ...); this type carries any of them plus context messages.
//!
//! `{}` shows the outermost message, `{:#}` the whole chain joined by `: `,
//! and `{:?}` (what `main` prints on failure) the message followed by a
//! "Caused by:" list.

use std::fmt;

pub struct Error {
    msg: String,
    cause: Option<Box<Error>>,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn msg(msg: impl fmt::Display) -> Self {
        Self {
            msg: msg.to_string(),
            cause: None,
        }
    }

    /// Wraps this error under a new outer message.
    pub fn context(self, msg: impl fmt::Display) -> Self {
        Self {
            msg: msg.to_string(),
            cause: Some(Box::new(self)),
        }
    }

    /// Messages from the outermost to the root cause.
    pub fn chain(&self) -> impl Iterator<Item = &str> {
        std::iter::successors(Some(self), |e| e.cause.as_deref()).map(|e| e.msg.as_str())
    }
}

/// Keeps the source chain of a standard error as nested causes.
impl<E: std::error::Error> From<E> for Error {
    fn from(e: E) -> Self {
        let mut causes = Vec::new();
        let mut source = e.source();
        while let Some(s) = source {
            causes.push(s.to_string());
            source = s.source();
        }
        let cause = causes.into_iter().rev().fold(None, |inner, msg| {
            Some(Box::new(Error { msg, cause: inner }))
        });
        Error {
            msg: e.to_string(),
            cause,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            f.write_str(&self.chain().collect::<Vec<_>>().join(": "))
        } else {
            f.write_str(&self.msg)
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)?;
        let causes: Vec<&str> = self.chain().skip(1).collect();
        match causes.as_slice() {
            [] => Ok(()),
            [one] => write!(f, "\n\nCaused by:\n    {one}"),
            many => {
                f.write_str("\n\nCaused by:")?;
                for (i, c) in many.iter().enumerate() {
                    write!(f, "\n    {i}: {c}")?;
                }
                Ok(())
            }
        }
    }
}

/// Adds a message to a failure as it propagates.
pub trait Context<T> {
    fn context(self, msg: impl fmt::Display) -> Result<T>;
    fn with_context<M: fmt::Display>(self, f: impl FnOnce() -> M) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, msg: impl fmt::Display) -> Result<T> {
        self.map_err(|e| e.into().context(msg))
    }

    fn with_context<M: fmt::Display>(self, f: impl FnOnce() -> M) -> Result<T> {
        self.map_err(|e| e.into().context(f()))
    }
}

impl<T> Context<T> for Option<T> {
    fn context(self, msg: impl fmt::Display) -> Result<T> {
        self.ok_or_else(|| Error::msg(msg))
    }

    fn with_context<M: fmt::Display>(self, f: impl FnOnce() -> M) -> Result<T> {
        self.ok_or_else(|| Error::msg(f()))
    }
}

/// Returns early with an `Error` built from a format string.
macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::error::Error::msg(format!($($arg)*)))
    };
}

pub(crate) use bail;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Leaf;

    impl fmt::Display for Leaf {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("leaf failed")
        }
    }

    impl std::error::Error for Leaf {}

    #[derive(Debug)]
    struct Wrapper(Leaf);

    impl fmt::Display for Wrapper {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("wrapper failed")
        }
    }

    impl std::error::Error for Wrapper {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[derive(Debug)]
    struct Outer(Wrapper);

    impl fmt::Display for Outer {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("outer failed")
        }
    }

    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn multi_level_std_source_chain_keeps_its_order() {
        let e = Error::from(Outer(Wrapper(Leaf)));
        assert_eq!(
            e.chain().collect::<Vec<_>>(),
            ["outer failed", "wrapper failed", "leaf failed"]
        );
        assert_eq!(
            format!("{e:?}"),
            "outer failed\n\nCaused by:\n    0: wrapper failed\n    1: leaf failed"
        );
    }

    fn io_fail() -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such file",
        ))
    }

    #[test]
    fn question_mark_converts_std_errors() {
        fn run() -> Result<()> {
            io_fail()?;
            Ok(())
        }
        assert_eq!(run().unwrap_err().to_string(), "no such file");
    }

    #[test]
    fn context_wraps_and_display_shows_the_outer_message() {
        let e = io_fail().context("read manifest.json").unwrap_err();
        assert_eq!(e.to_string(), "read manifest.json");
        assert_eq!(format!("{e:#}"), "read manifest.json: no such file");
    }

    #[test]
    fn with_context_is_lazy_and_stacks() {
        let ok: std::io::Result<u8> = Ok(1);
        let v = ok
            .with_context(|| -> String { panic!("must not be called on Ok") })
            .unwrap();
        assert_eq!(v, 1);
        let e = io_fail()
            .with_context(|| format!("read {}", "a.json"))
            .context("load snapshot")
            .unwrap_err();
        assert_eq!(
            e.chain().collect::<Vec<_>>(),
            ["load snapshot", "read a.json", "no such file"]
        );
    }

    #[test]
    fn option_context_turns_none_into_an_error() {
        let none: Option<u8> = None;
        assert_eq!(
            none.context("tenant 'x' not found")
                .unwrap_err()
                .to_string(),
            "tenant 'x' not found"
        );
        assert_eq!(Some(3).context("unused").unwrap(), 3);
    }

    #[test]
    fn std_source_chain_is_kept() {
        let e = Error::from(Wrapper(Leaf)).context("export");
        assert_eq!(format!("{e:#}"), "export: wrapper failed: leaf failed");
    }

    #[test]
    fn debug_lists_causes_like_anyhow() {
        assert_eq!(format!("{:?}", Error::msg("top")), "top");
        let one = io_fail().context("read config").unwrap_err();
        assert_eq!(
            format!("{one:?}"),
            "read config\n\nCaused by:\n    no such file"
        );
        let two = Error::from(Wrapper(Leaf)).context("export");
        assert_eq!(
            format!("{two:?}"),
            "export\n\nCaused by:\n    0: wrapper failed\n    1: leaf failed"
        );
    }

    #[test]
    fn bail_returns_a_formatted_error() {
        fn run(n: u8) -> Result<()> {
            if n > 1 {
                bail!("{n} endpoints failed");
            }
            Ok(())
        }
        assert!(run(0).is_ok());
        assert_eq!(run(2).unwrap_err().to_string(), "2 endpoints failed");
    }
}
