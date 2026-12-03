//! Data channels of a session (`docs/protocol.md` §8.1).

/// Data channel labels and reliability (`docs/protocol.md` §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Channel {
    Control,
    Input,
    Cursor,
    Clipboard,
    File,
}

impl Channel {
    pub const ALL: [Channel; 5] = [
        Channel::Control,
        Channel::Input,
        Channel::Cursor,
        Channel::Clipboard,
        Channel::File,
    ];

    /// Label used when creating the data channel.
    pub fn label(self) -> &'static str {
        match self {
            Channel::Control => "control",
            Channel::Input => "input",
            Channel::Cursor => "cursor",
            Channel::Clipboard => "clipboard",
            Channel::File => "file",
        }
    }

    /// Reliable and ordered, except the cursor channel (latest value wins).
    pub fn reliable(self) -> bool {
        !matches!(self, Channel::Cursor)
    }

    pub fn from_label(label: &str) -> Option<Channel> {
        Channel::ALL.into_iter().find(|c| c.label() == label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_round_trip() {
        for c in Channel::ALL {
            assert_eq!(Channel::from_label(c.label()), Some(c));
        }
        assert_eq!(Channel::from_label("unknown"), None);
    }

    #[test]
    fn only_cursor_is_unreliable() {
        assert!(!Channel::Cursor.reliable());
        assert!(Channel::Control.reliable() && Channel::Input.reliable());
    }
}
