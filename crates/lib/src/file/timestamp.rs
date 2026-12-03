use std::fmt::Display;

use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(jiff::Timestamp);

impl Timestamp {
    pub fn now() -> Self {
        let seconds = jiff::Timestamp::now().as_second();
        Self(jiff::Timestamp::from_second(seconds).expect("current time is in range"))
    }
}

impl Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.0}", self.0)
    }
}

#[cfg(feature = "test-utils")]
impl std::str::FromStr for Timestamp {
    type Err = jiff::Error;

    fn from_str(str: &str) -> Result<Self, Self::Err> {
        str.parse().map(Self)
    }
}

#[cfg(feature = "test-utils")]
mod mock {
    use crate::*;

    impl MockTestUtil for Timestamp {
        fn mock() -> Self {
            Self::mock_display().parse().map(Self).unwrap()
        }
    }

    impl MockDisplayTestUtil for Timestamp {
        fn mock_display() -> String {
            "2023-12-27T20:37:05Z".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn displays_date_time_correctly() {
        DisplayTestUtils::assert_display::<Timestamp>();
    }

    #[test]
    fn skips_nanosecond_display() {
        assert_eq!(Timestamp::mock_display().len(), Timestamp::now().to_string().len())
    }

    #[test]
    fn preserves_utc_timestamps_in_metadata() {
        let timestamp: Timestamp = serde_json::from_str("\"2023-12-27T22:37:05.5+02:00\"").unwrap();

        assert_eq!(timestamp.to_string(), "2023-12-27T20:37:05Z");
        let serialized = serde_json::to_string(&timestamp).unwrap();
        assert_eq!(serde_json::from_str::<Timestamp>(&serialized).unwrap(), timestamp);
    }
}
