#[path = "SensitiveDataRedactor.rs"]
mod SensitiveDataRedactor;
pub use SensitiveDataRedactor::*;
#[path = "TelemetryPrivacy.rs"]
mod TelemetryPrivacy;
pub use TelemetryPrivacy::PrivacyPolicy;
