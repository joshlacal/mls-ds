use serde::Deserialize;

/// `labyrinthWriteBody`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct WriteBodyWire {
    // Deserialized from wire JSON; `deny_unknown_fields` requires these fields to exist on the schema.
    #[allow(dead_code)]
    pub(crate) operation_id: String,
    pub(crate) actor_device_id: String,
    pub(crate) endpoint_nsid: String,
    // Deserialized from wire JSON; `deny_unknown_fields` requires these fields to exist on the schema.
    #[allow(dead_code)]
    pub(crate) payload_sha256: String,
    pub(crate) signed_at: String,
}
