-- Cutover Clean Chat protocol capabilities to the IETF draft PQ ciphersuite 0x0010
-- (MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519). Replaces chat.protocol_capabilities()
-- additively without mutating historical migration 20260722000001_chat_protocol_core.sql.
CREATE OR REPLACE FUNCTION chat.protocol_capabilities()
RETURNS JSONB
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$
    SELECT $json${
      "protocolVersion":"1",
      "mlsVersion":"1.0",
      "cipherSuite":"MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519",
      "credentialType":"basic",
      "addByValue":"supported",
      "updatePath":"supported",
      "removeByValue":"supported",
      "ratchetTreeGroupInfo":"supported",
      "externalPubGroupInfo":"presentButExternalCommitsForbidden",
      "applicationFrameProfile":"dagCborApplication1",
      "controlProfile":"publicGroup1",
      "attachmentProfile":"aes256GcmBlob1",
      "metadataProfile":"exporterAes256Gcm1",
      "typingProfile":"signedClearEphemeral1"
    }$json$::JSONB
$$;
