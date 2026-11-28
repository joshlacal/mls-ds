-- Enrollment and remote staging used the same device table. The display name
-- is user-controlled even when the standard service-auth JKT is NULL.
ALTER TABLE chat.devices
    ADD COLUMN IF NOT EXISTS device_origin TEXT NOT NULL DEFAULT 'local'
        CONSTRAINT devices_origin_check CHECK (device_origin IN ('local', 'federated'));

-- A successful local enrollDevice has always committed its immutable response
-- in the same transaction as the device, including before operation claims and
-- after the device is revoked. If a historical response cannot identify its
-- device, conservatively count all ambiguous devices of that principal as local.
CREATE FUNCTION pg_temp.enrolled_device_id(response_bytes BYTEA) RETURNS UUID
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
BEGIN
    RETURN (convert_from(response_bytes, 'UTF8')::jsonb #>> '{device,deviceId}')::uuid;
EXCEPTION WHEN data_exception THEN
    RETURN NULL;
END
$$;

-- Remote direct-request staging verifies the signed grant and MLS package,
-- then stores the device and its reservation with one server-supplied instant.
-- Require evidence of that exact import; a missing receipt or the old display
-- name alone cannot distinguish older local registrations from remote devices.
-- Historical rows without affirmative import evidence keep the local default.
-- The identity and terminal-state triggers normally forbid changing any field
-- on a revoked device. The ALTER above holds ACCESS EXCLUSIVE until commit, so
-- only this backfill can use the narrowly scoped trigger exception.
ALTER TABLE chat.devices DISABLE TRIGGER devices_identity_immutable;
ALTER TABLE chat.devices DISABLE TRIGGER devices_lifecycle_monotonic;

WITH local_enrollments AS MATERIALIZED (
    SELECT principal_did, pg_temp.enrolled_device_id(response_bytes) AS device_id
      FROM chat.idempotency_records
     WHERE endpoint_nsid = 'blue.catbird.chat.enrollDevice'
       AND completed_status BETWEEN 200 AND 299
)
UPDATE chat.devices d
   SET device_origin = 'federated'
 WHERE d.device_name = 'federated-group-device'
   AND d.dpop_jkt IS NULL
   AND d.status <> 'pending_approval'
   AND EXISTS (
       SELECT 1 FROM chat.direct_request_reserved_remote_packages r
       JOIN chat.key_packages p ON p.key_package_ref = r.key_package_ref
                               AND p.owner_did = r.owner_did AND p.owner_device_id = r.owner_device_id
       WHERE r.owner_did = d.user_did AND r.owner_device_id = d.device_id
         AND r.created_at = d.created_at
   )
   AND NOT EXISTS (
       SELECT 1 FROM local_enrollments e WHERE e.principal_did = d.user_did
         AND (e.device_id IS NULL OR e.device_id = d.device_id)
   )
   AND NOT EXISTS (
       SELECT 1 FROM chat.device_promotion_audit n
        WHERE n.user_did = d.user_did AND n.device_id = d.device_id
   );

SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE chat.devices ENABLE TRIGGER devices_lifecycle_monotonic;
ALTER TABLE chat.devices ENABLE TRIGGER devices_identity_immutable;
DROP FUNCTION pg_temp.enrolled_device_id(BYTEA);
