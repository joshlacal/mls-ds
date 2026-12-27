const DELIVERY: &str = include_str!("../src/chat_protocol/repository/message_delivery.rs");
const SEND_HANDLER: &str = include_str!("../src/handlers/chat/send_message.rs");
const TYPING_HANDLER: &str = include_str!("../src/handlers/chat/publish_typing.rs");

#[test]
fn send_and_typing_consume_the_sealed_live_traffic_projection() {
    for required in [
        "seal_minimal_traffic_fallback_scope",
        "load_fallback_traffic_projection",
        "consume_resealed_traffic_projection",
        "block.under_lock(",
        "RelationshipConsumptionError::PolicyDenied",
        "MessageDeliveryError::BlockedRelationship",
        "RelationshipConsumptionError::InvalidWitness",
        "MessageDeliveryError::RelationshipPolicyUnavailable",
    ] {
        assert!(
            DELIVERY.contains(required),
            "message delivery dropped required traffic authority step: {required}"
        );
    }

    assert_eq!(
        DELIVERY
            .matches("seal_minimal_traffic_fallback_scope(")
            .count(),
        2,
        "the fallback scope must be sealed before loading and resealed before consumption"
    );
    for handler in [SEND_HANDLER, TYPING_HANDLER] {
        let (before_lock, after_lock) = handler
            .split_once(".begin()")
            .expect("business transaction");
        let prefetch = "prefetch_conversation_traffic_projection(";
        assert!(
            before_lock.contains(prefetch) && !after_lock.contains(prefetch),
            "send and typing must both prefetch before entering the write transaction"
        );
    }
    assert_eq!(
        DELIVERY.matches("require_relationship_policy(tx,").count(),
        2,
        "send and typing must both consume the same traffic authority"
    );
    assert!(
        SEND_HANDLER.contains("runtime.relationship_authority().as_ref()"),
        "send handler must supply the fixed production relationship authority"
    );
    assert!(
        TYPING_HANDLER.contains("runtime.relationship_authority().as_ref()"),
        "typing handler must supply the fixed production relationship authority"
    );
}

#[test]
fn message_delivery_does_not_use_unscoped_snapshot_sql() {
    assert!(
        !DELIVERY.contains("relationship_projection_snapshots s"),
        "message delivery must not authorize from an unscoped snapshot existence query"
    );
    assert!(
        !DELIVERY.contains("completed_at >="),
        "freshness belongs to the sealed traffic loader, not ad-hoc send SQL"
    );
}
