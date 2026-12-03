-- Remember each terminal outcome while a multi-device publication still has
-- retryable recipients. The owning recipient row bounds the result lifetime.
CREATE TABLE chat.direct_request_push_recipient_results (
    event_id UUID NOT NULL,
    recipient_device_id UUID NOT NULL,
    rejected BOOLEAN NOT NULL,
    PRIMARY KEY (event_id, recipient_device_id),
    FOREIGN KEY (event_id, recipient_device_id)
        REFERENCES chat.direct_request_push_event_recipients (event_id, recipient_device_id)
        ON DELETE CASCADE
);
