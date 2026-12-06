-- Inbound S2S transaction dedupe. The pair is repo-local (the spec only
-- mandates retry-until-200); the stored response lets a retry see the same
-- per-PDU errors after the first attempt committed.

CREATE TABLE federation_transactions (
    origin TEXT NOT NULL,
    txn_id TEXT NOT NULL,
    status INT NOT NULL,
    response_json TEXT NOT NULL,
    created_ts BIGINT NOT NULL,
    CONSTRAINT federation_transactions_pkey PRIMARY KEY (origin, txn_id)
);

CREATE INDEX federation_transactions_ts_idx
    ON federation_transactions (created_ts);
