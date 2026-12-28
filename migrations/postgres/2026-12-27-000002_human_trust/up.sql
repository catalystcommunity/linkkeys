CREATE TABLE human_events (
    revision BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    ticket TEXT NOT NULL,
    details BYTEA NOT NULL,
    evidence BYTEA
);
CREATE INDEX human_ticket ON human_events(ticket, kind);
