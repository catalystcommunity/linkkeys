CREATE TABLE human_events (
    revision BIGINT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    ticket TEXT NOT NULL,
    details BLOB NOT NULL,
    evidence BLOB
);
CREATE INDEX human_ticket ON human_events(ticket, kind);
