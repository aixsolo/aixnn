-- Remove the retired WSS binary relay's durable ticket state. This preserves
-- the checksums of previously applied migrations while ensuring fresh and
-- existing installations have no relay-ticket data path.
DROP TABLE IF EXISTS relay_tickets;
