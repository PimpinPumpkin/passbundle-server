-- Keykeeper: an MSP's own company (DESIGN.md, "Plans and billing", "An MSP's
-- own company", in the meta repo). Used only where plans are enforced and
-- MSP_OWN_COMPANY_SEATS isn't 0.
--
-- The client an MSP marked as its own company: at most one for each MSP. The
-- row goes with the client's msp_clients row, so a client that leaves its
-- MSP, moves to another, or is deleted loses the mark with it.
CREATE TABLE msp_own_company (
    msp_uuid TEXT NOT NULL PRIMARY KEY REFERENCES msps (uuid) ON DELETE CASCADE,
    org_uuid TEXT NOT NULL UNIQUE REFERENCES msp_clients (org_uuid) ON DELETE CASCADE
);

-- Whether the client was marked when the day's reading was taken, so marking
-- one later never changes a past month. Readings from before this say no.
ALTER TABLE msp_client_seats ADD COLUMN own_company BOOLEAN NOT NULL DEFAULT FALSE;

-- The own company's seat-days that the month left unbilled: the invoice's
-- second line, at zero. seat_days, prorated, and amount_cents don't include
-- them.
ALTER TABLE plan_invoices ADD COLUMN own_free_seat_days BIGINT NOT NULL DEFAULT 0;
