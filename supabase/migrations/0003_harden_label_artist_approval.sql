-- Forward hardening for Admin-approved Artist/Label associations.
-- Do not edit committed 0001/0002 history. Apply as the next migration only
-- after reviewing current data and confirming migrations 0001 and 0002 succeeded.
-- Run the migration through a runner that executes each migration atomically.
-- If any statement fails, ensure the runner rolled back the whole migration;
-- inspect migration history/catalog before retrying. Do not manually replay a
-- partially applied migration. Existing active links without valid approval
-- intentionally stop this migration and require an operator-reviewed backfill.
--
-- TRUST BOUNDARY: privileged decision/revocation routines are executable only
-- by service_role. The trusted backend MUST authenticate and authorize the
-- Admin from a verified signed access token, derive the actor UUID from that
-- token's verified subject (never request JSON, user metadata, or a caller-
-- supplied arbitrary Admin ID), and pass that UUID here. The database confirms
-- the ID currently has the Admin role but cannot prove which human initiated a
-- service_role call. Keep service_role credentials only in trusted server
-- secret storage; never expose them to browsers, mobile clients, logs, or this
-- repository. Backend identity binding is a required security control.

-- Validate EVERY existing association. Historical revoked rows may lack a
-- request reference, but cannot confer access. Any non-null request reference
-- must match its exact link and consent evidence; every active row must point
-- to a current, Admin-approved request and active consent.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM public.label_artists AS la
    LEFT JOIN public.label_artist_requests AS r ON r.id = la.request_id
    LEFT JOIN public.label_artist_consents AS c ON c.id = la.consent_id
    LEFT JOIN public.artists AS a ON a.id = la.artist_id
    LEFT JOIN public.labels AS l ON l.id = la.label_id
    LEFT JOIN public.profiles AS lp ON lp.user_id = l.owner_user_id
    WHERE
      (la.revoked_at IS NULL AND (
        la.request_id IS NULL
        OR r.id IS NULL
        OR r.status <> 'Approved'
        OR r.consent_revoked_at IS NOT NULL
        OR r.label_id IS DISTINCT FROM la.label_id
        OR r.artist_id IS DISTINCT FROM la.artist_id
        OR r.consent_id IS DISTINCT FROM la.consent_id
        OR r.requester_user_id IS DISTINCT FROM a.user_id
        OR r.decided_by IS DISTINCT FROM la.verified_by
        OR r.decided_at IS DISTINCT FROM la.verified_at
        OR c.id IS NULL
        OR c.label_id IS DISTINCT FROM la.label_id
        OR c.artist_id IS DISTINCT FROM la.artist_id
        OR c.consented_by IS DISTINCT FROM la.consented_by
        OR c.consented_at IS DISTINCT FROM la.consented_at
        OR c.consented_by IS DISTINCT FROM a.user_id
        OR c.revoked_at IS NOT NULL
        OR l.verified_at IS NULL
        OR lp.role IS DISTINCT FROM 'Record Label'::public.app_role
        OR r.decided_by IS NULL
      ))
      OR (la.request_id IS NOT NULL AND (
        r.id IS NULL
        OR r.label_id IS DISTINCT FROM la.label_id
        OR r.artist_id IS DISTINCT FROM la.artist_id
        OR r.consent_id IS DISTINCT FROM la.consent_id
        OR c.id IS NULL
        OR c.label_id IS DISTINCT FROM la.label_id
        OR c.artist_id IS DISTINCT FROM la.artist_id
        OR c.consented_by IS DISTINCT FROM la.consented_by
        OR c.consented_at IS DISTINCT FROM la.consented_at
      ))
  ) THEN
    RAISE EXCEPTION
      'Existing label_artists rows fail approval/consent validation; review and reconcile before applying 0003';
  END IF;
END;
$$;

-- Serialize approval and consent revocation using the same lock order:
-- request row(s), ordered by request UUID, then consent row, then association.
-- All paths that mutate these records below follow this order.
CREATE OR REPLACE FUNCTION private.decide_label_artist_request(
  p_request_id uuid,
  p_decision public.label_artist_request_status,
  p_admin_user_id uuid,
  p_reason text
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_request public.label_artist_requests%ROWTYPE;
  v_consent public.label_artist_consents%ROWTYPE;
  v_decided_at timestamptz;
BEGIN
  IF p_decision NOT IN ('Approved', 'Rejected') THEN
    RAISE EXCEPTION 'Decision must be Approved or Rejected';
  END IF;
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty decision reason is required';
  END IF;
  -- This ID is accepted only from the trusted service_role backend described
  -- above; never pass a client-supplied actor identifier.
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles AS p
    WHERE p.user_id = p_admin_user_id AND p.role = 'Admin'::public.app_role
  ) THEN RAISE EXCEPTION 'Decision actor is not an Admin'; END IF;

  SELECT * INTO v_request
    FROM public.label_artist_requests
    WHERE id = p_request_id
    FOR UPDATE;
  IF NOT FOUND OR v_request.status <> 'Pending'
     OR v_request.consent_revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'Actionable pending request not found';
  END IF;

  IF p_decision = 'Approved' THEN
    -- Keep lock order consistent with revoke_artist_consent: request then
    -- consent. Re-read all mutable authorization facts after obtaining lock.
    SELECT * INTO v_consent
      FROM public.label_artist_consents
      WHERE id = v_request.consent_id
      FOR UPDATE;
    IF NOT FOUND
       OR v_consent.label_id IS DISTINCT FROM v_request.label_id
       OR v_consent.artist_id IS DISTINCT FROM v_request.artist_id
       OR v_consent.revoked_at IS NOT NULL
       OR NOT EXISTS (
         SELECT 1
         FROM public.artists AS a
         JOIN public.labels AS l ON l.id = v_request.label_id
         JOIN public.profiles AS lp ON lp.user_id = l.owner_user_id
         WHERE a.id = v_request.artist_id
           AND a.user_id = v_request.requester_user_id
           AND v_consent.consented_by = a.user_id
           AND l.verified_at IS NOT NULL
           AND lp.role = 'Record Label'::public.app_role
       ) THEN
      RAISE EXCEPTION 'Current verified label authorization and active Artist consent are required';
    END IF;
    IF EXISTS (
      SELECT 1 FROM public.label_artists AS la
      WHERE la.label_id = v_request.label_id
        AND la.artist_id = v_request.artist_id
        AND la.revoked_at IS NULL
    ) THEN RAISE EXCEPTION 'An active association already exists'; END IF;
  END IF;

  UPDATE public.label_artist_requests
    SET status = p_decision,
        decided_by = p_admin_user_id,
        decided_at = now(),
        decision_reason = p_reason
    WHERE id = p_request_id
    RETURNING decided_at INTO v_decided_at;

  INSERT INTO public.label_artist_request_events
    (request_id, actor_user_id, from_status, to_status, reason)
  VALUES (p_request_id, p_admin_user_id, 'Pending', p_decision, p_reason);

  IF p_decision = 'Approved' THEN
    -- Consent row remains locked through this insert; trigger also independently
    -- verifies the exact approved request and currently active consent.
    INSERT INTO public.label_artists
      (label_id, artist_id, consent_id, consented_by, consented_at,
       verified_by, verified_at, request_id)
    VALUES (v_request.label_id, v_request.artist_id, v_consent.id,
       v_consent.consented_by, v_consent.consented_at,
       p_admin_user_id, v_decided_at, p_request_id);
  END IF;
END;
$$;

-- Consent revocation locks all related requests in stable UUID order before
-- locking consent, matching the approval function's request-then-consent order.
CREATE OR REPLACE FUNCTION private.revoke_artist_consent(
  p_consent uuid, p_actor uuid, p_reason text
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_label uuid;
  v_artist uuid;
  v_consentor uuid;
  v_request_id uuid;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'Audit reason required';
  END IF;

  -- Lock every request referencing this consent in a deterministic order.
  FOR v_request_id IN
    SELECT id FROM public.label_artist_requests
    WHERE consent_id = p_consent ORDER BY id FOR UPDATE
  LOOP
    NULL;
  END LOOP;

  SELECT label_id, artist_id, consented_by
    INTO v_label, v_artist, v_consentor
    FROM public.label_artist_consents
    WHERE id = p_consent AND revoked_at IS NULL
    FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Active consent not found'; END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.profiles
      WHERE user_id = p_actor AND role = 'Admin'::public.app_role)
    OR EXISTS (SELECT 1 FROM public.artists
      WHERE id = v_artist AND user_id = p_actor)
  ) THEN RAISE EXCEPTION 'Actor cannot revoke consent'; END IF;

  UPDATE public.label_artist_consents
    SET revoked_by = p_actor, revoked_at = now()
    WHERE id = p_consent;
  UPDATE public.label_artists
    SET revoked_by = p_actor, revoked_at = now()
    WHERE consent_id = p_consent AND revoked_at IS NULL;
  UPDATE public.label_artist_requests
    SET consent_revoked_at = now()
    WHERE consent_id = p_consent AND status = 'Pending'
      AND consent_revoked_at IS NULL;
  INSERT INTO public.label_authorization_audit
    (label_id, actor_user_id, action, artist_id, consented_by, reason)
  VALUES (v_label, p_actor, 'artist_consent_revoked', v_artist, v_consentor, p_reason);
END;
$$;

-- Retain the old service-side revocation entry point for compatibility, but
-- make it use the same request -> consent -> association lock order and preserve
-- the audit trail. The backend must derive p_actor from verified identity.
CREATE OR REPLACE FUNCTION private.revoke_label_artist(
  p_link uuid, p_actor uuid, p_reason text
)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_label uuid;
  v_artist uuid;
  v_consent_id uuid;
  v_consentor uuid;
  v_request_id uuid;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'Audit reason required';
  END IF;
  SELECT label_id, artist_id, consent_id, consented_by
    INTO v_label, v_artist, v_consent_id, v_consentor
    FROM public.label_artists WHERE id = p_link;
  IF NOT FOUND THEN RAISE EXCEPTION 'Association not found'; END IF;
  SELECT id INTO v_request_id FROM public.label_artist_requests
    WHERE id = (SELECT request_id FROM public.label_artists WHERE id = p_link)
    FOR UPDATE;
  IF v_consent_id IS NOT NULL THEN
    PERFORM 1 FROM public.label_artist_consents
      WHERE id = v_consent_id FOR UPDATE;
  END IF;
  PERFORM 1 FROM public.label_artists
    WHERE id = p_link AND revoked_at IS NULL FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Active association not found'; END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.profiles
      WHERE user_id = p_actor AND role = 'Admin'::public.app_role)
    OR EXISTS (SELECT 1 FROM public.artists
      WHERE id = v_artist AND user_id = p_actor)
  ) THEN RAISE EXCEPTION 'Actor cannot revoke association'; END IF;

  UPDATE public.label_artists
    SET revoked_by = p_actor, revoked_at = now()
    WHERE id = p_link;
  INSERT INTO public.label_authorization_audit
    (label_id, actor_user_id, action, artist_id, consented_by, reason)
  VALUES (v_label, p_actor, 'artist_link_revoked', v_artist, v_consentor, p_reason);
END;
$$;

-- Validate inserts strictly. Updates to association identity/evidence are
-- forbidden; only an active row may transition once to revoked. No delete path
-- is allowed (retain the authorization/audit history). Active links must match
-- an approved, non-invalidated request, matching active consent, current label
-- verification/role, artist ownership, and recorded Admin decision.
CREATE OR REPLACE FUNCTION private.enforce_approved_label_artist()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_request public.label_artist_requests%ROWTYPE;
  v_consent public.label_artist_consents%ROWTYPE;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Association rows are retained; use audited soft revocation';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'A revoked association cannot be modified or reactivated';
    END IF;
    IF ROW(NEW.id, NEW.label_id, NEW.artist_id, NEW.consent_id,
           NEW.consented_by, NEW.consented_at, NEW.verified_by,
           NEW.verified_at, NEW.request_id, NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.id, OLD.label_id, OLD.artist_id, OLD.consent_id,
           OLD.consented_by, OLD.consented_at, OLD.verified_by,
           OLD.verified_at, OLD.request_id, OLD.created_at) THEN
      RAISE EXCEPTION 'Association identity and approval evidence are immutable';
    END IF;
    IF NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL THEN
      RAISE EXCEPTION 'Only a one-way active-to-revoked transition is allowed';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL THEN
    RAISE EXCEPTION 'Associations must be created active through Admin approval';
  END IF;

  SELECT * INTO v_request
    FROM public.label_artist_requests
    WHERE id = NEW.request_id;
  IF NOT FOUND OR v_request.status <> 'Approved'
     OR v_request.consent_revoked_at IS NOT NULL
     OR v_request.label_id IS DISTINCT FROM NEW.label_id
     OR v_request.artist_id IS DISTINCT FROM NEW.artist_id
     OR v_request.consent_id IS DISTINCT FROM NEW.consent_id
     OR v_request.decided_by IS DISTINCT FROM NEW.verified_by
     OR v_request.decided_at IS DISTINCT FROM NEW.verified_at
     OR v_request.requester_user_id IS DISTINCT FROM NEW.consented_by THEN
    RAISE EXCEPTION 'Association requires matching active Admin-approved request';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles AS p
    WHERE p.user_id = v_request.decided_by AND p.role = 'Admin'::public.app_role
  ) THEN RAISE EXCEPTION 'Approval actor is not currently an Admin'; END IF;

  SELECT * INTO v_consent
    FROM public.label_artist_consents
    WHERE id = NEW.consent_id
    FOR UPDATE;
  IF NOT FOUND OR v_consent.revoked_at IS NOT NULL
     OR v_consent.label_id IS DISTINCT FROM NEW.label_id
     OR v_consent.artist_id IS DISTINCT FROM NEW.artist_id
     OR v_consent.consented_by IS DISTINCT FROM NEW.consented_by
     OR v_consent.consented_at IS DISTINCT FROM NEW.consented_at
     OR NOT EXISTS (
       SELECT 1 FROM public.artists AS a
       WHERE a.id = NEW.artist_id AND a.user_id = NEW.consented_by
     )
     OR NOT EXISTS (
       SELECT 1 FROM public.labels AS l
       JOIN public.profiles AS lp ON lp.user_id = l.owner_user_id
       WHERE l.id = NEW.label_id AND l.verified_at IS NOT NULL
         AND lp.role = 'Record Label'::public.app_role
     ) THEN
    RAISE EXCEPTION 'Association requires matching current non-revoked consent and verified label';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER label_artists_require_approval ON public.label_artists;
CREATE TRIGGER label_artists_require_approval
  BEFORE INSERT OR UPDATE OR DELETE ON public.label_artists
  FOR EACH ROW EXECUTE FUNCTION private.enforce_approved_label_artist();

ALTER FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text) OWNER TO postgres;
ALTER FUNCTION private.revoke_artist_consent(uuid, uuid, text) OWNER TO postgres;
ALTER FUNCTION private.revoke_label_artist(uuid, uuid, text) OWNER TO postgres;
ALTER FUNCTION private.enforce_approved_label_artist() OWNER TO postgres;

-- Preserve the existing service_role-only boundary; no decision or revocation
-- actor may be supplied by an untrusted client. Explicitly keep direct table
-- writes unavailable to ordinary client roles.
REVOKE ALL ON FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text)
  TO service_role;
REVOKE ALL ON FUNCTION private.revoke_artist_consent(uuid, uuid, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.revoke_artist_consent(uuid, uuid, text)
  TO service_role;
REVOKE ALL ON FUNCTION private.revoke_label_artist(uuid, uuid, text)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.revoke_label_artist(uuid, uuid, text)
  TO service_role;
REVOKE INSERT, UPDATE, DELETE ON public.label_artists,
  public.label_artist_requests, public.label_artist_request_events
  FROM PUBLIC, anon, authenticated;
