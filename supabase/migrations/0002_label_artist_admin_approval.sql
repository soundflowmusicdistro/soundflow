-- Add Admin-approved Artist/Label collaboration requests without rewriting the
-- already-versioned 0001 migration. Apply only after reviewing legacy active
-- links: this migration intentionally refuses to proceed if an existing active
-- association has no approval request to reference.

CREATE TYPE public.label_artist_request_status AS ENUM ('Pending', 'Approved', 'Rejected');

CREATE TABLE public.label_artist_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels(id) ON DELETE RESTRICT,
  artist_id uuid NOT NULL REFERENCES public.artists(id) ON DELETE RESTRICT,
  consent_id uuid NOT NULL REFERENCES public.label_artist_consents(id) ON DELETE RESTRICT,
  requester_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  status public.label_artist_request_status NOT NULL DEFAULT 'Pending',
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
  decided_at timestamptz,
  decision_reason text,
  -- Consent revocation makes a pending request non-actionable but does not
  -- falsely claim an Admin rejected it. The artist can submit using new consent.
  consent_revoked_at timestamptz,
  CHECK (
    (status = 'Pending' AND decided_by IS NULL AND decided_at IS NULL AND decision_reason IS NULL)
    OR
    (status IN ('Approved', 'Rejected') AND decided_by IS NOT NULL
      AND decided_at IS NOT NULL AND decision_reason IS NOT NULL
      AND length(btrim(decision_reason)) > 0)
  )
);
CREATE UNIQUE INDEX label_artist_requests_one_actionable_pending_idx
  ON public.label_artist_requests(label_id, artist_id, consent_id)
  WHERE status = 'Pending' AND consent_revoked_at IS NULL;
CREATE INDEX label_artist_requests_artist_idx
  ON public.label_artist_requests(artist_id, requested_at DESC);
CREATE INDEX label_artist_requests_label_idx
  ON public.label_artist_requests(label_id, requested_at DESC);

CREATE TABLE public.label_artist_request_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id uuid NOT NULL REFERENCES public.label_artist_requests(id) ON DELETE RESTRICT,
  actor_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  from_status public.label_artist_request_status NOT NULL,
  to_status public.label_artist_request_status NOT NULL,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (from_status = 'Pending' AND to_status IN ('Approved', 'Rejected'))
);
CREATE INDEX label_artist_request_events_request_idx
  ON public.label_artist_request_events(request_id, created_at DESC);

-- Preserve revoked legacy rows, but fail closed rather than treating an
-- unreviewed pre-existing active association as Admin-approved.
ALTER TABLE public.label_artists ADD COLUMN request_id uuid;
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM public.label_artists
    WHERE revoked_at IS NULL AND request_id IS NULL
  ) THEN
    RAISE EXCEPTION
      'Active legacy label_artists rows require explicit review and approval before applying 0002';
  END IF;
END;
$$;
ALTER TABLE public.label_artists
  ADD CONSTRAINT label_artists_request_id_fkey
    FOREIGN KEY (request_id) REFERENCES public.label_artist_requests(id) ON DELETE RESTRICT,
  ADD CONSTRAINT label_artists_active_requires_request
    CHECK (revoked_at IS NOT NULL OR request_id IS NOT NULL);
CREATE UNIQUE INDEX label_artists_request_id_unique_idx
  ON public.label_artists(request_id) WHERE request_id IS NOT NULL;

COMMENT ON TABLE public.label_artist_requests IS
  'Artist-originated requests to collaborate with verified labels. Only the trusted Admin decision function can move Pending to Approved or Rejected.';
COMMENT ON TABLE public.label_artist_request_events IS
  'Append-only decision audit: records Admin identity, decision, reason, and timestamp.';

-- A request may be submitted only as the authenticated owner of the Artist
-- profile and with active consent for this exact verified Label. This function
-- derives the requester from auth.uid(); clients cannot choose requester/status.
CREATE FUNCTION private.submit_label_artist_request(p_label_id uuid, p_consent_id uuid)
RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_artist_id uuid;
  v_request_id uuid;
BEGIN
  SELECT a.id INTO v_artist_id
    FROM public.artists AS a
    WHERE a.user_id = (SELECT auth.uid());
  IF NOT FOUND THEN RAISE EXCEPTION 'Authenticated user has no Artist profile'; END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.labels AS l
    JOIN public.profiles AS lp ON lp.user_id = l.owner_user_id
    WHERE l.id = p_label_id AND l.verified_at IS NOT NULL
      AND lp.role = 'Record Label'::public.app_role
  ) THEN RAISE EXCEPTION 'Label is not currently verified and authorized'; END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.label_artist_consents AS c
    WHERE c.id = p_consent_id AND c.label_id = p_label_id
      AND c.artist_id = v_artist_id AND c.consented_by = (SELECT auth.uid())
      AND c.revoked_at IS NULL
  ) THEN RAISE EXCEPTION 'Active Artist consent for this Label is required'; END IF;

  IF EXISTS (
    SELECT 1 FROM public.label_artists AS la
    WHERE la.label_id = p_label_id AND la.artist_id = v_artist_id
      AND la.revoked_at IS NULL
  ) THEN RAISE EXCEPTION 'An active association already exists'; END IF;

  INSERT INTO public.label_artist_requests
    (label_id, artist_id, consent_id, requester_user_id)
  VALUES (p_label_id, v_artist_id, p_consent_id, (SELECT auth.uid()))
  RETURNING id INTO v_request_id;
  RETURN v_request_id;
EXCEPTION
  WHEN unique_violation THEN
    RAISE EXCEPTION 'An actionable request already exists for this active consent';
END;
$$;

-- The sole approval/rejection path. The actor is passed by a trusted server
-- after verifying the Admin session; it is checked against profiles here.
-- Approval revalidates label owner role, label verification, artist ownership,
-- active consent, request state, and absence of an active association. Request
-- decision, audit event, and association are committed atomically.
CREATE FUNCTION private.decide_label_artist_request(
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
BEGIN
  IF p_decision NOT IN ('Approved', 'Rejected') THEN
    RAISE EXCEPTION 'Decision must be Approved or Rejected';
  END IF;
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty decision reason is required';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles AS p
    WHERE p.user_id = p_admin_user_id AND p.role = 'Admin'::public.app_role
  ) THEN RAISE EXCEPTION 'Decision actor is not an Admin'; END IF;

  SELECT * INTO v_request FROM public.label_artist_requests
    WHERE id = p_request_id FOR UPDATE;
  IF NOT FOUND OR v_request.status <> 'Pending' THEN
    RAISE EXCEPTION 'Pending request not found';
  END IF;

  IF p_decision = 'Approved' THEN
    IF v_request.consent_revoked_at IS NOT NULL OR NOT EXISTS (
      SELECT 1
      FROM public.label_artist_consents AS c
      JOIN public.artists AS a ON a.id = c.artist_id
      JOIN public.labels AS l ON l.id = c.label_id
      JOIN public.profiles AS lp ON lp.user_id = l.owner_user_id
      WHERE c.id = v_request.consent_id
        AND c.label_id = v_request.label_id
        AND c.artist_id = v_request.artist_id
        AND c.consented_by = a.user_id
        AND a.user_id = v_request.requester_user_id
        AND c.revoked_at IS NULL
        AND l.verified_at IS NOT NULL
        AND lp.role = 'Record Label'::public.app_role
    ) THEN RAISE EXCEPTION 'Current label authorization and Artist consent are required'; END IF;

    IF EXISTS (
      SELECT 1 FROM public.label_artists AS la
      WHERE la.label_id = v_request.label_id AND la.artist_id = v_request.artist_id
        AND la.revoked_at IS NULL
    ) THEN RAISE EXCEPTION 'An active association already exists'; END IF;
  END IF;

  UPDATE public.label_artist_requests
    SET status = p_decision, decided_by = p_admin_user_id,
        decided_at = now(), decision_reason = p_reason
    WHERE id = p_request_id;

  INSERT INTO public.label_artist_request_events
    (request_id, actor_user_id, from_status, to_status, reason)
  VALUES (p_request_id, p_admin_user_id, 'Pending', p_decision, p_reason);

  IF p_decision = 'Approved' THEN
    INSERT INTO public.label_artists
      (label_id, artist_id, consent_id, consented_by, consented_at,
       verified_by, verified_at, request_id)
    SELECT v_request.label_id, v_request.artist_id, c.id, c.consented_by,
           c.consented_at, p_admin_user_id, now(), p_request_id
    FROM public.label_artist_consents AS c
    WHERE c.id = v_request.consent_id AND c.revoked_at IS NULL;
  END IF;
END;
$$;

-- Consent revocation marks outstanding requests as non-actionable. Their
-- status remains Pending until an Admin records a Rejected decision; this
-- preserves the rule that only Admins reject requests and allows full history.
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
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'Audit reason required';
  END IF;
  SELECT label_id, artist_id, consented_by
    INTO v_label, v_artist, v_consentor
    FROM public.label_artist_consents
    WHERE id = p_consent AND revoked_at IS NULL FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Active consent not found'; END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.profiles
      WHERE user_id = p_actor AND role = 'Admin'::public.app_role)
    OR EXISTS (SELECT 1 FROM public.artists
      WHERE id = v_artist AND user_id = p_actor)
  ) THEN RAISE EXCEPTION 'Actor cannot revoke consent'; END IF;

  UPDATE public.label_artist_consents
    SET revoked_by = p_actor, revoked_at = now() WHERE id = p_consent;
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

-- Defense-in-depth: even privileged table writes cannot create or reactivate
-- an association unless it points to an approved request and the same active
-- consent, artist, label, requester, and Admin decision. Only revocation is
-- allowed to update an existing association.
CREATE FUNCTION private.enforce_approved_label_artist()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_request public.label_artist_requests%ROWTYPE;
  v_consent public.label_artist_consents%ROWTYPE;
BEGIN
  SELECT * INTO v_request FROM public.label_artist_requests
    WHERE id = NEW.request_id;
  IF NOT FOUND OR v_request.status <> 'Approved'
     OR v_request.label_id <> NEW.label_id
     OR v_request.artist_id <> NEW.artist_id
     OR v_request.consent_id <> NEW.consent_id
     OR v_request.decided_by <> NEW.verified_by
     OR v_request.decided_at <> NEW.verified_at THEN
    RAISE EXCEPTION 'Association requires matching Admin-approved request';
  END IF;
  SELECT * INTO v_consent FROM public.label_artist_consents
    WHERE id = NEW.consent_id;
  IF NOT FOUND OR v_consent.label_id <> NEW.label_id
     OR v_consent.artist_id <> NEW.artist_id
     OR v_consent.consented_by <> NEW.consented_by
     OR v_consent.consented_at <> NEW.consented_at THEN
    RAISE EXCEPTION 'Association consent evidence does not match';
  END IF;
  IF NEW.revoked_at IS NULL AND v_consent.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'Revoked consent cannot authorize an active association';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER label_artists_require_approval
  BEFORE INSERT OR UPDATE ON public.label_artists
  FOR EACH ROW EXECUTE FUNCTION private.enforce_approved_label_artist();

ALTER FUNCTION private.submit_label_artist_request(uuid, uuid) OWNER TO postgres;
ALTER FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text) OWNER TO postgres;
ALTER FUNCTION private.revoke_artist_consent(uuid, uuid, text) OWNER TO postgres;
ALTER FUNCTION private.enforce_approved_label_artist() OWNER TO postgres;

REVOKE ALL ON FUNCTION private.submit_label_artist_request(uuid, uuid)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION private.revoke_artist_consent(uuid, uuid, text)
  FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION private.enforce_approved_label_artist()
  FROM PUBLIC, anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION private.submit_label_artist_request(uuid, uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.decide_label_artist_request(uuid, public.label_artist_request_status, uuid, text) TO service_role;
GRANT EXECUTE ON FUNCTION private.revoke_artist_consent(uuid, uuid, text) TO service_role;

-- Disable the earlier direct-linking entry point. All new active associations
-- must originate through decide_label_artist_request. Its old execute grants
-- are removed so legacy backend code cannot bypass the approval queue.
REVOKE ALL ON FUNCTION private.link_label_artist(uuid, uuid, uuid, uuid, text)
  FROM PUBLIC, anon, authenticated, service_role;

ALTER TABLE public.label_artist_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_artist_request_events ENABLE ROW LEVEL SECURITY;

CREATE POLICY label_artist_requests_read_parties
  ON public.label_artist_requests FOR SELECT TO authenticated
  USING (
    private.owns_artist(artist_id)
    OR private.owns_label(label_id)
    OR private.is_admin()
  );
CREATE POLICY label_artist_request_events_read_parties
  ON public.label_artist_request_events FOR SELECT TO authenticated
  USING (
    private.is_admin()
    OR EXISTS (
      SELECT 1 FROM public.label_artist_requests AS r
      WHERE r.id = request_id
        AND (private.owns_artist(r.artist_id) OR private.owns_label(r.label_id))
    )
  );

REVOKE ALL ON public.label_artist_requests, public.label_artist_request_events
  FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.label_artist_requests, public.label_artist_request_events TO authenticated;
-- Clients submit through the identity-bound function only; no direct request
-- insert/update/delete or association insert/update/delete privileges.
REVOKE INSERT, UPDATE, DELETE ON public.label_artist_requests,
  public.label_artist_request_events, public.label_artists
  FROM PUBLIC, anon, authenticated;
