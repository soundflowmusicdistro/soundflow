-- SoundFlow initial application schema for Supabase/PostgreSQL.
-- This is a versioned initial migration: apply once to the intended empty
-- schema. It does not create credentials or execute against any database.
--
-- SECURITY MODEL
-- * Public signup does not write profiles or choose roles. A backend-only
--   provisioning function records profile-role changes and requires an
--   existing Admin actor. Bootstrap the first Admin only through a reviewed,
--   operator-controlled database transaction that writes both profile and
--   audit record. Never trust user metadata for role assignment.
-- * Keep service_role credentials exclusively in trusted server environments;
--   never ship them to a browser, mobile client, or public repository.
-- * Label creation, artist consent verification, association, revocation, and
--   release workflow transitions are trusted-server operations. Backend code
--   must authenticate the user, verify consent out-of-band from client-supplied
--   IDs, pass the verified actor, and log a reason. No client writes those
--   authorization records directly.
-- * SECURITY DEFINER routines below must be owned by a trusted, non-login
--   database role with only the required privileges (or a tightly controlled
--   migration owner). Verify actual ownership and role attributes after apply.
--   Functions use a fixed pg_catalog-only search_path and row_security=off;
--   all application objects are schema-qualified. Keep private out of the
--   Supabase/PostgREST exposed-schema list.

CREATE SCHEMA private;
REVOKE ALL ON SCHEMA private FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA private TO authenticated;

CREATE TYPE public.app_role AS ENUM ('Artist', 'Record Label', 'Admin');
CREATE TYPE public.release_status AS ENUM (
  'Draft', 'Under Review', 'Approved', 'Rejected', 'Delivered', 'Live'
);

CREATE TABLE public.profiles (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE RESTRICT,
  display_name text,
  role public.app_role NOT NULL DEFAULT 'Artist',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.profiles IS
  'Never write from public signup or user-controlled metadata. Provision through private.provision_profile_role; bootstrap first Admin by reviewed operator transaction plus audit row.';

CREATE TABLE public.profile_role_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  target_user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  previous_role public.app_role,
  new_role public.app_role NOT NULL,
  actor_user_id uuid REFERENCES auth.users (id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.profile_role_audit IS
  'Trusted-only, append-only audit history. Bootstrap Admin changes must write an audit row in the same reviewed operator transaction.';

CREATE TABLE public.artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users (id) ON DELETE RESTRICT,
  artist_name text NOT NULL,
  bio text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.labels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  label_name text NOT NULL,
  verified_at timestamptz NOT NULL,
  verified_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.labels IS
  'No client-side label creation or mutation. Trusted onboarding verifies the label and owner role; only then may a reviewed Admin actor create the verified row.';

CREATE TABLE public.label_artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels (id) ON DELETE RESTRICT,
  artist_id uuid NOT NULL REFERENCES public.artists (id) ON DELETE RESTRICT,
  consented_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  consented_at timestamptz NOT NULL,
  verified_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  verified_at timestamptz NOT NULL,
  revoked_by uuid REFERENCES auth.users (id) ON DELETE RESTRICT,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE UNIQUE INDEX label_artists_one_active_link_idx
  ON public.label_artists (label_id, artist_id) WHERE revoked_at IS NULL;
COMMENT ON TABLE public.label_artists IS
  'Trusted-server-managed authorization ledger. Insert only after recording explicit artist consent and verifying it against the authenticated artist; revoked rows remain for audit and no longer authorize access.';

CREATE TABLE public.label_authorization_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels (id) ON DELETE RESTRICT,
  actor_user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  action text NOT NULL CHECK (action IN ('created', 'artist_linked', 'artist_link_revoked')),
  artist_id uuid REFERENCES public.artists (id) ON DELETE RESTRICT,
  consented_by uuid REFERENCES auth.users (id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((action = 'created' AND artist_id IS NULL AND consented_by IS NULL)
      OR (action = 'artist_linked' AND artist_id IS NOT NULL AND consented_by IS NOT NULL)
      OR (action = 'artist_link_revoked' AND artist_id IS NOT NULL))
);

CREATE TABLE public.releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artist_id uuid NOT NULL REFERENCES public.artists (id) ON DELETE RESTRICT,
  title text NOT NULL,
  release_status public.release_status NOT NULL DEFAULT 'Draft',
  planned_release_date date,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.release_status_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases (id) ON DELETE RESTRICT,
  previous_status public.release_status NOT NULL,
  new_status public.release_status NOT NULL,
  actor_user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (previous_status <> new_status)
);
COMMENT ON TABLE public.release_status_events IS
  'Append-only audit trail for status changes, written atomically by the trusted workflow function.';

CREATE TABLE public.tracks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases (id) ON DELETE RESTRICT,
  track_number integer NOT NULL CHECK (track_number > 0),
  title text NOT NULL,
  isrc text,
  duration_seconds integer CHECK (duration_seconds IS NULL OR duration_seconds > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (release_id, track_number)
);

CREATE TABLE public.release_submissions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases (id) ON DELETE RESTRICT,
  submitted_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  submission_notes text,
  submitted_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.support_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  artist_id uuid REFERENCES public.artists (id) ON DELETE RESTRICT,
  label_id uuid REFERENCES public.labels (id) ON DELETE RESTRICT,
  subject text NOT NULL,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'Open'
    CHECK (status IN ('Open', 'In Progress', 'Resolved', 'Closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (artist_id IS NOT NULL OR label_id IS NOT NULL)
);

CREATE TABLE public.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  title text NOT NULL,
  message text NOT NULL,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX artists_user_id_idx ON public.artists (user_id);
CREATE INDEX labels_owner_user_id_idx ON public.labels (owner_user_id);
CREATE INDEX label_artists_artist_id_idx ON public.label_artists (artist_id);
CREATE INDEX label_authorization_audit_label_created_idx
  ON public.label_authorization_audit (label_id, created_at DESC);
CREATE INDEX releases_artist_id_idx ON public.releases (artist_id);
CREATE INDEX releases_status_idx ON public.releases (release_status);
CREATE INDEX release_status_events_release_created_idx
  ON public.release_status_events (release_id, created_at DESC);
CREATE INDEX tracks_release_id_idx ON public.tracks (release_id);
CREATE INDEX release_submissions_release_submitted_idx
  ON public.release_submissions (release_id, submitted_at DESC);
CREATE INDEX release_submissions_submitted_by_idx
  ON public.release_submissions (submitted_by);
CREATE INDEX support_tickets_created_by_created_idx
  ON public.support_tickets (created_by, created_at DESC);
CREATE INDEX support_tickets_artist_id_idx ON public.support_tickets (artist_id);
CREATE INDEX support_tickets_label_id_idx ON public.support_tickets (label_id);
CREATE INDEX notifications_user_created_idx
  ON public.notifications (user_id, created_at DESC);

-- Internal authorization helpers. SECURITY DEFINER is necessary to query
-- protected authorization tables without recursive RLS. These functions are
-- kept in a non-API schema. authenticated can call them for policy evaluation;
-- do not add private to Supabase's exposed schemas.
CREATE FUNCTION private.is_admin()
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.profiles AS p
    WHERE p.user_id = (SELECT auth.uid())
      AND p.role = 'Admin'::public.app_role
  );
$$;

CREATE FUNCTION private.owns_artist(p_artist_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.artists AS a
    WHERE a.id = p_artist_id AND a.user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION private.owns_label(p_label_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.labels AS l
    WHERE l.id = p_label_id AND l.owner_user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION private.can_access_artist(p_artist_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT private.owns_artist(p_artist_id)
      OR EXISTS (
        SELECT 1
        FROM public.label_artists AS la
        JOIN public.labels AS l ON l.id = la.label_id
        WHERE la.artist_id = p_artist_id
          AND la.revoked_at IS NULL
          AND l.verified_at IS NOT NULL
          AND l.owner_user_id = (SELECT auth.uid())
      );
$$;

CREATE FUNCTION private.owns_release(p_release_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.releases AS r
    JOIN public.artists AS a ON a.id = r.artist_id
    WHERE r.id = p_release_id AND a.user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION private.can_access_release(p_release_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.releases AS r
    WHERE r.id = p_release_id AND private.can_access_artist(r.artist_id)
  );
$$;

REVOKE ALL ON FUNCTION private.is_admin() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.owns_artist(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.owns_label(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.can_access_artist(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.owns_release(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.can_access_release(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.is_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION private.owns_artist(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.owns_label(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_access_artist(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.owns_release(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.can_access_release(uuid) TO authenticated;

-- Only this trusted, service_role-only entry point may assign application
-- roles. Backend must derive actor_user_id from a verified Admin session and
-- never from user metadata/request body. First Admin bootstrap is a separate,
-- reviewed operator transaction with a matching audit entry.
CREATE FUNCTION private.provision_profile_role(
  p_target_user_id uuid,
  p_display_name text,
  p_new_role public.app_role,
  p_actor_user_id uuid,
  p_reason text
)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_old_role public.app_role;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty audit reason is required';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.profiles
    WHERE user_id = p_actor_user_id AND role = 'Admin'::public.app_role
  ) THEN
    RAISE EXCEPTION 'Provisioning actor is not an Admin';
  END IF;
  IF p_new_role = 'Record Label'::public.app_role AND NOT EXISTS (
    SELECT 1 FROM auth.users WHERE id = p_target_user_id
  ) THEN
    RAISE EXCEPTION 'Target user does not exist';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM auth.users WHERE id = p_target_user_id) THEN
    RAISE EXCEPTION 'Target user does not exist';
  END IF;

  SELECT role INTO v_old_role FROM public.profiles
  WHERE user_id = p_target_user_id FOR UPDATE;

  INSERT INTO public.profiles (user_id, display_name, role)
  VALUES (p_target_user_id, p_display_name, p_new_role)
  ON CONFLICT (user_id) DO UPDATE
    SET display_name = EXCLUDED.display_name,
        role = EXCLUDED.role,
        updated_at = now();

  INSERT INTO public.profile_role_audit
    (target_user_id, previous_role, new_role, actor_user_id, reason)
  VALUES (p_target_user_id, v_old_role, p_new_role, p_actor_user_id, p_reason);
END;
$$;

-- Trusted label onboarding: backend verifies identity/business authorization,
-- confirms owner has Record Label role, and passes a verified Admin actor.
CREATE FUNCTION private.create_verified_label(
  p_owner_user_id uuid,
  p_label_name text,
  p_actor_user_id uuid,
  p_reason text
)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_label_id uuid;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty audit reason is required';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.profiles
    WHERE user_id = p_actor_user_id AND role = 'Admin'::public.app_role) THEN
    RAISE EXCEPTION 'Provisioning actor is not an Admin';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.profiles
    WHERE user_id = p_owner_user_id AND role = 'Record Label'::public.app_role) THEN
    RAISE EXCEPTION 'Label owner is not verified for the Record Label role';
  END IF;

  INSERT INTO public.labels (owner_user_id, label_name, verified_at, verified_by)
  VALUES (p_owner_user_id, p_label_name, now(), p_actor_user_id)
  RETURNING id INTO v_label_id;

  INSERT INTO public.label_authorization_audit
    (label_id, actor_user_id, action, reason)
  VALUES (v_label_id, p_actor_user_id, 'created', p_reason);
  RETURN v_label_id;
END;
$$;

-- Link creation is backend-only. The backend must first capture an explicit
-- consent action authenticated as the artist; p_consented_by must be that
-- artist's auth.users id. Admin authorization and label verification are
-- independently checked here. Revocation is soft, audited, and immediately
-- removes the relationship from authorization helper results.
CREATE FUNCTION private.link_label_artist(
  p_label_id uuid,
  p_artist_id uuid,
  p_consented_by uuid,
  p_actor_user_id uuid,
  p_reason text
)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_link_id uuid;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty audit reason is required';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.profiles
    WHERE user_id = p_actor_user_id AND role = 'Admin'::public.app_role) THEN
    RAISE EXCEPTION 'Authorization actor is not an Admin';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.labels
    WHERE id = p_label_id AND verified_at IS NOT NULL) THEN
    RAISE EXCEPTION 'Label is not verified';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.artists
    WHERE id = p_artist_id AND user_id = p_consented_by) THEN
    RAISE EXCEPTION 'Consent must belong to the linked artist account';
  END IF;

  INSERT INTO public.label_artists
    (label_id, artist_id, consented_by, consented_at, verified_by, verified_at)
  VALUES (p_label_id, p_artist_id, p_consented_by, now(), p_actor_user_id, now())
  RETURNING id INTO v_link_id;

  INSERT INTO public.label_authorization_audit
    (label_id, actor_user_id, action, artist_id, consented_by, reason)
  VALUES (p_label_id, p_actor_user_id, 'artist_linked', p_artist_id, p_consented_by, p_reason);
  RETURN v_link_id;
END;
$$;

CREATE FUNCTION private.revoke_label_artist(
  p_link_id uuid,
  p_actor_user_id uuid,
  p_reason text
)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_label_id uuid;
  v_artist_id uuid;
  v_consented_by uuid;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty audit reason is required';
  END IF;
  SELECT la.label_id, la.artist_id, la.consented_by
    INTO v_label_id, v_artist_id, v_consented_by
    FROM public.label_artists AS la
    WHERE la.id = p_link_id AND la.revoked_at IS NULL
    FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Active authorization link not found'; END IF;
  IF NOT (
    EXISTS (SELECT 1 FROM public.profiles
      WHERE user_id = p_actor_user_id AND role = 'Admin'::public.app_role)
    OR EXISTS (SELECT 1 FROM public.artists
      WHERE id = v_artist_id AND user_id = p_actor_user_id)
  ) THEN
    RAISE EXCEPTION 'Actor cannot revoke this authorization';
  END IF;

  UPDATE public.label_artists
    SET revoked_by = p_actor_user_id, revoked_at = now()
    WHERE id = p_link_id;
  INSERT INTO public.label_authorization_audit
    (label_id, actor_user_id, action, artist_id, consented_by, reason)
  VALUES (v_label_id, p_actor_user_id, 'artist_link_revoked', v_artist_id, v_consented_by, p_reason);
END;
$$;

-- The only status-transition path. Authenticated clients cannot update
-- release_status and cannot execute this function. The trusted backend must
-- call it only after verifying an Admin session; this function independently
-- verifies the actor role, applies an explicit transition graph, and writes
-- the status change and audit event atomically.
CREATE FUNCTION private.transition_release_status(
  p_release_id uuid,
  p_next_status public.release_status,
  p_actor_user_id uuid,
  p_reason text
)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog SET row_security = off
AS $$
DECLARE
  v_previous_status public.release_status;
  v_allowed boolean := false;
BEGIN
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'A non-empty audit reason is required';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.profiles
    WHERE user_id = p_actor_user_id AND role = 'Admin'::public.app_role) THEN
    RAISE EXCEPTION 'Workflow actor is not an Admin';
  END IF;

  SELECT release_status INTO v_previous_status
    FROM public.releases WHERE id = p_release_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Release not found'; END IF;

  v_allowed :=
    (v_previous_status = 'Draft' AND p_next_status = 'Under Review') OR
    (v_previous_status = 'Under Review' AND p_next_status IN ('Approved', 'Rejected')) OR
    (v_previous_status = 'Rejected' AND p_next_status = 'Draft') OR
    (v_previous_status = 'Approved' AND p_next_status = 'Delivered') OR
    (v_previous_status = 'Delivered' AND p_next_status = 'Live');
  IF NOT v_allowed THEN
    RAISE EXCEPTION 'Disallowed release status transition: % -> %',
      v_previous_status, p_next_status;
  END IF;

  UPDATE public.releases SET release_status = p_next_status, updated_at = now()
    WHERE id = p_release_id;
  INSERT INTO public.release_status_events
    (release_id, previous_status, new_status, actor_user_id, reason)
  VALUES (p_release_id, v_previous_status, p_next_status, p_actor_user_id, p_reason);
END;
$$;

-- Internal helpers remain callable by authenticated only because policy
-- evaluation requires EXECUTE. They live outside the exposed API schema.
REVOKE ALL ON FUNCTION private.provision_profile_role(uuid, text, public.app_role, uuid, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.create_verified_label(uuid, text, uuid, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.link_label_artist(uuid, uuid, uuid, uuid, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.revoke_label_artist(uuid, uuid, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION private.transition_release_status(uuid, public.release_status, uuid, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.provision_profile_role(uuid, text, public.app_role, uuid, text) TO service_role;
GRANT EXECUTE ON FUNCTION private.create_verified_label(uuid, text, uuid, text) TO service_role;
GRANT EXECUTE ON FUNCTION private.link_label_artist(uuid, uuid, uuid, uuid, text) TO service_role;
GRANT EXECUTE ON FUNCTION private.revoke_label_artist(uuid, uuid, text) TO service_role;
GRANT EXECUTE ON FUNCTION private.transition_release_status(uuid, public.release_status, uuid, text) TO service_role;

-- Enable RLS on every application and audit table. No anon policies exist.
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profile_role_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_authorization_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_status_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tracks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_submissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.support_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;

CREATE POLICY profiles_read_self_or_admin ON public.profiles
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()) OR private.is_admin());
CREATE POLICY artists_read_authorized ON public.artists
  FOR SELECT TO authenticated
  USING (private.can_access_artist(id) OR private.is_admin());
CREATE POLICY artists_insert_self ON public.artists
  FOR INSERT TO authenticated
  WITH CHECK (user_id = (SELECT auth.uid()));
CREATE POLICY artists_update_self ON public.artists
  FOR UPDATE TO authenticated
  USING (private.owns_artist(id))
  WITH CHECK (user_id = (SELECT auth.uid()));
-- No client DELETE policy: artist deletion can destroy or orphan business data.

CREATE POLICY labels_read_owner_or_admin ON public.labels
  FOR SELECT TO authenticated
  USING (owner_user_id = (SELECT auth.uid()) OR private.is_admin());
-- No client label create/update/delete policies. Use trusted verified onboarding.
CREATE POLICY label_artists_read_authorized ON public.label_artists
  FOR SELECT TO authenticated
  USING (private.owns_label(label_id) OR private.owns_artist(artist_id) OR private.is_admin());
CREATE POLICY label_authorization_audit_admin_read ON public.label_authorization_audit
  FOR SELECT TO authenticated
  USING (private.is_admin());

CREATE POLICY releases_read_authorized ON public.releases
  FOR SELECT TO authenticated
  USING (private.can_access_artist(artist_id) OR private.is_admin());
CREATE POLICY releases_insert_draft_self ON public.releases
  FOR INSERT TO authenticated
  WITH CHECK (private.owns_artist(artist_id) AND release_status = 'Draft');
CREATE POLICY releases_update_owner ON public.releases
  FOR UPDATE TO authenticated
  USING (private.owns_artist(artist_id))
  WITH CHECK (private.owns_artist(artist_id));
-- No client DELETE policy. Status update is additionally denied by column grants.
CREATE POLICY release_status_events_read_authorized ON public.release_status_events
  FOR SELECT TO authenticated
  USING (private.can_access_release(release_id) OR private.is_admin());

CREATE POLICY tracks_read_authorized ON public.tracks
  FOR SELECT TO authenticated
  USING (private.can_access_release(release_id) OR private.is_admin());
CREATE POLICY tracks_insert_owner ON public.tracks
  FOR INSERT TO authenticated
  WITH CHECK (private.owns_release(release_id));
CREATE POLICY tracks_update_owner ON public.tracks
  FOR UPDATE TO authenticated
  USING (private.owns_release(release_id))
  WITH CHECK (private.owns_release(release_id));
CREATE POLICY tracks_delete_owner ON public.tracks
  FOR DELETE TO authenticated
  USING (private.owns_release(release_id));

CREATE POLICY release_submissions_read_authorized ON public.release_submissions
  FOR SELECT TO authenticated
  USING (private.can_access_release(release_id) OR private.is_admin());
CREATE POLICY release_submissions_insert_artist ON public.release_submissions
  FOR INSERT TO authenticated
  WITH CHECK (submitted_by = (SELECT auth.uid()) AND private.owns_release(release_id));

CREATE POLICY support_tickets_read_authorized ON public.support_tickets
  FOR SELECT TO authenticated
  USING (
    created_by = (SELECT auth.uid())
    OR (label_id IS NOT NULL AND private.owns_label(label_id))
    OR (artist_id IS NOT NULL AND private.can_access_artist(artist_id))
    OR private.is_admin()
  );
CREATE POLICY support_tickets_insert_authorized ON public.support_tickets
  FOR INSERT TO authenticated
  WITH CHECK (
    created_by = (SELECT auth.uid())
    AND (artist_id IS NULL OR private.can_access_artist(artist_id))
    AND (label_id IS NULL OR private.owns_label(label_id))
  );
CREATE POLICY support_tickets_admin_update ON public.support_tickets
  FOR UPDATE TO authenticated
  USING (private.is_admin()) WITH CHECK (private.is_admin());
CREATE POLICY support_tickets_admin_delete ON public.support_tickets
  FOR DELETE TO authenticated USING (private.is_admin());

CREATE POLICY notifications_read_recipient_or_admin ON public.notifications
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()) OR private.is_admin());
CREATE POLICY notifications_mark_read_recipient ON public.notifications
  FOR UPDATE TO authenticated
  USING (user_id = (SELECT auth.uid()) AND read_at IS NULL)
  WITH CHECK (user_id = (SELECT auth.uid()) AND read_at IS NOT NULL);

-- Explicit table and column privileges. Public/anon receive none. No client
-- has role, label-link, audit, or workflow-event write access. Release metadata
-- can be updated by its owner, but release_status is excluded at SQL privilege
-- level. Recipients can only update read_at, and only from unread to read.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT ON public.profiles, public.artists, public.labels,
  public.label_artists, public.releases, public.release_status_events,
  public.tracks, public.release_submissions, public.support_tickets,
  public.notifications TO authenticated;
GRANT INSERT, UPDATE ON public.artists TO authenticated;
GRANT INSERT ON public.releases TO authenticated;
GRANT UPDATE (title, planned_release_date, updated_at) ON public.releases TO authenticated;
GRANT INSERT, UPDATE, DELETE ON public.tracks TO authenticated;
GRANT INSERT ON public.release_submissions TO authenticated;
GRANT INSERT, UPDATE, DELETE ON public.support_tickets TO authenticated;
GRANT UPDATE (read_at) ON public.notifications TO authenticated;

-- Explicitly keep all audit records inaccessible to ordinary client roles.
REVOKE ALL ON public.profile_role_audit, public.label_authorization_audit,
  public.release_status_events FROM PUBLIC, anon, authenticated;
GRANT SELECT ON public.release_status_events TO authenticated;
