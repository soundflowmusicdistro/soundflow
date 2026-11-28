-- SoundFlow initial application schema for Supabase/PostgreSQL.
-- Versioned initial migration; apply once to an empty target schema. This file
-- does not execute SQL, create credentials, or contain secrets.
--
-- SECURITY CONTRACT
-- Public signup never writes profiles or assigns roles. A trusted backend may
-- call private.provision_profile_role only after authenticating the actor from
-- verified server-side identity (never request metadata); the first Admin is
-- bootstrapped by a separately reviewed operator transaction that writes the
-- matching audit event. Keep service_role credentials server-side only.
-- Labels are created only after trusted verification and Admin authorization.
-- Artists record consent as their own authenticated database action before a
-- trusted Admin-authorized backend links them. Revocation is soft and audited.
-- Release transitions are performed only by the trusted workflow backend.
-- SECURITY DEFINER owners are explicitly set to postgres (trusted Supabase DB
-- administrator); verify this is the migration owner and review role attributes
-- in the target project. The private schema must not be in PostgREST exposed
-- schemas. Search paths are fixed to pg_catalog and references schema-qualified.

CREATE SCHEMA private;
REVOKE ALL ON SCHEMA private FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA private TO authenticated, service_role;

CREATE TYPE public.app_role AS ENUM ('Artist', 'Record Label', 'Admin');
CREATE TYPE public.release_status AS ENUM ('Draft', 'Under Review', 'Approved', 'Rejected', 'Delivered', 'Live');

CREATE TABLE public.profiles (
  user_id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE RESTRICT,
  display_name text,
  role public.app_role NOT NULL DEFAULT 'Artist',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.profiles IS 'No client writes. Provision roles only through trusted server process; first Admin bootstrap requires a reviewed operator transaction and audit row.';

CREATE TABLE public.profile_role_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  target_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  previous_role public.app_role,
  new_role public.app_role NOT NULL,
  actor_user_id uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE RESTRICT,
  artist_name text NOT NULL,
  bio text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.labels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  label_name text NOT NULL,
  verified_at timestamptz NOT NULL,
  verified_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.labels IS 'Trusted verified onboarding only; no client-side create, update, or delete.';

-- Artist-originated consent evidence; authenticated clients may create consent
-- only for their own artist identity and may not alter/delete evidence. A
-- service-side revocation routine preserves the history and revokes links.
CREATE TABLE public.label_artist_consents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels(id) ON DELETE RESTRICT,
  artist_id uuid NOT NULL REFERENCES public.artists(id) ON DELETE RESTRICT,
  consented_by uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users(id) ON DELETE RESTRICT,
  consented_at timestamptz NOT NULL DEFAULT now(),
  revoked_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
  revoked_at timestamptz,
  CHECK ((revoked_by IS NULL) = (revoked_at IS NULL))
);
CREATE UNIQUE INDEX label_artist_consents_one_active_idx ON public.label_artist_consents(label_id, artist_id) WHERE revoked_at IS NULL;

CREATE TABLE public.label_artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels(id) ON DELETE RESTRICT,
  artist_id uuid NOT NULL REFERENCES public.artists(id) ON DELETE RESTRICT,
  consent_id uuid NOT NULL REFERENCES public.label_artist_consents(id) ON DELETE RESTRICT,
  consented_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  consented_at timestamptz NOT NULL,
  verified_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  verified_at timestamptz NOT NULL,
  revoked_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((revoked_by IS NULL) = (revoked_at IS NULL))
);
CREATE UNIQUE INDEX label_artists_one_active_link_idx ON public.label_artists(label_id, artist_id) WHERE revoked_at IS NULL;
COMMENT ON TABLE public.label_artists IS 'Authorization ledger; links require active artist-originated consent and trusted verification. Revocations are soft and auditable.';

CREATE TABLE public.label_authorization_audit (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels(id) ON DELETE RESTRICT,
  actor_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  action text NOT NULL CHECK (action IN ('created', 'artist_linked', 'artist_link_revoked', 'artist_consent_revoked')),
  artist_id uuid REFERENCES public.artists(id) ON DELETE RESTRICT,
  consented_by uuid REFERENCES auth.users(id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((action = 'created' AND artist_id IS NULL AND consented_by IS NULL)
      OR (action = 'artist_linked' AND artist_id IS NOT NULL AND consented_by IS NOT NULL)
      OR (action IN ('artist_link_revoked', 'artist_consent_revoked') AND artist_id IS NOT NULL))
);

CREATE TABLE public.releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artist_id uuid NOT NULL REFERENCES public.artists(id) ON DELETE RESTRICT,
  title text NOT NULL,
  release_status public.release_status NOT NULL DEFAULT 'Draft',
  planned_release_date date,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.release_status_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases(id) ON DELETE RESTRICT,
  previous_status public.release_status NOT NULL,
  new_status public.release_status NOT NULL,
  actor_user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  reason text NOT NULL CHECK (length(btrim(reason)) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (previous_status <> new_status)
);
CREATE TABLE public.tracks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases(id) ON DELETE RESTRICT,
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
  release_id uuid NOT NULL REFERENCES public.releases(id) ON DELETE RESTRICT,
  submitted_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  submission_notes text,
  submitted_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE public.support_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  artist_id uuid REFERENCES public.artists(id) ON DELETE RESTRICT,
  label_id uuid REFERENCES public.labels(id) ON DELETE RESTRICT,
  subject text NOT NULL,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In Progress', 'Resolved', 'Closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (artist_id IS NOT NULL OR label_id IS NOT NULL)
);
CREATE TABLE public.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  title text NOT NULL,
  message text NOT NULL,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX artists_user_id_idx ON public.artists(user_id);
CREATE INDEX labels_owner_user_id_idx ON public.labels(owner_user_id);
CREATE INDEX consent_artist_label_idx ON public.label_artist_consents(artist_id, label_id);
CREATE INDEX label_artists_artist_id_idx ON public.label_artists(artist_id);
CREATE INDEX label_audit_label_created_idx ON public.label_authorization_audit(label_id, created_at DESC);
CREATE INDEX releases_artist_id_idx ON public.releases(artist_id);
CREATE INDEX releases_status_idx ON public.releases(release_status);
CREATE INDEX release_status_events_release_created_idx ON public.release_status_events(release_id, created_at DESC);
CREATE INDEX tracks_release_id_idx ON public.tracks(release_id);
CREATE INDEX submissions_release_created_idx ON public.release_submissions(release_id, submitted_at DESC);
CREATE INDEX submissions_submitted_by_idx ON public.release_submissions(submitted_by);
CREATE INDEX tickets_creator_created_idx ON public.support_tickets(created_by, created_at DESC);
CREATE INDEX tickets_artist_idx ON public.support_tickets(artist_id);
CREATE INDEX tickets_label_idx ON public.support_tickets(label_id);
CREATE INDEX notifications_user_created_idx ON public.notifications(user_id, created_at DESC);

-- SECURITY DEFINER functions have a fixed search_path, schema-qualified objects,
-- and row_security=off to avoid recursive RLS. Their dedicated postgres owner is
-- privileged; EXECUTE is granted only where policy evaluation requires it.
CREATE FUNCTION private.is_admin() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.profiles p WHERE p.user_id=(SELECT auth.uid()) AND p.role='Admin'::public.app_role)
$$;
CREATE FUNCTION private.owns_artist(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.artists a WHERE a.id=p_id AND a.user_id=(SELECT auth.uid()))
$$;
CREATE FUNCTION private.owns_label(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.labels l WHERE l.id=p_id AND l.owner_user_id=(SELECT auth.uid()))
$$;
CREATE FUNCTION private.is_verified_label(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.labels l WHERE l.id=p_id AND l.verified_at IS NOT NULL)
$$;
CREATE FUNCTION private.can_access_artist(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT private.owns_artist(p_id) OR EXISTS (
   SELECT 1 FROM public.label_artists la JOIN public.labels l ON l.id=la.label_id
   JOIN public.label_artist_consents c ON c.id=la.consent_id
   WHERE la.artist_id=p_id AND la.revoked_at IS NULL AND c.revoked_at IS NULL
     AND l.verified_at IS NOT NULL AND l.owner_user_id=(SELECT auth.uid()))
$$;
CREATE FUNCTION private.owns_release(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.releases r JOIN public.artists a ON a.id=r.artist_id WHERE r.id=p_id AND a.user_id=(SELECT auth.uid()))
$$;
CREATE FUNCTION private.can_access_release(p_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
 SELECT EXISTS (SELECT 1 FROM public.releases r WHERE r.id=p_id AND private.can_access_artist(r.artist_id))
$$;

-- Trusted-only role provisioning. The actor ID must be derived from a verified
-- Admin session by backend code, not accepted from arbitrary client input.
CREATE FUNCTION private.provision_profile_role(p_target uuid,p_name text,p_role public.app_role,p_actor uuid,p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_old public.app_role;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role) THEN RAISE EXCEPTION 'Actor is not Admin'; END IF;
 IF NOT EXISTS(SELECT 1 FROM auth.users WHERE id=p_target) THEN RAISE EXCEPTION 'Target user does not exist'; END IF;
 SELECT role INTO v_old FROM public.profiles WHERE user_id=p_target FOR UPDATE;
 INSERT INTO public.profiles(user_id,display_name,role) VALUES(p_target,p_name,p_role)
 ON CONFLICT(user_id) DO UPDATE SET display_name=EXCLUDED.display_name,role=EXCLUDED.role,updated_at=now();
 INSERT INTO public.profile_role_audit(target_user_id,previous_role,new_role,actor_user_id,reason)
 VALUES(p_target,v_old,p_role,p_actor,p_reason);
END $$;

CREATE FUNCTION private.create_verified_label(p_owner uuid,p_name text,p_actor uuid,p_reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_id uuid;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role) THEN RAISE EXCEPTION 'Actor is not Admin'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_owner AND role='Record Label'::public.app_role) THEN RAISE EXCEPTION 'Label owner is not approved'; END IF;
 INSERT INTO public.labels(owner_user_id,label_name,verified_at,verified_by) VALUES(p_owner,p_name,now(),p_actor) RETURNING id INTO v_id;
 INSERT INTO public.label_authorization_audit(label_id,actor_user_id,action,reason) VALUES(v_id,p_actor,'created',p_reason);
 RETURN v_id;
END $$;

CREATE FUNCTION private.link_label_artist(p_label uuid,p_artist uuid,p_consentor uuid,p_actor uuid,p_reason text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_id uuid; v_consent_id uuid; v_consented_at timestamptz;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role) THEN RAISE EXCEPTION 'Actor is not Admin'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.labels WHERE id=p_label AND verified_at IS NOT NULL) THEN RAISE EXCEPTION 'Label is not verified'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.artists WHERE id=p_artist AND user_id=p_consentor) THEN RAISE EXCEPTION 'Consent identity is not artist owner'; END IF;
 SELECT id,consented_at INTO v_consent_id,v_consented_at FROM public.label_artist_consents
 WHERE label_id=p_label AND artist_id=p_artist AND consented_by=p_consentor AND revoked_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Active artist-originated consent is required'; END IF;
 INSERT INTO public.label_artists(label_id,artist_id,consent_id,consented_by,consented_at,verified_by,verified_at)
 VALUES(p_label,p_artist,v_consent_id,p_consentor,v_consented_at,p_actor,now()) RETURNING id INTO v_id;
 INSERT INTO public.label_authorization_audit(label_id,actor_user_id,action,artist_id,consented_by,reason)
 VALUES(p_label,p_actor,'artist_linked',p_artist,p_consentor,p_reason);
 RETURN v_id;
END $$;

CREATE FUNCTION private.revoke_label_artist(p_link uuid,p_actor uuid,p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_label uuid; v_artist uuid; v_consentor uuid;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 SELECT label_id,artist_id,consented_by INTO v_label,v_artist,v_consentor FROM public.label_artists
 WHERE id=p_link AND revoked_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Active link not found'; END IF;
 IF NOT(EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role)
   OR EXISTS(SELECT 1 FROM public.artists WHERE id=v_artist AND user_id=p_actor)) THEN RAISE EXCEPTION 'Actor cannot revoke link'; END IF;
 UPDATE public.label_artists SET revoked_by=p_actor,revoked_at=now() WHERE id=p_link;
 INSERT INTO public.label_authorization_audit(label_id,actor_user_id,action,artist_id,consented_by,reason)
 VALUES(v_label,p_actor,'artist_link_revoked',v_artist,v_consentor,p_reason);
END $$;

CREATE FUNCTION private.revoke_artist_consent(p_consent uuid,p_actor uuid,p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_label uuid; v_artist uuid; v_consentor uuid;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 SELECT label_id,artist_id,consented_by INTO v_label,v_artist,v_consentor FROM public.label_artist_consents
 WHERE id=p_consent AND revoked_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Active consent not found'; END IF;
 IF NOT(EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role)
   OR EXISTS(SELECT 1 FROM public.artists WHERE id=v_artist AND user_id=p_actor)) THEN RAISE EXCEPTION 'Actor cannot revoke consent'; END IF;
 UPDATE public.label_artist_consents SET revoked_by=p_actor,revoked_at=now() WHERE id=p_consent;
 UPDATE public.label_artists SET revoked_by=p_actor,revoked_at=now()
 WHERE consent_id=p_consent AND revoked_at IS NULL;
 INSERT INTO public.label_authorization_audit(label_id,actor_user_id,action,artist_id,consented_by,reason)
 VALUES(v_label,p_actor,'artist_consent_revoked',v_artist,v_consentor,p_reason);
END $$;

CREATE FUNCTION private.transition_release_status(p_release uuid,p_next public.release_status,p_actor uuid,p_reason text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog SET row_security=off AS $$
DECLARE v_prev public.release_status; v_ok boolean;
BEGIN
 IF p_reason IS NULL OR btrim(p_reason)='' THEN RAISE EXCEPTION 'Audit reason required'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE user_id=p_actor AND role='Admin'::public.app_role) THEN RAISE EXCEPTION 'Workflow actor is not Admin'; END IF;
 SELECT release_status INTO v_prev FROM public.releases WHERE id=p_release FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'Release not found'; END IF;
 v_ok := (v_prev='Draft' AND p_next='Under Review') OR (v_prev='Under Review' AND p_next IN ('Approved','Rejected'))
   OR (v_prev='Rejected' AND p_next='Draft') OR (v_prev='Approved' AND p_next='Delivered') OR (v_prev='Delivered' AND p_next='Live');
 IF NOT v_ok THEN RAISE EXCEPTION 'Disallowed status transition: % -> %',v_prev,p_next; END IF;
 UPDATE public.releases SET release_status=p_next,updated_at=now() WHERE id=p_release;
 INSERT INTO public.release_status_events(release_id,previous_status,new_status,actor_user_id,reason)
 VALUES(p_release,v_prev,p_next,p_actor,p_reason);
END $$;

-- Set a trusted, non-client owner explicitly for all definer routines. The
-- target Supabase environment must permit the migration role to assign postgres.
ALTER FUNCTION private.is_admin() OWNER TO postgres;
ALTER FUNCTION private.owns_artist(uuid) OWNER TO postgres;
ALTER FUNCTION private.owns_label(uuid) OWNER TO postgres;
ALTER FUNCTION private.is_verified_label(uuid) OWNER TO postgres;
ALTER FUNCTION private.can_access_artist(uuid) OWNER TO postgres;
ALTER FUNCTION private.owns_release(uuid) OWNER TO postgres;
ALTER FUNCTION private.can_access_release(uuid) OWNER TO postgres;
ALTER FUNCTION private.provision_profile_role(uuid,text,public.app_role,uuid,text) OWNER TO postgres;
ALTER FUNCTION private.create_verified_label(uuid,text,uuid,text) OWNER TO postgres;
ALTER FUNCTION private.link_label_artist(uuid,uuid,uuid,uuid,text) OWNER TO postgres;
ALTER FUNCTION private.revoke_label_artist(uuid,uuid,text) OWNER TO postgres;
ALTER FUNCTION private.revoke_artist_consent(uuid,uuid,text) OWNER TO postgres;
ALTER FUNCTION private.transition_release_status(uuid,public.release_status,uuid,text) OWNER TO postgres;

-- Remove default PUBLIC execution; expose only policy helpers to authenticated
-- for RLS evaluation. Privileged mutators are callable only by server role.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA private FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION private.is_admin(), private.owns_artist(uuid), private.owns_label(uuid),
 private.is_verified_label(uuid), private.can_access_artist(uuid), private.owns_release(uuid), private.can_access_release(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION private.provision_profile_role(uuid,text,public.app_role,uuid,text),
 private.create_verified_label(uuid,text,uuid,text), private.link_label_artist(uuid,uuid,uuid,uuid,text),
 private.revoke_label_artist(uuid,uuid,text), private.revoke_artist_consent(uuid,uuid,text),
 private.transition_release_status(uuid,public.release_status,uuid,text) TO service_role;

-- RLS is enabled on all application and audit tables; no anon policies.
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profile_role_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_artist_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_authorization_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_status_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tracks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_submissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.support_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;

CREATE POLICY profiles_read_self_admin ON public.profiles FOR SELECT TO authenticated USING(user_id=(SELECT auth.uid()) OR private.is_admin());
CREATE POLICY artists_read_authorized ON public.artists FOR SELECT TO authenticated USING(private.can_access_artist(id) OR private.is_admin());
CREATE POLICY artists_insert_self ON public.artists FOR INSERT TO authenticated WITH CHECK(user_id=(SELECT auth.uid()));
CREATE POLICY artists_update_self ON public.artists FOR UPDATE TO authenticated USING(private.owns_artist(id)) WITH CHECK(user_id=(SELECT auth.uid()));
-- Artist DELETE deliberately denied; RESTRICT foreign keys protect retained business history.
CREATE POLICY labels_read_owner_admin ON public.labels FOR SELECT TO authenticated USING(owner_user_id=(SELECT auth.uid()) OR private.is_admin());
CREATE POLICY consents_read_parties ON public.label_artist_consents FOR SELECT TO authenticated USING(private.owns_artist(artist_id) OR private.owns_label(label_id) OR private.is_admin());
CREATE POLICY consents_insert_artist ON public.label_artist_consents FOR INSERT TO authenticated WITH CHECK(private.owns_artist(artist_id) AND consented_by=(SELECT auth.uid()) AND private.is_verified_label(label_id));
CREATE POLICY label_artists_read_authorized ON public.label_artists FOR SELECT TO authenticated USING(private.owns_label(label_id) OR private.owns_artist(artist_id) OR private.is_admin());
CREATE POLICY label_audit_admin_read ON public.label_authorization_audit FOR SELECT TO authenticated USING(private.is_admin());
CREATE POLICY releases_read_authorized ON public.releases FOR SELECT TO authenticated USING(private.can_access_artist(artist_id) OR private.is_admin());
CREATE POLICY releases_insert_draft_self ON public.releases FOR INSERT TO authenticated WITH CHECK(private.owns_artist(artist_id) AND release_status='Draft');
CREATE POLICY releases_update_owner ON public.releases FOR UPDATE TO authenticated USING(private.owns_artist(artist_id)) WITH CHECK(private.owns_artist(artist_id));
CREATE POLICY status_events_read_authorized ON public.release_status_events FOR SELECT TO authenticated USING(private.can_access_release(release_id) OR private.is_admin());
CREATE POLICY tracks_read_authorized ON public.tracks FOR SELECT TO authenticated USING(private.can_access_release(release_id) OR private.is_admin());
CREATE POLICY tracks_insert_owner ON public.tracks FOR INSERT TO authenticated WITH CHECK(private.owns_release(release_id));
CREATE POLICY tracks_update_owner ON public.tracks FOR UPDATE TO authenticated USING(private.owns_release(release_id)) WITH CHECK(private.owns_release(release_id));
CREATE POLICY tracks_delete_owner ON public.tracks FOR DELETE TO authenticated USING(private.owns_release(release_id));
CREATE POLICY submissions_read_authorized ON public.release_submissions FOR SELECT TO authenticated USING(private.can_access_release(release_id) OR private.is_admin());
CREATE POLICY submissions_insert_artist ON public.release_submissions FOR INSERT TO authenticated WITH CHECK(submitted_by=(SELECT auth.uid()) AND private.owns_release(release_id));
CREATE POLICY tickets_read_authorized ON public.support_tickets FOR SELECT TO authenticated USING(created_by=(SELECT auth.uid()) OR (label_id IS NOT NULL AND private.owns_label(label_id)) OR (artist_id IS NOT NULL AND private.can_access_artist(artist_id)) OR private.is_admin());
CREATE POLICY tickets_insert_authorized ON public.support_tickets FOR INSERT TO authenticated WITH CHECK(created_by=(SELECT auth.uid()) AND (artist_id IS NULL OR private.can_access_artist(artist_id)) AND (label_id IS NULL OR private.owns_label(label_id)));
CREATE POLICY tickets_admin_update ON public.support_tickets FOR UPDATE TO authenticated USING(private.is_admin()) WITH CHECK(private.is_admin());
CREATE POLICY tickets_admin_delete ON public.support_tickets FOR DELETE TO authenticated USING(private.is_admin());
CREATE POLICY notifications_read_recipient_admin ON public.notifications FOR SELECT TO authenticated USING(user_id=(SELECT auth.uid()) OR private.is_admin());
CREATE POLICY notifications_mark_read_recipient ON public.notifications FOR UPDATE TO authenticated USING(user_id=(SELECT auth.uid()) AND read_at IS NULL) WITH CHECK(user_id=(SELECT auth.uid()) AND read_at IS NOT NULL);

-- Explicit grants: no PUBLIC/anon access. Column grants prevent clients from
-- updating release_status or changing notification ownership/content. No client
-- writes to profiles, labels, links, consent history, workflow events or audits.
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT ON public.profiles,public.artists,public.labels,public.label_artist_consents,public.label_artists,public.releases,public.release_status_events,public.tracks,public.release_submissions,public.support_tickets,public.notifications TO authenticated;
GRANT INSERT,UPDATE ON public.artists TO authenticated;
GRANT INSERT ON public.label_artist_consents(label_id,artist_id) TO authenticated;
GRANT INSERT ON public.releases TO authenticated;
GRANT UPDATE(title,planned_release_date,updated_at) ON public.releases TO authenticated;
GRANT INSERT,UPDATE,DELETE ON public.tracks TO authenticated;
GRANT INSERT ON public.release_submissions TO authenticated;
GRANT INSERT,UPDATE,DELETE ON public.support_tickets TO authenticated;
GRANT UPDATE(read_at) ON public.notifications TO authenticated;
REVOKE ALL ON public.profile_role_audit,public.label_authorization_audit FROM PUBLIC,anon,authenticated;
REVOKE INSERT,UPDATE,DELETE ON public.release_status_events FROM PUBLIC,anon,authenticated;
