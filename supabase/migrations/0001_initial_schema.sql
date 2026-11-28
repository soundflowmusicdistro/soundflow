-- SoundFlow initial application schema for Supabase/PostgreSQL.
-- This migration defines data structures and RLS only; it does not create
-- credentials, seed users, or grant access to the anon role.
--
-- SECURITY: profile provisioning/role assignment and label-artists association
-- changes must be performed by a trusted server-side mechanism. Never accept
-- an Admin role or label association from public signup or a client profile
-- update. This migration intentionally grants no client-side write access to
-- profiles or label_artists. Do not expose a service-role credential to clients.
-- The authorization helpers below are SECURITY DEFINER to avoid recursive RLS
-- checks; review their owner, BYPASSRLS/ownership, and grants before execution.

CREATE TYPE public.app_role AS ENUM ('Artist', 'Record Label', 'Admin');
CREATE TYPE public.release_status AS ENUM (
  'Draft',
  'Under Review',
  'Approved',
  'Rejected',
  'Delivered',
  'Live'
);

CREATE TABLE public.profiles (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  display_name text,
  role public.app_role NOT NULL DEFAULT 'Artist',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.profiles IS
  'Application profile; create and assign roles only through trusted server-side provisioning. No password data is stored here.';
COMMENT ON COLUMN public.profiles.role IS
  'Never accept role changes from public signup or user-controlled profile updates.';

CREATE TABLE public.artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users (id) ON DELETE CASCADE,
  artist_name text NOT NULL,
  bio text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.labels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  label_name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON COLUMN public.labels.owner_user_id IS
  'The single user authorized for this label in this initial schema; add a trusted membership model before supporting multiple label users.';

CREATE TABLE public.label_artists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label_id uuid NOT NULL REFERENCES public.labels (id) ON DELETE CASCADE,
  artist_id uuid NOT NULL REFERENCES public.artists (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (label_id, artist_id)
);
COMMENT ON TABLE public.label_artists IS
  'Trusted-server-managed authorization links. Clients, including Admin clients, cannot create or change links directly.';

CREATE TABLE public.releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  artist_id uuid NOT NULL REFERENCES public.artists (id) ON DELETE CASCADE,
  title text NOT NULL,
  release_status public.release_status NOT NULL DEFAULT 'Draft',
  planned_release_date date,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE public.tracks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  release_id uuid NOT NULL REFERENCES public.releases (id) ON DELETE CASCADE,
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
  release_id uuid NOT NULL REFERENCES public.releases (id) ON DELETE CASCADE,
  submitted_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  submission_notes text,
  submitted_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE public.release_submissions IS
  'Submission records are client-readable by authorized release parties; creation and workflow changes should be validated server-side.';

CREATE TABLE public.support_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_by uuid NOT NULL REFERENCES auth.users (id) ON DELETE RESTRICT,
  artist_id uuid REFERENCES public.artists (id) ON DELETE SET NULL,
  label_id uuid REFERENCES public.labels (id) ON DELETE SET NULL,
  subject text NOT NULL,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In Progress', 'Resolved', 'Closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (artist_id IS NOT NULL OR label_id IS NOT NULL)
);

CREATE TABLE public.notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  title text NOT NULL,
  message text NOT NULL,
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Index foreign-key and common authorization/filter columns. PostgreSQL does
-- not automatically index the referencing side of a foreign key.
CREATE INDEX artists_user_id_idx ON public.artists (user_id);
CREATE INDEX labels_owner_user_id_idx ON public.labels (owner_user_id);
CREATE INDEX label_artists_artist_id_idx ON public.label_artists (artist_id);
CREATE INDEX releases_artist_id_idx ON public.releases (artist_id);
CREATE INDEX releases_status_idx ON public.releases (release_status);
CREATE INDEX tracks_release_id_idx ON public.tracks (release_id);
CREATE INDEX release_submissions_release_id_submitted_at_idx
  ON public.release_submissions (release_id, submitted_at DESC);
CREATE INDEX release_submissions_submitted_by_idx
  ON public.release_submissions (submitted_by);
CREATE INDEX support_tickets_created_by_created_at_idx
  ON public.support_tickets (created_by, created_at DESC);
CREATE INDEX support_tickets_artist_id_idx ON public.support_tickets (artist_id);
CREATE INDEX support_tickets_label_id_idx ON public.support_tickets (label_id);
CREATE INDEX notifications_user_id_created_at_idx
  ON public.notifications (user_id, created_at DESC);

-- SECURITY DEFINER helpers perform narrowly scoped lookups as the trusted
-- migration/table owner. Fixed search_path and row_security=off prevent object
-- shadowing and policy recursion. Keep ownership restricted to a trusted role.
CREATE FUNCTION public.is_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles AS p
    WHERE p.user_id = (SELECT auth.uid())
      AND p.role = 'Admin'::public.app_role
  );
$$;

CREATE FUNCTION public.owns_artist(p_artist_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.artists AS a
    WHERE a.id = p_artist_id
      AND a.user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION public.owns_label(p_label_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.labels AS l
    WHERE l.id = p_label_id
      AND l.owner_user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION public.can_access_artist(p_artist_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT public.owns_artist(p_artist_id)
      OR EXISTS (
        SELECT 1
        FROM public.label_artists AS la
        JOIN public.labels AS l ON l.id = la.label_id
        WHERE la.artist_id = p_artist_id
          AND l.owner_user_id = (SELECT auth.uid())
      );
$$;

CREATE FUNCTION public.owns_release(p_release_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.releases AS r
    JOIN public.artists AS a ON a.id = r.artist_id
    WHERE r.id = p_release_id
      AND a.user_id = (SELECT auth.uid())
  );
$$;

CREATE FUNCTION public.can_access_release(p_release_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, auth
SET row_security = off
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.releases AS r
    WHERE r.id = p_release_id
      AND public.can_access_artist(r.artist_id)
  );
$$;

REVOKE ALL ON FUNCTION public.is_admin() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.owns_artist(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.owns_label(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.can_access_artist(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.owns_release(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.can_access_release(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.is_admin() TO authenticated;
GRANT EXECUTE ON FUNCTION public.owns_artist(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.owns_label(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.can_access_artist(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.owns_release(uuid) TO authenticated;
GRANT EXECUTE ON FUNCTION public.can_access_release(uuid) TO authenticated;

-- Enable RLS on every application table. No policies are defined for anon.
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.label_artists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tracks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.release_submissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.support_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;

-- Profiles: users may read their own profile; Admins may read profiles. There
-- are deliberately no client write policies or write grants on this table.
CREATE POLICY profiles_read_self_or_admin ON public.profiles
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()) OR public.is_admin());

-- Artists own their artist profile and records. A linked label owner may read
-- artist records, but cannot edit them. Admin access is role-checked in RLS.
CREATE POLICY artists_read_authorized ON public.artists
  FOR SELECT TO authenticated
  USING (public.can_access_artist(id) OR public.is_admin());
CREATE POLICY artists_insert_owner_or_admin ON public.artists
  FOR INSERT TO authenticated
  WITH CHECK (user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY artists_update_owner_or_admin ON public.artists
  FOR UPDATE TO authenticated
  USING (public.owns_artist(id) OR public.is_admin())
  WITH CHECK (user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY artists_delete_owner_or_admin ON public.artists
  FOR DELETE TO authenticated
  USING (public.owns_artist(id) OR public.is_admin());

-- A label's owner is the only client-side label principal in this initial
-- schema. Linked-label users may read artist data, not mutate it.
CREATE POLICY labels_read_owner_or_admin ON public.labels
  FOR SELECT TO authenticated
  USING (owner_user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY labels_insert_owner_or_admin ON public.labels
  FOR INSERT TO authenticated
  WITH CHECK (owner_user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY labels_update_owner_or_admin ON public.labels
  FOR UPDATE TO authenticated
  USING (public.owns_label(id) OR public.is_admin())
  WITH CHECK (owner_user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY labels_delete_owner_or_admin ON public.labels
  FOR DELETE TO authenticated
  USING (public.owns_label(id) OR public.is_admin());

-- Association changes are trusted-server-only to prevent users from granting
-- themselves label access. A user can read their own artist link and a label
-- owner can read links belonging to that label.
CREATE POLICY label_artists_read_authorized ON public.label_artists
  FOR SELECT TO authenticated
  USING (public.owns_label(label_id) OR public.owns_artist(artist_id) OR public.is_admin());

-- Artists may manage their own releases. Authorized linked labels and artists
-- may read the release; label access is intentionally read-only here.
CREATE POLICY releases_read_authorized ON public.releases
  FOR SELECT TO authenticated
  USING (public.can_access_artist(artist_id) OR public.is_admin());
CREATE POLICY releases_insert_artist_or_admin ON public.releases
  FOR INSERT TO authenticated
  WITH CHECK (public.owns_artist(artist_id) OR public.is_admin());
CREATE POLICY releases_update_artist_or_admin ON public.releases
  FOR UPDATE TO authenticated
  USING (public.owns_artist(artist_id) OR public.is_admin())
  WITH CHECK (public.owns_artist(artist_id) OR public.is_admin());
CREATE POLICY releases_delete_artist_or_admin ON public.releases
  FOR DELETE TO authenticated
  USING (public.owns_artist(artist_id) OR public.is_admin());

-- Track access derives from the parent release through non-recursive helpers.
CREATE POLICY tracks_read_authorized ON public.tracks
  FOR SELECT TO authenticated
  USING (public.can_access_release(release_id) OR public.is_admin());
CREATE POLICY tracks_insert_artist_or_admin ON public.tracks
  FOR INSERT TO authenticated
  WITH CHECK (public.owns_release(release_id) OR public.is_admin());
CREATE POLICY tracks_update_artist_or_admin ON public.tracks
  FOR UPDATE TO authenticated
  USING (public.owns_release(release_id) OR public.is_admin())
  WITH CHECK (public.owns_release(release_id) OR public.is_admin());
CREATE POLICY tracks_delete_artist_or_admin ON public.tracks
  FOR DELETE TO authenticated
  USING (public.owns_release(release_id) OR public.is_admin());

-- Release submissions can be read by the artist and its authorized label.
-- Creation is attributed to the caller; trusted server-side workflow should
-- validate submission state and perform any subsequent review transitions.
CREATE POLICY release_submissions_read_authorized ON public.release_submissions
  FOR SELECT TO authenticated
  USING (public.can_access_release(release_id) OR public.is_admin());
CREATE POLICY release_submissions_insert_authorized ON public.release_submissions
  FOR INSERT TO authenticated
  WITH CHECK (
    submitted_by = (SELECT auth.uid())
    AND public.can_access_release(release_id)
  );
CREATE POLICY release_submissions_admin_manage ON public.release_submissions
  FOR ALL TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- Ticket creator can read their ticket; a label owner can read tickets scoped
-- to that label or to an artist linked to that label. Client inserts must be
-- attributed to the caller and every supplied scope must be authorized.
CREATE POLICY support_tickets_read_authorized ON public.support_tickets
  FOR SELECT TO authenticated
  USING (
    created_by = (SELECT auth.uid())
    OR (label_id IS NOT NULL AND public.owns_label(label_id))
    OR (artist_id IS NOT NULL AND public.can_access_artist(artist_id))
    OR public.is_admin()
  );
CREATE POLICY support_tickets_insert_authorized ON public.support_tickets
  FOR INSERT TO authenticated
  WITH CHECK (
    created_by = (SELECT auth.uid())
    AND (artist_id IS NULL OR public.can_access_artist(artist_id))
    AND (label_id IS NULL OR public.owns_label(label_id))
  );
CREATE POLICY support_tickets_admin_manage ON public.support_tickets
  FOR UPDATE TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());
CREATE POLICY support_tickets_admin_delete ON public.support_tickets
  FOR DELETE TO authenticated
  USING (public.is_admin());

-- Notifications are readable only by their recipient; creation and changes
-- should be made by a trusted server or a verified Admin policy.
CREATE POLICY notifications_read_recipient_or_admin ON public.notifications
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()) OR public.is_admin());
CREATE POLICY notifications_admin_manage ON public.notifications
  FOR ALL TO authenticated
  USING (public.is_admin())
  WITH CHECK (public.is_admin());

-- Explicit table grants: PostgreSQL privileges permit an operation, while the
-- policies above constrain every authenticated row. anon and PUBLIC receive
-- no table privileges; absent policies also mean default-deny for all others.
REVOKE ALL PRIVILEGES ON TABLE
  public.profiles,
  public.artists,
  public.labels,
  public.label_artists,
  public.releases,
  public.tracks,
  public.release_submissions,
  public.support_tickets,
  public.notifications
FROM PUBLIC, anon, authenticated;

GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT ON TABLE public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.artists, public.labels, public.releases, public.tracks
TO authenticated;
GRANT SELECT ON TABLE public.label_artists TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.release_submissions, public.support_tickets, public.notifications
TO authenticated;
