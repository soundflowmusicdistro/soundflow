# SoundFlow

SoundFlow is a **static frontend preview** for a proposed independent music release-preparation workspace. It is an interface concept, not a production distribution platform.

## Preview scope

- Public landing page with Midnight Blue and Electric Blue visual identity.
- Responsive desktop, tablet, and mobile layouts.
- Artist, record-label, and Admin dashboard concept panels with fictional sample content.
- Illustrative release pipeline, roster, review queue, status flow, support-ticket and notification screens.
- Proposed plan concepts without prices or checkout.
- Accessible dashboard tabs, keyboard navigation, mobile menu, local sample-release filter, and preview-only notice messages.

## What works in this static preview

The navigation links scroll to page sections. The mobile navigation opens and closes, including via Escape and outside click. Dashboard tabs switch between the three local example panels and support arrow, Home, and End keyboard navigation. The release-status filter only shows or hides fictional rows in the page. Preview buttons display an explanatory notice. These interactions run in the visitor's browser only; they do not save or send anything.

## Not connected or operational

There is no authentication, account registration, password handling, database, Supabase connection, personal-data storage, or server-side processing. The preview does not accept or upload audio or artwork, submit releases, manage real artist rosters, approve or reject requests, deliver music to stores or DSPs, calculate royalties or earnings, provide analytics, send notifications, or create support tickets. Proposed plan cards are not available subscriptions and include no prices or payments.

All names, releases, statuses, counts, notifications, tickets, and dashboard data shown are fictional examples. Do not enter or add credentials, personal information, payment details, or unreleased music to this static preview.

## Run locally

Open `index.html` in a modern browser. No build step, package installation, or service credentials are required. The Google Fonts stylesheet is optional external typography; system fallbacks are included in the CSS.

## Files

- `index.html` — public page and dashboard preview markup.
- `styles.css` — responsive visual design and accessible focus/reduced-motion styles.
- `app.js` — browser-only navigation, tabs, sample filter, and notice interactions.

This repository includes database migration files for separate project work, but this website preview does not connect to or execute them. GitHub Pages, if configured separately, can only host static assets and does not provide authentication, private data storage, payments, or music distribution services.
