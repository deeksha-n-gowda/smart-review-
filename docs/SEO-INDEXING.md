# Smart Review — Search Console & Indexing Runbook

Live site: https://smart-review-django.onrender.com

This is the step-by-step process to get the three public pages into Google.
Re-run the verification section after every deploy or domain change.

---

## 1. What is already in place

These ship with the app, so there is nothing to hand-maintain:

- **robots.txt** — served dynamically at `/robots.txt`. Allows all crawlers on
  public pages, disallows `/admin/`, `/api/`, `/media/`, `/static/`, sets
  `Crawl-delay: 1`, and advertises the sitemap URL using the live request host.
- **sitemap.xml** — served dynamically at `/sitemap.xml`. Lists the three public
  pages, generated from the request host so a future custom domain needs no code
  change:
  - `/`            (priority 1.0, daily)
  - `/faq.html`    (priority 0.8, weekly)
  - `/review.html` (priority 0.6, weekly)
- **Per-page meta** — unique `<title>` and `<meta name="description">`,
  `<link rel="canonical">`, Open Graph and Twitter card tags on every page.
- **Structured data** — JSON-LD `SoftwareApplication` block on the homepage.
- **OG image** — `/assets/og-image.png` for social/link previews.
- **Favicon** — `/favicon.ico` serves the SVG icon with a 7-day cache.

---

## 2. One-time setup in Google Search Console

1. Go to https://search.google.com/search-console and sign in with the Google
   account that should own the property.
2. Click **+ Add property**.
3. Choose the **URL prefix** method (most reliable for a single deployed site)
   and enter exactly:
   `https://smart-review-django.onrender.com/`
   - Trailing slash matters. Use the URL above verbatim.
   - It must be the `https` URL — that is what the site serves.
4. **Verify ownership.** Recommended option, easiest for this stack:
   - **HTML tag**: copy the `<meta name="google-site-verification" …>` snippet,
     paste it into the `<head>` of `frontend/index.html` (and the other two
     pages), commit, push, wait for the Render deploy to finish, then click
     **Verify** in Search Console.
   - Alternative: add the same meta tag through the Django template that renders
     the `<head>`, so it is present on all pages at once.
5. Once verified, the property dashboard opens. Give Google a day or two to
   start collecting data before judging anything.

> If you later attach a custom domain, add a **second** URL-prefix property for
> the new host and set the canonical/`og:url` base to it (the sitemap and
> robots.txt already follow the request host automatically).

---

## 3. Submit the sitemap

1. In Search Console, open **Sitemaps** (left nav: *Index → Sitemaps*).
2. In the "Add a new sitemap" field enter:
   `sitemap.xml`
   (the host is already the property; only the path is needed)
3. Click **Submit**.
4. Confirm it appears in the submitted list with status **Success**. If the
   status shows an error, open the sitemap URL directly in a browser and check
   it returns valid XML — see the verification commands in section 5.

---

## 4. Request indexing for the key pages

Google will crawl the pages on its own, but you can speed up the first pass:

1. Open the **URL Inspection** tool (top search bar in Search Console).
2. Paste each full URL and press Enter:
   - `https://smart-review-django.onrender.com/`
   - `https://smart-review-django.onrender.com/faq.html`
   - `https://smart-review-django.onrender.com/review.html`
3. For each, once the report loads, click **Request indexing**.
   - This runs a live test first; if the page returns an error or is blocked,
     the request fails and the report tells you why.
   - Indexing is not instant — expect anywhere from a few hours to a couple of
     weeks for a brand-new domain on a free-tier host.

---

## 5. Verify the deployment (run after every deploy)

Copy-paste. Each check should print `200` and the expected content.

```bash
B="https://smart-review-django.onrender.com"

# robots.txt — must Allow / and reference the sitemap
curl -sS --max-time 20 "$B/robots.txt"

# sitemap.xml — must list the 3 pages on the live host
curl -sS --max-time 20 "$B/sitemap.xml" | grep -oE "<loc>[^<]+"

# every public route must return 200
for p in / /faq.html /review.html /api/docs/ /api/redoc/ /favicon.ico /sitemap.xml; do
  printf "%s  %s\n" "$(curl -sS --max-time 20 -o /dev/null -w '%{http_code}' "$B$p")" "$p"
done

# crawl every link on the site (fails loudly on any 4xx/5xx)
backend/venv/Scripts/python.exe scripts/check_links.py "$B"

# page weight + timing per page (warns over the 500 KB budget)
backend/venv/Scripts/python.exe scripts/measure_speed.py "$B"
```

Expected: all routes `200`, link checker reports `OK`, speed check passes.

> Note: the first hit after idle can be slow — Render's free tier spins the
> instance down. `measure_speed.py` warms the instance before measuring, so its
> numbers reflect steady-state, not cold starts.

---

## 6. Monitoring & upkeep

- **Coverage report** (*Index → Pages*): watch for the three URLs moving into
  "Indexed". "Crawled – currently not indexed" on a new site is normal at first.
- **Core Web Vitals** (*Experience → Core Web Vitals*): field data appears once
  there is real traffic; there is not enough volume on a new site to populate it
  immediately.
- **Sitemap lastmod**: the sitemap stamps `lastmod` with the current date on
  every request, which is honest for a small site but means Google sees it as
  always fresh. If that causes over-crawling, switch `changefreq`/`lastmod` to
  only change when content actually changes.
- **Rendering / mobile**: confirm in Search Console's URL Inspection →
  *View crawled page* and the Mobile-Friendly test that the page renders. The
  topbar wraps to two rows below 640px and the layout has no horizontal overflow
  at 390px or 1280px.

---

## 7. Optional but recommended

- **Backlink**: link the site from any existing profile/repo README — new
  domains with zero external links index slowly.
- **Page speed**: the pages are light (roughly 19–45 KB transferred each with
  gzip), which is well inside budget and good for ranking signals.
- **Bing**: submit the same sitemap at https://www.bing.com/webmasters — it
  also covers DuckDuckGo and is a separate, independent index worth having.
